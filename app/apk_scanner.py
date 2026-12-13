"""Self-contained static APK analyzer (AXML + DEX) for the containerized web app."""
from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile

MAX_APK_BYTES = 100 * 1024 * 1024
MAX_ENTRY_BYTES = 50 * 1024 * 1024
_DEX_ENTRY_RE = re.compile(r'^classes(\d+)?\.dex$')

HIGH_RISK_PERMISSIONS = {
    'SEND_SMS',
    'RECEIVE_SMS',
    'READ_SMS',
    'RECEIVE_BOOT_COMPLETED',
    'SYSTEM_ALERT_WINDOW',
    'READ_CALL_LOG',
    'PROCESS_OUTGOING_CALLS',
    'RECORD_AUDIO',
    'INSTALL_PACKAGES',
    'BIND_DEVICE_ADMIN',
}

HIGH_RISK_APIS = {
    'Ljava/lang/Runtime;->exec',
    'Ldalvik/system/DexClassLoader;->loadClass',
    'Ljava/lang/reflect/Method;->invoke',
    'Landroid/telephony/SmsManager;->sendTextMessage',
    'Landroid/telephony/SmsManager;->sendMultipartTextMessage',
    'Ljava/net/URL;->openConnection',
    'Ljava/lang/System;->loadLibrary',
}


def _decode_axml_string(blob: bytes, offset: int, is_utf8: bool) -> str:
    if offset >= len(blob):
        return ''
    if is_utf8:
        pos = offset + (2 if blob[offset] & 0x80 else 1)
        if pos >= len(blob):
            return ''
        byte_len = blob[pos]
        pos += 1
        if byte_len & 0x80 and pos < len(blob):
            byte_len = ((byte_len & 0x7F) << 8) | blob[pos]
            pos += 1
        return blob[pos:pos + byte_len].decode('utf-8', errors='replace')
    if offset + 2 > len(blob):
        return ''
    char_len = struct.unpack_from('<H', blob, offset)[0]
    pos = offset + 2
    if char_len & 0x8000:
        if pos + 2 > len(blob):
            return ''
        low = struct.unpack_from('<H', blob, pos)[0]
        char_len = ((char_len & 0x7FFF) << 16) | low
        pos += 2
    return blob[pos:pos + char_len * 2].decode('utf-16-le', errors='replace')


def _parse_axml(data: bytes) -> tuple[str | None, list[str]]:
    if len(data) < 8:
        raise ValueError('AndroidManifest.xml is too short.')
    root_type, header_size, total_size = struct.unpack_from('<HHI', data, 0)
    if root_type != 0x0003 or header_size < 8 or total_size > len(data):
        raise ValueError('Invalid Android binary XML manifest.')

    strings: list[str] = []
    package_name: str | None = None
    permissions: list[str] = []
    offset = header_size
    limit = min(total_size, len(data))

    while offset + 8 <= limit:
        chunk_type, chunk_header_size, chunk_size = struct.unpack_from('<HHI', data, offset)
        if chunk_size < 8 or offset + chunk_size > limit:
            break
        if chunk_type == 0x0001 and chunk_header_size >= 28:
            string_count, _, flags, strings_start, _ = struct.unpack_from('<IIIII', data, offset + 8)
            is_utf8 = bool(flags & 0x100)
            pool_start = offset + strings_start
            offsets_pos = offset + chunk_header_size
            for i in range(string_count):
                if offsets_pos + (i + 1) * 4 > offset + chunk_size:
                    break
                rel = struct.unpack_from('<I', data, offsets_pos + i * 4)[0]
                strings.append(_decode_axml_string(data, pool_start + rel, is_utf8))
        elif chunk_type == 0x0102 and offset + chunk_header_size + 20 <= limit:
            _, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                '<IIHHH', data, offset + chunk_header_size
            )
            tag_name = strings[name_idx] if name_idx < len(strings) else ''
            attrs: dict[str, str] = {}
            attr_offset = offset + chunk_header_size + attr_start
            for i in range(attr_count):
                entry = attr_offset + i * attr_size
                if entry + 20 > offset + chunk_size:
                    break
                _, attr_name_idx, raw_idx, _, _, val_type, val_data = struct.unpack_from('<IIIHBBI', data, entry)
                attr_name = strings[attr_name_idx] if attr_name_idx < len(strings) else ''
                value = None
                if raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
                    value = strings[raw_idx]
                elif val_type == 0x03 and val_data < len(strings):
                    value = strings[val_data]
                if attr_name and value is not None:
                    attrs[attr_name] = value
            if tag_name == 'manifest':
                package_name = attrs.get('package', package_name)
            elif tag_name in {'uses-permission', 'uses-permission-sdk-23', 'permission'} and 'name' in attrs:
                permissions.append(attrs['name'])
        offset += chunk_size

    return package_name, list(dict.fromkeys(permissions))


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while pos < len(data):
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            break
        shift += 7
    return value, pos


def _parse_dex_methods(data: bytes) -> set[str]:
    if len(data) < 112 or data[:4] != b'dex\n' or data[7:8] != b'\x00':
        raise ValueError('Invalid Dalvik DEX header.')
    string_ids_size, string_ids_off, type_ids_size, type_ids_off = struct.unpack_from('<IIII', data, 56)
    method_ids_size, method_ids_off = struct.unpack_from('<II', data, 88)
    if (
        string_ids_off + string_ids_size * 4 > len(data)
        or type_ids_off + type_ids_size * 4 > len(data)
        or method_ids_off + method_ids_size * 8 > len(data)
    ):
        raise ValueError('Corrupted DEX offset table.')

    strings: list[str] = []
    for i in range(string_ids_size):
        str_off = struct.unpack_from('<I', data, string_ids_off + i * 4)[0]
        if str_off >= len(data):
            strings.append('')
            continue
        _, pos = _read_uleb128(data, str_off)
        end = data.find(b'\x00', pos)
        raw = data[pos:] if end == -1 else data[pos:end]
        strings.append(raw.decode('utf-8', errors='replace'))

    types = [
        strings[struct.unpack_from('<I', data, type_ids_off + i * 4)[0]]
        if struct.unpack_from('<I', data, type_ids_off + i * 4)[0] < len(strings)
        else ''
        for i in range(type_ids_size)
    ]

    methods: set[str] = set()
    for i in range(method_ids_size):
        cls_idx, _, name_idx = struct.unpack_from('<HHI', data, method_ids_off + i * 8)
        if cls_idx < len(types) and name_idx < len(strings):
            methods.add(f'{types[cls_idx]}->{strings[name_idx]}')
    return methods


def analyze_apk_bytes(raw: bytes, filename: str) -> dict:
    """Extract manifest permissions and DEX method calls and compute a static risk score."""
    if len(raw) > MAX_APK_BYTES:
        raise ValueError('APK exceeds maximum supported size.')
    sha256 = hashlib.sha256(raw).hexdigest()
    try:
        zf_ctx = zipfile.ZipFile(io.BytesIO(raw), 'r')
    except zipfile.BadZipFile as exc:
        raise ValueError(f'{filename} is not a valid APK/ZIP archive.') from exc

    with zf_ctx as zf:
        members = {info.filename: info for info in zf.infolist()}
        if 'AndroidManifest.xml' not in members:
            raise ValueError(f'{filename} is missing AndroidManifest.xml.')
        manifest_info = members['AndroidManifest.xml']
        if manifest_info.file_size > MAX_ENTRY_BYTES:
            raise ValueError('AndroidManifest.xml exceeds maximum supported size.')
        package_name, permissions = _parse_axml(zf.read(manifest_info))

        methods: set[str] = set()
        dex_count = 0
        for name, info in members.items():
            if _DEX_ENTRY_RE.match(name):
                if info.file_size > MAX_ENTRY_BYTES:
                    raise ValueError(f'{name} exceeds maximum supported size.')
                methods.update(_parse_dex_methods(zf.read(info)))
                dex_count += 1

    short_perms = {p.rsplit('.', 1)[-1].upper() for p in permissions}
    flagged_perms = sorted(short_perms & HIGH_RISK_PERMISSIONS)
    flagged_apis = sorted(methods & HIGH_RISK_APIS)
    raw_score = min(1.0, 0.12 * len(flagged_perms) + 0.18 * len(flagged_apis))
    verdict = 'review-recommended' if raw_score >= 0.40 else 'low-static-signal'

    return {
        'filename': filename,
        'package_name': package_name or 'unknown',
        'sha256': sha256,
        'dex_count': dex_count,
        'permissions': permissions,
        'permissions_count': len(permissions),
        'api_count': len(methods),
        'flagged_permissions': flagged_perms,
        'flagged_apis': flagged_apis,
        'risk_score': round(raw_score, 4),
        'verdict': verdict,
    }
