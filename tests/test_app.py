"""Unit and endpoint integration tests for the containerized DroidSentinel web app."""
import io
import struct
import zipfile

from fastapi import HTTPException, Response, UploadFile
import pytest
from sqlalchemy.orm import sessionmaker

from app.apk_scanner import analyze_apk_bytes
from app.db import Base, check_db, create_db_engine
from app.main import app, health, index, list_scans, metrics, scan_apk


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _sample_apk_bytes() -> bytes:
    strings = [
        'manifest', 'package', 'com.devops.sample',
        'uses-permission', 'name', 'android.permission.SEND_SMS',
    ]
    encoded = bytearray()
    offsets = []
    for text in strings:
        offsets.append(len(encoded))
        raw = text.encode('utf-8')
        encoded.extend(_encode_uleb128(len(text)) + _encode_uleb128(len(raw)) + raw + b'\x00')
    while len(encoded) % 4:
        encoded.append(0)
    pool_size = 28 + len(offsets) * 4 + len(encoded)
    pool = struct.pack('<HHIIIIII', 0x0001, 28, pool_size, len(strings), 0, 0x100, 28 + len(offsets) * 4, 0)
    pool += struct.pack(f'<{len(offsets)}I', *offsets) + bytes(encoded)

    def elem(tag_i: int, aname_i: int, aval_i: int) -> bytes:
        attr = struct.pack('<IIIHBBI', 0xFFFFFFFF, aname_i, aval_i, 8, 0, 0x03, aval_i)
        ext = struct.pack('<IIHHHHHH', 0xFFFFFFFF, tag_i, 20, 20, 1, 0, 0, 0)
        return struct.pack('<HHIII', 0x0102, 16, 16 + len(ext) + len(attr), 1, 0xFFFFFFFF) + ext + attr

    elems = elem(0, 1, 2) + elem(3, 4, 5)
    axml = struct.pack('<HHI', 0x0003, 8, 8 + len(pool) + len(elems)) + pool + elems

    dex_strings = ['Ljava/lang/Runtime;', 'exec']
    hdr = bytearray(112)
    hdr[0:8] = b'dex\n035\x00'
    s_off, t_off, m_off, d_off = 112, 120, 124, 132
    s_data = bytearray()
    s_ptrs = []
    for s in dex_strings:
        s_ptrs.append(d_off + len(s_data))
        s_data.extend(_encode_uleb128(len(s)) + s.encode('utf-8') + b'\x00')
    struct.pack_into('<I', hdr, 32, d_off + len(s_data))
    struct.pack_into('<I', hdr, 36, 112)
    struct.pack_into('<IIII', hdr, 56, 2, s_off, 1, t_off)
    struct.pack_into('<II', hdr, 88, 1, m_off)
    dex = bytes(hdr) + struct.pack('<II', *s_ptrs) + struct.pack('<I', 0) + struct.pack('<HHI', 0, 0, 1) + bytes(s_data)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        zf.writestr('AndroidManifest.xml', axml)
        zf.writestr('classes.dex', dex)
    return buf.getvalue()


def test_apk_scanner_extracts_manifest_and_dex():
    analysis = analyze_apk_bytes(_sample_apk_bytes(), 'demo.apk')
    assert analysis['package_name'] == 'com.devops.sample'
    assert analysis['permissions_count'] == 1
    assert 'SEND_SMS' in analysis['flagged_permissions']
    assert 'Ljava/lang/Runtime;->exec' in analysis['flagged_apis']

    with pytest.raises(ValueError, match='not a valid APK'):
        analyze_apk_bytes(b'not-zip', 'bad.apk')


def test_endpoints_and_db_persistence(tmp_path):
    test_engine = create_db_engine(f'sqlite:///{tmp_path / "test.db"}')
    Base.metadata.create_all(bind=test_engine)
    assert check_db(test_engine)
    TestingSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    session = TestingSession()
    try:
        upload = UploadFile(file=io.BytesIO(_sample_apk_bytes()), filename='demo.apk')
        scan_result = scan_apk(file=upload, session=session)
        assert scan_result['package_name'] == 'com.devops.sample'
        assert scan_result['permissions_count'] == 1

        scans = list_scans(session=session)
        assert scans['count'] == 1
        assert scans['scans'][0]['filename'] == 'demo.apk'

        html = index(session=session)
        assert 'DroidSentinel DevOps Security Portal' in html
        assert 'com.devops.sample' in html

        bad_upload = UploadFile(file=io.BytesIO(b'not-zip'), filename='bad.apk')
        with pytest.raises(HTTPException) as exc_info:
            scan_apk(file=bad_upload, session=session)
        assert exc_info.value.status_code == 400

        prom = metrics()
        assert 'apk_scans_total 1' in prom
        assert 'apk_scan_errors_total 1' in prom

        resp = Response()
        assert health(resp)['version'] == app.version
    finally:
        session.close()
