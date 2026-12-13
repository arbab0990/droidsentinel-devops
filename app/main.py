"""Containerized FastAPI web service backed by PostgreSQL with Prometheus metrics."""
from __future__ import annotations

from contextlib import asynccontextmanager
import os

from fastapi import Depends, FastAPI, File, HTTPException, Response, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.apk_scanner import analyze_apk_bytes
from app.db import ScanRecord, check_db, get_session, init_db

APP_VERSION = os.environ.get('APP_VERSION', '1.0.0')

_METRICS = {
    'http_requests_total': 0,
    'apk_scans_total': 0,
    'apk_scan_errors_total': 0,
}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title='DroidSentinel DevOps Web Service',
    version=APP_VERSION,
    lifespan=lifespan,
)


@app.middleware('http')
async def count_requests(request, call_next):
    _METRICS['http_requests_total'] += 1
    return await call_next(request)


@app.get('/health')
def health(response: Response):
    """Health endpoint probed by Docker, Jenkins smoke tests, and Prometheus."""
    db_ok = check_db()
    if not db_ok:
        response.status_code = 503
        return {'status': 'degraded', 'database': 'unreachable', 'version': APP_VERSION}
    return {'status': 'ok', 'database': 'connected', 'version': APP_VERSION}


@app.get('/metrics', response_class=PlainTextResponse)
def metrics():
    """Expose Prometheus-compatible counters and build info."""
    lines = [
        '# HELP http_requests_total Total HTTP requests served.',
        '# TYPE http_requests_total counter',
        f'http_requests_total {_METRICS["http_requests_total"]}',
        '# HELP apk_scans_total Total successful static APK scans persisted.',
        '# TYPE apk_scans_total counter',
        f'apk_scans_total {_METRICS["apk_scans_total"]}',
        '# HELP apk_scan_errors_total Total failed APK scan requests.',
        '# TYPE apk_scan_errors_total counter',
        f'apk_scan_errors_total {_METRICS["apk_scan_errors_total"]}',
        '# HELP app_build_info Static build version label.',
        '# TYPE app_build_info gauge',
        f'app_build_info{{version="{APP_VERSION}"}} 1',
    ]
    return '\n'.join(lines) + '\n'


@app.get('/api/scans')
def list_scans(session: Session = Depends(get_session)):
    """Return recent static APK scans from the PostgreSQL database."""
    rows = session.scalars(select(ScanRecord).order_by(desc(ScanRecord.id)).limit(50)).all()
    return {
        'version': APP_VERSION,
        'count': len(rows),
        'scans': [
            {
                'id': row.id,
                'filename': row.filename,
                'package_name': row.package_name,
                'sha256': row.sha256,
                'permissions_count': row.permissions_count,
                'api_count': row.api_count,
                'risk_score': row.risk_score,
                'verdict': row.verdict,
                'created_at': row.created_at.isoformat(),
            }
            for row in rows
        ],
    }


@app.post('/api/scan-apk')
def scan_apk(file: UploadFile = File(...), session: Session = Depends(get_session)):
    """Statically parse an uploaded .apk and persist the scan record to PostgreSQL."""
    raw = file.file.read()
    try:
        analysis = analyze_apk_bytes(raw, file.filename or 'upload.apk')
    except ValueError as exc:
        _METRICS['apk_scan_errors_total'] += 1
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record = ScanRecord(
        filename=analysis['filename'],
        package_name=analysis['package_name'],
        sha256=analysis['sha256'],
        permissions_count=analysis['permissions_count'],
        api_count=analysis['api_count'],
        risk_score=analysis['risk_score'],
        verdict=analysis['verdict'],
    )
    session.add(record)
    session.commit()
    session.refresh(record)
    _METRICS['apk_scans_total'] += 1
    return {'id': record.id, 'version': APP_VERSION, **analysis}


@app.get('/', response_class=HTMLResponse)
def index(session: Session = Depends(get_session)):
    """Simple interactive web UI showing deployment version, APK upload, and DB history."""
    rows = session.scalars(select(ScanRecord).order_by(desc(ScanRecord.id)).limit(15)).all()
    table_rows = ''.join(
        f'<tr><td>{r.id}</td><td>{r.filename}</td><td>{r.package_name}</td>'
        f'<td>{r.permissions_count}</td><td>{r.api_count}</td>'
        f'<td>{r.risk_score:.2f}</td><td>{r.verdict}</td></tr>'
        for r in rows
    ) or '<tr><td colspan="7">No APK scans recorded yet.</td></tr>'
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>DroidSentinel DevOps Portal ({APP_VERSION})</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background:#0f172a; color:#e2e8f0; max-width:960px; margin:2rem auto; padding:0 1rem; }}
    .card {{ background:#1e293b; border:1px solid #334155; border-radius:10px; padding:1.25rem; margin-bottom:1.25rem; }}
    table {{ width:100%; border-collapse:collapse; font-size:0.9rem; }}
    th, td {{ text-align:left; padding:0.55rem; border-bottom:1px solid #334155; }}
    .badge {{ background:#0ea5e9; color:#0f172a; padding:0.2rem 0.6rem; border-radius:999px; font-weight:700; font-size:0.8rem; }}
    a {{ color:#38bdf8; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>DroidSentinel DevOps Security Portal <span class="badge">v{APP_VERSION}</span></h1>
    <p>Containerized FastAPI + PostgreSQL static APK scanner. Endpoints: <a href="/health">/health</a> · <a href="/metrics">/metrics</a> · <a href="/api/scans">/api/scans</a></p>
    <form id="uploadForm">
      <input type="file" id="apkFile" name="file" accept=".apk" required />
      <button type="submit">Scan APK</button>
    </form>
    <pre id="result" style="margin-top:1rem; white-space:pre-wrap;"></pre>
  </div>
  <div class="card">
    <h2>Recent Scans (PostgreSQL)</h2>
    <table>
      <thead><tr><th>ID</th><th>File</th><th>Package</th><th>Perms</th><th>APIs</th><th>Risk</th><th>Verdict</th></tr></thead>
      <tbody>{table_rows}</tbody>
    </table>
  </div>
  <script>
    document.getElementById('uploadForm').addEventListener('submit', async (e) => {{
      e.preventDefault();
      const fd = new FormData();
      fd.append('file', document.getElementById('apkFile').files[0]);
      const res = await fetch('/api/scan-apk', {{ method: 'POST', body: fd }});
      document.getElementById('result').textContent = JSON.stringify(await res.json(), null, 2);
      if (res.ok) setTimeout(() => location.reload(), 800);
    }});
  </script>
</body>
</html>"""
