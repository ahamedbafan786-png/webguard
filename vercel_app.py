"""Vercel WSGI entrypoint; local app.py remains available for local lab scanning."""
import base64
import hashlib
import re
from pathlib import Path
from urllib.parse import urlsplit
from flask import Flask, jsonify, request, Response
from scanner import scan

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 4096


def _sha256_csp_source(content):
    digest = hashlib.sha256(content.encode('utf-8')).digest()
    return f"'sha256-{base64.b64encode(digest).decode('ascii')}'"


def _build_hosted_dashboard():
    html = (Path(__file__).parent / 'index.html').read_text(encoding='utf-8')
    html = html.replace('<option value="5" selected>5 pages</option><option value="10">10 pages</option>', '<option value="3" selected>3 pages</option>')
    html = html.replace('http://127.0.0.1:8000', 'https://your-application.com')
    html = html.replace('Maximum 10 pages', 'Maximum 3 pages · Public targets only')
    html = html.replace('Larger scans can take up to a few minutes.', 'Hosted scans inspect up to three pages.')
    style_match = re.search(r'<style>(.*?)</style>', html, flags=re.DOTALL)
    script_match = re.search(r'<script>(.*?)</script>', html, flags=re.DOTALL)
    style_src = _sha256_csp_source(style_match.group(1)) if style_match else "'none'"
    script_src = _sha256_csp_source(script_match.group(1)) if script_match else "'none'"
    csp = (
        f"default-src 'none'; script-src {script_src}; style-src {style_src}; "
        "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    return html, csp


_HOSTED_HTML, _HOSTED_CSP = _build_hosted_dashboard()


@app.after_request
def response_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Cache-Control'] = 'no-store'
    response.headers.setdefault('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'")
    return response


@app.get('/')
def home():
    response = Response(_HOSTED_HTML, mimetype='text/html')
    response.headers['Content-Security-Policy'] = _HOSTED_CSP
    return response

@app.post('/api/scan')
def run_scan():
    source = urlsplit(request.headers.get('Origin', ''))
    if source.scheme not in ('http', 'https') or source.netloc != request.host:
        return jsonify(error='Use the dashboard on this website to scan.'), 403
    try:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or payload.get('authorized') is not True:
            raise ValueError('Confirm that you have permission to scan the target.')
        return jsonify(scan(payload.get('url', ''), payload.get('pages', 3), public_only=True))
    except (ValueError, TypeError) as exc:
        return jsonify(error=str(exc)), 400

