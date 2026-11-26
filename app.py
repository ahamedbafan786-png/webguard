import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from scanner import scan

ROOT = Path(__file__).parent
SCAN_LOCK = threading.Lock()

class Handler(BaseHTTPRequestHandler):
    def send(self, status, data, content_type='application/json'):
        raw = data.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', content_type + '; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == '/':
            self.send(200, (ROOT / 'index.html').read_text(encoding='utf-8'), 'text/html')
        else:
            self.send(404, '{"error":"Not found"}')

    def do_POST(self):
        if self.path != '/api/scan':
            return self.send(404, '{"error":"Not found"}')
        # Browser-origin guard for this localhost service.
        if self.headers.get('Origin') not in ('http://127.0.0.1:8765', 'http://localhost:8765'):
            return self.send(403, '{"error":"Open the local dashboard to scan."}')
        if not SCAN_LOCK.acquire(blocking=False):
            return self.send(409, '{"error":"A scan is already running."}')
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 4096:
                raise ValueError('Invalid request size.')
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict) or payload.get('authorized') is not True:
                raise ValueError('Confirm that you have permission to scan the target.')
            result = scan(payload.get('url', ''), payload.get('pages', 5))
            self.send(200, json.dumps(result))
        except (ValueError, TypeError) as e:
            self.send(400, json.dumps({'error': str(e)}))
        finally:
            SCAN_LOCK.release()

if __name__ == '__main__':
    print('WebGuard dashboard: http://127.0.0.1:8765')
    ThreadingHTTPServer(('127.0.0.1', 8765), Handler).serve_forever()
