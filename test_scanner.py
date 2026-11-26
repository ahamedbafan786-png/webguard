import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from scanner import scan, public_connection

class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(302 if self.path == '/redirect' else 200)
        if self.path == '/bad-charset':
            self.send_header('Content-Type', 'text/html; charset=bogus-encoding-xyz')
        else:
            self.send_header('Content-Type', 'text/html')
        if self.path == '/redirect':
            self.send_header('Location', 'http://localhost:1/outside')
        if self.path == '/safe':
            for key, value in {'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'", 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer'}.items():
                self.send_header(key, value)
        else:
            self.send_header('Set-Cookie', 'session=SECRET_VALUE; Path=/')
        self.end_headers()
        self.wfile.write(b'<form><input type="password"></form><a href="/safe">Safe</a>' if self.path == '/' else b'<p>Fixture</p>')

class ScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = 'http://127.0.0.1:' + str(cls.server.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def test_weak_page_and_redaction(self):
        r = scan(self.url, 1)
        self.assertEqual(len(r['pages']), 1)
        self.assertIn('Unsafe password form transport', [f['title'] for f in r['findings']])
        self.assertNotIn('SECRET_VALUE', str(r))

    def test_crawl(self):
        self.assertEqual(len(scan(self.url, 2)['pages']), 2)

    def test_hardened_headers(self):
        titles = [f['title'] for f in scan(self.url + '/safe', 1)['findings']]
        self.assertEqual(titles, ['Unencrypted HTTP'])

    def test_redirect_blocked(self):
        r = scan(self.url + '/redirect', 1)
        self.assertEqual(len(r['pages']), 0)
        self.assertIn('Cross-origin redirect blocked', r['errors'][0]['message'])

    def test_invalid_url(self):
        with self.assertRaises(ValueError):
            scan('file:///etc/passwd')
        with self.assertRaises(ValueError):
            scan(123)

    def test_unknown_charset_fallback(self):
        r = scan(self.url + '/bad-charset', 1)
        self.assertEqual(len(r['pages']), 1)
        self.assertEqual(r['errors'], [])

    def test_hosted_private_target_blocked(self):
        r = scan(self.url, 1, public_only=True)
        self.assertEqual(r['pages'], [])
        self.assertTrue(r['errors'])

    def test_hosted_loopback_standard_port_blocked(self):
        with self.assertRaisesRegex(ValueError, 'public internet address'):
            public_connection(('127.0.0.1', 80))


class VercelAppTests(unittest.TestCase):
    def setUp(self):
        import vercel_app
        self.client = vercel_app.app.test_client()

    def test_dashboard_headers_and_hosted_limits(self):
        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)
        self.assertIn("script-src 'sha256-", res.headers.get('Content-Security-Policy', ''))
        self.assertEqual(res.headers.get('X-Frame-Options'), 'DENY')
        body = res.get_data(as_text=True)
        self.assertIn('Maximum 3 pages · Public targets only', body)
        self.assertIn('Hosted scans inspect up to three pages.', body)

    def test_api_scan_validation(self):
        res = self.client.post('/api/scan', json={'url': 'https://example.com', 'authorized': True})
        self.assertEqual(res.status_code, 403)

        headers = {'Origin': 'http://localhost', 'Host': 'localhost'}
        res_bad_url = self.client.post('/api/scan', json={'url': 123, 'authorized': True}, headers=headers)
        self.assertEqual(res_bad_url.status_code, 400)

        res_unauth = self.client.post('/api/scan', json={'url': 'https://example.com', 'authorized': False}, headers=headers)
        self.assertEqual(res_unauth.status_code, 400)

if __name__ == '__main__':
    unittest.main()
