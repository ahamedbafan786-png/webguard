"""Bounded, read-only web configuration scanner. Python standard library only."""
import json
import http.client
import ipaddress
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from http.cookies import SimpleCookie

MAX_BYTES = 1_000_000

def public_connection(address, timeout=8, source_address=None, **kwargs):
    """Resolve once and connect to a validated numeric address (DNS rebinding safe)."""
    host, port = address
    if port not in (80, 443):
        raise ValueError('Hosted scans support ports 80 and 443 only.')
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(item[4][0]).is_global for item in addresses):
        raise ValueError('Hosted scans require a public internet address; private networks are blocked.')
    last_error = None
    for family, socktype, proto, _, sockaddr in addresses:
        connection = socket.socket(family, socktype, proto)
        connection.settimeout(timeout)
        try:
            connection.connect(sockaddr)
            return connection
        except OSError as exc:
            connection.close()
            last_error = exc
    raise last_error or OSError('No reachable address.')

class PublicHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = public_connection

class PublicHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = public_connection

class PublicHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(PublicHTTPConnection, req)

class PublicHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(PublicHTTPSConnection, req, context=ssl.create_default_context())

def origin(url):
    p = urllib.parse.urlsplit(url)
    return (p.scheme.lower(), p.hostname, p.port or (443 if p.scheme == 'https' else 80))

def validate_url(url):
    if not isinstance(url, str):
        raise ValueError('Enter an http:// or https:// URL without credentials.')
    p = urllib.parse.urlsplit(url.strip())
    if p.scheme not in ('http', 'https') or not p.hostname or p.username or p.password:
        raise ValueError('Enter an http:// or https:// URL without credentials.')
    _ = p.port
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or '/', p.query, ''))

class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.resources, self.forms = [], [], []
        self.form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'a' and a.get('href'):
            self.links.append(a['href'])
        if tag in ('script', 'img', 'iframe', 'audio', 'video', 'source', 'link'):
            value = a.get('href') if tag == 'link' else a.get('src')
            if value:
                self.resources.append(value)
        if tag == 'form':
            self.form = {'method': a.get('method', 'get').lower(), 'action': a.get('action', ''), 'fields': []}
            self.forms.append(self.form)
        if tag == 'input' and self.form is not None:
            self.form['fields'].append(a)

    def handle_endtag(self, tag):
        if tag == 'form':
            self.form = None

class ScopedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, target_origin):
        self.target_origin = target_origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if origin(newurl) != self.target_origin:
            raise ValueError('Cross-origin redirect blocked. Scan the destination URL directly.')
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def scan(url, max_pages=5, public_only=False):
    url = validate_url(url)
    if isinstance(max_pages, bool):
        raise ValueError('Invalid page limit.')
    max_pages = max(1, min(int(max_pages), 3 if public_only else 10))
    started = time.time()
    report = {'target': url, 'started_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
              'pages': [], 'findings': [], 'errors': [], 'limits': {'max_pages': max_pages, 'max_body_bytes': MAX_BYTES},
              'scope': 'Read-only HTTP GET requests, same-origin redirects and HTML links. No form submission or exploit payloads.'}
    seen, queue = set(), [url]
    handlers = [ScopedRedirect(origin(url))]
    if public_only:
        handlers.extend([urllib.request.ProxyHandler({}), PublicHTTPHandler(), PublicHTTPSHandler()])
    opener = urllib.request.build_opener(*handlers)

    def finding(title, severity, page, evidence, fix, confidence='Observed'):
        report['findings'].append({'title': title, 'severity': severity, 'url': page,
            'evidence': evidence, 'remediation': fix, 'confidence': confidence})

    while queue and len(seen) < max_pages:
        if public_only and time.time() - started > 35:
            report['errors'].append({'url': queue[0], 'message': 'Hosted scan time budget reached; coverage is partial.'})
            break
        current = queue.pop(0)
        if current in seen:
            continue
        seen.add(current)
        try:
            request = urllib.request.Request(current, headers={'User-Agent': 'WebGuard-Academic/1.0', 'Accept': 'text/html'})
            try:
                response = opener.open(request, timeout=4 if public_only else 8)
            except urllib.error.HTTPError as e:
                response = e
            with response:
                headers = response.headers
                raw = response.read(MAX_BYTES + 1)
                truncated = len(raw) > MAX_BYTES
                charset = headers.get_content_charset() or 'utf-8'
                try:
                    body = raw[:MAX_BYTES].decode(charset, errors='replace')
                except LookupError:
                    body = raw[:MAX_BYTES].decode('utf-8', errors='replace')
                status = response.code
                final_url = response.geturl()
            report['pages'].append({'url': final_url, 'status': status, 'bytes_read': min(len(raw), MAX_BYTES), 'truncated': truncated})
            checks = [
                ('Content-Security-Policy', 'Medium', 'Set a Content-Security-Policy tailored to the application.'),
                ('X-Content-Type-Options', 'Low', 'Set X-Content-Type-Options: nosniff.'),
                ('Referrer-Policy', 'Low', 'Set an appropriate Referrer-Policy, such as strict-origin-when-cross-origin.')]
            for name, severity, fix in checks:
                if not headers.get(name):
                    finding('Missing ' + name, severity, final_url, name + ' was absent in this response.', fix)
            csp = headers.get('Content-Security-Policy', '')
            if not headers.get('X-Frame-Options') and 'frame-ancestors' not in csp.lower():
                finding('Missing framing protection', 'Medium', final_url, 'Neither X-Frame-Options nor CSP frame-ancestors was present.', 'Configure CSP frame-ancestors for the intended embedding policy.')
            if final_url.startswith('https://') and not headers.get('Strict-Transport-Security'):
                finding('Missing HSTS', 'Low', final_url, 'Strict-Transport-Security was absent.', 'After validating HTTPS deployment, configure HSTS.')
            if final_url.startswith('http://'):
                finding('Unencrypted HTTP', 'Medium', final_url, 'This page was retrieved over HTTP.', 'Serve the application over HTTPS and redirect HTTP traffic.')
            for cookie_header in headers.get_all('Set-Cookie', []):
                cookies = SimpleCookie()
                try:
                    cookies.load(cookie_header)
                except Exception:
                    continue
                for name, cookie in cookies.items():
                    missing = [flag for flag in ('secure', 'httponly', 'samesite') if not cookie[flag]]
                    if missing:
                        finding('Cookie flags require review', 'Low', final_url, 'Cookie ' + name + ' lacks: ' + ', '.join(missing) + '. Values are redacted.', 'Use Secure and an appropriate SameSite policy. Use HttpOnly for cookies that JavaScript does not need.', 'Needs review')
            if 'text/html' not in headers.get('Content-Type', '').lower():
                continue
            page = Page()
            page.feed(body)
            for resource in page.resources:
                resolved = urllib.parse.urljoin(final_url, resource)
                if final_url.startswith('https://') and resolved.startswith('http://'):
                    finding('Mixed content reference', 'Medium', final_url, resolved, 'Load resources over HTTPS.')
            for form in page.forms:
                password = any(f.get('type', '').lower() == 'password' for f in form['fields'])
                action = urllib.parse.urljoin(final_url, form['action'])
                if password and (form['method'] == 'get' or action.startswith('http://')):
                    finding('Unsafe password form transport', 'High', final_url, 'Password form uses method=' + form['method'] + ', action=' + action, 'Submit credentials using POST to an HTTPS endpoint.')
                names = [f.get('name', '').lower() for f in form['fields']]
                if form['method'] == 'post' and not any('csrf' in n or 'token' in n for n in names):
                    finding('POST form without an obvious CSRF token', 'Low', final_url, 'No input name containing csrf or token was found.', 'Verify CSRF protection manually; SameSite cookies and origin checks may provide other defenses.', 'Heuristic; needs review')
            for marker in ('Traceback (most recent call last)', 'You have an error in your SQL syntax', 'Fatal error: Uncaught'):
                if marker in body:
                    finding('Possible verbose error disclosure', 'Medium', final_url, 'Response contains marker: ' + marker, 'Disable detailed production errors and log diagnostics server-side.', 'Heuristic; needs review')
            for link in page.links:
                candidate = urllib.parse.urldefrag(urllib.parse.urljoin(final_url, link))[0]
                p = urllib.parse.urlsplit(candidate)
                # Avoid query links and common state-changing routes during automatic crawling.
                if p.scheme in ('http', 'https') and origin(candidate) == origin(url) and not p.query and not any(x in p.path.lower() for x in ('logout', 'delete', 'remove', 'signout')):
                    if candidate not in seen and candidate not in queue and len(queue) < 100:
                        queue.append(candidate)
        except (ValueError, OSError, urllib.error.URLError, ssl.SSLError, http.client.HTTPException) as e:
            report['errors'].append({'url': current, 'message': str(e)})
        if queue:
            time.sleep(0.15)
    report['duration_seconds'] = round(time.time() - started, 2)
    report['summary'] = {level: sum(f['severity'] == level for f in report['findings']) for level in ('High', 'Medium', 'Low')}
    return report

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('url')
    parser.add_argument('--pages', type=int, default=5)
    parser.add_argument('--output', default='report.json')
    args = parser.parse_args()
    result = scan(args.url, args.pages)
    with open(args.output, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=2)
    print(json.dumps(result['summary']), 'Report:', args.output)
