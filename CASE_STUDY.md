# Case Study: Designing WebGuard — A Bounded, SSRF-Hardened Web Security Scanner

> 📄 **Formatted PDF Version:** [WebGuard_Case_Study.pdf](WebGuard_Case_Study.pdf) · **Live Deployment:** https://webguard-eight.vercel.app

## 1. Executive Summary

**WebGuard** is a lightweight, read-only web application security configuration scanner built with zero external runtime dependencies in its core engine (`scanner.py`) and a Flask WSGI wrapper (`vercel_app.py`) for serverless hosting on Vercel.

The project explores a practical engineering question: **How do you expose an automated web security scanner safely on the public internet without turning it into an SSRF proxy, denial-of-service amplifier, or active exploitation tool?**

---

## 2. Problem Statement & Design Goals

Many beginner or academic web scanners fail in two ways:
1. **Unbounded or unsafe scanning**: sending active exploit payloads (SQLi/XSS fuzzing), following cross-origin redirects, or crawling arbitrary query strings that trigger state-changing actions.
2. **Hosted deployment risks**: running a server-side URL fetcher on cloud infrastructure without blocking loopback/private network access (`127.0.0.1`, `169.254.169.254`, RFC 1918 ranges) or DNS rebinding attacks.

WebGuard was designed around four strict constraints:
- **Read-only & non-destructive**: performs HTTP `GET` requests only, never submits forms, never executes JavaScript, and skips query-string links and destructive route keywords (`logout`, `delete`, `remove`, `signout`).
- **Dual execution modes**:
  - **Local Lab Mode (`app.py`)**: Python standard-library `ThreadingHTTPServer` bound strictly to `127.0.0.1:8765` for scanning local test targets (up to 10 pages).
  - **Hosted Serverless Mode (`vercel_app.py`)**: Flask WSGI app on Vercel Python runtime (`maxDuration: 60s`), tightened to 3 pages max, public targets only, and a 35-second scan wall-clock budget.
- **Explicit evidence & confidence**: separates directly observed header/transport issues (`Observed`) from heuristic checks requiring human judgment (`Needs review`, `Heuristic; needs review`).
- **Privacy-first reporting**: inspects `Set-Cookie` flags while redacting all cookie values from reports.

---

## 3. Architecture Overview

```text
┌────────────────────────────────────────────────────────────────────┐
│                        Browser Dashboard                           │
│   index.html (Single-file dark UI, JSON export, live status)       │
└──────────────────────────────┬─────────────────────────────────────┘
                               │ POST /api/scan (Origin-checked)
             ┌─────────────────┴─────────────────┐
             ▼                                   ▼
┌──────────────────────────┐       ┌──────────────────────────┐
│   Local Lab Server       │       │   Vercel Serverless      │
│   app.py (stdlib HTTP)   │       │   vercel_app.py (Flask)  │
│   - 127.0.0.1:8765       │       │   - public_only=True     │
│   - Single-scan lock     │       │   - Max 3 pages / 35s    │
│   - Max 10 pages         │       │   - SHA-256 strict CSP   │
└────────────┬─────────────┘       └────────────┬─────────────┘
             └─────────────────┬────────────────┘
                               ▼
┌────────────────────────────────────────────────────────────────────┐
│                     Core Scanner (scanner.py)                      │
│  1. URL Validation & Origin Extraction                             │
│  2. SSRF-Safe Socket Connector (public_connection)                 │
│  3. Scoped Redirect Handler (same-origin only)                     │
│  4. Bounded BFS Crawl Queue (1 MB response cap, 100-URL queue cap) │
│  5. HTMLParser Extractor (links, resources, forms)                 │
│  6. Security Rules Engine -> Structured JSON Report                │
└────────────────────────────────────────────────────────────────────┘
```

### Key Components
- **[`scanner.py`](scanner.py)**: Pure Python standard-library engine (`urllib`, `http.client`, `html.parser`, `http.cookies`, `ipaddress`, `socket`, `ssl`). Exposes `scan(url, max_pages=5, public_only=False)` and a CLI (`python scanner.py <url>`).
- **[`app.py`](app.py)**: Zero-dependency local HTTP server (`ThreadingHTTPServer`) with a `threading.Lock` ensuring only one scan runs concurrently on a developer's machine.
- **[`vercel_app.py`](vercel_app.py)**: Flask WSGI entrypoint configured via `pyproject.toml` (`[tool.vercel] entrypoint = "vercel_app:app"`) and `vercel.json` (`maxDuration: 60`). Adapts the dashboard copy and limits for public hosting.
- **[`index.html`](index.html)**: Self-contained UI using DOM APIs (`createElement` + `textContent`) rather than `innerHTML` for rendering scan findings, preventing DOM-based XSS from scanned page content.

---

## 4. Security Engineering & SSRF Defense-in-Depth

Because a hosted web scanner accepts arbitrary URLs from users, preventing **Server-Side Request Forgery (SSRF)** is the primary security boundary:

1. **Scheme & Credential Rejection (`validate_url`)**:
   - Rejects non-string inputs and any scheme other than `http` or `https` (blocking `file://`, `ftp://`, `gopher://`, etc.).
   - Rejects URLs containing embedded `username` or `password` components.
2. **DNS Rebinding-Safe Connection Pinning (`public_connection`)**:
   - When `public_only=True`, custom `PublicHTTPConnection` / `PublicHTTPSConnection` classes override `_create_connection`.
   - Restricts target ports strictly to `80` and `443`.
   - Resolves DNS once via `socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)`, verifies that **every** returned IP passes `ipaddress.ip_address(...).is_global` (blocking loopback, RFC 1918 private ranges, link-local metadata `169.254.169.254`, CGNAT, and IPv4-mapped loopback `::ffff:127.0.0.1`), and connects directly to the validated `sockaddr` without a second DNS lookup.
   - Explicitly disables environment proxy inheritance via `urllib.request.ProxyHandler({})`.
3. **Same-Origin Redirect Blocking (`ScopedRedirect`)**:
   - Subclasses `urllib.request.HTTPRedirectHandler` and blocks any redirect whose `(scheme, hostname, port)` differs from the target origin, preventing open-redirect pivots into internal or third-party hosts.
4. **Resource & Abuse Bounds**:
   - Request payload limit: `4096` bytes (`MAX_CONTENT_LENGTH`).
   - Response body read limit: `1,000,000` bytes (`MAX_BYTES`) per page, flagging truncated pages in the coverage log.
   - Network timeouts: `4s` per request in hosted mode (`8s` local), `35s` total hosted budget, and `0.15s` delay between queued pages.
5. **Browser / CSRF Protections on the Scanner Itself**:
   - `POST /api/scan` enforces explicit user authorization (`authorized === true`) and validates the `Origin` header against the server host (`127.0.0.1:8765` / `localhost:8765` locally, or `request.host` on Vercel).
   - Serves security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cache-Control: no-store`, and SHA-256 hash-based `Content-Security-Policy` on the hosted dashboard).

---

## 5. Implemented Security Checks & Tradeoffs

| Check | Severity | Confidence | Engineering Rationale / Limit |
| :--- | :--- | :--- | :--- |
| Missing `Content-Security-Policy` | Medium | Observed | Primary XSS/injection defense-in-depth header. |
| Missing `X-Content-Type-Options` | Low | Observed | Prevents MIME-type confusion. |
| Missing `Referrer-Policy` | Low | Observed | Limits cross-origin URL leakage. |
| Missing `X-Frame-Options` & CSP `frame-ancestors` | Medium | Observed | Clickjacking defense; accepts modern CSP `frame-ancestors` even if `X-Frame-Options` is omitted. |
| Missing `Strict-Transport-Security` (on HTTPS) | Low | Observed | Checks HSTS on HTTPS responses. |
| Unencrypted HTTP retrieval | Medium | Observed | Flags plaintext transport. |
| Mixed content references (`http://` assets on `https://` page) | Medium | Observed | Inspects `script`, `img`, `iframe`, `audio`, `video`, `source`, `link`. |
| Cookie `Secure`, `HttpOnly`, `SameSite` flags | Low | Needs review | Redacts cookie values; flags missing attributes since valid flags depend on cookie purpose. |
| Password form over `GET` or `http://` action | High | Observed | Flags credential exposure risk in form transport. |
| `POST` form without `csrf`/`token` field name | Low | Heuristic; needs review | Name-based heuristic only; `SameSite` cookies or custom request headers may protect the endpoint. |
| Verbose error signatures (Python/SQL/PHP markers) | Medium | Heuristic; needs review | String match for common stack-trace/DB error prefixes. |

### Honest Scope Boundaries
WebGuard intentionally **does not**:
- Execute JavaScript (SPAs that render forms client-side are not fully inspected).
- Authenticate into sessions or fuzz endpoints with SQLi/XSS payloads.
- Replace dynamic security testing (DAST) or manual authorization audits.

---

## 6. Code Review Findings & Hardening Applied

During post-implementation review and testing, four concrete reliability/security edge cases were identified and fixed:

1. **Non-string `url` causing HTTP 500 (`scanner.py`)**: Passing JSON like `{"url": 123, "authorized": true}` previously raised `AttributeError` inside `urllib.parse.urlsplit`. Added `isinstance(url, str)` validation and whitespace trimming so invalid inputs cleanly return HTTP 400.
2. **Unhandled HTTP protocol & charset exceptions (`scanner.py`)**: `http.client.HTTPException` (such as `BadStatusLine` or `IncompleteRead`) is not a subclass of `OSError`, and invalid `Content-Type` charsets raise `LookupError`. Both are now handled gracefully—recording network errors in `report['errors']` and falling back to UTF-8 replacement decoding.
3. **Local server JSON type guard & framing headers (`app.py`)**: Added `isinstance(payload, dict)` validation matching `vercel_app.py` (preventing `AttributeError` on JSON `null`/arrays) and added `X-Frame-Options: DENY` and `Referrer-Policy`.
4. **Strict SHA-256 CSP on hosted dashboard (`vercel_app.py`)**: Added a hash-pinned `Content-Security-Policy` computed dynamically from the hosted HTML's inline `<style>` and `<script>` blocks—eliminating `'unsafe-inline'` while keeping the zero-build single-file frontend.

---

## 7. Verification & Testing

Testing uses an isolated local `unittest` suite (`test_scanner.py`) backed by an ephemeral `ThreadingHTTPServer` fixture so tests are deterministic and never contact external networks:

- Weak response detection (missing headers, unsafe password form) and **cookie secret redaction** (`SECRET_VALUE` never appears in the serialized report).
- Bounded crawling across same-origin links (`/safe`) and verification that hardened headers report only `Unencrypted HTTP` over local HTTP.
- Cross-origin `302` redirect blocking.
- Invalid URL scheme and non-string input rejection.
- Unknown response charset fallback without raising errors.
- SSRF protection: verifying `public_only=True` blocks local/loopback targets on both ephemeral ports and standard port `80`.
- Flask hosted entrypoint tests (`VercelAppTests`): verifying security headers (including SHA-256 CSP), 3-page hosted UI limits, `Origin` enforcement (`403`), and invalid JSON validation (`400`).

---

## 8. Deployment & Lessons Learned

- **Serverless compatibility**: Keeping the core scanner in pure Python stdlib meant minimal cold-start overhead on Vercel, requiring only `Flask` in `pyproject.toml` / `requirements.txt` for the WSGI adapter.
- **Same-origin enforcement tradeoff**: Blocking HTTP-to-HTTPS redirects prevents subtle origin-shift bypasses, at the UX cost of requiring users to enter the final `https://` URL directly.
- **Future milestones**:
  - Distributed rate limiting (e.g., edge/Redis) for multi-instance hosted deployments.
  - Optional headless browser pass for client-rendered SPA forms.
  - Benchmark evaluation against deliberately vulnerable training apps (e.g., OWASP Juice Shop / DVWA) in isolated local containers to measure precision and false-positive rates.
