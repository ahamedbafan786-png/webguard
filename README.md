# WebGuard — Academic Web Vulnerability Scanner

WebGuard is a bounded, read-only web configuration and security header scanner with a zero-dependency Python standard-library core (`scanner.py`), a localhost dashboard (`app.py`), and a Flask WSGI entrypoint (`vercel_app.py`) for Vercel.

> 📖 **Architecture & Security Write-up:** See [CASE_STUDY.md](CASE_STUDY.md) (or download the formatted PDF: [WebGuard_Case_Study.pdf](WebGuard_Case_Study.pdf)) for the full design rationale, SSRF defense-in-depth breakdown, code-review hardening notes, and engineering tradeoffs.

## Vercel deployment

Run `vercel --prod` from this folder after `vercel login`. Vercel loads the Flask WSGI entrypoint `vercel_app:app`; Python dependencies (`Flask>=3.1,<4`) and Python version (`>=3.12`) are declared in `pyproject.toml` (and mirrored in `requirements.txt`), with `maxDuration: 60` configured in `vercel.json`.

Hosted scans inspect at most three pages, support public internet targets on ports 80/443, disable proxy environment settings, and validate and pin resolved destination addresses before connection. TLS certificate verification remains enabled. Private and loopback targets require the local version. The hosted service does not offer persistent scan history or a distributed rate limiter.

## Start locally

Local CLI and localhost dashboard mode require Python 3.10+ with no third-party packages, API keys, or database required:

```powershell
python app.py
```

Open http://127.0.0.1:8765 and enter an application URL you are authorized to test. Stop with `Ctrl+C`. The dashboard is bound to localhost; do not expose it as a public service.

CLI alternative:

```powershell
python scanner.py http://127.0.0.1:8000 --pages 5 --output report.json
```

## Implemented checks

- Missing CSP, MIME sniffing protection, referrer policy, framing protection, and HTTPS HSTS.
- HTTP transport and HTTPS pages referencing HTTP resources.
- Cookie `Secure`, `HttpOnly`, and `SameSite` flags (values redacted).
- Password forms using `GET` or `http://` actions.
- `POST` forms without obvious CSRF token fields (manual-review heuristic).
- Common verbose error markers (manual-review heuristic).

Reports contain page URLs, status codes, evidence, severity, confidence, remediation, coverage errors, and scan limits. Counts are per-page observations, not unique exploitable vulnerabilities. Reports may contain sensitive URLs; store them appropriately.

## Architecture and limits

The browser dashboard calls a local Python HTTP API (or `/api/scan` on Vercel). A bounded queue fetches same-origin HTML links using `urllib` and verified TLS. `HTMLParser` extracts resources and forms. The rules engine evaluates responses and returns JSON. Locally, one scan runs at a time, at most ten pages, one MB of response content per page, and an eight-second network timeout per request. Cross-origin redirects are blocked, including HTTP-to-HTTPS origin changes: enter the final HTTPS URL directly. Automatic discovery skips query-string links and common destructive routes; the submitted starting URL is fetched as entered.

The scanner performs `GET` requests only and never submits forms. Even `GET` requests can cause side effects in incorrectly designed applications. It does not render JavaScript, authenticate, execute exploit payloads, or verify SQL injection, XSS, access control, or business logic. Header absence is a hardening observation, not proof of exploitation. Cookie flags depend on cookie purpose. Token-name matching cannot establish whether CSRF protection exists. Failed or truncated requests limit coverage.

## Verify with the local fixture

```powershell
python -m unittest -v
```

The automated fixture tests weak and hardened responses, password forms, cookie-value redaction, crawling limits, cross-origin redirect blocking, unknown charset fallback, SSRF private-IP blocking, and the Flask Vercel entrypoint without contacting external sites.

## Suggested next project milestones

Add authenticated scanning with explicit session handling, JavaScript rendering, evidence grouping, HTML/PDF reports, and an evaluation against deliberately vulnerable local training applications. Measure precision and false positives before claiming detection accuracy.
