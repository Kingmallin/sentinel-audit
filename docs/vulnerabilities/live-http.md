# Pack 6: Live Site DAST (`live-http`)

[← Back to Vulnerability Index](README.md)

Rules in `live-http` run when you pass a URL (`vendor/bin/sentinel-audit scan https://staging.example.com` or `--url=...`). Sentinel Audit performs a bounded, same-origin crawl (plus linked JS bundles and safe probes) and audits live HTTP responses.

> **Authorization reminder:** Only scan URLs and environments you own or have explicit permission to test.

---

## `LIVE_SECURITY_HEADERS`
- **Severity:** Medium
- **CWE / OWASP:** CWE-693 · A05:2021
- **What it catches:** Missing defensive HTTP headers (`Strict-Transport-Security` on HTTPS, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options` or CSP `frame-ancestors`, `Referrer-Policy`) and server software version disclosure via `Server` / `X-Powered-By`.

### Vulnerable (HTTP response headers)
```http
HTTP/1.1 200 OK
Server: Apache/2.4.57 (Ubuntu)
X-Powered-By: PHP/8.3.1
Content-Type: text/html; charset=UTF-8
```

### Safe (HTTP response headers)
```http
HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
```

---

## `LIVE_INSECURE_COOKIES`
- **Severity:** High
- **CWE / OWASP:** CWE-614 · A05:2021
- **What it catches:** `Set-Cookie` headers on session/auth cookies missing `HttpOnly`, `Secure` (on HTTPS), or `SameSite=Lax` / `SameSite=Strict`.

### Vulnerable
```http
Set-Cookie: laravel_session=abc123; Path=/
```

### Safe
```http
Set-Cookie: laravel_session=abc123; Path=/; HttpOnly; Secure; SameSite=Lax
```

---

## `LIVE_EXPOSED_SENSITIVE_PATH`
- **Severity:** Critical
- **CWE / OWASP:** CWE-538 · A05:2021
- **What it catches:** High-risk internal files and debug endpoints publicly readable over HTTP — verified with strict content signatures (so SPA 200 fallback HTML pages never cause false positives):
  - `/.env`, `/.git/HEAD`, `/phpinfo.php`, `/composer.json`, `/storage/logs/laravel.log`, `/_ignition/health-check`, `/telescope`

### Vulnerable
```http
GET /.env HTTP/1.1  →  200 OK
APP_KEY=base64:...
DB_PASSWORD=...
```

### Safe
- Point your web server document root strictly to `public/` (never the repo root).
- Block dotfiles (`/.env`, `/.git/*`) at Nginx/Apache/Caddy and disable Telescope/Ignition in production.
- *(Disable path probes during a scan with `--no-sensitive-probes`.)*

---

## `LIVE_DEBUG_ERROR_LEAK`
- **Severity:** High
- **CWE / OWASP:** CWE-209 · A05:2021
- **What it catches:** Laravel Ignition/Whoops debug pages, PHP fatal error stack traces, internal filesystem paths, or raw SQL syntax errors exposed in live HTTP responses.

### Vulnerable
```html
Fatal error: Uncaught PDOException: SQLSTATE[42000] in /var/www/app/handlers/login.php on line 18
```

### Safe
- Set `APP_DEBUG=false` and `display_errors=Off` in production, and return generic 500 error pages while logging details privately.

---

## `LIVE_REFLECTED_XSS`
- **Severity:** High
- **CWE / OWASP:** CWE-79 · A03:2021
- **What it catches:** Non-destructive GET query parameter canary probes (inert tokens containing `<`, `>`, `"`, `'`) that reflect unescaped in the live HTML body or HTML attribute context.

### Vulnerable
```php
// Live endpoint reflecting ?q= directly into HTML or an attribute
echo '<input value="' . ($_GET['q'] ?? '') . '">';
```

### Safe
```php
echo '<input value="' . htmlspecialchars($_GET['q'] ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '">';
```
