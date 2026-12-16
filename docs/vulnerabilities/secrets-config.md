# Pack 3: Secrets & Configuration (`secrets-config`)

[← Back to Vulnerability Index](README.md)

Rules in `secrets-config` audit `.env`, `config/*.php`, source code, compiled JS/HTML bundles, and Laravel runtime configs for weak keys, hardcoded credentials, debug leaks, and sensitive data exposure.

---

## `SECRET_WEAK_LENGTH`
- **Severity:** High *(Critical for empty cryptographic secret fallbacks)*
- **CWE / OWASP:** CWE-326 · A02:2021
- **What it catches:** Short secrets or weak defaults (`secret`, `changeme`, `password123`) for `APP_KEY`, `JWT_SECRET`, `WEBHOOK_SECRET`, and signing keys, plus empty-string fallbacks like `env('WEBHOOK_SECRET', '')` in `config/*.php` that allow signature forgery when the env var is missing.
- **Configurable:** Adjust `min_secret_length` (default `32`) and `min_password_length` (default `12`) under `rules.SECRET_WEAK_LENGTH.options` in `sentinel.json`.

### Vulnerable
```php
// config/services.php — falls back to '' so anyone can forge HMAC signatures!
'partner' => [
    'webhook_secret' => env('PARTNER_WEBHOOK_SECRET', ''),
],
```
```env
# .env
JWT_SECRET=short123
```

### Safe
```php
// config/services.php — fail closed (null) and refuse verification when unset
'partner' => [
    'webhook_secret' => env('PARTNER_WEBHOOK_SECRET'),
],
```
```env
# Generate 32+ random bytes (e.g. php artisan key:generate / openssl rand -base64 32)
APP_KEY=base64:REPLACE_WITH_32_RANDOM_BYTES_FROM_ARTISAN_KEY_GENERATE
```

---

## `SECRET_LOW_ENTROPY`
- **Severity:** Medium
- **CWE / OWASP:** CWE-330 · A02:2021
- **What it catches:** Keys that meet minimum length but have low Shannon entropy (repeated characters, sequential patterns, or predictable English phrases), including decoded `base64:` `APP_KEY` values.

### Vulnerable
```env
JWT_SECRET=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
APP_KEY=11111111111111111111111111111111
```

### Safe
```bash
# Always generate cryptographic secrets with a CSPRNG:
php artisan key:generate
openssl rand -hex 32
```

---

## `SECRET_HARDCODED_CREDENTIAL`
- **Severity:** Critical
- **CWE / OWASP:** CWE-798 · A07:2021
- **What it catches:** Hardcoded API keys (AWS, GitHub, Stripe, Slack, Google), PEM private key blocks, hardcoded JWTs, webhook signing secrets (`whsec_*`), secret assignments (`api_secret = "..."`), and hardcoded backdoor password comparisons (`if ($password === 'master123')`).

### Vulnerable
```php
if ($password === 'superSecretBackdoor99') {
    $_SESSION['admin'] = true;
}

$webhookSecret = 'whsec_example_hardcoded_signing_secret_value';
```

### Safe
```php
$webhookSecret = config('services.stripe.webhook_secret');
if (!is_string($webhookSecret) || $webhookSecret === '') {
    abort(500, 'Webhook secret not configured');
}
```

---

## `SECRET_FRONTEND_ENV_LEAK`
- **Severity:** Critical
- **CWE / OWASP:** CWE-200 · A02:2021
- **What it catches:** Server-side secrets placed in public frontend environment variables (`VITE_*`, `VUE_APP_*`, `MIX_*`, `NEXT_PUBLIC_*`, `NUXT_PUBLIC_*`) that Vite/Webpack compile verbatim into public browser JavaScript.

### Vulnerable
```env
VITE_STRIPE_SECRET_KEY=whsec_private_server_key_do_not_expose
VITE_DATABASE_PASSWORD=prod_db_password_99
```

### Safe
```env
# Public publishable client config only:
VITE_STRIPE_PUBLISHABLE_KEY=pk_test_public_client_key

# Server-only secrets have NO VITE_ / VUE_APP_ prefix:
STRIPE_SECRET_KEY=...
DB_PASSWORD=...
```

---

## `CONFIG_DEBUG_ENABLED`
- **Severity:** High
- **CWE / OWASP:** CWE-489 · A05:2021
- **What it catches:** `APP_DEBUG=true`, `config/app.php` defaulting `'debug' => env('APP_DEBUG', true)`, PHP `display_errors = On` / `ini_set('display_errors', '1')`, or Laravel runtime `app.debug === true`.

### Vulnerable
```php
// config/app.php — defaults to true if APP_DEBUG is unset in production!
'debug' => (bool) env('APP_DEBUG', true),
```

### Safe
```php
// config/app.php — safe default is always false
'debug' => (bool) env('APP_DEBUG', false),
```

---

## `CONFIG_SENSITIVE_FILE`
- **Severity:** High
- **CWE / OWASP:** CWE-538 · A05:2021
- **What it catches:** Committed private keys (`*.pem`, `*.key`, `id_rsa`), `phpinfo()` scripts, SQLite database files placed inside `public/`, and root `.gitignore` files missing `.env`.

### Vulnerable
```php
// public/info.php
<?php phpinfo();
```
```text
public/backup.sqlite    <-- directly downloadable over HTTP!
```

### Safe
- Remove `phpinfo()` scripts completely.
- Store SQLite files outside `public/` (e.g., `database/database.sqlite`).
- Ensure the root `.gitignore` includes `.env` and `*.pem` / `*.key`.

---

## `PHP_SENSITIVE_DATA_EXPOSURE`
- **Severity:** High
- **CWE / OWASP:** CWE-200 · A02:2021
- **What it catches:** Logging passwords/tokens/reset links (`Log::info('Reset', ['token' => $token])`), calling `$user->makeVisible(['password', 'remember_token'])`, returning raw user DB rows or reset tokens in JSON responses, and echoing exception stack traces (`$e->getTraceAsString()`) directly to users.

### Vulnerable
```php
Log::info('Password reset issued', ['email' => $email, 'token' => $token]);

return response()->json($user->makeVisible('password'));

catch (\Throwable $e) {
    echo $e->getMessage() . "\n" . $e->getTraceAsString();
}
```

### Safe
```php
Log::info('Password reset issued', ['user_id' => $user->id]);

return response()->json($user->only(['id', 'name', 'email']));

catch (\Throwable $e) {
    Log::error('Request failed', ['exception' => $e]);
    return response()->json(['error' => 'Internal server error'], 500);
}
```

---

## `PHP_RUNTIME_CVE`
- **Severity:** Critical *(High for config/code mitigations)*
- **CWE / OWASP:** CWE-1104 · A06:2021
- **What it catches:** Vulnerable PHP runtime versions and CVE-enabling server/code configs across **active PHP runtime (`runtime://php` & `php artisan sentinel:scan --runtime`), Dockerfiles, Compose/CI YAML, `composer.json` (`config.platform.php` & EOL `require.php`), `.php-version`/`.tool-versions`, live HTTP `X-Powered-By`/`Server` headers, Nginx `.conf`, `php.ini`, and `php://input` partial reads**:
  - **November 2026 Critical Wave** *(fixed in `8.2.36`, `8.3.37`, `8.4.28`, `8.5.13`, `8.6.0`)*: `CVE-2026-126714` (*phpAfterShell* file-session RCE), `CVE-2026-129289` (PHP-FPM FastCGI request smuggling), `CVE-2026-115560`, `CVE-2026-129474`, `CVE-2026-129182`, `CVE-2026-129291`, `CVE-2026-129496`, `CVE-2026-129538` (`php-cgi` OOB R/W with `cgi.fix_pathinfo=1`).
  - **October 2026 Emergency RCE — "PHP2Shell" (CISA KEV)** *(fixed in `8.2.35`, `8.3.36`, `8.4.27`, `8.5.12`)*: `CVE-2026-109618` (OOM `longjmp` memory corruption RCE) & `CVE-2026-109619` (stale request state UAF RCE).
  - **September 2026 Wave** *(fixed in `8.2.34`, `8.3.35`, `8.4.26`, `8.5.11`)*: `CVE-2025-14181`, `CVE-2026-91765`–`CVE-2026-91769`.
  - **EOL PHP branches (`< 8.2`)** and **`CVE-2024-4577`** (Windows PHP-CGI argument injection).
- **Forward-compatible config:** Bump minimum safe versions in `sentinel.json` immediately as new PHP security releases drop:
  ```json
  {
    "rules": {
      "PHP_RUNTIME_CVE": {
        "enabled": true,
        "options": {
          "min_versions": { "8.2": "8.2.37", "8.3": "8.3.38", "8.4": "8.4.29", "8.5": "8.5.14", "8.6": "8.6.1" }
        }
      }
    }
  }
  ```

### Vulnerable
```dockerfile
FROM php:8.3.35-fpm
```
```nginx
# Enables CVE-2026-129289 FastCGI request smuggling on unpatched PHP-FPM
fastcgi_keep_conn on;
```
```php
// Partial read on php://input without draining to EOF (CVE-2026-129289 trigger)
$fh = fopen('php://input', 'rb');
$prefix = fread($fh, 1024);
fclose($fh);
```

### Safe
```dockerfile
FROM php:8.3.37-fpm
```
```nginx
fastcgi_keep_conn off;
```
```php
// Read or drain the full request body and run patched PHP (>= 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13)
$body = file_get_contents('php://input');
```
