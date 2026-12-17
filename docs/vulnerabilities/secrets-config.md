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
- **What it catches:** Vulnerable PHP runtime versions and CVE-enabling server/code triggers across **active PHP runtime (`runtime://php` & `php artisan sentinel:scan --runtime`), Dockerfiles, Compose/CI YAML, `composer.json` (`config.platform.php` & EOL-locked `require.php`), `.php-version`/`.tool-versions`, live HTTP `X-Powered-By`/`Server` headers, Nginx/Apache `.conf`/`.htaccess`, `php.ini`, `config/database.php`, and PHP source code**:
  - **December 17, 2026 Critical Release** *(fixed in `8.2.37` [EOL Dec 31, 2026], `8.3.38`, `8.4.29`, `8.5.14`, `8.6.1`)*: `CVE-2026-151113` (Apache `mod_php` internal-redirect UAF via PHP `ErrorDocument 4xx/5xx`), `CVE-2026-150630` (Apache `virtual()` memory corruption), `CVE-2026-150691` (OPcache JIT memory corruption when `opcache.jit` + non-zero `jit_buffer_size`), `CVE-2026-151070` (`mysqlnd` `gb18030` escaping bypass SQLi), `CVE-2026-128988` / `CVE-2026-150185` (multibyte `escapeshell*` / `mail()` 5th-arg bypass), `CVE-2026-150739` (`DateTimeZone::getTransitions()` DoS), and `CVE-2026-150387` (PHP-FPM sample `status.html` XSS).
  - **November 2026 Critical Wave** *(fixed in `8.2.36`, `8.3.37`, `8.4.28`, `8.5.13`, `8.6.0`)*: `CVE-2026-126714` (*phpAfterShell* file-session RCE), `CVE-2026-129289` (PHP-FPM FastCGI request smuggling), `CVE-2026-115560`, `CVE-2026-129474`, `CVE-2026-129182`, `CVE-2026-129291`, `CVE-2026-129496`, `CVE-2026-129538` (`php-cgi` OOB R/W with `cgi.fix_pathinfo=1`).
  - **October 2026 Emergency RCE — "PHP2Shell" (CISA KEV)** *(fixed in `8.2.35`, `8.3.36`, `8.4.27`, `8.5.12`)*: `CVE-2026-109618` & `CVE-2026-109619`.
  - **September 2026 Wave** *(fixed in `8.2.34`, `8.3.35`, `8.4.26`, `8.5.11`)*, **EOL PHP branches (`< 8.2`)**, and **`CVE-2024-4577`**.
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
FROM php:8.3.37-fpm
```
```apache
# Internal mod_php ErrorDocument redirect (CVE-2026-151113 trigger)
ErrorDocument 404 /error.php
```
```php
// gb18030 charset escaping bypass (CVE-2026-151070) & tainted getTransitions() DoS (CVE-2026-150739)
mysqli_set_charset($conn, 'gb18030');
$tz->getTransitions((int) $_GET['start'], (int) $_GET['end']);
```

### Safe
```dockerfile
FROM php:8.3.38-fpm
```
```apache
ErrorDocument 404 /errors/404.html
```
```php
mysqli_set_charset($conn, 'utf8mb4');
$start = max(0, min((int) $_GET['start'], time() + 86400 * 365));
$tz->getTransitions($start, $start + 86400);
```

---

## `COMPOSER_DEPENDENCY_CVE`
- **Severity:** High *(mapped from advisory CVSS: Critical / High / Medium / Low)*
- **CWE / OWASP:** CWE-1395 · A06:2021
- **What it catches:** Known security advisories in installed Composer dependencies when running with `--with-composer-audit` (or `"composer_audit": true` in `sentinel.json`), mapped to the exact package line in `composer.lock` with stable baseline fingerprints.

### Vulnerable
```bash
# composer.lock contains a package with an active Packagist / GitHub security advisory
vendor/bin/sentinel-audit scan . --with-composer-audit
```

### Safe
```bash
# Update affected packages to patched versions and re-verify
composer update vendor/affected-package
vendor/bin/sentinel-audit scan . --with-composer-audit
```

---

## `DEPENDENCY_SUPPLY_CHAIN`
- **Severity:** High
- **CWE / OWASP:** CWE-1104 · A06:2021
- **What it catches:** Supply-chain hygiene flaws and curated high-impact offline CVEs in `composer.json`, `composer.lock`, `package.json`, and `package-lock.json`:
  - `composer.json` disabling TLS (`secure-http: false`, `disable-tls: true`), wildcard `allow-plugins: true`, non-localhost `http://` repositories, `minimum-stability: "dev"` without `prefer-stable: true`, `"*"`/`"dev-main"` in `require`, and remote `curl | sh` scripts.
  - `composer.lock` dev-only debug/test tools (`phpunit`, `laravel-debugbar`, `ignition`) installed in production `packages`, insecure `http://` dist URLs, and offline curated critical PHP/Laravel CVEs.
  - `package.json` / `package-lock.json` insecure `http://` resolved URLs, missing `integrity` hashes, malicious `postinstall` shell pipes, and curated critical JS CVEs (`axios`, `dompurify`, `vite`, `lodash`, `jsonwebtoken`).

### Vulnerable
```json
{
  "config": {
    "secure-http": false,
    "allow-plugins": true
  },
  "require": {
    "vendor/pkg": "dev-main"
  }
}
```

### Safe
```json
{
  "config": {
    "secure-http": true,
    "allow-plugins": {
      "pestphp/pest-plugin": true
    }
  },
  "require": {
    "vendor/pkg": "^2.4"
  }
}
```

---

## `INFRA_CONFIG_HARDENING`
- **Severity:** High
- **CWE / OWASP:** CWE-250 · A05:2021
- **What it catches:** Deployment and web-server misconfigurations in `Dockerfile`, `docker-compose.yml`, Nginx `.conf`, and Apache `.htaccess`/`.conf`:
  - **Dockerfile:** Final stage running as `USER root` / missing non-root `USER`, `RUN chmod -R 777`, `ADD https://...`, `curl | sh`, hardcoded secrets in `ENV`/`ARG`.
  - **Docker Compose:** `privileged: true`, `/var/run/docker.sock` bind mounts, `SYS_ADMIN`/`ALL` capabilities, `0.0.0.0:3306`/`5432`/`6379` public database binds.
  - **Nginx:** Off-by-slash `alias` path traversal (`location /static { alias /var/www/static/; }`), `autoindex on;`, `proxy_ssl_verify off;`, weak `ssl_protocols` (`TLSv1`/`TLSv1.1`), PHP execution in `/uploads`, missing dotfile deny in full `server` vhosts.
  - **Apache:** `Options +Indexes`, `php_flag display_errors on`, PHP handlers mapped to image extensions, `.env`/`.git` explicitly allowed.

### Vulnerable
```dockerfile
FROM php:8.3.38-fpm
RUN chmod -R 777 /var/www/html
USER root
```
```nginx
location /static {
    alias /var/www/static/;
}
autoindex on;
```

### Safe
```dockerfile
FROM php:8.3.38-fpm
RUN chown -R www-data:www-data /var/www/html
USER www-data
```
```nginx
location /static/ {
    alias /var/www/static/;
}
autoindex off;
location ~ /\. {
    deny all;
}
```
