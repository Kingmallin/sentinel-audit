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
