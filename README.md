# Sentinel Audit (`kingmallin/sentinel-audit`)

[![CI](https://github.com/Kingmallin/sentinel-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Kingmallin/sentinel-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An extensible Composer security scanner for **PHP, Laravel, Vue, compiled static sites (`dist/`/`build/`), and live web applications (DAST)**—with granular configuration/ignore controls, declarative custom rules, baseline support, and SARIF 2.1.0 output.

## Key Capabilities

- **Repo-Level Static Analysis:** PHP AST scanning (`nikic/php-parser`), intra-procedural and cross-file taint tracking, Laravel routes/controllers/models/configs, **Doctrine ORM/DBAL & `laravel-doctrine/orm`** (DQL/native SQL/QueryBuilder sinks, repository cross-file taint, IDOR, and automatic `#[ORM\Entity]`/`#[ORM\Table]`/`#[ORM\Column]`/migration schema discovery), custom middleware resolution (`bootstrap/app.php`, `Kernel.php`, `::class`, controller `$this->middleware()`, PHP 8 `#[Route]`/`#[IsGranted]` attributes), Blade templates, HTML, Vue SFCs (`.vue`), JS/TS, `.env`, and auto-discovered DB tables/columns.
- **Compiled / Static Site Scanning:** Inspects `dist/`, `build/`, and `public/build/` outputs for exposed sourcemaps (`.js.map`), baked-in secrets, insecure forms, and unsafe scripts.
- **Laravel Runtime Introspection:** Auto-discovered `SentinelServiceProvider` and `php artisan sentinel:scan --runtime` audit live registered routes, middleware stacks, resolved `config()` values, secrets, and Eloquent models.
- **Live Site DAST Scanning:** Crawls same-origin pages and linked JS bundles to catch client-controlled DB inputs (`<input name="delete" value="users">`), missing CSRF tokens, missing HTTP security headers, insecure cookies, debug stack-trace leaks, reflected XSS, and exposed sensitive paths (`/.env`, `/.git/HEAD`, `/phpinfo.php`, etc.).
- **Full Config & Ignore Controls:** Enable/disable individual rules or entire packs, adjust thresholds (secret length, Shannon entropy, allowed public routes), suppress specific paths/findings, use inline `sentinel-ignore` comments, or generate a baseline JSON file.
- **Multi-Language Ready:** Pluggable `RuleInterface` + `LanguageDetector` + declarative JSON/PHP custom rules + standard SARIF 2.1.0 reporting.

---

## Installation

### From GitHub (VCS Repository — works immediately)

Add the GitHub repository to your project's `composer.json`:

```json
{
  "repositories": [
    {
      "type": "vcs",
      "url": "https://github.com/Kingmallin/sentinel-audit"
    }
  ]
}
```

Then require it as a dev dependency:

```bash
composer require --dev kingmallin/sentinel-audit:^1.0
```

*(Once submitted to Packagist, `composer require --dev kingmallin/sentinel-audit` works directly without the `repositories` block.)*

### Laravel Setup (Optional)

Laravel auto-discovers `SentinelAudit\Laravel\SentinelServiceProvider`. Publish the config file if you want to customize rules in PHP:

```bash
php artisan vendor:publish --tag=sentinel-config
```

Or generate a universal `sentinel.json` for any PHP/Laravel/Vue/static repo:

```bash
vendor/bin/sentinel-audit init
```

---

## Usage

### 1. Scan a Repository & Compiled Assets

```bash
# Scan current project (source + configs + compiled dist/build assets)
vendor/bin/sentinel-audit scan .

# Scan only a compiled static build folder
vendor/bin/sentinel-audit scan dist/

# Skip compiled build folders
vendor/bin/sentinel-audit scan . --no-compiled

# Include tests/ directories (excluded by default to avoid noise on test fixtures)
vendor/bin/sentinel-audit scan . --include-tests

# Output JSON or SARIF 2.1.0 for GitHub Code Scanning / CI
vendor/bin/sentinel-audit scan . --format=sarif --output=sentinel.sarif
vendor/bin/sentinel-audit scan . --format=json
```

### 2. Scan a Live Site (DAST)

> Only scan systems and URLs you own or have explicit authorization to test.

```bash
# Crawl and audit a live site (headers, cookies, rendered forms, linked JS bundles, sensitive paths)
vendor/bin/sentinel-audit scan https://staging.example.com --crawl-depth=2 --max-pages=20

# Authenticated live scan (passing session cookie or bearer token)
vendor/bin/sentinel-audit scan --url=https://staging.example.com -H "Authorization: Bearer YOUR_TOKEN"

# Hybrid scan: repo + live staging URL in one run
vendor/bin/sentinel-audit scan . --url=https://staging.example.com
```

### 3. Laravel Artisan Command (with Runtime Introspection)

```bash
php artisan sentinel:scan --runtime
php artisan sentinel:scan --runtime --url=https://staging.example.com --format=sarif --output=report.sarif
php artisan sentinel:rules
```

### 4. Inspect All Rules

```bash
vendor/bin/sentinel-audit rules
vendor/bin/sentinel-audit rules --pack=forms-db
vendor/bin/sentinel-audit rules --json
```

---

## Configuration & Ignoring Rules (`sentinel.json` or `config/sentinel.php`)

Every pack, rule, severity, threshold, and ignore list is configurable:

```json
{
  "min_severity": "low",
  "fail_on": "high",
  "include_compiled": true,
  "exclude": ["vendor/**", "node_modules/**", "tests/**"],
  "packs": {
    "forms-db": true,
    "auth-access": true,
    "secrets-config": true,
    "php-laravel": true,
    "vue-frontend": true,
    "live-http": true,
    "custom": true
  },
  "ignore_rules": [
    "LIVE_SECURITY_HEADERS"
  ],
  "schema": {
    "auto_discover": true,
    "known_tables": ["users", "orders", "payments"],
    "known_columns": ["is_admin", "role_id", "balance"]
  },
  "rules": {
    "SECRET_WEAK_LENGTH": {
      "enabled": true,
      "options": {
        "min_secret_length": 32,
        "min_password_length": 12
      }
    },
    "VUE_V_HTML_XSS": {
      "enabled": true,
      "exclude": ["resources/js/MarkdownPreview.vue"]
    },
    "FORM_MISSING_CSRF": false
  },
  "ignore_findings": [
    {
      "rule": "CONFIG_DEBUG_ENABLED",
      "path": ".env.local",
      "reason": "Local developer environment only"
    }
  ],
  "baseline": "sentinel-baseline.json",
  "custom_rules": [
    {
      "id": "CUSTOM_NO_RAW_TABLE_INPUT",
      "type": "html_input",
      "title": "Forbidden raw table selector input",
      "description": "Custom policy blocks hidden inputs naming internal tables.",
      "severity": "critical",
      "name_pattern": "/^(?:target_table|db_op)$/i",
      "input_type": "hidden",
      "remediation": "Use server-side allowlisted endpoints instead."
    }
  ]
}
```

### Inline Suppressions

```php
// sentinel-ignore-next-line: PHP_DYNAMIC_DB_QUERY
DB::table($validatedAllowlistedTable)->get();

$hash = md5($checksum); // sentinel-ignore: PHP_WEAK_CRYPTO_HASH
```

```html
<!-- sentinel-ignore-next-line: BLADE_UNESCAPED_OUTPUT -->
<div>{!! $sanitizedContent !!}</div>
```

### Baseline Workflow (Adopt on Legacy Systems)

```bash
# Snapshot existing findings into a baseline file
vendor/bin/sentinel-audit scan . --generate-baseline=sentinel-baseline.json

# Future runs only fail on NEW vulnerabilities
vendor/bin/sentinel-audit scan . --baseline=sentinel-baseline.json
```

---

## Built-in Rule Packs (51 Rules + Declarative Custom Engine)

| Pack | Focus | Example Rules |
|---|---|---|
| `forms-db` | HTML/Blade/Vue/Live forms & DB exposure | `FORM_DB_ACTION_INPUT`, `FORM_DB_COLUMN_EXPOSURE`, `FORM_MISSING_CSRF`, `FORM_INSECURE_ACTION`, `FORM_SENSITIVE_GET_METHOD` |
| `auth-access` | Routes, middleware, CSRF, sessions, CORS, IDOR, validation, Laravel logic | `AUTH_UNPROTECTED_ROUTE`, `AUTH_CSRF_WILDCARD_EXCLUSION`, `AUTH_WEAK_SESSION_CONFIG`, `AUTH_PERMISSIVE_CORS`, `AUTH_MISSING_THROTTLE`, `AUTH_VUE_CLIENT_ONLY_GUARD`, `PHP_AUTH_SESSION_FLAW`, `PHP_IDOR_MISSING_AUTHZ`, `PHP_ASSIGNMENT_IN_CONDITION`, `AUTH_WEAK_VALIDATION_CHECK`, `LARAVEL_SECURITY_LOGIC` |
| `secrets-config` | Key length, entropy, hardcoded keys, debug, data leaks | `SECRET_WEAK_LENGTH`, `SECRET_LOW_ENTROPY`, `SECRET_HARDCODED_CREDENTIAL`, `SECRET_FRONTEND_ENV_LEAK`, `CONFIG_DEBUG_ENABLED`, `CONFIG_SENSITIVE_FILE`, `PHP_SENSITIVE_DATA_EXPOSURE` |
| `php-laravel` | PHP AST + intra/cross-file taint analysis & Blade security | `PHP_DYNAMIC_DB_QUERY`, `PHP_MASS_ASSIGNMENT`, `PHP_DANGEROUS_CODE_EXEC`, `PHP_UNSAFE_DESERIALIZATION`, `PHP_WEAK_CRYPTO_HASH`, `BLADE_UNESCAPED_OUTPUT`, `PHP_OPEN_REDIRECT`, `PHP_XSS_OUTPUT`, `PHP_PATH_TRAVERSAL_LFI`, `PHP_UNRESTRICTED_UPLOAD`, `PHP_SSRF_AND_TLS`, `PHP_XXE_ENABLED`, `PHP_DANGEROUS_INJECTION`, `PHP_CROSS_FILE_TAINT` |
| `vue-frontend` | Vue SFCs, JS/TS & compiled static bundles | `VUE_V_HTML_XSS`, `JS_DANGEROUS_DOM_SINK`, `FRONTEND_TOKEN_IN_STORAGE`, `VUE_UNSAFE_HREF_BINDING`, `COMPILED_EXPOSED_SOURCEMAP`, `JS_POSTMESSAGE_ORIGIN_FLAW`, `JS_PROTOTYPE_POLLUTION`, `JS_INSECURE_TRANSPORT`, `JS_WEAK_RANDOM_AND_CLIENT_LOGIC` |
| `live-http` | Live URL headers, cookies, reflected XSS, probes | `LIVE_SECURITY_HEADERS`, `LIVE_INSECURE_COOKIES`, `LIVE_EXPOSED_SENSITIVE_PATH`, `LIVE_DEBUG_ERROR_LEAK`, `LIVE_REFLECTED_XSS` |
| `custom` | User-defined rules in config | `regex`, `html_input`, `env_policy`, `http_header` |

---

## Extending to Additional Languages Later

1. Register file extensions in `src/Parsers/LanguageDetector.php` (e.g., `.py`, `.go`, `.rb`).
2. Add an optional parser in `src/Parsers/` and wire it into `ScanContext`.
3. Implement `SentinelAudit\Core\RuleInterface` (extending `AbstractRule`) and register it in `RuleRegistry`—or start immediately with declarative `custom_rules` in `sentinel.json`.

## Running Package Tests

```bash
composer test
```
