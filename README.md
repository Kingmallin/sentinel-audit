# Sentinel Audit (`sentinel-audit/sentinel-audit`)

[![Latest Version on Packagist](https://img.shields.io/packagist/v/sentinel-audit/sentinel-audit.svg)](https://packagist.org/packages/sentinel-audit/sentinel-audit)
[![CI](https://github.com/Kingmallin/sentinel-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Kingmallin/sentinel-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An extensible Composer security scanner for **PHP, Laravel, Vue, compiled static sites (`dist/`/`build/`), and live web applications (DAST)**—with granular configuration/ignore controls, declarative custom rules, baseline support, and SARIF 2.1.0 output.

> **Authorized Use Only:** By using Sentinel Audit, you agree to scan **only** systems, repositories, and live domains that you own or have explicit prior written consent to test. Live remote URL scans require the `--authorized` flag (or `"live": { "authorized": true }`). See [LEGAL.md](LEGAL.md) for the full Acceptable Use Policy & Liability Disclaimer.

## Key Capabilities

- **Legacy PHP 7.4+ Ready:** Runs natively on **PHP 7.4 through 8.5+**; automatically emits an upfront **upgrade-to-PHP-8.2+ warning** (`PHP_RUNTIME_CVE`) on legacy/EOL runtimes, falls back to PHP 7.4/7.0 AST parsing for legacy codebases, and scans all `.php`/`.phtml`/`.php5`/`.php7`/`.inc`, `.html`/`.htm`/`.index`/`.shtml`/`.xhtml`/`.tpl` pages (including embedded `<?php` blocks and inline `<script>` tags).
- **Repo-Level Static Analysis & Native Multi-Hop Taint:** PHP AST scanning (`nikic/php-parser`), statement-sequential sink-aware bitmask taint (`TaintState`), **native multi-hop inter-procedural taint** (up to 6 hops across services, constructor DI properties, DTOs, helpers, traits/interfaces, Eloquent scopes, and Laravel Jobs — zero Psalm required), Laravel/Inertia/Livewire/Stripe/S3 rules, **Doctrine ORM/DBAL & `laravel-doctrine/orm`**, custom middleware resolution, Blade, HTML, Vue SFCs, JS/TS, `.env`, Dockerfile/Nginx/Apache hardening, and supply-chain / `composer audit` CVE scanning.
- **Compiled / Static Site Scanning:** Inspects `dist/`, `build/`, and `public/build/` outputs for exposed sourcemaps (`.js.map`), baked-in secrets, insecure forms, and unsafe scripts.
- **Laravel Runtime Introspection:** Auto-discovered `SentinelServiceProvider` and `php artisan sentinel:scan --runtime` audit live registered routes, middleware stacks, resolved `config()` values, secrets, and Eloquent models.
- **Live Site DAST Scanning:** Crawls same-origin pages and linked JS bundles, runs **route-aware live probing** (`--routes-from=.` / hybrid `scan . --url=...`) plus automatic fallback discovery (`robots.txt`, `sitemap.xml`, OpenAPI specs, and `/api` probing when `/` requires authentication), and catches client-controlled DB inputs (`<input name="delete" value="users">`), missing CSRF tokens, missing HTTP security headers, insecure cookies, debug stack-trace leaks, reflected XSS, **unauthenticated API data exposure (`LIVE_UNAUTHENTICATED_API_EXPOSURE`)**, and exposed sensitive paths (`/.env`, `/.env.example`, `/.env.local`, `/.env.production`, `/.env.backup`, URL-encoded/traversal dotfile checks, `/.git/HEAD`, `/composer.lock`, `/phpinfo.php`, etc.).
- **Full Config & Ignore Controls:** Enable/disable individual rules or entire packs, adjust thresholds (secret length, Shannon entropy, allowed public routes), suppress specific paths/findings, use inline `sentinel-ignore` comments, or generate a baseline JSON file.
- **Multi-Language Ready:** Pluggable `RuleInterface` + `LanguageDetector` + declarative JSON/PHP custom rules + standard SARIF 2.1.0 reporting.

---

## Installation

```bash
composer require --dev sentinel-audit/sentinel-audit
```

### Standalone / Legacy PHP 7.4 & Composer v1 Install (PHAR — Zero Conflicts)

Auditing a legacy PHP 7.4–8.1 app, a Composer v1 project, a Laravel 6/7/8 / Symfony 4.4 codebase, or a server with no Composer installed? Download the single self-contained **PHP 7.4+ PHAR** — zero `vendor/` conflicts and zero dependencies required:

```bash
curl -fsSL -o sentinel-audit.phar https://github.com/Kingmallin/sentinel-audit/releases/latest/download/sentinel-audit.phar
php sentinel-audit.phar scan .
```

*(Optional checksum verification:)*

```bash
curl -fsSL -o sentinel-audit.phar.sha256 https://github.com/Kingmallin/sentinel-audit/releases/latest/download/sentinel-audit.phar.sha256
sha256sum -c sentinel-audit.phar.sha256
```

**Scanning a legacy server from a modern PHP 8.x dev/CI box (`--php-version`):**

You don't need to install PHP 7.4 locally to audit a legacy PHP target. Pass `--php-version` (or set `"target_php_version": "7.4.33"` in `sentinel.json`) to evaluate `PHP_RUNTIME_CVE` and trigger the legacy PHP `< 8.2` upgrade banner against the target server's PHP version without mixing in your local machine's `php.ini`:

```bash
# Audit code + flag EOL PHP 7.4 runtime CVEs from a PHP 8.5 laptop or CI runner
php sentinel-audit.phar scan /path/to/legacy-app --php-version=7.4
php sentinel-audit.phar scan /path/to/legacy-app --php-version=7.4.33 --with-composer-audit
```

**Composer v1 & `composer.json`-only dependency CVE auditing (`--with-composer-audit`):**

When `--with-composer-audit` is enabled, Sentinel Audit runs `composer audit --format=json` when Composer 2.4+ is available and automatically falls back to querying the **Packagist Security Advisories API directly** — so dependency CVE scanning works even on **Composer v1**, hosts without a `composer` binary, or repositories that only have `composer.json` / `composer.lock` / `vendor/composer/installed.json`.

> **Building the PHAR from source:** `php -d phar.readonly=0 scripts/build-phar.php` compiles a strictly PHP 7.4-compatible `build/sentinel-audit.phar` + `.sha256` checksum (even when built on PHP 8.5).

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

# Compact summary table or grouped output (great for initial audits!)
vendor/bin/sentinel-audit scan . --summary
vendor/bin/sentinel-audit scan . --group-by=rule

# PR / git-diff mode — scan only changed files since main (or local edits)
vendor/bin/sentinel-audit scan . --changed
vendor/bin/sentinel-audit scan . --since=origin/main

# Audit against a specific target PHP version (e.g. a legacy PHP 7.4 / 8.1 production server)
vendor/bin/sentinel-audit scan . --php-version=7.4.33

# Include live Composer dependency CVEs (`composer audit` + direct Packagist API fallback)
vendor/bin/sentinel-audit scan . --with-composer-audit

# Generate a self-contained offline HTML report, JSON, or SARIF 2.1.0
vendor/bin/sentinel-audit scan . --format=html --output=sentinel-report.html
vendor/bin/sentinel-audit scan . --format=sarif --output=sentinel.sarif
vendor/bin/sentinel-audit scan . --format=json
```

### 2. Scan a Live Site (DAST)

> **Authorized Use Only ([LEGAL.md](LEGAL.md)):** Only scan domains and systems you own or have explicit prior written authorization to test. Local loopback targets (`localhost`, `127.0.0.1`, `*.test`) work directly; remote domains require `--authorized` (or `"live": { "authorized": true }` in config) before any HTTP request is sent.

```bash
# Scan a local dev server (no extra flag needed for localhost / 127.0.0.1 / *.test)
vendor/bin/sentinel-audit scan http://localhost:8000

# Crawl and audit an authorized staging/production domain you own
vendor/bin/sentinel-audit scan https://staging.example.com --authorized --crawl-depth=2 --max-pages=20

# Authenticated live scan (passing session cookie or bearer token)
vendor/bin/sentinel-audit scan --url=https://staging.example.com --authorized -H "Authorization: Bearer YOUR_TOKEN"

# Hybrid route-aware scan: static repo + live URL (automatically extracts repo routes for live probing)
vendor/bin/sentinel-audit scan . --url=https://staging.example.com --authorized

# Live-only scan enriched with local repo routes (probes discovered endpoints + automatic robots.txt/sitemap.xml/OpenAPI/API fallback when / requires auth)
vendor/bin/sentinel-audit scan https://staging.example.com --authorized --routes-from=.
```

Live DAST scans automatically verify extended `.env*` files (`/.env`, `/.env.example`, `/.env.local`, `/.env.production`, `/.env.backup`, plus URL-encoded & path-traversal dotfile bypass probes), `/composer.lock`, and unauthenticated API endpoints returning live structured data (`LIVE_UNAUTHENTICATED_API_EXPOSURE`).

### 3. Laravel Artisan Command (with Runtime Introspection)

```bash
php artisan sentinel:scan --runtime
php artisan sentinel:scan --runtime --url=https://staging.example.com --authorized --format=sarif --output=report.sarif
php artisan sentinel:rules
```

### 4. Inspect & Explain Rules

```bash
vendor/bin/sentinel-audit rules
vendor/bin/sentinel-audit rules --pack=forms-db
vendor/bin/sentinel-audit rules --json
vendor/bin/sentinel-audit explain PHP_DYNAMIC_DB_QUERY
```

---

## Configuration & Ignoring Rules (`sentinel.json` or `config/sentinel.php`)

> **Security Note:** For safety when scanning untrusted repositories, the standalone CLI only auto-discovers JSON config files (`sentinel.json` / `.sentinel.json`) and ignores privileged auto-discovered flags (`live.authorized`, `composer_audit`). PHP config files (`sentinel.php` or `config/sentinel.php`) are never executed automatically by the standalone CLI — pass `--config=path/to/sentinel.php` explicitly if you trust the file.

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

## Built-in Rule Packs (61 Rules + Declarative Custom Engine)

Browse the **[Complete Vulnerability Reference (all 61 rules with vulnerable & safe code examples)](docs/vulnerabilities/README.md)** or jump directly to a pack:

| Pack | Focus | Guide & Examples |
|---|---|---|
| `forms-db` *(5 rules)* | Client-controlled DB actions/columns in HTML/Blade/Vue forms, CSRF, insecure actions, GET credentials | [Forms & Database Exposure](docs/vulnerabilities/forms-db.md) |
| `auth-access` *(13 rules)* | Laravel routes, custom middleware, PHP 8 attributes, CSRF exclusions, sessions, CORS, throttling, IDOR (Eloquent & Doctrine), `=` in conditions, weak regex/ReDoS, JWT/OAuth2, payment webhooks, GraphQL, Laravel logic | [Authentication & Access Control](docs/vulnerabilities/auth-access.md) |
| `secrets-config` *(11 rules)* | Key length, Shannon entropy, hardcoded keys, public frontend env leaks, debug mode, sensitive files, credential logging, **PHP runtime & server CVEs (Dec 2026 / PHP2Shell / phpAfterShell)**, Composer/npm supply-chain & `composer audit` CVEs, Dockerfile/Nginx/Apache hardening | [Secrets & Configuration](docs/vulnerabilities/secrets-config.md) |
| `php-laravel` *(17 rules)* | PHP AST + native multi-hop taint: SQLi (PDO/Eloquent/Doctrine + dynamic keys), mass assignment, RCE, deserialization, crypto, Blade/PHP XSS, open redirect, LFI, uploads, SSRF/redirects/TLS, XXE, SSTI, Inertia/Livewire, S3/cloud storage, `chmod`/`/tmp` races | [PHP, Laravel, Doctrine & Blade](docs/vulnerabilities/php-laravel.md) |
| `vue-frontend` *(9 rules)* | Vue SFCs (`v-html`, `:innerHTML`, `:srcdoc`, `v-bind`, `h()`), JS DOM sinks, `import(var)`, token storage, `:href`, sourcemaps, `postMessage`, prototype pollution, insecure transport | [Vue, JavaScript & Compiled Bundles](docs/vulnerabilities/vue-frontend.md) |
| `live-http` *(6 rules)* | Live site DAST: HTTP security headers, cookie flags, sensitive path probes (`/.env*`, `/composer.lock`, encoded/traversal checks), verbose error leaks, reflected XSS, unauthenticated API exposure (`LIVE_UNAUTHENTICATED_API_EXPOSURE`) | [Live Site DAST](docs/vulnerabilities/live-http.md) |
| `custom` *(∞)* | Declarative `regex`, `html_input`, `env_policy`, `http_header` rules & custom PHP `RuleInterface` classes | [Custom Rules & Suppressions](docs/custom-rules.md) |

---

## Extending to Additional Languages Later

1. Register file extensions in `src/Parsers/LanguageDetector.php` (e.g., `.py`, `.go`, `.rb`).
2. Add an optional parser in `src/Parsers/` and wire it into `ScanContext`.
3. Implement `SentinelAudit\Core\RuleInterface` (extending `AbstractRule`) and register it in `RuleRegistry`—or start immediately with declarative `custom_rules` in `sentinel.json`.

## Running Package Tests

```bash
composer test
```

---

## License & Acceptable Use

- Licensed under the **[MIT License](LICENSE)**.
- By using Sentinel Audit, you agree to abide by the **[Acceptable Use Policy & Legal Disclaimer](LEGAL.md)**: never scan, probe, or exploit vulnerabilities in systems or live domains you do not own or lack explicit written consent to test.
