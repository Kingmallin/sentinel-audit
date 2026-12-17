# Custom Rules, Configuration & Suppressions

[← Back to Vulnerability Index](vulnerabilities/README.md)

Sentinel Audit is designed to adapt cleanly to your codebase without forcing an all-or-nothing rollout.

---

## 1. Declarative Custom Rules (`sentinel.json` or `config/sentinel.php`)

Add project-specific rules in `custom_rules` using 4 built-in rule types — no PHP required:

| `type` | Scans | Key Fields |
|---|---|---|
| `regex` | Source files, configs, compiled assets | `pattern`, optional `languages` (`["php", "vue", "javascript"]`), optional `path_pattern` |
| `html_input` | HTML, Blade, Vue `<template>`, compiled HTML, live pages | `name_pattern`, optional `value_pattern`, optional `input_type` |
| `env_policy` | `.env*` files | `key_pattern`, optional `min_length`, optional `forbidden_values` |
| `http_header` | Live HTTP responses (`--url`) | `header`, `must_exist` (`true`/`false`), optional `must_match` |

### Example `sentinel.json`

```json
{
  "min_severity": "low",
  "fail_on": "high",
  "exclude": [
    "vendor/**",
    "node_modules/**",
    "tests/**"
  ],
  "schema": {
    "auto_discover": true,
    "known_tables": ["legacy_audit_log"],
    "known_columns": ["internal_credit_limit"]
  },
  "rules": {
    "AUTH_UNPROTECTED_ROUTE": {
      "enabled": true,
      "options": {
        "allowed_public_routes": ["/", "/health", "/pricing", "/s/*/orders"],
        "auth_middleware": ["vendor.sso.guard"]
      }
    },
    "SECRET_WEAK_LENGTH": {
      "enabled": true,
      "options": {
        "min_secret_length": 32,
        "min_password_length": 12
      }
    }
  },
  "custom_rules": [
    {
      "id": "CUSTOM_NO_RAW_TABLE_INPUT",
      "type": "html_input",
      "title": "Forbidden raw table selector input",
      "description": "Blocks hidden inputs naming internal database tables.",
      "severity": "critical",
      "name_pattern": "/^(?:target_table|db_op)$/i",
      "input_type": "hidden",
      "remediation": "Use explicit server-side routes instead of client-supplied table selectors."
    },
    {
      "id": "CUSTOM_NO_INTERNAL_API_HOST",
      "type": "regex",
      "title": "Internal staging hostname committed",
      "description": "Prevents internal staging URLs from leaking into frontend or PHP code.",
      "severity": "medium",
      "languages": ["php", "javascript", "typescript", "vue"],
      "pattern": "/https?:\\/\\/[a-z0-9-]+\\.internal\\.corp/i",
      "remediation": "Load service URLs via environment configuration."
    },
    {
      "id": "CUSTOM_PAYMENT_SECRET_LEN",
      "type": "env_policy",
      "title": "Payment signing key too short",
      "description": "Requires PAYMENT_SIGNING_KEY to be at least 48 characters.",
      "severity": "high",
      "key_pattern": "/^PAYMENT_SIGNING_KEY$/",
      "min_length": 48,
      "forbidden_values": ["changeme", "test"],
      "remediation": "Generate a 48+ character key with openssl rand -hex 24."
    },
    {
      "id": "CUSTOM_PERMISSIONS_POLICY",
      "type": "http_header",
      "title": "Missing Permissions-Policy header",
      "description": "Requires live responses to send a Permissions-Policy header.",
      "severity": "low",
      "header": "Permissions-Policy",
      "must_exist": true,
      "remediation": "Add Permissions-Policy: camera=(), microphone=(), geolocation=() at your reverse proxy."
    }
  ]
}
```

---

## 2. Writing a Custom PHP Rule (`RuleInterface`)

For AST-level checks, extend `SentinelAudit\Core\AbstractRule` and register it on `RuleRegistry`:

```php
<?php

declare(strict_types=1);

namespace App\Security\Rules;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class NoRawSqlHelperRule extends AbstractRule
{
    public function id(): string { return 'APP_NO_RAW_SQL_HELPER'; }
    public function title(): string { return 'Forbidden legacy rawSql() helper'; }
    public function description(): string { return 'Flags calls to LegacyDb::rawSql().'; }
    public function category(): Category { return Category::phpLaravel(); }
    public function defaultSeverity(): Severity { return Severity::high(); }
    public function supports(ScanTarget $target): bool { return $target->language === 'php'; }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];
        if (preg_match('/LegacyDb::rawSql\s*\(/', $target->content, $m, PREG_OFFSET_CAPTURE)) {
            $line = substr_count(substr($target->content, 0, (int) $m[0][1]), "\n") + 1;
            $findings[] = $this->finding(
                $target,
                'Call to deprecated LegacyDb::rawSql() detected.',
                'Migrate to parameterized Doctrine/Eloquent queries.',
                $line,
                $target->lineAt($line)
            );
        }
        return $findings;
    }
}
```

---

## 3. Inline Suppressions & Baseline Adoption

### Inline Suppressions (with optional rule ID and `-- reason`)
```php
// sentinel-ignore-next-line: PHP_DYNAMIC_DB_QUERY -- allowlisted table validated above
DB::table($allowlistedTable)->get();

// Space-separated syntax is also supported
// sentinel-ignore PHP_WEAK_CRYPTO_HASH -- non-security file ETag checksum
$checksum = md5($fileContents);

$hash = md5($fileContents); // sentinel-ignore: PHP_WEAK_CRYPTO_HASH -- cache key only
```

```html
<!-- sentinel-ignore-next-line: BLADE_UNESCAPED_OUTPUT -- HTMLPurifier sanitized -->
<div>{!! $sanitizedMarkdown !!}</div>

{{-- sentinel-ignore-next-line BLADE_UNESCAPED_OUTPUT -- safe server SVG --}}
{!! $iconSvg !!}
```

### Adopting on an Existing Codebase with Baselines
```bash
# 1. Record current findings once
vendor/bin/sentinel-audit scan . --generate-baseline=sentinel-baseline.json

# 2. Enforce in CI — only NEW findings fail the build
vendor/bin/sentinel-audit scan . --baseline=sentinel-baseline.json --format=sarif --output=sentinel.sarif
```
