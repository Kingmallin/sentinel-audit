# Vulnerability Reference (`sentinel-audit/sentinel-audit`)

Sentinel Audit ships with **61 built-in rules** across **6 rule packs**, plus a **declarative custom rule engine** (`custom`) so you can codify project-specific policies without writing PHP.

Each guide below documents every rule in the pack with its **Rule ID**, **default severity**, **CWE / OWASP mapping**, **vulnerable example**, and **safe counterpart**.

---

## Rule Packs

| Pack | Rules | Focus | Guide |
|---|---:|---|---|
| `forms-db` | 5 | Client-controlled DB actions/columns in HTML/Blade/Vue forms, CSRF, insecure actions, GET credentials | [Forms & Database Exposure](forms-db.md) |
| `auth-access` | 13 | Route protection, custom middleware, attribute routes, CSRF exclusions, sessions, CORS, throttling, IDOR (Eloquent & Doctrine), `=` in conditions, weak regex/path/ReDoS checks, JWT/OAuth2, payment/webhook security, GraphQL hardening, Laravel logic | [Authentication & Access Control](auth-access.md) |
| `secrets-config` | 11 | Secret length & Shannon entropy, hardcoded keys/passwords, public frontend env leaks, debug mode, sensitive files, credential logging, **PHP runtime & server CVEs (Dec 2026 / PHP2Shell / phpAfterShell)**, Composer/npm supply-chain & live `composer audit` CVEs, Docker/Nginx/Apache hardening | [Secrets & Configuration](secrets-config.md) |
| `php-laravel` | 17 | PHP AST & native multi-hop cross-file taint: SQLi (PDO/Eloquent/Doctrine ORM & DBAL + dynamic builder keys), mass assignment, RCE/command exec, deserialization, crypto, Blade/PHP XSS, open redirect, LFI/traversal, uploads, SSRF/redirects/TLS, XXE, SSTI, Inertia/Livewire exposure, S3/cloud storage, unsafe `chmod`/`/tmp` races | [PHP, Laravel, Doctrine & Blade](php-laravel.md) |
| `vue-frontend` | 9 | Vue SFCs (`v-html`, `:innerHTML`, `:srcdoc`, `v-bind`, `h()`), JS DOM sinks, `import(var)`, token storage, `:href`/redirects, exposed sourcemaps, `postMessage`, prototype pollution, insecure transport, weak randomness | [Vue, JavaScript & Compiled Bundles](vue-frontend.md) |
| `live-http` | 6 | Live site DAST: HTTP security headers, cookie flags, sensitive path probes (`/.env*`, `/.git/HEAD`, `/composer.lock`), verbose error leaks, reflected XSS, unauthenticated API data exposure | [Live Site DAST](live-http.md) |
| `custom` | ∞ | Project-specific declarative rules (`regex`, `html_input`, `env_policy`, `http_header`) & custom PHP `RuleInterface` classes | [Custom Rules & Suppressions](../custom-rules.md) |

---

## Complete Rule Index (61 Built-in Rules)

### Pack 1: `forms-db` ([details & examples](forms-db.md))
| Rule ID | Severity | CWE | OWASP | Summary |
|---|---|---|---|---|
| [`FORM_DB_ACTION_INPUT`](forms-db.md#form_db_action_input) | High | CWE-915 | A01:2021 | Client-controlled DB action (`delete`/`insert`/`update`/`table`) in form |
| [`FORM_DB_COLUMN_EXPOSURE`](forms-db.md#form_db_column_exposure) | High | CWE-915 | A01:2021 | Privileged or schema DB column exposed in form inputs |
| [`FORM_MISSING_CSRF`](forms-db.md#form_missing_csrf) | High | CWE-352 | A01:2021 | State-changing HTML form missing CSRF token |
| [`FORM_INSECURE_ACTION`](forms-db.md#form_insecure_action) | High | CWE-319 | A02:2021 | Form submits over cleartext `http://` or `javascript:` URI |
| [`FORM_SENSITIVE_GET_METHOD`](forms-db.md#form_sensitive_get_method) | High | CWE-598 | A02:2021 | Passwords, tokens, or secrets submitted via HTTP `GET` |

### Pack 2: `auth-access` ([details & examples](auth-access.md))
| Rule ID | Severity | CWE | OWASP | Summary |
|---|---|---|---|---|
| [`AUTH_UNPROTECTED_ROUTE`](auth-access.md#auth_unprotected_route) | High | CWE-306 | A01:2021 | Mutating or sensitive route lacking auth middleware or guard |
| [`AUTH_CSRF_WILDCARD_EXCLUSION`](auth-access.md#auth_csrf_wildcard_exclusion) | Critical | CWE-352 | A01:2021 | Wildcard CSRF exclusion (`*` or `/*`) |
| [`AUTH_WEAK_SESSION_CONFIG`](auth-access.md#auth_weak_session_config) | High | CWE-614 | A05:2021 | Insecure session cookie config (`http_only`, `secure`, `encrypt`, `same_site`) |
| [`AUTH_PERMISSIVE_CORS`](auth-access.md#auth_permissive_cors) | High | CWE-942 | A05:2021 | Wildcard CORS, unanchored CORS regex, or dynamic `Origin` reflection |
| [`AUTH_MISSING_THROTTLE`](auth-access.md#auth_missing_throttle) | Medium | CWE-307 | A07:2021 | Login, signup, reset, OTP, or PIN route missing `throttle` middleware |
| [`AUTH_VUE_CLIENT_ONLY_GUARD`](auth-access.md#auth_vue_client_only_guard) | Medium | CWE-602 | A01:2021 | Frontend router/UI guard trusting tamperable `localStorage`/query flags |
| [`PHP_AUTH_SESSION_FLAW`](auth-access.md#php_auth_session_flaw) | High | CWE-287 | A07:2021 | Session fixation, client-cookie admin trust, missing `exit` after redirect, unverified JWT |
| [`PHP_IDOR_MISSING_AUTHZ`](auth-access.md#php_idor_missing_authz) | High | CWE-639 | A01:2021 | Eloquent/Doctrine/PDO IDOR without ownership/policy check, or balance TOCTOU race |
| [`PHP_ASSIGNMENT_IN_CONDITION`](auth-access.md#php_assignment_in_condition) | Critical | CWE-481 | A01:2021 | Accidental `=` instead of `===` in `if`, guard, or Policy return |
| [`AUTH_WEAK_VALIDATION_CHECK`](auth-access.md#auth_weak_validation_check) | High | CWE-185 | A01:2021 | Unanchored regex, unescaped domain dot, or boundary-less `str_starts_with`/`str_ends_with` |
| [`LARAVEL_SECURITY_LOGIC`](auth-access.md#laravel_security_logic) | High | CWE-306 | A01:2021 | `withoutMiddleware('auth')`, weak Broadcast channel auth, Host-header reset link, shared user cache |
| [`PAYMENT_WEBHOOK_SECURITY`](auth-access.md#payment_webhook_security) | Critical | CWE-345 | A08:2021 | Unverified Stripe/payment webhooks or client-controlled checkout amounts/prices |
| [`GRAPHQL_SECURITY`](auth-access.md#graphql_security) | Medium | CWE-200 | A05:2021 | Production GraphQL introspection, missing depth/complexity limits, unconditional GraphiQL/trace |

### Pack 3: `secrets-config` ([details & examples](secrets-config.md))
| Rule ID | Severity | CWE | OWASP | Summary |
|---|---|---|---|---|
| [`SECRET_WEAK_LENGTH`](secrets-config.md#secret_weak_length) | High | CWE-326 | A02:2021 | Short, empty-default, or weak secret/password configured |
| [`SECRET_LOW_ENTROPY`](secrets-config.md#secret_low_entropy) | Medium | CWE-330 | A02:2021 | Low-entropy or predictable cryptographic key |
| [`SECRET_HARDCODED_CREDENTIAL`](secrets-config.md#secret_hardcoded_credential) | Critical | CWE-798 | A07:2021 | Hardcoded API key, private key, JWT, webhook secret, or backdoor password |
| [`SECRET_FRONTEND_ENV_LEAK`](secrets-config.md#secret_frontend_env_leak) | Critical | CWE-200 | A02:2021 | Private secret exposed via `VITE_*`, `VUE_APP_*`, `MIX_*`, or `*_PUBLIC_*` |
| [`CONFIG_DEBUG_ENABLED`](secrets-config.md#config_debug_enabled) | High | CWE-489 | A05:2021 | `APP_DEBUG=true`, debug fallback `true`, or `display_errors=On` |
| [`CONFIG_SENSITIVE_FILE`](secrets-config.md#config_sensitive_file) | High | CWE-538 | A05:2021 | Private keys, `phpinfo()`, webroot SQLite DBs, or `.env` missing from `.gitignore` |
| [`PHP_SENSITIVE_DATA_EXPOSURE`](secrets-config.md#php_sensitive_data_exposure) | High | CWE-200 | A02:2021 | Credential logging, `makeVisible('password')`, raw user/token exposure, stack trace echo |
| [`PHP_RUNTIME_CVE`](secrets-config.md#php_runtime_cve) | Critical | CWE-1104 | A06:2021 | Vulnerable PHP versions (Dec 2026 / PHP2Shell / phpAfterShell / EOL) & CVE-enabling server/code triggers |
| [`COMPOSER_DEPENDENCY_CVE`](secrets-config.md#composer_dependency_cve) | High | CWE-1395 | A06:2021 | Vulnerable installed Composer packages reported via `--with-composer-audit` |
| [`DEPENDENCY_SUPPLY_CHAIN`](secrets-config.md#dependency_supply_chain) | High | CWE-1104 | A06:2021 | Risky `composer.json`/`package.json` settings, offline critical CVEs, dev packages in prod, HTTP dist URLs |
| [`INFRA_CONFIG_HARDENING`](secrets-config.md#infra_config_hardening) | High | CWE-250 | A05:2021 | Dockerfile `USER root`/secrets, Compose `privileged`/`docker.sock`, Nginx `alias` traversal/`autoindex`, Apache `.htaccess` flaws |

### Pack 4: `php-laravel` ([details & examples](php-laravel.md))
| Rule ID | Severity | CWE | OWASP | Summary |
|---|---|---|---|---|
| [`PHP_DYNAMIC_DB_QUERY`](php-laravel.md#php_dynamic_db_query) | Critical | CWE-89 | A03:2021 | SQL/DQL injection in PDO, `mysqli`, Laravel `DB::*`, Doctrine ORM/DBAL & QueryBuilder |
| [`PHP_MASS_ASSIGNMENT`](php-laravel.md#php_mass_assignment) | High | CWE-915 | A01:2021 | `$guarded = []`, privileged `$fillable`, or unvalidated `$request->all()` persisted |
| [`PHP_DANGEROUS_CODE_EXEC`](php-laravel.md#php_dangerous_code_exec) | Critical | CWE-78 | A03:2021 | `eval()`, backticks, shell exec, `Process::fromShellCommandline`, `new $cls()`, `$obj->{$m}()`, dynamic callbacks |
| [`PHP_UNSAFE_DESERIALIZATION`](php-laravel.md#php_unsafe_deserialization) | Critical | CWE-502 | A08:2021 | `unserialize()` without `['allowed_classes' => false]` |
| [`PHP_WEAK_CRYPTO_HASH`](php-laravel.md#php_weak_crypto_hash) | High | CWE-328 | A02:2021 | `md5`/`sha1` for passwords/tokens, `rand()`/`mt_rand()`, ECB cipher, loose `==` on HMACs |
| [`BLADE_UNESCAPED_OUTPUT`](php-laravel.md#blade_unescaped_output) | High | CWE-79 | A03:2021 | Raw `{!! ... !!}` output and unsafe `json_encode()` in `<script>` |
| [`PHP_OPEN_REDIRECT`](php-laravel.md#php_open_redirect) | Medium | CWE-601 | A01:2021 | Unvalidated or bypassable redirect from user input |
| [`PHP_XSS_OUTPUT`](php-laravel.md#php_xss_output) | High | CWE-79 | A03:2021 | Unescaped `echo`/`printf`, `new HtmlString()`, decode-after-escape, unsafe Blade attributes |
| [`PHP_PATH_TRAVERSAL_LFI`](php-laravel.md#php_path_traversal_lfi) | High | CWE-22 | A01:2021 | Local file inclusion, path traversal, arbitrary file write/delete |
| [`PHP_UNRESTRICTED_UPLOAD`](php-laravel.md#php_unrestricted_upload) | Critical | CWE-434 | A04:2021 | Unrestricted uploads, extension denylists, Zip Slip / public ZIP extraction, client MIME trust |
| [`PHP_SSRF_AND_TLS`](php-laravel.md#php_ssrf_and_tls) | High | CWE-918 | A10:2021 | SSRF via user-supplied URLs or disabled TLS verification |
| [`PHP_XXE_ENABLED`](php-laravel.md#php_xxe_enabled) | High | CWE-611 | A05:2021 | XML External Entity processing via `LIBXML_NOENT` / `LIBXML_DTDLOAD` |
| [`PHP_DANGEROUS_INJECTION`](php-laravel.md#php_dangerous_injection) | High | CWE-94 | A03:2021 | `Blade::render()` SSTI, `extract()` overwrite, LDAP/mail header/CSV formula injection |
| [`PHP_CROSS_FILE_TAINT`](php-laravel.md#php_cross_file_taint) | Critical | CWE-89 | A03:2021 | Multi-hop cross-file taint into helpers, DI services, DTOs, repositories, scopes, or queued Jobs |
| [`LARAVEL_INERTIA_LIVEWIRE`](php-laravel.md#laravel_inertia_livewire) | High | CWE-200 | A01:2021 | Inertia raw model prop over-exposure, Livewire tamperable public properties, unprotected Livewire actions |
| [`CLOUD_STORAGE_SECURITY`](php-laravel.md#cloud_storage_security) | High | CWE-732 | A01:2021 | S3/Flysystem user-controlled object keys, public cloud ACLs on sensitive paths, excessive presigned URL TTLs |
| [`PHP_UNSAFE_FS_PERMS`](php-laravel.md#php_unsafe_fs_perms) | High | CWE-732 | A01:2021 | World-writable `chmod`/`mkdir` (`0777`/`0666`), `umask(0)`, and predictable `/tmp` symlink/TOCTOU races |

### Pack 5: `vue-frontend` ([details & examples](vue-frontend.md))
| Rule ID | Severity | CWE | OWASP | Summary |
|---|---|---|---|---|
| [`VUE_V_HTML_XSS`](vue-frontend.md#vue_v_html_xss) | High | CWE-79 | A03:2021 | Unsanitized `v-html`, `:innerHTML`, `:srcdoc`, dynamic `v-bind`, or `h()` HTML injection |
| [`JS_DANGEROUS_DOM_SINK`](vue-frontend.md#js_dangerous_dom_sink) | High | CWE-79 | A03:2021 | `innerHTML`, `createContextualFragment`, `setAttribute('href'/on*)`, `import(var)`, `eval` |
| [`FRONTEND_TOKEN_IN_STORAGE`](vue-frontend.md#frontend_token_in_storage) | Medium | CWE-922 | A04:2021 | Tokens, passwords, or payment data in `localStorage`/`sessionStorage`/`document.cookie` |
| [`VUE_UNSAFE_HREF_BINDING`](vue-frontend.md#vue_unsafe_href_binding) | Medium | CWE-79 | A03:2021 | Dynamic `:href`/`iframe :src`, weak URL filter, `rel="opener"`, client open redirect |
| [`COMPILED_EXPOSED_SOURCEMAP`](vue-frontend.md#compiled_exposed_sourcemap) | Medium | CWE-540 | A05:2021 | `.js.map`/`.css.map` or `sourceMappingURL` shipped in production builds |
| [`JS_POSTMESSAGE_ORIGIN_FLAW`](vue-frontend.md#js_postmessage_origin_flaw) | High | CWE-346 | A01:2021 | Missing/bypassable `event.origin` check or `postMessage(..., '*')` |
| [`JS_PROTOTYPE_POLLUTION`](vue-frontend.md#js_prototype_pollution) | High | CWE-1321 | A03:2021 | Object merge or dotted-path setter without `__proto__`/`constructor`/`prototype` guard |
| [`JS_INSECURE_TRANSPORT`](vue-frontend.md#js_insecure_transport) | Medium | CWE-319 | A02:2021 | Cleartext `http://`/`ws://`, missing script SRI, secrets in query strings, GET mutations |
| [`JS_WEAK_RANDOM_AND_CLIENT_LOGIC`](vue-frontend.md#js_weak_random_and_client_logic) | Medium | CWE-338 | A02:2021 | `Math.random()` tokens, console token logs, unverified `atob()` JWT parsing, Vue template injection |

### Pack 6: `live-http` ([details & examples](live-http.md))
| Rule ID | Severity | CWE | OWASP | Summary |
|---|---|---|---|---|
| [`LIVE_SECURITY_HEADERS`](live-http.md#live_security_headers) | Medium | CWE-693 | A05:2021 | Missing HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, or version headers |
| [`LIVE_INSECURE_COOKIES`](live-http.md#live_insecure_cookies) | High | CWE-614 | A05:2021 | Live `Set-Cookie` missing `HttpOnly`, `Secure`, or `SameSite` |
| [`LIVE_EXPOSED_SENSITIVE_PATH`](live-http.md#live_exposed_sensitive_path) | Critical | CWE-538 | A05:2021 | Publicly accessible `/.env*` variants, `/.git/HEAD`, `/phpinfo.php`, `composer.json`/`composer.lock`, logs, debug panels |
| [`LIVE_DEBUG_ERROR_LEAK`](live-http.md#live_debug_error_leak) | High | CWE-209 | A05:2021 | Ignition/Whoops stack traces, PHP paths, or raw SQL errors in live responses |
| [`LIVE_REFLECTED_XSS`](live-http.md#live_reflected_xss) | High | CWE-79 | A03:2021 | Unescaped HTML/quote canary reflected via GET parameters |
| [`LIVE_UNAUTHENTICATED_API_EXPOSURE`](live-http.md#live_unauthenticated_api_exposure) | High | CWE-306 | A01:2021 | Unauthenticated API endpoint returning live structured JSON/XML data without credentials |

---

## Tip: Filter by Pack or Rule

```bash
# Run only one or two packs
vendor/bin/sentinel-audit scan . --only=forms-db,auth-access

# Run a single rule while investigating a finding
vendor/bin/sentinel-audit scan . --only-rule=PHP_DYNAMIC_DB_QUERY

# Explain any rule right in your terminal (with Vulnerable & Safe examples)
vendor/bin/sentinel-audit explain PHP_DYNAMIC_DB_QUERY

# List all active rules and their status
vendor/bin/sentinel-audit rules
```
