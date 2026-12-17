# Pack 2: Authentication & Access Control (`auth-access`)

[← Back to Vulnerability Index](README.md)

Rules in `auth-access` audit **Laravel routes, custom middleware, PHP 8 attribute routes, sessions, CORS, throttling, IDOR/authorization (Eloquent, Doctrine & PDO), accidental `=` assignments, bypassable validation regexes/prefix checks, and Laravel security logic**.

---

## `AUTH_UNPROTECTED_ROUTE`
- **Severity:** High *(Critical for mutating routes on sensitive paths like `/admin`, `/orders`, `/users`, `/billing`)*
- **CWE / OWASP:** CWE-306 · A01:2021
- **What it catches:** Mutating (`POST`/`PUT`/`PATCH`/`DELETE`) or sensitive (`GET /admin/...`, `/account/export-data`, etc.) routes missing authentication/authorization middleware.
- **Automatically understands:**
  - Public auth entry tails under any prefix (`/login`, `/workspace/login`, `/account/forgot-password`, `/register`, `/signup`).
  - Public webhooks whose controller verifies cryptographic signatures (`hash_hmac` + `hash_equals`, `openssl_verify`, `sodium_crypto_sign_verify_detached`).
  - Custom middleware aliases & groups in `bootstrap/app.php` and `app/Http/Kernel.php`, `MyGuard::class` references, controller `$this->middleware()`, Laravel 11 `HasMiddleware`, and inspecting custom middleware `handle()` bodies for auth + 401/403/redirect rejection.
  - PHP 8 attribute routing (`#[Route]`, `#[Post]`, `#[IsGranted]`, `#[Middleware]`).

### Vulnerable
```php
// Missing auth middleware on a state-changing admin route
Route::delete('/admin/users/{id}', [AdminUserController::class, 'destroy']);

// Custom middleware that only logs — does NOT check auth or abort
Route::post('/billing/refund', [BillingController::class, 'refund'])
    ->middleware(AuditLogOnly::class);

// PHP 8 attribute route without #[IsGranted] or auth middleware
#[Route('/admin/export', methods: ['POST'])]
public function exportData() {}
```

### Safe
```php
// Protected via standard or custom auth middleware alias / ::class
Route::middleware(['auth', 'can:manage-users'])->group(function () {
    Route::delete('/admin/users/{id}', [AdminUserController::class, 'destroy']);
});

Route::post('/billing/refund', [BillingController::class, 'refund'])
    ->middleware(RequireShopAuth::class);

#[Route('/admin/export', methods: ['POST'])]
#[IsGranted('ROLE_ADMIN')]
public function exportData() {}
```

---

## `AUTH_CSRF_WILDCARD_EXCLUSION`
- **Severity:** Critical
- **CWE / OWASP:** CWE-352 · A01:2021
- **What it catches:** Disabling CSRF protection globally using `*` or `/*` in `VerifyCsrfToken::$except` or Laravel 11+ `$middleware->validateCsrfTokens(except: [...])`.

### Vulnerable
```php
// bootstrap/app.php
$middleware->validateCsrfTokens(except: ['*']);
```

### Safe
```php
// Only exempt specific signed webhook endpoints
$middleware->validateCsrfTokens(except: [
    'webhooks/stripe',
]);
```

---

## `AUTH_WEAK_SESSION_CONFIG`
- **Severity:** High
- **CWE / OWASP:** CWE-614 · A05:2021
- **What it catches:** Session cookie hardening disabled (`http_only => false`, `secure => false`, `encrypt => false`, `same_site => 'none'`) in `config/session.php`, `.env`, or Laravel runtime config.

### Vulnerable
```php
// config/session.php
return [
    'encrypt' => false,
    'http_only' => false,
    'secure' => false,
    'same_site' => 'none',
];
```

### Safe
```php
return [
    'encrypt' => true,
    'http_only' => true,
    'secure' => env('SESSION_SECURE_COOKIE', true),
    'same_site' => 'lax',
];
```

---

## `AUTH_PERMISSIVE_CORS`
- **Severity:** High *(Critical when `supports_credentials => true` with wildcard or reflected `Origin`)*
- **CWE / OWASP:** CWE-942 · A05:2021
- **What it catches:** Wildcard `allowed_origins => ['*']`, unanchored `allowed_origins_patterns` regexes, or reflecting `$_SERVER['HTTP_ORIGIN']` / `$request->header('Origin')` directly into `Access-Control-Allow-Origin`.

### Vulnerable
```php
// config/cors.php — unanchored pattern matches https://app.example.com.evil.com
'allowed_origins_patterns' => ['#^https://.*\.example\.com#'],
'supports_credentials' => true,

// Raw PHP Origin reflection
header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
header('Access-Control-Allow-Credentials: true');
```

### Safe
```php
// config/cors.php — explicit allowlist
'allowed_origins' => ['https://app.example.com'],
'allowed_origins_patterns' => [],
'supports_credentials' => true,
```

---

## `AUTH_MISSING_THROTTLE`
- **Severity:** Medium
- **CWE / OWASP:** CWE-307 · A07:2021
- **What it catches:** Brute-forceable auth endpoints (`/login`, `/register`, `/signup`, `/forgot-password`, `/reset-password`, `/otp`, `/2fa`, `/pin`) lacking `throttle` middleware.

### Vulnerable
```php
Route::post('/login', [AuthController::class, 'login']);
Route::post('/counter/{slug}/pin', [AuthController::class, 'unlockCounterPin']);
```

### Safe
```php
Route::post('/login', [AuthController::class, 'login'])->middleware('throttle:10,1');
Route::post('/counter/{slug}/pin', [AuthController::class, 'unlockCounterPin'])->middleware('throttle:5,1');
```

---

## `AUTH_VUE_CLIENT_ONLY_GUARD`
- **Severity:** Medium
- **CWE / OWASP:** CWE-602 · A01:2021
- **What it catches:** Vue/JS router guards or conditional UI gates trusting tamperable `localStorage`/`sessionStorage` flags (`isAdmin`, `role`) or URL query parameters (`?admin=1`).

### Vulnerable
```js
router.beforeEach((to) => {
  if (to.meta.admin && localStorage.getItem('isAdmin') !== 'true') {
    return '/login';
  }
});
```

### Safe
```js
router.beforeEach(async (to) => {
  if (to.meta.admin) {
    const res = await fetch('/api/me', { credentials: 'include' });
    const user = res.ok ? await res.json() : null;
    if (!user?.roles?.includes('admin')) return '/login';
  }
});
```

---

## `PHP_AUTH_SESSION_FLAW`
- **Severity:** High *(Critical for admin bypasses / unverified JWT)*
- **CWE / OWASP:** CWE-287 · A07:2021
- **What it catches:** Session fixation (missing `session_regenerate_id(true)` on login or accepting `session_id($_GET[...])`), trusting a client cookie/header for admin status, missing `exit;` after `header('Location: ...')`, decoding JWT payloads without signature verification, unsigned remember-me cookies, and destructive `GET` routes.

### Vulnerable
```php
// 1. Admin check trusts a client-modifiable cookie + no exit after redirect
if (($_COOKIE['is_admin'] ?? '') !== '1') {
    header('Location: /login');
    // Missing exit; — code below still executes!
}

// 2. Session fixation: never regenerates session ID on login
$_SESSION['user_id'] = $user['id'];
```

### Safe
```php
if (empty($_SESSION['user_id']) || ($_SESSION['role'] ?? '') !== 'admin') {
    header('Location: /login');
    exit;
}

// On login:
session_regenerate_id(true);
$_SESSION['user_id'] = $user['id'];
```

---

## `PHP_IDOR_MISSING_AUTHZ`
- **Severity:** High *(Critical on destructive mutations)*
- **CWE / OWASP:** CWE-639 · A01:2021
- **What it catches:** Direct record lookups/mutations by client/route ID without ownership, tenant, or policy checks across **Eloquent** (`Model::findOrFail($id)`, route-bound `$model->delete()`), **Doctrine ORM** (`$em->find(Order::class, $id)`, `$repo->find($id)`), and **PDO** (`WHERE id = ?`), plus non-atomic balance check-then-update TOCTOU races (CWE-362).

### Vulnerable
```php
// Eloquent IDOR
public function destroy(int $id) {
    Invoice::findOrFail($id)->delete();
}

// Doctrine IDOR
public function show(Request $request, EntityManagerInterface $em) {
    return $em->find(Order::class, $request->query('id'));
}
```

### Safe
```php
// Eloquent with Policy / ownership scope
public function destroy(Invoice $invoice) {
    $this->authorize('delete', $invoice);
    $invoice->delete();
}

// Doctrine scoped by tenant/owner
public function show(Request $request, EntityManagerInterface $em, string $tenantId) {
    $order = $em->getRepository(Order::class)->findOneBy([
        'id' => $request->query('id'),
        'tenantId' => $tenantId,
    ]);
    abort_if($order === null, 404);
    return $order;
}
```

---

## `PHP_ASSIGNMENT_IN_CONDITION`
- **Severity:** Critical
- **CWE / OWASP:** CWE-481 · A01:2021
- **What it catches:** Single `=` assignment instead of `===` comparison inside `if`/`elseif`/ternary conditions, `abort_if`/`abort_unless`, Policy `return` statements, and arrow-function gates. Safely ignores `while ($row = fetch())`, `if (($row = fetch()) !== false)`, and `return $this->cache[$k] = $v;`.

### Vulnerable
```php
if ($user->role = 'admin') {
    grantAccess();
}

// Laravel Policy
public function update(User $user, Document $doc): bool {
    return $user->id = $doc->user_id;
}
```

### Safe
```php
if ($user->role === 'admin') {
    grantAccess();
}

public function update(User $user, Document $doc): bool {
    return $user->id === $doc->user_id;
}
```

---

## `AUTH_WEAK_VALIDATION_CHECK`
- **Severity:** High
- **CWE / OWASP:** CWE-185 · A01:2021
- **What it catches:** Security checks that are trivially bypassed:
  - Regexes missing `^` / `$` anchors (or using `/m` multiline mode on single-value validation).
  - Unescaped `.` in domain regexes (`app.example.com` matches `appXexample.com`).
  - `str_starts_with($path, $baseDir)` without a trailing `/` (matches sibling `/var/www/public-backup`).
  - `str_ends_with($host, 'example.com')` without a leading `.` (matches `evilexample.com`).

### Vulnerable
```php
$ok1 = preg_match('/^https:\/\/app.example.com/', $url) === 1;
$ok2 = str_starts_with(realpath($file), realpath($baseDir));
$ok3 = str_ends_with($host, 'example.com');
```

### Safe
```php
$ok1 = preg_match('/\Ahttps:\/\/app\.example\.com\z/', $url) === 1;
$ok2 = str_starts_with(realpath($file), rtrim(realpath($baseDir), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR);
$ok3 = $host === 'example.com' || str_ends_with($host, '.example.com');
```

---

## `LARAVEL_SECURITY_LOGIC`
- **Severity:** High
- **CWE / OWASP:** CWE-306 · A01:2021
- **What it catches:**
  - `->withoutMiddleware('auth')` / `withoutMiddleware('throttle')` / `VerifyCsrfToken` removal.
  - `Broadcast::channel(...)` callbacks that only check `$user !== null` instead of verifying channel ownership.
  - Password reset / magic links built from `$request->getSchemeAndHttpHost()` or `$_SERVER['HTTP_HOST']` (Host-header poisoning).
  - `Cache::remember('fixed_key', ...)` wrapping per-user data (`$request->user()`, `Auth::user()`), leaking one user's cached response to everyone.
  - Rate limiters keyed solely on spoofable headers (`X-Forwarded-For`, `X-Client-IP`).

### Vulnerable
```php
Route::post('/billing/export', [BillingController::class, 'export'])
    ->withoutMiddleware('auth:sanctum');

Broadcast::channel('orders.{orderId}', fn ($user) => $user !== null);

$resetUrl = $request->getSchemeAndHttpHost() . '/reset/' . $token;

$stats = Cache::remember('user_dashboard', 600, fn () => $request->user()->stats());
```

### Safe
```php
Broadcast::channel('orders.{orderId}', fn (User $user, int $orderId) =>
    $user->orders()->whereKey($orderId)->exists()
);

$resetUrl = rtrim((string) config('app.url'), '/') . '/reset/' . $token;

$stats = Cache::remember('user_dashboard:' . $request->user()->id, 600, fn () => $request->user()->stats());
```

---

## `PAYMENT_WEBHOOK_SECURITY`
- **Severity:** Critical
- **CWE / OWASP:** CWE-345 · A08:2021
- **What it catches:**
  - Unverified Stripe or payment webhook handlers processing events (`checkout.session.completed`, `payment_intent.succeeded`, `invoice.paid`, `Event::constructFrom(json_decode(...))`) without cryptographic signature verification (`Webhook::constructEvent()`, `WebhookSignature::verifyHeader()`, `hash_hmac()` + `hash_equals()`, or Laravel Cashier's `WebhookController`).
  - Client-controlled payment prices, amounts, or discounts passed directly from user input (including `(int)` casts) into `PaymentIntent::create()`, `Charge::create()`, `Session::create()`, or `->charge()`.

### Vulnerable
```php
public function webhook(Request $request) {
    $event = \Stripe\Event::constructFrom(json_decode($request->getContent(), true));
    if ($event->type === 'checkout.session.completed') {
        $this->fulfillOrder($event->data->object);
    }
}

public function checkout(Request $request) {
    return \Stripe\PaymentIntent::create([
        'amount' => (int) $request->input('amount'),
        'currency' => 'gbp',
    ]);
}
```

### Safe
```php
public function webhook(Request $request) {
    $event = \Stripe\Webhook::constructEvent(
        $request->getContent(),
        (string) $request->header('Stripe-Signature'),
        config('services.stripe.webhook_secret')
    );
    if ($event->type === 'checkout.session.completed') {
        $this->fulfillOrder($event->data->object);
    }
}

public function checkout(Request $request, Plan $plan) {
    return \Stripe\PaymentIntent::create([
        'amount' => $plan->price_pence,
        'currency' => 'gbp',
    ]);
}
```

---

## `GRAPHQL_SECURITY`
- **Severity:** Medium
- **CWE / OWASP:** CWE-200 · A05:2021
- **What it catches:**
  - GraphQL introspection left explicitly enabled in production (`disable_introspection => false`, `DisableIntrospection::DISABLED`, `introspection: true` without an env/debug guard).
  - Missing or disabled query depth / complexity limits (`max_query_depth => 0|null`, `max_query_complexity => 0|null`, or `GraphQL::executeQuery()` without `QueryDepth`/`QueryComplexity` rules).
  - Unconditional GraphiQL / Playground endpoints or `DebugFlag::INCLUDE_TRACE` without `APP_DEBUG`/`NODE_ENV` guards.

### Vulnerable
```php
// config/lighthouse.php
return [
    'security' => [
        'max_query_complexity' => 0,
        'max_query_depth' => 0,
        'disable_introspection' => \GraphQL\Validator\Rules\DisableIntrospection::DISABLED,
    ],
];
```

### Safe
```php
// config/lighthouse.php
return [
    'security' => [
        'max_query_complexity' => 250,
        'max_query_depth' => 10,
        'disable_introspection' => env('APP_DEBUG', false)
            ? \GraphQL\Validator\Rules\DisableIntrospection::DISABLED
            : \GraphQL\Validator\Rules\DisableIntrospection::ENABLED,
    ],
];
```
