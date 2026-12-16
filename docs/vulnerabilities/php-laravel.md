# Pack 4: PHP, Laravel, Doctrine & Blade Security (`php-laravel`)

[← Back to Vulnerability Index](README.md)

Rules in `php-laravel` use **`nikic/php-parser` PHP AST**, **intra-procedural taint analysis**, and **2-pass cross-file call-graph taint analysis** across vanilla PHP, Laravel, Doctrine ORM/DBAL (`doctrine/orm`, `doctrine/dbal`, `laravel-doctrine/orm`), and Blade templates.

---

## `PHP_DYNAMIC_DB_QUERY`
- **Severity:** Critical
- **CWE / OWASP:** CWE-89 · A03:2021
- **What it catches:** SQL and DQL injection across:
  - **Laravel Query Builder & Eloquent:** `DB::table($dynamic)`, `DB::raw/select/statement("... $x")`, `->whereRaw(...)`, `->orderByRaw(...)`, `Rule::unique($dynamic)` / `->ignore($tainted, $dynamicCol)`.
  - **Doctrine ORM, DBAL & `laravel-doctrine/orm`:** `$em->createQuery("... $x")`, `$em->createNativeQuery(...)`, `EntityManager::createQuery(...)`, `$conn->executeQuery/executeStatement/fetch*($dynamic)`, `$qb->where("u.email = '$email'")`, `$qb->orderBy($taintedSort)`.
  - **PDO & `mysqli`:** `$pdo->query($sql)`, `$pdo->exec($sql)`, `$pdo->prepare("... " . implode(',', array_keys($_POST)))`, `mysqli_query($conn, $sql)`.

### Vulnerable
```php
// Laravel dynamic table & raw query
DB::table($request->input('table'))->whereRaw("email = '{$request->input('email')}'")->get();

// Doctrine DQL & QueryBuilder injection
$em->createQuery("SELECT u FROM App\\User u WHERE u.email = '$email'");
$qb->select('o')->from(Order::class, 'o')->where("o.status = '$status'")->orderBy($request->query('sort'));

// PDO prepared statement interpolating untrusted column names
$cols = implode(', ', array_keys($_POST));
$pdo->prepare("INSERT INTO users ($cols) VALUES (?, ?)");
```

### Safe
```php
// Laravel parameterized bindings + allowlist
$allowedTables = ['orders', 'invoices'];
$table = in_array($inputTable, $allowedTables, true) ? $inputTable : abort(400);
DB::table($table)->where('email', $request->input('email'))->get();

// Doctrine named parameters + match allowlist for ORDER BY
$sort = match ($request->query('sort')) {
    'created' => 'o.createdAt',
    default => 'o.id',
};
$qb->select('o')->from(Order::class, 'o')
    ->where('o.status = :status')
    ->setParameter('status', $status)
    ->orderBy($sort, 'DESC');
```

---

## `PHP_MASS_ASSIGNMENT`
- **Severity:** High
- **CWE / OWASP:** CWE-915 · A01:2021
- **What it catches:** Eloquent models disabling mass-assignment protection (`protected $guarded = [];`), exposing privileged attributes in `$fillable` (`is_admin`, `role_id`, `tenant_id`, `balance`), controllers passing `$request->all()` / `$request->except()` / `$_POST` to `create()`/`update()`/`fill()`/`forceFill()`, and bare nested `'array'` validation rules passed into mass-assignment writes without validating child keys.

### Vulnerable
```php
// Model
protected $guarded = [];

// Controller
$user->update($request->all());
```

### Safe
```php
// Model
protected $fillable = ['name', 'email'];

// Controller
$validated = $request->validate([
    'name' => ['required', 'string', 'max:120'],
    'email' => ['required', 'email'],
]);
$user->update($validated);
```

---

## `PHP_DANGEROUS_CODE_EXEC`
- **Severity:** Critical
- **CWE / OWASP:** CWE-78 / CWE-94 · A03:2021
- **What it catches:** `eval()`, backtick execution (`` `ping $host` ``), dynamic shell commands (`exec`, `shell_exec`, `system`, `passthru`, `proc_open`, `popen`, `Process::fromShellCommandline(...)`), misused `escapeshellcmd()` (argument injection), untrusted dynamic class instantiation (`new $class()`), dynamic method dispatch (`$obj->{$method}()`), and user-chosen PHP callbacks (`array_map($cb, ...)`, `call_user_func($cb, ...)`).

### Vulnerable
```php
$output = `ping -c 1 {$host}`;
$proc = Process::fromShellCommandline("convert {$file} out.png");
$fn = $request->input('transform');
$items = array_map($fn, $values);
$handler = new $className();
```

### Safe
```php
// Use array arguments with Symfony Process (no shell interpolation)
$proc = new Process(['convert', $validatedPath, 'out.png']);
$proc->run();

// Strict allowlist for dynamic transforms / dispatch
$transforms = ['upper' => 'strtoupper', 'trim' => 'trim'];
$fn = $transforms[$request->input('transform')] ?? abort(400);
$items = array_map($fn, $values);
```

---

## `PHP_UNSAFE_DESERIALIZATION`
- **Severity:** Critical
- **CWE / OWASP:** CWE-502 · A08:2021
- **What it catches:** Calling `unserialize($data)` without `['allowed_classes' => false]` (enabling PHP object injection / gadget chains).

### Vulnerable
```php
$prefs = unserialize($_COOKIE['prefs']);
```

### Safe
```php
$prefs = json_decode($_COOKIE['prefs'] ?? '{}', true, 512, JSON_THROW_ON_ERROR);
// Or if unserialize is unavoidable:
$prefs = unserialize($raw, ['allowed_classes' => false]);
```

---

## `PHP_WEAK_CRYPTO_HASH`
- **Severity:** High
- **CWE / OWASP:** CWE-328 · A02:2021
- **What it catches:** `md5()`/`sha1()` for passwords, tokens, or keys; predictable `rand()`/`mt_rand()`/`uniqid()` for security codes/tokens; insecure `ECB`/legacy ciphers (`DES`, `RC4`) or hardcoded keys in `openssl_encrypt()`; and loose `==` comparisons on hashes, HMAC signatures, or OTPs (magic-hash & timing attacks).

### Vulnerable
```php
$hash = md5($password);
$resetCode = mt_rand(100000, 999999);
if ($signature == hash_hmac('sha256', $payload, $secret)) { /* ... */ }
```

### Safe
```php
$hash = password_hash($password, PASSWORD_ARGON2ID);
$resetCode = bin2hex(random_bytes(32));
if (hash_equals(hash_hmac('sha256', $payload, $secret), $signature)) { /* ... */ }
```

---

## `BLADE_UNESCAPED_OUTPUT`
- **Severity:** High
- **CWE / OWASP:** CWE-79 · A03:2021
- **What it catches:** Unescaped `{!! $var !!}` expressions in `.blade.php` templates, and unsafe `{!! json_encode($data) !!}` inside `<script>` tags (missing `JSON_HEX_TAG` or using `JSON_UNESCAPED_SLASHES`, which allows `</script>` breakout).

### Vulnerable
```blade
<div class="comment">{!! $comment->body !!}</div>
<script>const user = {!! json_encode($user, JSON_UNESCAPED_SLASHES) !!};</script>
```

### Safe
```blade
<div class="comment">{{ $comment->body }}</div>
<script>const user = @json($user);</script>
```

---

## `PHP_OPEN_REDIRECT`
- **Severity:** Medium
- **CWE / OWASP:** CWE-601 · A01:2021
- **What it catches:** `redirect($url)`, `redirect()->to/away($url)`, `Redirect::to($url)`, and `header('Location: ...')` fed by user input, including bypassable checks like `str_starts_with($url, '/')` (which allows protocol-relative `//evil.com`).

### Vulnerable
```php
$next = $request->query('next', '/');
if (str_starts_with($next, '/')) {
    return redirect($next); // "//evil.com" passes!
}
```

### Safe
```php
$next = (string) $request->query('next', '/dashboard');
if (!str_starts_with($next, '/') || str_starts_with($next, '//')) {
    $next = '/dashboard';
}
return redirect($next);
```

---

## `PHP_XSS_OUTPUT`
- **Severity:** High
- **CWE / OWASP:** CWE-79 · A03:2021
- **What it catches:** Unescaped `echo`/`print`/`printf`, `new HtmlString($dynamic)`, decoding *after* escaping/sanitizing (`html_entity_decode(htmlspecialchars(...))`), `strip_tags()` allowlists (which keep `onclick`/`onerror` attributes), unquoted Blade attributes (`<div title={{ $x }}>`), `href="{{ $userUrl }}"` without protocol validation, and `{{ }}` inside inline JS handlers (`onclick="..."`).

### Vulnerable
```php
printf('<p>Welcome %s</p>', $_GET['name']);
$html = new HtmlString($request->input('bio'));
echo html_entity_decode(htmlspecialchars($bio, ENT_QUOTES, 'UTF-8'));
```

### Safe
```php
printf('<p>Welcome %s</p>', htmlspecialchars($_GET['name'] ?? '', ENT_QUOTES, 'UTF-8'));
$html = new HtmlString(\Purifier::clean($request->input('bio')));
```

---

## `PHP_PATH_TRAVERSAL_LFI`
- **Severity:** High *(Critical for `include`/`require` LFI & arbitrary file write)*
- **CWE / OWASP:** CWE-22 · A01:2021
- **What it catches:** User-controlled paths reaching `include`/`require` (LFI), `readfile`/`file_get_contents`/`response()->download()` (path traversal, including bypassable `str_replace('../', '', $p)` where `....//` survives), `unlink()` (arbitrary delete), and `file_put_contents()` (arbitrary write / RCE).

### Vulnerable
```php
$page = str_replace('../', '', $_GET['page']);
include __DIR__ . '/pages/' . $page . '.php';
```

### Safe
```php
$allowedPages = ['home', 'about', 'pricing'];
$page = in_array($_GET['page'] ?? '', $allowedPages, true) ? $_GET['page'] : 'home';
include __DIR__ . '/pages/' . $page . '.php';
```

---

## `PHP_UNRESTRICTED_UPLOAD`
- **Severity:** Critical
- **CWE / OWASP:** CWE-434 · A04:2021
- **What it catches:** Saving uploads with client-provided filenames (`getClientOriginalName()`, `$_FILES['f']['name']`), trusting spoofable `getClientMimeType()`, blocking extensions with a denylist (`in_array($ext, ['php', 'exe'])` — bypassed by `.phtml`/`.phar`/`.PHP`), and `ZipArchive::extractTo()` into `public/` or without Zip Slip (`../`) validation.

### Vulnerable
```php
$ext = pathinfo($_FILES['upload']['name'], PATHINFO_EXTENSION);
if (in_array($ext, ['php', 'exe'], true)) {
    exit('Blocked');
}
move_uploaded_file($_FILES['upload']['tmp_name'], 'public/uploads/' . $_FILES['upload']['name']);

$zip->extractTo(public_path('imports'));
```

### Safe
```php
$request->validate(['upload' => ['required', 'file', 'mimes:jpg,png,pdf', 'max:5120']]);
$path = $request->file('upload')->store('uploads', 'private'); // Random filename, non-public disk
```

---

## `PHP_SSRF_AND_TLS`
- **Severity:** High
- **CWE / OWASP:** CWE-918 / CWE-295 · A10:2021
- **What it catches:** User-supplied URLs passed to `file_get_contents()`, `curl_init()`, or `Http::get/post()`, weak SSRF denylists or DNS-rebinding patterns (`gethostbyname()` checked then fetched separately), and disabled TLS verification (`CURLOPT_SSL_VERIFYPEER => false`, `Http::withoutVerifying()`).

### Vulnerable
```php
$body = Http::withoutVerifying()->get($request->input('webhook_url'))->body();
```

### Safe
```php
// Validate scheme + host against a strict allowlist, block private/link-local IPs, and keep TLS verification enabled
$body = Http::timeout(5)->get('https://api.trusted-partner.example/v1/status')->body();
```

---

## `PHP_XXE_ENABLED`
- **Severity:** High
- **CWE / OWASP:** CWE-611 · A05:2021
- **What it catches:** Passing `LIBXML_NOENT` or `LIBXML_DTDLOAD` flags to `DOMDocument::loadXML()`, `simplexml_load_string()`, or `XMLReader`, enabling XML External Entity (XXE) local file disclosure / SSRF.

### Vulnerable
```php
$doc = new DOMDocument();
$doc->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);
```

### Safe
```php
$doc = new DOMDocument();
$doc->loadXML($xml, LIBXML_NONET);
```

---

## `PHP_DANGEROUS_INJECTION`
- **Severity:** High
- **CWE / OWASP:** CWE-94 · A03:2021
- **What it catches:** Server-Side Template Injection via `Blade::render($userInput)`, `extract($_POST)` / `extract($_GET)` variable overwrite, unescaped LDAP filters (`ldap_search`), tainted `mail()` headers (`From:`/`Reply-To:` CRLF injection), and CSV formula injection (`=`, `+`, `-`, `@` cells written with `fputcsv`).

### Vulnerable
```php
extract($_POST);
return Blade::render($request->input('template'));
```

### Safe
```php
$name = (string) ($_POST['name'] ?? '');
return view('greeting', ['name' => $name]);
```

---

## `PHP_CROSS_FILE_TAINT`
- **Severity:** Critical
- **CWE / OWASP:** CWE-89 / CWE-78 / CWE-918 / CWE-22 · A03:2021
- **What it catches:** 2-pass call-graph analysis tracking untrusted request input passed into helper classes, custom Doctrine/Eloquent repositories, Eloquent model scopes (`scopeSearch()`), and queued Laravel Jobs (`MyJob::dispatch($tainted)` → `__construct()` → `handle()`) that reach SQL/DQL injection, command injection, SSRF, or path traversal sinks in another file.

### Vulnerable
```php
// app/Repositories/OrderRepository.php
class OrderRepository {
    public function findByFilter(string $filter) {
        return $this->em->createQuery("SELECT o FROM App\\Order o WHERE $filter")->getResult();
    }
}

// app/Http/Controllers/OrderController.php — flagged at the call site AND points to sink file:line
public function index(Request $request, OrderRepository $repo) {
    return $repo->findByFilter($request->query('filter'));
}
```

### Safe
```php
// app/Repositories/OrderRepository.php
class OrderRepository {
    public function findByStatus(string $status) {
        return $this->em->createQuery('SELECT o FROM App\\Order o WHERE o.status = :status')
            ->setParameter('status', $status)
            ->getResult();
    }
}
```
