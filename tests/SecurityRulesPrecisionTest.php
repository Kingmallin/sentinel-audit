<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Rules\DefaultRuleSet;

/**
 * Paired vulnerable-vs-safe precision tests for every new rule and rule enhancement.
 * Ensures recall gains never come from flagging safe, idiomatic code.
 */
final class SecurityRulesPrecisionTest extends TestCase
{
    public function testRoutePublicTailSegmentsAndSignatureVerifiedWebhookHandler(): void
    {
        $routes = new ScanTarget(
            'routes/web.php',
            'routes/web.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Controllers\PartnerController;
use App\Http\Controllers\WorkspaceController;
use Illuminate\Support\Facades\Route;

// Safe: public login/forgot under custom prefix
Route::post('/workspace/login', [WorkspaceController::class, 'login'])->middleware('throttle:5,1');
Route::post('/workspace/forgot', [WorkspaceController::class, 'forgot'])->middleware('throttle:5,1');

// Safe: public webhook whose handler verifies HMAC with hash_equals
Route::post('/partner/hook', [PartnerController::class, 'verifiedHook'])->middleware('throttle:60,1');

// Vulnerable: public webhook whose handler does NOT verify any signature
Route::post('/partner/unsigned', [PartnerController::class, 'unsignedHook'])->middleware('throttle:60,1');
PHP
        );

        $controller = new ScanTarget(
            'app/Http/Controllers/PartnerController.php',
            'app/Http/Controllers/PartnerController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;
use Illuminate\Http\Request;

class PartnerController
{
    public function verifiedHook(Request $request)
    {
        $expected = hash_hmac('sha256', $request->getContent(), config('services.partner.secret'));
        abort_unless(hash_equals($expected, (string) $request->header('X-Signature')), 403);
        return response()->noContent();
    }

    public function unsignedHook(Request $request)
    {
        return response()->noContent();
    }
}
PHP
        );

        $findings = $this->scanTargets([$routes, $controller], ['AUTH_UNPROTECTED_ROUTE']);
        $this->assertCount(1, $findings);
        $this->assertStringContainsString('/partner/unsigned', $findings[0]->description);
    }

    public function testEmptyDefaultSecretInPhpConfigFlaggedWhileNoFallbackIsSafe(): void
    {
        $vuln = new ScanTarget(
            'config/services.php',
            'config/services.php',
            TargetType::configFile(),
            'php',
            "<?php return ['partner' => ['secret' => env('PARTNER_SECRET', '')]];\n"
        );
        $safe = new ScanTarget(
            'config/services.php',
            'config/services.php',
            TargetType::configFile(),
            'php',
            "<?php return ['partner' => ['secret' => env('PARTNER_SECRET')]];\n"
        );

        $this->assertCount(1, $this->scanTargets([$vuln], ['SECRET_WEAK_LENGTH']));
        $this->assertCount(0, $this->scanTargets([$safe], ['SECRET_WEAK_LENGTH']));
    }

    public function testVueAndJsSinksVulnerableVsSafe(): void
    {
        $vulnVue = new ScanTarget(
            'src/Vuln.vue',
            'src/Vuln.vue',
            TargetType::sourceFile(),
            'vue',
            <<<'VUE'
<template>
  <div :innerHTML="bio"></div>
  <iframe :srcdoc="frameHtml"></iframe>
  <a v-bind="queryAttrs">Link</a>
</template>
<script setup>
import { h } from 'vue';
import { useRoute } from 'vue-router';
const route = useRoute();
const queryAttrs = route.query;
const vnode = h('div', { innerHTML: bio });
function mountFrag(html, url, mod) {
  const frag = document.createRange().createContextualFragment(html);
  el.setAttribute('href', url);
  return import(mod);
}
</script>
VUE
        );

        $safeVue = new ScanTarget(
            'src/Safe.vue',
            'src/Safe.vue',
            TargetType::sourceFile(),
            'vue',
            <<<'VUE'
<template>
  <div :textContent="bio"></div>
  <div :innerHTML="DOMPurify.sanitize(bio)"></div>
  <iframe srcdoc="<p>Static content</p>"></iframe>
  <button v-bind="{ id: 'save-btn', role: 'button' }">Save</button>
</template>
<script setup>
import { h } from 'vue';
import DOMPurify from 'dompurify';
const vnode = h('div', { class: 'box' }, bio);
function mountSafe(html, id) {
  const node = document.createTextNode(html);
  el.setAttribute('data-id', id);
  el.setAttribute('href', 'https://example.com/docs');
  return import('./HeavyModal.vue');
}
</script>
VUE
        );

        $vulnFindings = $this->scanTargets([$vulnVue], ['VUE_V_HTML_XSS', 'JS_DANGEROUS_DOM_SINK']);
        $this->assertGreaterThanOrEqual(7, count($vulnFindings));

        $safeFindings = $this->scanTargets([$safeVue], ['VUE_V_HTML_XSS', 'JS_DANGEROUS_DOM_SINK']);
        $this->assertSame([], $safeFindings);
    }

    public function testPhpCodeExecutionBackticksDynamicDispatchCallbacksAndProcess(): void
    {
        $vuln = new ScanTarget(
            'app/ExecVuln.php',
            'app/ExecVuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Symfony\Component\Process\Process;

function runUnsafe($obj, string $size) {
    $host = $_GET['host'];
    $out = `ping -c 1 $host`;
    $cls = $_POST['driver'];
    $inst = new $cls();
    $m = $_GET['action'];
    $obj->{$m}();
    $mapped = array_map($_GET['fn'], [1, 2]);
    $p = Process::fromShellCommandline("convert in.png -resize $size out.png");
    return [$out, $inst, $mapped, $p];
}
PHP
        );

        $safe = new ScanTarget(
            'app/ExecSafe.php',
            'app/ExecSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Symfony\Component\Process\Process;

function runSafe($obj, string $type, string $action, string $size) {
    $msg = 'ping -c 1 localhost';
    $cls = match ($type) {
        'a' => \stdClass::class,
        default => \stdClass::class,
    };
    $inst = new $cls();
    if (in_array($action, ['index', 'show'], true)) {
        $obj->{$action}();
    }
    $mapped = array_map('trim', [' a ', ' b ']);
    $p1 = Process::run(['convert', 'in.png', '-resize', $size, 'out.png']);
    $p2 = Process::fromShellCommandline('ls -la');
    return [$msg, $inst, $mapped, $p1, $p2];
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_DANGEROUS_CODE_EXEC']);
        $this->assertCount(5, $vulnFindings);

        $safeFindings = $this->scanTargets([$safe], ['PHP_DANGEROUS_CODE_EXEC']);
        $this->assertSame([], $safeFindings);
    }

    public function testAssignmentInConditionAndPolicyReturnVulnerableVsSafe(): void
    {
        $vuln = new ScanTarget(
            'app/Policies/PostPolicy.php',
            'app/Policies/PostPolicy.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class PostPolicy {
    public function adminCheck($role): bool {
        if ($role = 'admin') {
            return true;
        }
        return false;
    }

    public function update($user, $post): bool {
        return $user->id = $post->user_id;
    }

    public function gate(): callable {
        return fn ($u, $p) => $u->tenant_id = $p->tenant_id;
    }
}
PHP
        );

        $safe = new ScanTarget(
            'app/Policies/SafePostPolicy.php',
            'app/Policies/SafePostPolicy.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class SafePostPolicy {
    private ?array $cache = null;

    public function adminCheck($role): bool {
        if ($role === 'admin') {
            return true;
        }
        if (($row = $this->lookup()) !== null) {
            return $row['ok'] === true;
        }
        while ($item = $this->nextItem()) {
            // idiomatic while fetch
        }
        return false;
    }

    public function update($user, $post): bool {
        return $user->id === $post->user_id;
    }

    public function cached(): array {
        return $this->cache ??= ['ok' => true];
    }

    public function gate(): callable {
        return fn ($u, $p) => $u->tenant_id === $p->tenant_id;
    }

    private function lookup(): ?array { return null; }
    private function nextItem(): mixed { return false; }
}
PHP
        );

        $this->assertCount(3, $this->scanTargets([$vuln], ['PHP_ASSIGNMENT_IN_CONDITION']));
        $this->assertSame([], $this->scanTargets([$safe], ['PHP_ASSIGNMENT_IN_CONDITION']));
    }

    public function testOutputAndEscapingPrintfHtmlStringAndDecodeAfterEscape(): void
    {
        $vuln = new ScanTarget(
            'app/RenderVuln.php',
            'app/RenderVuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Support\HtmlString;

function renderBad(string $bio) {
    printf('<p>Hello %s</p>', $_GET['name']);
    $raw = new HtmlString($bio);
    $escaped = htmlspecialchars($bio, ENT_QUOTES, 'UTF-8');
    $broken = html_entity_decode($escaped);
    return [$raw, $broken];
}
PHP
        );

        $safe = new ScanTarget(
            'app/RenderSafe.php',
            'app/RenderSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Support\HtmlString;

function renderGood(string $bio, int $count) {
    printf('<p>Hello %s (%d)</p>', htmlspecialchars($_GET['name'] ?? '', ENT_QUOTES, 'UTF-8'), $count);
    $static = new HtmlString('<strong>Static</strong>');
    $clean = new HtmlString(\Purifier::clean($bio));
    $safe = htmlspecialchars(html_entity_decode($bio), ENT_QUOTES, 'UTF-8');
    return [$static, $clean, $safe];
}
PHP
        );

        $this->assertCount(3, $this->scanTargets([$vuln], ['PHP_XSS_OUTPUT']));
        $this->assertSame([], $this->scanTargets([$safe], ['PHP_XSS_OUTPUT']));
    }

    public function testWeakValidationChecksRegexesPathsAndHostnames(): void
    {
        $vuln = new ScanTarget(
            'app/ValidatorsVuln.php',
            'app/ValidatorsVuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function checkBad(string $url, string $host, string $file, string $baseDir): bool {
    $a = preg_match('/^https:\/\/app\.example\.com/', $url) === 1;
    $b = preg_match('/^https:\/\/app.example.com$/', $url) === 1;
    $c = str_starts_with(realpath($file), realpath($baseDir));
    $d = str_ends_with($host, 'example.com');
    return $a && $b && $c && $d;
}
PHP
        );

        $safe = new ScanTarget(
            'app/ValidatorsSafe.php',
            'app/ValidatorsSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function checkGood(string $url, string $host, string $file, string $baseDir): bool {
    $a = preg_match('/^https:\/\/app\.example\.com$/', $url) === 1;
    $c = str_starts_with(realpath($file), realpath($baseDir) . DIRECTORY_SEPARATOR);
    $d = $host === 'example.com' || str_ends_with($host, '.example.com');
    return $a && $c && $d;
}
PHP
        );

        $this->assertCount(4, $this->scanTargets([$vuln], ['AUTH_WEAK_VALIDATION_CHECK']));
        $this->assertSame([], $this->scanTargets([$safe], ['AUTH_WEAK_VALIDATION_CHECK']));
    }

    public function testLaravelSecurityLogicVulnerableVsSafe(): void
    {
        $vuln = new ScanTarget(
            'app/LaravelLogicVuln.php',
            'app/LaravelLogicVuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Broadcast;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;

Route::post('/billing/export', fn () => 'ok')->withoutMiddleware('auth:sanctum');

Broadcast::channel('orders.{orderId}', fn ($user) => $user !== null);

function sendReset(Request $request, string $token): string {
    return $request->getSchemeAndHttpHost() . '/password/reset/' . $token;
}

function userDashboard(Request $request) {
    return Cache::remember('dashboard_stats', 600, fn () => $request->user()->stats());
}
PHP
        );

        $safe = new ScanTarget(
            'app/LaravelLogicSafe.php',
            'app/LaravelLogicSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Broadcast;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;

Route::post('/billing/export', fn () => 'ok')->middleware('auth:sanctum')->withoutMiddleware('trim_strings');

Broadcast::channel('orders.{orderId}', fn ($user, int $orderId) => $user->orders()->where('id', $orderId)->exists());

function sendResetSafe(string $token): string {
    return config('app.url') . '/password/reset/' . $token;
}

function userDashboardSafe(Request $request) {
    $uid = $request->user()->id;
    $userScoped = Cache::remember("dashboard_stats:{$uid}", 600, fn () => $request->user()->stats());
    $publicPosts = Cache::remember('public_posts', 600, fn () => ['a', 'b']);
    return [$userScoped, $publicPosts];
}
PHP
        );

        $this->assertCount(4, $this->scanTargets([$vuln], ['LARAVEL_SECURITY_LOGIC']));
        $this->assertSame([], $this->scanTargets([$safe], ['LARAVEL_SECURITY_LOGIC']));
    }

    public function testUploadExtensionDenylistAndZipExtractionVulnerableVsSafe(): void
    {
        $vuln = new ScanTarget(
            'app/UploadVuln.php',
            'app/UploadVuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function handleUpload($file, \ZipArchive $zip) {
    $ext = strtolower($file->getClientOriginalExtension());
    if (in_array($ext, ['php', 'phtml', 'exe'], true)) {
        abort(422);
    }
    $zip->extractTo(public_path('themes'));
}
PHP
        );

        $safe = new ScanTarget(
            'app/UploadSafe.php',
            'app/UploadSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function handleUploadSafe($file, \ZipArchive $zip) {
    $ext = strtolower($file->getClientOriginalExtension());
    if (!in_array($ext, ['jpg', 'png', 'pdf'], true)) {
        abort(422);
    }
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $entry = $zip->getNameIndex($i);
        if (str_contains($entry, '..')) {
            abort(422);
        }
    }
    $zip->extractTo(storage_path('app/extracted'));
}
PHP
        );

        $this->assertCount(2, $this->scanTargets([$vuln], ['PHP_UNRESTRICTED_UPLOAD']));
        $this->assertSame([], $this->scanTargets([$safe], ['PHP_UNRESTRICTED_UPLOAD']));
    }

    public function testJsAnalyzerAliasesAssembledSinksDottedPathAndEncodedSecrets(): void
    {
        $vuln = new ScanTarget(
            'src/utils/tricky.js',
            'src/utils/tricky.js',
            TargetType::sourceFile(),
            'javascript',
            <<<'JS'
const loc = window.location;
const store = window.localStorage;
const prop = 'inner' + 'HTML';
const secret = atob('c2tfbGl2ZV81MUFiQ2RFZkdoSWpLbE1uT3BRclN0VXZXYzEyMzQ1Ng==');

export function run(el, html, next, tok, expr) {
  el[prop] = html;
  const fn = ({}).constructor.constructor;
  fn(expr)();
  setTimeout(window.name, 0);
  loc.href = next;
  store.setItem('session_id', tok);
}

export function setPath(obj, path, val) {
  const parts = path.split('.');
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    cur = cur[parts[i]] = cur[parts[i]] || {};
  }
  cur[parts[parts.length - 1]] = val;
}

export function redirectPath(next) {
  return next.startsWith('/') ? next : '/';
}
JS
        );

        $safe = new ScanTarget(
            'src/utils/safe.js',
            'src/utils/safe.js',
            TargetType::sourceFile(),
            'javascript',
            <<<'JS'
export function runSafe(el, text) {
  el.textContent = text;
  setTimeout(() => console.log('tick'), 100);
}

export function setPathSafe(obj, path, val) {
  const parts = path.split('.');
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const seg = parts[i];
    if (seg === '__proto__' || seg === 'constructor' || seg === 'prototype') return;
    cur = cur[seg] = cur[seg] || {};
  }
  const last = parts[parts.length - 1];
  if (last === '__proto__' || last === 'constructor' || last === 'prototype') return;
  cur[last] = val;
}

export function redirectPathSafe(next) {
  return next.startsWith('/') && !next.startsWith('//') ? next : '/';
}
JS
        );

        $rules = [
            'JS_DANGEROUS_DOM_SINK',
            'VUE_UNSAFE_HREF_BINDING',
            'FRONTEND_TOKEN_IN_STORAGE',
            'JS_PROTOTYPE_POLLUTION',
            'SECRET_HARDCODED_CREDENTIAL',
        ];

        $vulnFindings = $this->scanTargets([$vuln], $rules);
        $vulnIds = array_values(array_unique(array_map(static fn ($f): string => $f->ruleId, $vulnFindings)));
        foreach ($rules as $expectedRule) {
            $this->assertContains($expectedRule, $vulnIds, 'Expected ' . $expectedRule . ' to trigger on tricky.js');
        }

        $this->assertSame([], $this->scanTargets([$safe], $rules));
    }

    public function testTier1PhpSqlMassAssignSessionHrefAndMultilineRegex(): void
    {
        $vuln = new ScanTarget(
            'app/Http/Controllers/Tier1VulnController.php',
            'app/Http/Controllers/Tier1VulnController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;

class Tier1VulnController {
    public function dynamicKeys(\PDO $pdo) {
        $cols = implode(',', array_keys($_POST));
        $stmt = $pdo->prepare("INSERT INTO items ($cols) VALUES (?)");
        return $stmt;
    }

    public function sessionWrite() {
        foreach ($_POST as $k => $v) {
            $_SESSION[$k] = $v;
        }
    }

    public function updateUser(Request $request, int $id) {
        $validated = $request->validate([
            'email' => [Rule::unique('users')->ignore($request->input('ignore_id'), $request->input('col'))],
            'settings' => ['required', 'array'],
        ]);
        $request->user()->update($validated);
        DB::table('users')->where('id', $id)->update($request->all());
    }

    public function renderLink() {
        $url = $_GET['url'] ?? '';
        echo '<a href="' . htmlspecialchars($url, ENT_QUOTES, 'UTF-8') . '">Link</a>';
    }

    public function validateSlug(Request $request): bool {
        return preg_match('/^[a-z0-9-]+$/m', $request->input('slug')) === 1;
    }
}
PHP
        );

        $safe = new ScanTarget(
            'app/Http/Controllers/Tier1SafeController.php',
            'app/Http/Controllers/Tier1SafeController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;

class Tier1SafeController {
    public function safeSession(Request $request) {
        $_SESSION['theme'] = $request->string('theme')->toString();
    }

    public function updateUserSafe(Request $request, $user) {
        $validated = $request->validate([
            'email' => [Rule::unique('users')->ignore($user)],
            'name' => ['required', 'string'],
        ]);
        DB::table('users')->where('id', $user->id)->update($validated);
    }

    public function renderLinkSafe() {
        $url = $_GET['url'] ?? '';
        if (in_array(parse_url($url, PHP_URL_SCHEME), ['http', 'https'], true)) {
            echo '<a href="' . htmlspecialchars($url, ENT_QUOTES, 'UTF-8') . '">Link</a>';
        }
    }

    public function validateSlugSafe(Request $request): bool {
        return preg_match('/\A[a-z0-9-]+\z/', $request->input('slug')) === 1;
    }
}
PHP
        );

        $rules = [
            'PHP_DYNAMIC_DB_QUERY',
            'PHP_MASS_ASSIGNMENT',
            'PHP_XSS_OUTPUT',
            'AUTH_WEAK_VALIDATION_CHECK',
        ];

        $vulnIds = array_values(array_unique(array_map(
            static fn ($f): string => $f->ruleId,
            $this->scanTargets([$vuln], $rules)
        )));
        foreach ($rules as $expectedRule) {
            $this->assertContains($expectedRule, $vulnIds, 'Expected ' . $expectedRule . ' on Tier1VulnController');
        }

        $this->assertSame([], $this->scanTargets([$safe], $rules));
    }

    public function testTier1LaravelJwt2faGateRateLimitCacheDnsRebindingAndPolicyVerb(): void
    {
        $vuln = new ScanTarget(
            'app/Http/Controllers/Tier1AuthVuln.php',
            'app/Http/Controllers/Tier1AuthVuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Http;

class Tier1AuthVuln {
    public function decodeJwt(string $token, string $key) {
        [$h, $p] = explode('.', $token);
        $header = json_decode(base64_decode($h), true);
        return JWT::decode($token, new Key($key, $header['alg']));
    }

    public function loginWith2fa($user, Request $request) {
        Auth::login($user);
        $request->session()->regenerate();
        if ($user->two_factor_enabled) {
            return redirect('/2fa/challenge');
        }
        return redirect('/home');
    }

    public function bootGates() {
        Gate::before(fn ($user) => str_contains($user->email, 'admin'));
    }

    public function limiter(Request $request) {
        return Limit::perMinute(10)->by($request->header('X-Forwarded-For'));
    }

    public function me(Request $request) {
        return response()->json($request->user()->only('name'))->header('Cache-Control', 'public, max-age=600');
    }

    public function publish(Request $request, $article) {
        $this->authorize('view', $article);
        $article->update(['published' => true]);
    }

    public function fetchWebhook(string $url) {
        $ip = gethostbyname(parse_url($url, PHP_URL_HOST));
        abort_if($ip === '127.0.0.1', 422);
        return Http::get($url)->body();
    }
}
PHP
        );

        $safe = new ScanTarget(
            'app/Http/Controllers/Tier1AuthSafe.php',
            'app/Http/Controllers/Tier1AuthSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;

class Tier1AuthSafe {
    public function decodeJwtSafe(string $token, string $publicKey) {
        return JWT::decode($token, new Key($publicKey, 'RS256'));
    }

    public function loginWith2faSafe($user) {
        if ($user->two_factor_enabled) {
            session(['2fa:user_id' => $user->id]);
            return redirect('/2fa/challenge');
        }
        return redirect('/home');
    }

    public function bootGatesSafe() {
        Gate::before(fn ($user) => $user->is_super_admin === true ? true : null);
    }

    public function limiterSafe(Request $request) {
        return Limit::perMinute(10)->by($request->user()?->id ?: $request->ip());
    }

    public function meSafe(Request $request) {
        return response()->json($request->user()->only('name'))->header('Cache-Control', 'private, no-store');
    }

    public function publish($article) {
        $this->authorize('publish', $article);
        $article->update(['published' => true]);
    }
}
PHP
        );

        $rules = ['PHP_AUTH_SESSION_FLAW', 'LARAVEL_SECURITY_LOGIC', 'PHP_SSRF_AND_TLS'];
        $vulnFindings = $this->scanTargets([$vuln], $rules);
        $this->assertGreaterThanOrEqual(7, count($vulnFindings));

        $this->assertSame([], $this->scanTargets([$safe], $rules));
    }

    public function testTier3CrossFileRepositoryScopeAndQueuedJobTaint(): void
    {
        $repo = new ScanTarget(
            'app/Services/DataRepo.php',
            'app/Services/DataRepo.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class DataRepo {
    public function __construct(private \PDO $pdo) {}
    public function findWhere(string $table, string $where) {
        return $this->pdo->query("SELECT * FROM $table WHERE $where")->fetchAll();
    }
}
PHP
        );

        $model = new ScanTarget(
            'app/Models/Listing.php',
            'app/Models/Listing.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class Listing {
    public function scopeSearch($query, string $term) {
        return $query->whereRaw("title LIKE '%$term%'");
    }
}
PHP
        );

        $job = new ScanTarget(
            'app/Jobs/RunExportJob.php',
            'app/Jobs/RunExportJob.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class RunExportJob {
    public function __construct(public string $format) {}
    public function handle(): void {
        shell_exec("export-tool --format=" . $this->format);
    }
}
PHP
        );

        $vulnCaller = new ScanTarget(
            'app/Http/Controllers/CallerVulnController.php',
            'app/Http/Controllers/CallerVulnController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Http\Request;

class CallerVulnController {
    public function run(Request $request, DataRepo $repo) {
        $a = $repo->findWhere('orders', $request->query('filter'));
        $b = Listing::search($request->query('q'));
        RunExportJob::dispatch($request->input('format'));
        return [$a, $b];
    }
}
PHP
        );

        $safeCaller = new ScanTarget(
            'app/Http/Controllers/CallerSafeController.php',
            'app/Http/Controllers/CallerSafeController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class CallerSafeController {
    public function run(DataRepo $repo) {
        $a = $repo->findWhere('orders', 'active = 1');
        $b = Listing::search('featured');
        RunExportJob::dispatch('csv');
        return [$a, $b];
    }
}
PHP
        );

        $vulnFindings = $this->scanTargets([$repo, $model, $job, $vulnCaller], ['PHP_CROSS_FILE_TAINT']);
        $this->assertCount(3, $vulnFindings);

        $safeFindings = $this->scanTargets([$repo, $model, $job, $safeCaller], ['PHP_CROSS_FILE_TAINT']);
        $this->assertSame([], $safeFindings);
    }

    public function testCustomMiddlewareAliasesClassesControllerAndAttributeRouting(): void
    {
        $bootstrap = new ScanTarget(
            'bootstrap/app.php',
            'bootstrap/app.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Middleware\TenantSessionGuard;
use App\Http\Middleware\AuditLogOnly;

$middleware->alias([
    'tenant.guard' => TenantSessionGuard::class,
    'audit.log' => AuditLogOnly::class,
]);
PHP
        );

        $guardMw = new ScanTarget(
            'app/Http/Middleware/TenantSessionGuard.php',
            'app/Http/Middleware/TenantSessionGuard.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Middleware;
class TenantSessionGuard {
    public function handle($request, $next) {
        if (!$request->session()->get('tenant_user_id')) {
            abort(401, 'Unauthorized');
        }
        return $next($request);
    }
}
PHP
        );

        $logMw = new ScanTarget(
            'app/Http/Middleware/AuditLogOnly.php',
            'app/Http/Middleware/AuditLogOnly.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Middleware;
class AuditLogOnly {
    public function handle($request, $next) {
        error_log($request->path());
        return $next($request);
    }
}
PHP
        );

        $billingController = new ScanTarget(
            'app/Http/Controllers/BillingController.php',
            'app/Http/Controllers/BillingController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;
class BillingController {
    public function __construct() {
        $this->middleware('tenant.guard')->except(['unprotectedWebhook']);
    }
    public function charge() {}
    public function unprotectedWebhook() {}
}
PHP
        );

        $routes = new ScanTarget(
            'routes/web.php',
            'routes/web.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
use App\Http\Middleware\TenantSessionGuard;
use App\Http\Middleware\AuditLogOnly;
use App\Http\Controllers\BillingController;

// SAFE: custom alias resolving to real auth middleware
Route::post('/orders/create', fn () => 'ok')->middleware('tenant.guard');

// SAFE: class-reference middleware inside array
Route::post('/orders/refund', fn () => 'ok')->middleware([TenantSessionGuard::class, 'throttle:10,1']);

// SAFE: Route::controller group with controller __construct() middleware
Route::controller(BillingController::class)->group(function () {
    Route::post('/billing/charge', 'charge');
    // VULNERABLE: excluded from __construct middleware
    Route::post('/billing/hook', 'unprotectedWebhook');
});

// VULNERABLE: custom middleware only logs, does not enforce auth
Route::post('/admin/purge', fn () => 'ok')->middleware('audit.log');
Route::delete('/admin/users/{id}', fn () => 'ok')->middleware([AuditLogOnly::class]);
PHP
        );

        $attrController = new ScanTarget(
            'app/Http/Controllers/AttributeAdminController.php',
            'app/Http/Controllers/AttributeAdminController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;
use App\Http\Middleware\TenantSessionGuard;

#[Route('/admin')]
class AttributeAdminController {
    #[Route('/export', methods: ['POST'])]
    public function exportUnprotected() {}

    #[Route('/settings', methods: ['POST'])]
    #[IsGranted('ROLE_ADMIN')]
    public function saveProtected() {}

    #[Post('/orders/cancel')]
    #[Middleware(TenantSessionGuard::class)]
    public function cancelProtected() {}
}
PHP
        );

        $findings = $this->scanTargets(
            [$bootstrap, $guardMw, $logMw, $billingController, $routes, $attrController],
            ['AUTH_UNPROTECTED_ROUTE']
        );

        $uris = array_map(static fn ($f): string => (string) ($f->metadata['uri'] ?? ''), $findings);
        sort($uris);

        $this->assertSame(['/admin/export', '/admin/purge', '/admin/users/{id}', '/billing/hook'], $uris);
    }

    public function testDoctrineOrmDbalQueryBuilderAndCrossFileTaint(): void
    {
        $vuln = new ScanTarget(
            'app/Http/Controllers/DoctrineVulnController.php',
            'app/Http/Controllers/DoctrineVulnController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Http\Request;
use LaravelDoctrine\ORM\Facades\EntityManager;

class DoctrineVulnController {
    public function search(Request $request, $em, $conn) {
        $email = $request->query('email');
        $sort = $request->query('sort');
        $q1 = $em->createQuery("SELECT u FROM App\\User u WHERE u.email = '$email'");
        $q2 = $em->createNativeQuery("SELECT * FROM users WHERE email = '" . $email . "'", $rsm);
        $q3 = EntityManager::createQuery("SELECT o FROM App\\Order o WHERE o.ref = '$email'");
        $q4 = $conn->executeQuery("SELECT * FROM orders WHERE email = '$email'");
        $qb = $em->createQueryBuilder();
        $qb->select('u')->from('App\\User', 'u')->where("u.email = '$email'")->orderBy($sort, 'ASC');
        return [$q1, $q2, $q3, $q4, $qb];
    }
}
PHP
        );

        $safe = new ScanTarget(
            'app/Http/Controllers/DoctrineSafeController.php',
            'app/Http/Controllers/DoctrineSafeController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Http\Request;
use LaravelDoctrine\ORM\Facades\EntityManager;

class DoctrineSafeController {
    public function search(Request $request, $em, $conn) {
        $email = $request->query('email');
        $sort = match ($request->query('sort')) {
            'email' => 'u.email',
            default => 'u.id',
        };
        $q1 = $em->createQuery('SELECT u FROM App\\User u WHERE u.email = :email')->setParameter('email', $email);
        $q2 = $em->createNativeQuery('SELECT * FROM users WHERE email = ?', $rsm)->setParameter(1, $email);
        $q3 = EntityManager::createQuery('SELECT o FROM App\\Order o WHERE o.ref = :ref')->setParameter('ref', $email);
        $q4 = $conn->executeQuery('SELECT * FROM orders WHERE email = ?', [$email]);
        $qb = $em->createQueryBuilder();
        $qb->select('u')->from('App\\User', 'u')->where('u.email = :email')->setParameter('email', $email)->orderBy($sort, 'ASC');
        return [$q1, $q2, $q3, $q4, $qb];
    }
}
PHP
        );

        $this->assertCount(6, $this->scanTargets([$vuln], ['PHP_DYNAMIC_DB_QUERY']));
        $this->assertSame([], $this->scanTargets([$safe], ['PHP_DYNAMIC_DB_QUERY']));

        // Cross-file taint into a custom Doctrine repository package/wrapper
        $customRepo = new ScanTarget(
            'app/Repositories/CustomOrderRepository.php',
            'app/Repositories/CustomOrderRepository.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class CustomOrderRepository {
    public function __construct(private $em) {}
    public function findByRawStatus(string $status) {
        return $this->em->createQuery("SELECT o FROM App\\Order o WHERE o.status = '$status'")->getResult();
    }
    public function findSafe(string $status) {
        return $this->em->createQuery('SELECT o FROM App\\Order o WHERE o.status = :status')->setParameter('status', $status)->getResult();
    }
}
PHP
        );

        $repoCallerVuln = new ScanTarget(
            'app/Http/Controllers/OrderListVulnController.php',
            'app/Http/Controllers/OrderListVulnController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class OrderListVulnController {
    public function index($request, CustomOrderRepository $repo) {
        return $repo->findByRawStatus($request->query('status'));
    }
}
PHP
        );

        $repoCallerSafe = new ScanTarget(
            'app/Http/Controllers/OrderListSafeController.php',
            'app/Http/Controllers/OrderListSafeController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class OrderListSafeController {
    public function index($request, CustomOrderRepository $repo) {
        return $repo->findSafe($request->query('status'));
    }
}
PHP
        );

        $this->assertCount(1, $this->scanTargets([$customRepo, $repoCallerVuln], ['PHP_CROSS_FILE_TAINT']));
        $this->assertSame([], $this->scanTargets([$customRepo, $repoCallerSafe], ['PHP_CROSS_FILE_TAINT']));
    }

    public function testDoctrineIdorVulnerableVsTenantScopedSafe(): void
    {
        $vuln = new ScanTarget(
            'app/Http/Controllers/DoctrineOrderVulnController.php',
            'app/Http/Controllers/DoctrineOrderVulnController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class DoctrineOrderVulnController {
    public function show($request, $em) {
        $order = $em->find(Order::class, $request->query('id'));
        return $order;
    }
    public function cancel(string $orderId, $orderRepository, $em) {
        $order = $orderRepository->find($orderId);
        $em->remove($order);
        $em->flush();
    }
}
PHP
        );

        $safe = new ScanTarget(
            'app/Http/Controllers/DoctrineOrderSafeController.php',
            'app/Http/Controllers/DoctrineOrderSafeController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class DoctrineOrderSafeController {
    public function show($request, $em, $tenantId) {
        $order = $em->getRepository(Order::class)->findOneBy(['id' => $request->query('id'), 'tenantId' => $tenantId]);
        return $order;
    }
    public function cancel(string $orderId, $orderRepository, $ctx) {
        $order = $orderRepository->find($orderId);
        if ($order === null || $order->getTenantId() !== $ctx->tenantId) {
            abort(403);
        }
        return $order;
    }
}
PHP
        );

        $this->assertCount(2, $this->scanTargets([$vuln], ['PHP_IDOR_MISSING_AUTHZ']));
        $this->assertSame([], $this->scanTargets([$safe], ['PHP_IDOR_MISSING_AUTHZ']));
    }

    public function testDoctrineSchemaAutoDiscoveryEnrichesFormDetection(): void
    {
        $entity = new ScanTarget(
            'app/Domain/Entities/Order.php',
            'app/Domain/Entities/Order.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity]
#[ORM\Table(name: 'orders')]
class Order {
    #[ORM\Column(name: 'total_pence', type: 'integer')]
    private int $totalPence;

    #[ORM\Column(type: 'string')]
    private string $customerEmail;
}
PHP
        );

        $migration = new ScanTarget(
            'database/migrations/Version20260401.php',
            'database/migrations/Version20260401.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class Version20260401 {
    public function up($schema): void {
        $this->addSql('CREATE TABLE payouts (id INT PRIMARY KEY, bank_iban VARCHAR(64));');
        $tbl = $schema->createTable('audit_entries');
        $tbl->addColumn('actor_role', 'string');
    }
}
PHP
        );

        $schema = (new \SentinelAudit\Parsers\SchemaExtractor())->extract([$entity, $migration]);

        $this->assertTrue($schema->hasTable('orders'));
        $this->assertTrue($schema->hasTable('payouts'));
        $this->assertTrue($schema->hasTable('audit_entries'));
        $this->assertTrue($schema->hasColumn('total_pence'));
        $this->assertTrue($schema->hasColumn('customer_email'));
        $this->assertTrue($schema->hasColumn('bank_iban'));
        $this->assertTrue($schema->hasColumn('actor_role'));

        // Verify form rule automatically picks up Doctrine-discovered table & columns without manual known_tables config
        $form = new ScanTarget(
            'resources/views/legacy.html',
            'resources/views/legacy.html',
            TargetType::sourceFile(),
            'html',
            '<form method="POST" action="/save"><input type="hidden" name="update" value="orders"><input name="total_pence"><input name="customer_email"></form>'
        );

        $findings = $this->scanTargets([$entity, $form], ['FORM_DB_ACTION_INPUT', 'FORM_DB_COLUMN_EXPOSURE']);
        $ruleIds = array_map(static fn ($f): string => $f->ruleId, $findings);
        $this->assertContains('FORM_DB_ACTION_INPUT', $ruleIds);
        $this->assertContains('FORM_DB_COLUMN_EXPOSURE', $ruleIds);
    }

    public function testReactStateUpdaterNotFlaggedAsPrototypePollution(): void
    {
        $safeTsx = new ScanTarget(
            'resources/js/Pages/ShopSettings.tsx',
            'resources/js/Pages/ShopSettings.tsx',
            TargetType::sourceFile(),
            'typescript',
            <<<'TS'
function applyCutoff(mins: number) {
    setDays((prev) => {
        const next: Record<string, DaySchedule> = {};
        for (const [k, d] of Object.entries(prev)) {
            next[k] = { ...d, deliveryClose: '21:00' };
        }
        return next;
    });
}
TS
        );

        $vulnJs = new ScanTarget(
            'resources/js/merge.js',
            'resources/js/merge.js',
            TargetType::sourceFile(),
            'javascript',
            <<<'JS'
function applyPatch(target, payload) {
    for (const [k, v] of Object.entries(payload)) {
        target[k] = v;
    }
}
JS
        );

        $this->assertSame([], $this->scanTargets([$safeTsx], ['JS_PROTOTYPE_POLLUTION']));
        $this->assertCount(1, $this->scanTargets([$vulnJs], ['JS_PROTOTYPE_POLLUTION']));
    }

    public function testPhpRuntimeCve2026WavesConfigsAndSafeCounterparts(): void
    {
        // 1. Runtime PHP version checks (PHP2Shell Oct 2026 + phpAfterShell/FPM Nov 2026 + EOL)
        $vulnPhp2Shell = ScanTarget::phpRuntime('8.3.35', 'fpm-fcgi', [
            'cgi.fix_pathinfo' => '0',
            'session.upload_progress.enabled' => '0',
            'session.save_handler' => 'files',
        ]);
        $vulnNov2026 = ScanTarget::phpRuntime('8.5.12', 'fpm-fcgi', [
            'cgi.fix_pathinfo' => '0',
            'session.upload_progress.enabled' => '0',
            'session.save_handler' => 'files',
        ]);
        $vulnEol = ScanTarget::phpRuntime('8.1.31', 'fpm-fcgi', [
            'cgi.fix_pathinfo' => '0',
            'session.upload_progress.enabled' => '0',
            'session.save_handler' => 'files',
        ]);
        $vulnDec2026 = ScanTarget::phpRuntime('8.5.13', 'fpm-fcgi', [
            'cgi.fix_pathinfo' => '0',
            'session.upload_progress.enabled' => '0',
            'session.save_handler' => 'files',
        ]);
        $safePatched = [
            ScanTarget::phpRuntime('8.2.37', 'fpm-fcgi', ['cgi.fix_pathinfo' => '0', 'session.upload_progress.enabled' => '1']),
            ScanTarget::phpRuntime('8.3.38', 'fpm-fcgi', ['cgi.fix_pathinfo' => '0', 'session.upload_progress.enabled' => '1']),
            ScanTarget::phpRuntime('8.4.29', 'fpm-fcgi', ['cgi.fix_pathinfo' => '0', 'session.upload_progress.enabled' => '1']),
            ScanTarget::phpRuntime('8.5.14', 'fpm-fcgi', ['cgi.fix_pathinfo' => '0', 'session.upload_progress.enabled' => '1']),
            ScanTarget::phpRuntime('8.6.1', 'fpm-fcgi', ['cgi.fix_pathinfo' => '0', 'session.upload_progress.enabled' => '1']),
        ];

        $f1 = $this->scanTargets([$vulnPhp2Shell], ['PHP_RUNTIME_CVE']);
        $this->assertCount(1, $f1);
        $this->assertContains('CVE-2026-109618', $f1[0]->metadata['cves'] ?? []);
        $this->assertContains('CVE-2026-126714', $f1[0]->metadata['cves'] ?? []);
        $this->assertContains('CVE-2026-129289', $f1[0]->metadata['cves'] ?? []);
        $this->assertContains('CVE-2026-151113', $f1[0]->metadata['cves'] ?? []);

        $f2 = $this->scanTargets([$vulnNov2026], ['PHP_RUNTIME_CVE']);
        $this->assertCount(1, $f2);
        $this->assertContains('CVE-2026-126714', $f2[0]->metadata['cves'] ?? []);
        $this->assertContains('CVE-2026-151113', $f2[0]->metadata['cves'] ?? []);
        $this->assertNotContains('CVE-2026-109618', $f2[0]->metadata['cves'] ?? []);

        $fDec = $this->scanTargets([$vulnDec2026], ['PHP_RUNTIME_CVE']);
        $this->assertCount(1, $fDec);
        $this->assertContains('CVE-2026-151113', $fDec[0]->metadata['cves'] ?? []);
        $this->assertContains('CVE-2026-151070', $fDec[0]->metadata['cves'] ?? []);
        $this->assertNotContains('CVE-2026-126714', $fDec[0]->metadata['cves'] ?? []);

        $this->assertCount(1, $this->scanTargets([$vulnEol], ['PHP_RUNTIME_CVE']));
        $this->assertSame([], $this->scanTargets($safePatched, ['PHP_RUNTIME_CVE']));

        // Configurable min_versions bump (forward-compatible for future 2027+ releases)
        $bumpConfig = Config::fromArray([
            'only_rules' => ['PHP_RUNTIME_CVE'],
            'rules' => [
                'PHP_RUNTIME_CVE' => [
                    'enabled' => true,
                    'options' => ['min_versions' => ['8.5' => '8.5.15']],
                ],
            ],
        ]);
        $bumpRegistry = DefaultRuleSet::createRegistry($bumpConfig);
        $bumpFindings = (new ScannerEngine($bumpRegistry))->scan(
            [ScanTarget::phpRuntime('8.5.14', 'fpm-fcgi', ['cgi.fix_pathinfo' => '0', 'session.upload_progress.enabled' => '0'])],
            $bumpConfig
        )->findings;
        $this->assertCount(1, $bumpFindings);

        // 2. Dockerfiles, Compose, composer.json, live headers, Nginx/Apache conf, php.ini, and Dec 2026 code triggers
        $vulnInfra = [
            new ScanTarget('Dockerfile', 'Dockerfile', TargetType::configFile(), 'dockerfile', "FROM php:8.3.20-fpm\nFROM php:8.1-cli\n"),
            new ScanTarget('composer.json', 'composer.json', TargetType::configFile(), 'json', '{"require":{"php":"^7.4"},"config":{"platform":{"php":"8.2.34"}}}'),
            new ScanTarget('https://app.example/', 'https://app.example/', TargetType::livePage(), 'html', '<html></html>', [
                'headers' => ['x-powered-by' => ['PHP/8.4.26']],
            ]),
            new ScanTarget('docker/nginx.conf', 'docker/nginx.conf', TargetType::configFile(), 'conf', "upstream php { keepalive 16; }\nfastcgi_keep_conn on;\n"),
            new ScanTarget('public/.htaccess', 'public/.htaccess', TargetType::configFile(), 'config', "ErrorDocument 404 /error.php\n"),
            new ScanTarget('docker/php.ini', 'docker/php.ini', TargetType::configFile(), 'ini', "cgi.fix_pathinfo = 1\nsession.upload_progress.enabled = On\nopcache.jit = tracing\nopcache.jit_buffer_size = 64M\n"),
            new ScanTarget('config/database.php', 'config/database.php', TargetType::configFile(), 'php', "<?php return ['connections' => ['mysql' => ['charset' => 'gb18030']]];\n"),
            new ScanTarget('app/WebhookStream.php', 'app/WebhookStream.php', TargetType::sourceFile(), 'php', <<<'PHP'
<?php
function readPrefix(): string {
    $fh = fopen('php://input', 'rb');
    $chunk = fread($fh, 1024);
    fclose($fh);
    return $chunk;
}
function dec2026Triggers($conn) {
    virtual('/header.php');
    mysqli_set_charset($conn, 'gb18030');
    $tz = new \DateTimeZone('Europe/London');
    $tz->getTransitions((int) $_GET['start'], (int) $_GET['end']);
    mail('a@example.com', 's', 'b', '', $_POST['extra']);
}
PHP
            ),
        ];

        $safeInfra = [
            new ScanTarget('Dockerfile', 'Dockerfile', TargetType::configFile(), 'dockerfile', "FROM php:8.3.38-fpm\nFROM php:8.4-fpm\n"),
            new ScanTarget('composer.json', 'composer.json', TargetType::configFile(), 'json', '{"require":{"php":">=7.4"},"config":{"platform":{"php":"8.4.29"}}}'),
            new ScanTarget('composer-open.json', 'composer.json', TargetType::configFile(), 'json', '{"require":{"php":"^8.1"}}'),
            new ScanTarget('https://app.example/', 'https://app.example/', TargetType::livePage(), 'html', '<html></html>', [
                'headers' => ['x-powered-by' => ['PHP/8.4.29']],
            ]),
            new ScanTarget('docker/nginx.conf', 'docker/nginx.conf', TargetType::configFile(), 'conf', "fastcgi_keep_conn off;\n"),
            new ScanTarget('public/.htaccess', 'public/.htaccess', TargetType::configFile(), 'config', "ErrorDocument 404 https://example.com/404.php\nErrorDocument 404 /404.html\n"),
            new ScanTarget('docker/php.ini', 'docker/php.ini', TargetType::configFile(), 'ini', "cgi.fix_pathinfo = 0\nsession.upload_progress.enabled = 0\nopcache.jit = tracing\nopcache.jit_buffer_size = 0\n"),
            new ScanTarget('config/database.php', 'config/database.php', TargetType::configFile(), 'php', "<?php return ['connections' => ['mysql' => ['charset' => 'utf8mb4']]];\n"),
            new ScanTarget('app/WebhookStreamSafe.php', 'app/WebhookStreamSafe.php', TargetType::sourceFile(), 'php', <<<'PHP'
<?php
function readAll(): string {
    $fh = fopen('php://input', 'rb');
    $buf = '';
    while (!feof($fh)) {
        $buf .= (string) fread($fh, 8192);
    }
    fclose($fh);
    return $buf;
}
function safeWorkflow($workflow, $subject) {
    return $workflow->getTransitions($subject);
}
PHP
            ),
        ];

        $this->assertGreaterThanOrEqual(15, count($this->scanTargets($vulnInfra, ['PHP_RUNTIME_CVE'])));
        $this->assertSame([], $this->scanTargets($safeInfra, ['PHP_RUNTIME_CVE']));
    }

    public function testLegacyPhp74WarningBannerAstFallbackAndHtmlIndexScanning(): void
    {
        $tmpDir = sys_get_temp_dir() . '/sentinel-legacy74-' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0775, true);

        try {
            // 1. Legacy PHP 7.4 page using `match` as method name (syntax error in PHP 8 parser without 7.4 fallback!) + SQLi
            file_put_contents($tmpDir . '/legacy.php5', <<<'PHP'
<?php
class LegacyMatcher {
    public function match($pdo) {
        $id = $_GET['id'];
        return $pdo->query("SELECT * FROM users WHERE id = " . $id);
    }
}
PHP
            );

            // 2. Pure .index page with dangerous DB form input + inline script DOM XSS & token storage
            file_put_contents($tmpDir . '/admin.index', <<<'HTML'
<!doctype html>
<html><body>
<form method="POST" action="/handler.php">
    <input type="hidden" name="delete" value="users">
    <input name="email">
</form>
<script>
document.getElementById('out').innerHTML = location.hash;
localStorage.setItem('auth_token', 'abc');
</script>
</body></html>
HTML
            );

            // 3. .html page containing embedded PHP with reflected XSS
            file_put_contents($tmpDir . '/search.html', <<<'HTML'
<!doctype html>
<html><body>
<h1>Results for <?= $_GET['q'] ?></h1>
</body></html>
HTML
            );

            $config = new Config();
            $collected = (new \SentinelAudit\Collectors\FileTargetCollector())->collect([$tmpDir], $config);
            $targets = $collected['targets'];
            // Simulate running on legacy PHP 7.4.33
            $targets[] = ScanTarget::phpRuntime('7.4.33', 'fpm-fcgi', [
                'cgi.fix_pathinfo' => '0',
                'session.upload_progress.enabled' => '0',
                'session.save_handler' => 'files',
            ]);

            $registry = DefaultRuleSet::createRegistry($config);
            $result = (new ScannerEngine($registry))->scan($targets, $config, $tmpDir);

            $ruleIds = array_values(array_unique(array_map(static fn ($f): string => $f->ruleId, $result->findings)));
            $this->assertContains('PHP_RUNTIME_CVE', $ruleIds);
            $this->assertContains('PHP_DYNAMIC_DB_QUERY', $ruleIds);
            $this->assertContains('FORM_DB_ACTION_INPUT', $ruleIds);
            $this->assertContains('JS_DANGEROUS_DOM_SINK', $ruleIds);
            $this->assertContains('FRONTEND_TOKEN_IN_STORAGE', $ruleIds);
            $this->assertContains('PHP_XSS_OUTPUT', $ruleIds);

            // Verify prominent upgrade-to-8.2+ warning banner appears FIRST in CLI report
            $cli = (new \SentinelAudit\Reporters\CliReporter(false))->render($result);
            $this->assertStringContainsString('WARNING: Legacy PHP 7.4.33 detected — upgrade to PHP 8.2+', $cli);
        } finally {
            @unlink($tmpDir . '/legacy.php5');
            @unlink($tmpDir . '/admin.index');
            @unlink($tmpDir . '/search.html');
            @rmdir($tmpDir);
        }
    }

    /**
     * @param list<ScanTarget> $targets
     * @param list<string> $onlyRules
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function scanTargets(array $targets, array $onlyRules): array
    {
        $config = new Config(null, null, ["."], true, 2097152, ["vendor/**", "node_modules/**", ".git/**", "tests/**", "test/**", "storage/framework/**", "storage/logs/**", "bootstrap/cache/**", ".phpunit.cache/**"], ["forms-db" => true, "auth-access" => true, "secrets-config" => true, "php-laravel" => true, "vue-frontend" => true, "live-http" => true, "custom" => true], [], [], [], null, true, [], [], [], [], [], $onlyRules);
        $registry = DefaultRuleSet::createRegistry($config);

        return (new ScannerEngine($registry))->scan($targets, $config)->findings;
    }
}
