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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::ConfigFile,
            'php',
            "<?php return ['partner' => ['secret' => env('PARTNER_SECRET', '')]];\n"
        );
        $safe = new ScanTarget(
            'config/services.php',
            'config/services.php',
            TargetType::ConfigFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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
            TargetType::SourceFile,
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

    /**
     * @param list<ScanTarget> $targets
     * @param list<string> $onlyRules
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function scanTargets(array $targets, array $onlyRules): array
    {
        $config = new Config(onlyRules: $onlyRules);
        $registry = DefaultRuleSet::createRegistry($config);

        return (new ScannerEngine($registry))->scan($targets, $config)->findings;
    }
}
