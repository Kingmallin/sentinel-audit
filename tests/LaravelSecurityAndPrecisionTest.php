<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Rules\DefaultRuleSet;

/**
 * Paired vulnerable-vs-safe tests for Laravel security upgrades and FP fixes:
 *  1. AuthUnprotectedRouteRule: bare middleware('auth') on /admin + open registration
 *  2. AuthMissingThrottleRule: unkeyed global RateLimiter::for(...) buckets
 *  3. PhpUnrestrictedUploadRule: unsanitized .svg uploads stored on public disk
 *  4. LaravelInertiaLivewireRule: unlocked Livewire scalar properties in Blade sinks,
 *     unlocked auth/feature gates, and Livewire v3/v4 ModelSynth read-only model precision
 *  5. PhpAssignmentInConditionRule: FP fix for standard PHP parser/IO/fetch assign-and-check idioms
 */
final class LaravelSecurityAndPrecisionTest extends TestCase
{
    public function testBareAuthMiddlewareOnAdminWithOpenRegistrationVulnerableVsSafe(): void
    {
        // 1. CRITICAL: Auth::routes() in same routes file + prefix('admin')->middleware('auth')
        $sameFileAuthRoutes = new ScanTarget(
            'routes/web.php',
            'routes/web.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Controllers\Admin\DashboardController;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Auth::routes();

Route::prefix('admin')->middleware('auth')->group(function () {
    Route::get('/dashboard', [DashboardController::class, 'index']);
    Route::post('/settings', [DashboardController::class, 'save']);
});
PHP
        );

        $critFindings = $this->scanTargets([$sameFileAuthRoutes], ['AUTH_UNPROTECTED_ROUTE']);
        $this->assertCount(1, $critFindings);
        $this->assertSame(Severity::CRITICAL, $critFindings[0]->severity->value);
        $this->assertStringContainsString('/admin', $critFindings[0]->description);
        $this->assertStringContainsString('Auth::routes()', $critFindings[0]->description);

        // 2. HIGH: public POST /register in routes/auth.php + admin group with ['web', 'auth', 'verified']
        $authRoutesFile = new ScanTarget(
            'routes/auth.php',
            'routes/auth.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Controllers\Auth\RegisteredUserController;
use Illuminate\Support\Facades\Route;

Route::middleware('guest')->group(function () {
    Route::get('/register', [RegisteredUserController::class, 'create']);
    Route::post('/register', [RegisteredUserController::class, 'store'])->middleware('throttle:6,1');
});
PHP
        );
        $adminWebFile = new ScanTarget(
            'routes/web.php',
            'routes/web.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Controllers\Admin\UsersController;
use Illuminate\Support\Facades\Route;

Route::group(['prefix' => 'admin', 'middleware' => ['web', 'auth', 'verified']], function () {
    Route::get('/users', [UsersController::class, 'index']);
});
PHP
        );

        $highFindings = $this->scanTargets([$authRoutesFile, $adminWebFile], ['AUTH_UNPROTECTED_ROUTE']);
        $this->assertCount(1, $highFindings);
        $this->assertSame(Severity::HIGH, $highFindings[0]->severity->value);
        $this->assertSame('routes/web.php', $highFindings[0]->target);

        // 3. HIGH: standalone /admin/... route with bare middleware('auth') + public POST /register in same file
        $standaloneAdmin = new ScanTarget(
            'routes/web.php',
            'routes/web.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Controllers\AdminController;
use App\Http\Controllers\RegisterController;
use Illuminate\Support\Facades\Route;

Route::post('/register', [RegisterController::class, 'store'])->middleware('throttle:5,1');
Route::get('/admin/audit-log', [AdminController::class, 'audit'])->middleware('auth');
PHP
        );

        $standaloneFindings = $this->scanTargets([$standaloneAdmin], ['AUTH_UNPROTECTED_ROUTE']);
        $this->assertCount(1, $standaloneFindings);
        $this->assertSame(Severity::HIGH, $standaloneFindings[0]->severity->value);
        $this->assertStringContainsString('/admin/audit-log', $standaloneFindings[0]->description);

        // 4. SAFE: dedicated guards, gates, roles, admin middleware classes, and normal /dashboard routes
        $safeProtected = new ScanTarget(
            'routes/web.php',
            'routes/web.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Controllers\AdminController;
use App\Http\Controllers\DashboardController;
use App\Http\Middleware\AdminMiddleware;
use App\Http\Middleware\EnsureUserIsAdmin;
use App\Http\Middleware\IsAdmin;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Auth::routes();

Route::prefix('admin')->middleware(['auth', 'can:admin'])->group(function () {
    Route::get('/one', [AdminController::class, 'one']);
});
Route::prefix('admin')->middleware(['auth', 'role:admin'])->group(function () {
    Route::get('/two', [AdminController::class, 'two']);
});
Route::prefix('admin')->middleware('auth:admin')->group(function () {
    Route::get('/three', [AdminController::class, 'three']);
});
Route::prefix('admin')->middleware('auth:staff')->group(function () {
    Route::get('/four', [AdminController::class, 'four']);
});
Route::prefix('admin')->middleware(['auth', EnsureUserIsAdmin::class])->group(function () {
    Route::get('/five', [AdminController::class, 'five']);
});
Route::prefix('admin')->middleware(['auth', AdminMiddleware::class])->group(function () {
    Route::get('/six', [AdminController::class, 'six']);
});
Route::prefix('admin')->middleware(['auth', IsAdmin::class])->group(function () {
    Route::get('/seven', [AdminController::class, 'seven']);
});
Route::prefix('admin')->middleware('shop.auth')->group(function () {
    Route::get('/eight', [AdminController::class, 'eight']);
});
Route::prefix('dashboard')->middleware('auth')->group(function () {
    Route::get('/', [DashboardController::class, 'index']);
    Route::post('/profile', [DashboardController::class, 'update']);
});
PHP
        );
        $this->assertSame([], $this->scanTargets([$safeProtected], ['AUTH_UNPROTECTED_ROUTE']));

        // 5. SAFE: Auth::routes(['register' => false]) with no open /register route
        $safeClosedReg = new ScanTarget(
            'routes/web.php',
            'routes/web.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Controllers\AdminController;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Auth::routes(['register' => false]);

Route::prefix('admin')->middleware('auth')->group(function () {
    Route::get('/dashboard', [AdminController::class, 'index']);
});
PHP
        );
        $this->assertSame([], $this->scanTargets([$safeClosedReg], ['AUTH_UNPROTECTED_ROUTE']));

        // 6. SAFE: admin controller enforces $this->authorize() / Gate::authorize() / isAdmin()
        $adminRoutesWithController = new ScanTarget(
            'routes/web.php',
            'routes/web.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Controllers\GuardedAdminController;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Auth::routes();

Route::prefix('admin')->middleware('auth')->group(function () {
    Route::get('/users', [GuardedAdminController::class, 'users']);
    Route::get('/reports', [GuardedAdminController::class, 'reports']);
    Route::post('/settings', [GuardedAdminController::class, 'settings']);
});
PHP
        );
        $guardedController = new ScanTarget(
            'app/Http/Controllers/GuardedAdminController.php',
            'app/Http/Controllers/GuardedAdminController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;

class GuardedAdminController
{
    public function users()
    {
        $this->authorize('access-admin');
        return view('admin.users');
    }

    public function reports()
    {
        Gate::authorize('view-admin-reports');
        return view('admin.reports');
    }

    public function settings(Request $request)
    {
        abort_unless($request->user()->isAdmin(), 403);
        return response()->noContent();
    }
}
PHP
        );
        $this->assertSame([], $this->scanTargets([$adminRoutesWithController, $guardedController], ['AUTH_UNPROTECTED_ROUTE']));
    }

    public function testUnkeyedGlobalRateLimiterForBucketsVulnerableVsSafe(): void
    {
        $vulnProvider = new ScanTarget(
            'app/Providers/AppServiceProvider.php',
            'app/Providers/AppServiceProvider.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Providers;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        RateLimiter::for('api', function (Request $request) {
            return Limit::perMinute(60);
        });

        RateLimiter::for('exports', fn (Request $request) => Limit::perHour(10));

        RateLimiter::for('burst', function () {
            return Limit::perSecond(5)->response(function () {
                return response('Slow down', 429);
            });
        });

        RateLimiter::for('daily', function () {
            $limit = Limit::perDay(100);
            return $limit;
        });

        RateLimiter::for('multi', function (Request $request) {
            return [
                Limit::perMinute(20)->by($request->ip()),
                Limit::perHour(200),
            ];
        });
    }
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vulnProvider], ['AUTH_MISSING_THROTTLE']);
        $this->assertCount(5, $vulnFindings);
        foreach ($vulnFindings as $finding) {
            $this->assertSame(Severity::MEDIUM, $finding->severity->value);
            $this->assertSame('CWE-770', $finding->cwe);
            $this->assertStringContainsString('->by(', $finding->description);
        }

        $safeProvider = new ScanTarget(
            'app/Providers/RouteServiceProvider.php',
            'app/Providers/RouteServiceProvider.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Providers;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;

class RouteServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        RateLimiter::for('api', function (Request $request) {
            return Limit::perMinute(60)->by($request->user()?->id ?: $request->ip());
        });

        RateLimiter::for('unlimited', function () {
            return Limit::none();
        });

        RateLimiter::for('chained-in-place', function (Request $request) {
            $limit = Limit::perMinute(30);
            $limit->by($request->ip());
            return $limit;
        });

        RateLimiter::for('chained-on-return', function (Request $request) {
            $limit = Limit::perHour(100);
            return $limit->by($request->user()?->id ?: $request->ip());
        });

        RateLimiter::for('arrow-keyed', fn (Request $request) => Limit::perDay(500)->by($request->ip()));

        RateLimiter::for('response-after-by', function (Request $request) {
            return Limit::perSecond(10)
                ->by($request->ip())
                ->response(fn () => response('Too many requests', 429));
        });
    }
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safeProvider], ['AUTH_MISSING_THROTTLE']));
    }

    public function testPublicDiskSvgUploadVulnerableVsSafe(): void
    {
        $vuln = new ScanTarget(
            'app/Http/Controllers/MediaUploadVulnController.php',
            'app/Http/Controllers/MediaUploadVulnController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Storage;

class AvatarUploadController
{
    public function store(Request $request)
    {
        $request->validate([
            'avatar' => 'required|image|mimes:jpeg,png,jpg,gif,svg,webp|max:2048',
        ]);

        return $request->file('avatar')->store('avatars', 'public');
    }
}

class IconUploadController
{
    public function store(Request $request)
    {
        $request->validate([
            'icon' => ['required', 'extensions:png,svg'],
        ]);

        return $request->file('icon')->storeAs('icons', 'badge.svg', 'public');
    }
}

class LogoUploadController
{
    public function store(Request $request)
    {
        $request->validate([
            'logo' => 'required|mimetypes:image/png,image/svg+xml',
        ]);

        return $request->file('logo')->storePublicly('logos');
    }
}

class BadgeUploadController
{
    public function store(Request $request)
    {
        $request->validate([
            'badge' => 'required|mimes:svg',
        ]);

        // Comment mentioning Sanitizer->sanitize() must not suppress finding
        Storage::disk('public')->put('badges/custom.svg', $request->file('badge')->get());
    }
}

class LegacyPublicMoveController
{
    public function store(Request $request)
    {
        $request->validate([
            'vector' => 'required|mimes:png,svg',
        ]);

        $request->file('vector')->move(public_path('uploads/vectors'), 'v_' . bin2hex(random_bytes(8)) . '.svg');
    }
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_UNRESTRICTED_UPLOAD']);
        $this->assertCount(5, $vulnFindings);
        foreach ($vulnFindings as $finding) {
            $this->assertSame(Severity::HIGH, $finding->severity->value);
            $this->assertStringContainsString('SVG', $finding->description);
            $this->assertStringContainsString('CWE-79', $finding->description);
        }

        $safe = new ScanTarget(
            'app/Http/Controllers/MediaUploadSafeController.php',
            'app/Http/Controllers/MediaUploadSafeController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use enshrined\svgSanitize\Sanitizer;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Storage;

class RasterOnlyController
{
    public function store(Request $request)
    {
        $request->validate([
            'avatar' => 'required|mimes:jpeg,png,jpg,gif,webp|max:2048',
        ]);

        return $request->file('avatar')->store('avatars', 'public');
    }
}

class PrivateDiskSvgController
{
    public function store(Request $request)
    {
        $request->validate([
            'diagram' => 'required|mimes:png,svg',
        ]);

        $request->file('diagram')->store('diagrams', 'local');
        return $request->file('diagram')->storeAs('diagrams', 'item.svg', 'private');
    }
}

class SanitizedSvgController
{
    public function store(Request $request)
    {
        $request->validate([
            'logo' => 'required|mimetypes:image/png,image/svg+xml',
        ]);

        $sanitizer = new Sanitizer();
        $clean = $sanitizer->sanitize($request->file('logo')->get());
        Storage::disk('public')->put('logos/clean.svg', $clean);
    }
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['PHP_UNRESTRICTED_UPLOAD']));
    }

    public function testLivewireUnlockedBladeSinksGatesAndV3V4ModelPrecision(): void
    {
        // A. Unlocked scalar properties flowing into dangerous Blade sinks + auth/feature gates
        $vulnComponent = new ScanTarget(
            'app/Livewire/RichCard.php',
            'app/Livewire/RichCard.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Livewire;

use Livewire\Component;

class RichCard extends Component
{
    public string $bodyHtml = '';
    public string $icon = 'heroicon-o-star';
    public string $profileUrl = '';
    public string $bannerUrl = '';
    public bool $canEdit = false;
    public bool $canDelete = false;
    public bool $authorized = false;
    public bool $hasMentions = false;
    public bool $allowHtml = false;
    public bool $allowUploads = false;
    public string $cancelAction = '';

    public function save()
    {
        if (!$this->canEdit || !$this->authorized) {
            return;
        }
        if ($this->hasMentions && $this->allowHtml && $this->allowUploads) {
            $this->dispatch('saved');
        }
    }

    public function remove()
    {
        if ($this->canDelete) {
            $this->dispatch('removed');
        }
    }

    public function cancel()
    {
        return $this->redirect($this->cancelAction);
    }

    public function render()
    {
        return view('livewire.rich-card');
    }
}
PHP
        );
        $vulnBlade = new ScanTarget(
            'resources/views/livewire/rich-card.blade.php',
            'resources/views/livewire/rich-card.blade.php',
            TargetType::sourceFile(),
            'blade',
            <<<'BLADE'
<div>
    <div class="body">{!! $bodyHtml !!}</div>
    <span>@svg($icon, 'w-5 h-5')</span>
    <a href="{{ $profileUrl }}">Profile</a>
    <img src="{{ $bannerUrl }}" alt="banner" />
</div>
BLADE
        );

        $sinkFindings = $this->scanTargets([$vulnComponent, $vulnBlade], ['LARAVEL_INERTIA_LIVEWIRE']);
        $byProp = [];
        foreach ($sinkFindings as $finding) {
            $prop = (string) ($finding->metadata['property'] ?? '');
            $byProp[$prop] = $finding;
        }

        // High: raw {!! $bodyHtml !!} + auth gates
        $this->assertArrayHasKey('bodyHtml', $byProp);
        $this->assertSame(Severity::HIGH, $byProp['bodyHtml']->severity->value);
        $this->assertArrayHasKey('canEdit', $byProp);
        $this->assertSame(Severity::HIGH, $byProp['canEdit']->severity->value);
        $this->assertArrayHasKey('canDelete', $byProp);
        $this->assertSame(Severity::HIGH, $byProp['canDelete']->severity->value);
        $this->assertArrayHasKey('authorized', $byProp);
        $this->assertSame(Severity::HIGH, $byProp['authorized']->severity->value);

        // Medium: @svg, href, src, feature gates
        $this->assertArrayHasKey('icon', $byProp);
        $this->assertSame(Severity::MEDIUM, $byProp['icon']->severity->value);
        $this->assertArrayHasKey('profileUrl', $byProp);
        $this->assertSame(Severity::MEDIUM, $byProp['profileUrl']->severity->value);
        $this->assertArrayHasKey('bannerUrl', $byProp);
        $this->assertSame(Severity::MEDIUM, $byProp['bannerUrl']->severity->value);
        $this->assertArrayHasKey('hasMentions', $byProp);
        $this->assertSame(Severity::MEDIUM, $byProp['hasMentions']->severity->value);
        $this->assertArrayHasKey('allowHtml', $byProp);
        $this->assertSame(Severity::MEDIUM, $byProp['allowHtml']->severity->value);
        $this->assertArrayHasKey('allowUploads', $byProp);
        $this->assertSame(Severity::MEDIUM, $byProp['allowUploads']->severity->value);
        $this->assertArrayHasKey('cancelAction', $byProp);
        $this->assertSame(Severity::MEDIUM, $byProp['cancelAction']->severity->value);

        // Safe counterpart: #[Locked], /** @locked */, normal escaped Blade echo, relative href
        $safeComponent = new ScanTarget(
            'app/Livewire/SafeCard.php',
            'app/Livewire/SafeCard.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Livewire;

use Livewire\Attributes\Locked;
use Livewire\Component;

class SafeCard extends Component
{
    #[Locked]
    public string $bodyHtml = '';

    /** @locked */
    public string $icon = 'heroicon-o-star';

    #[Locked]
    public string $profileUrl = '';

    /** @locked */
    public bool $canEdit = false;

    #[Locked]
    public bool $hasMentions = false;

    public string $title = '';
    public string $slug = '';
    public string $note = '';

    public function save()
    {
        if ($this->canEdit && $this->hasMentions) {
            $this->dispatch('saved');
        }
    }
}
PHP
        );
        $safeBlade = new ScanTarget(
            'resources/views/livewire/safe-card.blade.php',
            'resources/views/livewire/safe-card.blade.php',
            TargetType::sourceFile(),
            'blade',
            <<<'BLADE'
<div>
    <h1>{{ $title }}</h1>
    <div>{!! $bodyHtml !!}</div>
    <div>{!! e($note) !!}</div>
    {{-- {!! $title !!} --}}
    <span>@svg($icon)</span>
    <a href="{{ $profileUrl }}">Profile</a>
    <a href="/articles/{{ $slug }}">Article</a>
</div>
BLADE
        );
        $this->assertSame([], $this->scanTargets([$safeComponent, $safeBlade], ['LARAVEL_INERTIA_LIVEWIRE']));

        // B. Livewire v3/v4 typed read-only Eloquent model precision vs untyped / v2 / unauthorized mutation
        $composerLockV3 = new ScanTarget(
            'composer.lock',
            'composer.lock',
            TargetType::configFile(),
            'composer-lock',
            (string) json_encode([
                'packages' => [
                    ['name' => 'livewire/livewire', 'version' => 'v3.5.12'],
                ],
            ])
        );
        $composerJsonV4 = new ScanTarget(
            'composer.json',
            'composer.json',
            TargetType::configFile(),
            'json',
            (string) json_encode([
                'require' => [
                    'livewire/livewire' => '^4.0',
                ],
            ])
        );
        $composerJsonV2 = new ScanTarget(
            'composer.json',
            'composer.json',
            TargetType::configFile(),
            'json',
            (string) json_encode([
                'require' => [
                    'livewire/livewire' => '^2.12',
                ],
            ])
        );

        $readOnlyTypedModelComponent = new ScanTarget(
            'app/Livewire/UserBadge.php',
            'app/Livewire/UserBadge.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Livewire;

use App\Models\User;
use Livewire\Component;

class UserBadge extends Component
{
    public User $user;

    public function render()
    {
        return view('livewire.user-badge');
    }
}
PHP
        );
        $readOnlyTypedBlade = new ScanTarget(
            'resources/views/livewire/user-badge.blade.php',
            'resources/views/livewire/user-badge.blade.php',
            TargetType::sourceFile(),
            'blade',
            '<div>{!! $user->bio !!}<a href="{{ $user->url }}">{{ $user->name }}</a></div>'
        );

        // Livewire v3 and v4: read-only typed model produces 0 findings
        $this->assertSame([], $this->scanTargets([$composerLockV3, $readOnlyTypedModelComponent, $readOnlyTypedBlade], ['LARAVEL_INERTIA_LIVEWIRE']));
        $this->assertSame([], $this->scanTargets([$composerJsonV4, $readOnlyTypedModelComponent, $readOnlyTypedBlade], ['LARAVEL_INERTIA_LIVEWIRE']));

        // Livewire v2: typed public model MUST still be flagged
        $v2Findings = $this->scanTargets([$composerJsonV2, $readOnlyTypedModelComponent], ['LARAVEL_INERTIA_LIVEWIRE']);
        $this->assertCount(1, $v2Findings);
        $this->assertSame('user', $v2Findings[0]->metadata['property'] ?? null);

        // Livewire v3: untyped model properties (`public $reply` / `public $article`) MUST still be flagged
        $untypedModelComponent = new ScanTarget(
            'app/Livewire/ShowThread.php',
            'app/Livewire/ShowThread.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Livewire;

use App\Models\Article;
use App\Models\Reply;
use Livewire\Component;

class ShowThread extends Component
{
    public $reply;
    public $article;

    public function mount(Reply $reply, int $articleId)
    {
        $this->reply = $reply;
        $this->article = Article::findOrFail($articleId);
    }
}
PHP
        );
        $untypedFindings = $this->scanTargets([$composerLockV3, $untypedModelComponent], ['LARAVEL_INERTIA_LIVEWIRE']);
        $untypedProps = array_map(static function (Finding $f): string {
            return (string) ($f->metadata['property'] ?? '');
        }, $untypedFindings);
        sort($untypedProps);
        $this->assertSame(['article', 'reply'], $untypedProps);

        // Livewire v3: typed model mutated WITHOUT authorize() MUST still be flagged
        $mutatingModelComponent = new ScanTarget(
            'app/Livewire/EditUser.php',
            'app/Livewire/EditUser.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Livewire;

use App\Models\User;
use Livewire\Component;

class EditUser extends Component
{
    public User $user;
    public string $name = '';

    public function applyDraft()
    {
        $this->user->fill(['name' => $this->name]);
    }
}
PHP
        );
        $mutatingFindings = $this->scanTargets([$composerLockV3, $mutatingModelComponent], ['LARAVEL_INERTIA_LIVEWIRE']);
        $this->assertNotEmpty($mutatingFindings);
        $this->assertSame(Severity::HIGH, $mutatingFindings[0]->severity->value);
    }

    public function testAssignmentInConditionParserIoFetchIdiomsVsRealBugs(): void
    {
        // Safe: intentional assign-and-check calls on already-defined non-auth local variables
        $safeCommand = new ScanTarget(
            'app/Console/Commands/UpdateArticleViewCounts.php',
            'app/Console/Commands/UpdateArticleViewCounts.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Console\Commands;

class UpdateArticleViewCounts
{
    public function handle(string $url, $fh, $dir, $res, \PDOStatement $stmt, string $raw): void
    {
        if (! $url = parse_url($url)) {
            return;
        }

        $line = '';
        if ($line = fgets($fh)) {
            $chunk = '';
            if ($chunk = fread($fh, 1024)) {
                $entry = '';
                if ($entry = readdir($dir)) {
                    $csv = [];
                    if ($csv = fgetcsv($fh)) {
                        // ok
                    }
                }
            }
        }

        $row = null;
        if ($row = mysqli_fetch_assoc($res)) {
            // ok
        }
        if ($row = pg_fetch_array($res)) {
            // ok
        }
        if ($row = $stmt->fetch(\PDO::FETCH_ASSOC)) {
            // ok
        }

        $pos = 0;
        if ($pos = strpos($raw, 'foo')) {
            // ok
        }
        if ($pos = stripos($raw, 'bar')) {
            // ok
        }
        if ($pos = strrpos($raw, 'baz')) {
            // ok
        }

        $matched = 0;
        if ($matched = preg_match('/^[a-z]+$/', $raw)) {
            // ok
        }

        $decoded = null;
        if ($decoded = json_decode($raw, true)) {
            // ok
        }

        $path = $raw;
        if (! $path = realpath($path)) {
            return;
        }

        $env = '';
        if ($env = getenv('APP_NAME')) {
            // ok
        }

        $email = $raw;
        if (! $email = filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return;
        }
    }
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safeCommand], ['PHP_ASSIGNMENT_IN_CONDITION']));

        // Vulnerable: real accidental assignment bugs & auth-variable assignments MUST still be caught
        $vuln = new ScanTarget(
            'app/Services/AccessService.php',
            'app/Services/AccessService.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Services;

class AccessService
{
    public function check($role, $user, $isAdmin, $x, $raw): bool
    {
        if ($role = 'admin') {
            return true;
        }
        if ($user->role = 'admin') {
            return true;
        }
        if ($isAdmin = true) {
            return true;
        }
        if ($x = 1) {
            return true;
        }
        if ($isAdmin = filter_var($raw, FILTER_VALIDATE_BOOLEAN)) {
            return true;
        }
        if ($role = getenv('APP_ROLE')) {
            return true;
        }
        return $authorized = true;
    }
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_ASSIGNMENT_IN_CONDITION']);
        $this->assertCount(7, $vulnFindings);
    }

    public function testRateLimiterFlowSensitiveBranchAnalysisPrecision(): void
    {
        // Safe: early-return keyed branch + fallthrough keyed on return, throwing branch, and both branches keying $limit
        $safe = new ScanTarget(
            'app/Providers/FlowSafeRateLimitProvider.php',
            'app/Providers/FlowSafeRateLimitProvider.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Providers;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;

class FlowSafeRateLimitProvider extends ServiceProvider
{
    public function boot(): void
    {
        // Round 2 FP: early-return keyed branch + fallthrough re-assigned unkeyed then keyed on return
        RateLimiter::for('tiered-api', function (Request $request) {
            if ($request->user()) {
                $limit = Limit::perMinute(100)->by($request->user()->id);
                return $limit;
            }
            $limit = Limit::perMinute(20);
            return $limit->by($request->ip());
        });

        // Early-return branch assigns unkeyed var then keys on return — must NOT pollute fallthrough
        RateLimiter::for('early-return-no-pollute', function (Request $request) {
            $limit = Limit::perMinute(20)->by($request->ip());
            if ($request->user()) {
                $limit = Limit::perMinute(100);
                return $limit->by($request->user()->id);
            }
            return $limit;
        });

        // Throwing branch must NOT pollute fallthrough
        RateLimiter::for('throw-no-pollute', function (Request $request) {
            $limit = Limit::perMinute(20)->by($request->ip());
            if ($request->header('X-Blocked')) {
                $limit = Limit::perMinute(1);
                throw new \RuntimeException('Blocked');
            }
            return $limit;
        });

        // Both if and else branches key $limit before returning
        RateLimiter::for('both-branches-keyed', function (Request $request) {
            $limit = Limit::perMinute(60);
            if ($request->user()) {
                $limit->by($request->user()->id);
            } else {
                $limit->by($request->ip());
            }
            return $limit;
        });
    }
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['AUTH_MISSING_THROTTLE']));

        // Vulnerable: Round 2 FN #1 (early-return unkeyed branch), FN #2 (missing else leaves guest path unkeyed),
        // elseif branch unkeyed, and ternary assignment with one unkeyed arm
        $vuln = new ScanTarget(
            'app/Providers/FlowVulnRateLimitProvider.php',
            'app/Providers/FlowVulnRateLimitProvider.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Providers;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;

class FlowVulnRateLimitProvider extends ServiceProvider
{
    public function boot(): void
    {
        // Round 2 FN #1: authenticated branch returns unkeyed $limit
        RateLimiter::for('fn-early-branch-unkeyed', function (Request $request) {
            if ($request->user()) {
                $limit = Limit::perMinute(100);
                return $limit;
            }
            $limit = Limit::perMinute(20)->by($request->ip());
            return $limit;
        });

        // Round 2 FN #2: guest path skips if-branch and returns unkeyed $limit
        RateLimiter::for('fn-guest-path-unkeyed', function (Request $request) {
            $limit = Limit::perMinute(60);
            if ($request->user()) {
                $limit->by($request->user()->id);
            }
            return $limit;
        });

        // Elseif branch leaves $limit unkeyed
        RateLimiter::for('fn-elseif-unkeyed', function (Request $request) {
            if ($request->user()) {
                $limit = Limit::perMinute(100)->by($request->user()->id);
            } elseif ($request->hasHeader('X-Partner')) {
                $limit = Limit::perMinute(50);
            } else {
                $limit = Limit::perMinute(20)->by($request->ip());
            }
            return $limit;
        });

        // Ternary variable assignment with one unkeyed branch
        RateLimiter::for('fn-ternary-var-unkeyed', function (Request $request) {
            $limit = $request->user()
                ? Limit::perMinute(100)->by($request->user()->id)
                : Limit::perMinute(20);
            return $limit;
        });
    }
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['AUTH_MISSING_THROTTLE']);
        $this->assertCount(4, $vulnFindings);
        $limiters = array_map(static function (Finding $f): string {
            return (string) ($f->metadata['limiter'] ?? '');
        }, $vulnFindings);
        sort($limiters);
        $this->assertSame([
            'fn-early-branch-unkeyed',
            'fn-elseif-unkeyed',
            'fn-guest-path-unkeyed',
            'fn-ternary-var-unkeyed',
        ], $limiters);
    }

    public function testLivewireTypedPrimitivesTernarySinksAndPrivateHelperDelegation(): void
    {
        // A. Typed primitives & untyped ternary condition properties MUST produce 0 Blade sink findings
        $safeBladeComponent = new ScanTarget(
            'app/Livewire/StatusBanner.php',
            'app/Livewire/StatusBanner.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Livewire;

use Livewire\Component;

class StatusBanner extends Component
{
    public bool $showBadge = false;
    public ?bool $isFeatured = null;
    public int $tab = 1;
    public ?int $step = null;
    public float $rating = 4.5;
    public ?float $score = null;

    // Untyped properties used ONLY as ternary conditions with safe literal branches
    public $untypedBadge = false;
    public $isExternal = false;
    public $activeTab = 1;
    public $isHighlighted = false;

    public function render()
    {
        return view('livewire.status-banner');
    }
}
PHP
        );
        $safeBladeTpl = new ScanTarget(
            'resources/views/livewire/status-banner.blade.php',
            'resources/views/livewire/status-banner.blade.php',
            TargetType::sourceFile(),
            'blade',
            <<<'BLADE'
<div>
    {!! $showBadge !!}
    {!! $isFeatured ? '<span>Featured</span>' : '' !!}
    {!! $tab !!}
    {!! $step !!}
    {!! $rating !!}
    {!! $score !!}
    <a href="{{ $tab }}">Tab</a>
    {!! $untypedBadge ? '<span>New</span>' : '' !!}
    <a href="{{ $isExternal ? 'https://example.com' : '/home' }}">Link</a>
    <img src="{{ $activeTab === 1 ? '/img/a.png' : '/img/b.png' }}" alt="tab" />
    <span>@svg($isHighlighted ? 'heroicon-s-star' : 'heroicon-o-star', 'w-5 h-5')</span>
</div>
BLADE
        );

        $this->assertSame([], $this->scanTargets([$safeBladeComponent, $safeBladeTpl], ['LARAVEL_INERTIA_LIVEWIRE']));

        // B. Properties actually output in ternary output branches / Elvis operator MUST still be flagged
        $vulnTernaryComponent = new ScanTarget(
            'app/Livewire/DynamicBanner.php',
            'app/Livewire/DynamicBanner.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Livewire;

use Livewire\Component;

class DynamicBanner extends Component
{
    public $showBadge = false;
    public $rawHtml = '';
    public $isExternal = false;
    public $customUrl = '';
    public $elvisHtml = '';
    public $isActive = false;
    public $dynamicIcon = 'star';

    public function render()
    {
        return view('livewire.dynamic-banner');
    }
}
PHP
        );
        $vulnTernaryTpl = new ScanTarget(
            'resources/views/livewire/dynamic-banner.blade.php',
            'resources/views/livewire/dynamic-banner.blade.php',
            TargetType::sourceFile(),
            'blade',
            <<<'BLADE'
<div>
    {!! $showBadge ? $rawHtml : '' !!}
    {!! $elvisHtml ?: '<p>Empty</p>' !!}
    <a href="{{ $isExternal ? $customUrl : '/home' }}">Go</a>
    <span>@svg($isActive ? $dynamicIcon : 'heroicon-o-star')</span>
</div>
BLADE
        );

        $ternaryFindings = $this->scanTargets([$vulnTernaryComponent, $vulnTernaryTpl], ['LARAVEL_INERTIA_LIVEWIRE']);
        $flaggedProps = [];
        foreach ($ternaryFindings as $f) {
            $flaggedProps[(string) ($f->metadata['property'] ?? '')] = $f->severity->value;
        }
        $this->assertArrayNotHasKey('showBadge', $flaggedProps);
        $this->assertArrayNotHasKey('isExternal', $flaggedProps);
        $this->assertArrayNotHasKey('isActive', $flaggedProps);
        $this->assertSame(Severity::HIGH, $flaggedProps['rawHtml'] ?? null);
        $this->assertSame(Severity::HIGH, $flaggedProps['elvisHtml'] ?? null);
        $this->assertSame(Severity::MEDIUM, $flaggedProps['customUrl'] ?? null);
        $this->assertSame(Severity::MEDIUM, $flaggedProps['dynamicIcon'] ?? null);

        // C. Private/protected helper delegation for Livewire v3/v4 typed model mutations
        $composerLockV3 = new ScanTarget(
            'composer.lock',
            'composer.lock',
            TargetType::configFile(),
            'composer-lock',
            (string) json_encode([
                'packages' => [
                    ['name' => 'livewire/livewire', 'version' => 'v3.6.0'],
                ],
            ])
        );

        // Safe: all public callers authorize BEFORE delegating to private/protected helpers
        $safeDelegated = new ScanTarget(
            'app/Livewire/EditPostSafe.php',
            'app/Livewire/EditPostSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Livewire;

use App\Models\Post;
use Illuminate\Support\Facades\Gate;
use Livewire\Component;

class EditPostSafe extends Component
{
    public Post $post;
    public string $title = '';

    public function publish(): void
    {
        $this->authorize('update', $this->post);
        $this->persistChanges();
    }

    public function saveDraft(): void
    {
        Gate::authorize('update', $this->post);
        $this->delegateSave();
    }

    public function archive(): void
    {
        abort_unless(auth()->user()->can('update', $this->post), 403);
        $this->persistChanges();
    }

    protected function delegateSave(): void
    {
        $this->persistChanges();
    }

    private function persistChanges(): void
    {
        $this->post->update(['title' => $this->title]);
    }
}
PHP
        );
        $this->assertSame([], $this->scanTargets([$composerLockV3, $safeDelegated], ['LARAVEL_INERTIA_LIVEWIRE']));

        // Vulnerable #1: one public caller skips authorization before calling private mutating helper
        $vulnPartialCaller = new ScanTarget(
            'app/Livewire/EditPostPartialAuth.php',
            'app/Livewire/EditPostPartialAuth.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Livewire;

use App\Models\Post;
use Livewire\Component;

class EditPostPartialAuth extends Component
{
    public Post $post;
    public string $title = '';

    public function publish(): void
    {
        $this->authorize('update', $this->post);
        $this->persistChanges();
    }

    public function quickSave(): void
    {
        $this->persistChanges();
    }

    private function persistChanges(): void
    {
        $this->post->update(['title' => $this->title]);
    }
}
PHP
        );
        $partialFindings = $this->scanTargets([$composerLockV3, $vulnPartialCaller], ['LARAVEL_INERTIA_LIVEWIRE']);
        $this->assertCount(1, $partialFindings);
        $this->assertSame('post', $partialFindings[0]->metadata['property'] ?? null);

        // Vulnerable #2: public caller authorizes AFTER calling the private mutating helper
        $vulnLateAuth = new ScanTarget(
            'app/Livewire/EditPostLateAuth.php',
            'app/Livewire/EditPostLateAuth.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Livewire;

use App\Models\Post;
use Livewire\Component;

class EditPostLateAuth extends Component
{
    public Post $post;
    public string $title = '';

    public function publish(): void
    {
        $this->persistChanges();
        $this->authorize('update', $this->post);
    }

    private function persistChanges(): void
    {
        $this->post->update(['title' => $this->title]);
    }
}
PHP
        );
        $lateFindings = $this->scanTargets([$composerLockV3, $vulnLateAuth], ['LARAVEL_INERTIA_LIVEWIRE']);
        $this->assertCount(1, $lateFindings);
        $this->assertSame('post', $lateFindings[0]->metadata['property'] ?? null);
    }

    public function testPublicDiskSvgUploadMethodScopingAndActualWriteCheck(): void
    {
        // Safe: sibling method storing PNG to public disk, read/delete/url/download operations on public disk,
        // and shared rules() only used by a private-disk writer
        $safe = new ScanTarget(
            'app/Http/Controllers/ScopedMediaSafeController.php',
            'app/Http/Controllers/ScopedMediaSafeController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Storage;

class ScopedMediaSafeController
{
    public function uploadPrivateDiagram(Request $request)
    {
        $request->validate([
            'diagram' => 'required|mimes:png,svg,pdf',
        ]);

        return $request->file('diagram')->store('diagrams', 'private');
    }

    public function uploadAvatar(Request $request)
    {
        $request->validate([
            'avatar' => 'required|mimes:png,jpg,webp',
        ]);

        return $request->file('avatar')->store('avatars', 'public');
    }

    public function replaceDiagram(Request $request)
    {
        $request->validate([
            'diagram' => 'required|mimes:svg',
        ]);

        Storage::disk('public')->delete('legacy/old.svg');
        $exists = Storage::disk('public')->exists('legacy/old.svg');
        $url = Storage::disk('public')->url('preview.png');

        return $request->file('diagram')->store('diagrams', 'local');
    }

    public function downloadTemplate(Request $request)
    {
        $request->validate([
            'format' => 'mimes:svg',
        ]);

        return response()->download(public_path('templates/diagram.svg'));
    }
}

class SharedRulesPrivateController
{
    public $diagram;

    protected function rules(): array
    {
        return ['diagram' => 'required|mimes:svg'];
    }

    public function saveDiagram()
    {
        $this->validate();
        return $this->diagram->store('diagrams', 'private');
    }

    public function uploadAvatar(Request $request)
    {
        $request->validate(['avatar' => 'required|mimes:png']);
        return $request->file('avatar')->store('avatars', 'public');
    }
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['PHP_UNRESTRICTED_UPLOAD']));

        // Vulnerable: helper delegation write, shared rules() + $this->validate(), FormRequest::rules() + write,
        // Storage::disk('public')->putFile(), file_put_contents(public_path(...)), move_uploaded_file(..., public_path(...))
        $vuln = new ScanTarget(
            'app/Http/Controllers/ScopedMediaVulnController.php',
            'app/Http/Controllers/ScopedMediaVulnController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Storage;

class HelperDelegatedSvgController
{
    public function uploadLogo(Request $request)
    {
        $request->validate([
            'logo' => 'required|mimes:png,svg',
        ]);

        return $this->persistPublicly($request->file('logo'));
    }

    private function persistPublicly($file)
    {
        return Storage::disk('public')->putFile('logos', $file);
    }
}

class SharedRulesPublicSvgComponent
{
    public $logo;

    protected function rules(): array
    {
        return ['logo' => 'required|mimetypes:image/svg+xml'];
    }

    public function save(): void
    {
        $this->validate();
        $this->logo->store('logos', 'public');
    }
}

class StoreBadgeFormRequest extends FormRequest
{
    public function rules(): array
    {
        return ['badge' => 'required|extensions:png,svg'];
    }

    public function persist(): string
    {
        return $this->file('badge')->storePubliclyAs('badges', 'custom.svg');
    }
}

class ProceduralPublicPathSvgController
{
    public function uploadPutContents(Request $request)
    {
        $request->validate(['icon' => 'required|mimes:svg']);
        file_put_contents(public_path('icons/logo.svg'), $request->file('icon')->get());
    }

    public function uploadMoveRaw(Request $request)
    {
        $request->validate(['vector' => 'required|mimes:svg']);
        move_uploaded_file($request->file('vector')->getPathname(), public_path('vectors/v.svg'));
    }
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_UNRESTRICTED_UPLOAD']);
        $this->assertCount(5, $vulnFindings);
        foreach ($vulnFindings as $finding) {
            $this->assertSame(Severity::HIGH, $finding->severity->value);
            $this->assertStringContainsString('SVG', $finding->description);
        }
    }

    public function testAdminResourceRouteHonorsControllerOnlyAdminMiddleware(): void
    {
        $routesAllCovered = new ScanTarget(
            'routes/web.php',
            'routes/web.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Controllers\Admin\AdminPostController;
use App\Http\Controllers\Admin\SplitAdminPostController;
use App\Http\Controllers\Admin\RouteOnlyPostController;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Auth::routes();

Route::prefix('admin')->middleware('auth')->group(function () {
    Route::resource('posts', AdminPostController::class);
    Route::resource('articles', SplitAdminPostController::class);
    Route::resource('notes', RouteOnlyPostController::class)->only(['index', 'store']);
});
PHP
        );
        $coveredController = new ScanTarget(
            'app/Http/Controllers/Admin/AdminPostController.php',
            'app/Http/Controllers/Admin/AdminPostController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers\Admin;

class AdminPostController
{
    public function __construct()
    {
        $this->middleware('role:admin')->only(['index', 'create', 'store', 'edit', 'update', 'destroy']);
    }

    public function index() {}
    public function create() {}
    public function store() {}
    public function edit() {}
    public function update() {}
    public function destroy() {}
}
PHP
        );
        $splitController = new ScanTarget(
            'app/Http/Controllers/Admin/SplitAdminPostController.php',
            'app/Http/Controllers/Admin/SplitAdminPostController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers\Admin;

class SplitAdminPostController
{
    public function __construct()
    {
        $this->middleware('role:admin')->only(['index', 'create', 'store']);
        $this->middleware('can:manage-posts')->only(['edit', 'update', 'destroy']);
    }

    public function index() {}
    public function create() {}
    public function store() {}
    public function edit() {}
    public function update() {}
    public function destroy() {}
}
PHP
        );
        $routeOnlyController = new ScanTarget(
            'app/Http/Controllers/Admin/RouteOnlyPostController.php',
            'app/Http/Controllers/Admin/RouteOnlyPostController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers\Admin;

class RouteOnlyPostController
{
    public function __construct()
    {
        $this->middleware('role:admin')->only(['index', 'store']);
    }

    public function index() {}
    public function store() {}
    public function destroy() {}
}
PHP
        );

        // Safe: all active resource actions are protected by admin middleware via ->only([...])
        $this->assertSame(
            [],
            $this->scanTargets([$routesAllCovered, $coveredController, $splitController, $routeOnlyController], ['AUTH_UNPROTECTED_ROUTE'])
        );

        // Vulnerable #1: ->only(['destroy']) protects only 1 of 6 actions; index/store/update remain bare auth
        $routesPartial = new ScanTarget(
            'routes/web.php',
            'routes/web.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Controllers\Admin\PartialAdminPostController;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Auth::routes();

Route::prefix('admin')->middleware('auth')->group(function () {
    Route::resource('posts', PartialAdminPostController::class);
});
PHP
        );
        $partialController = new ScanTarget(
            'app/Http/Controllers/Admin/PartialAdminPostController.php',
            'app/Http/Controllers/Admin/PartialAdminPostController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers\Admin;

class PartialAdminPostController
{
    public function __construct()
    {
        $this->middleware('role:admin')->only(['destroy']);
    }

    public function index() {}
    public function create() {}
    public function store() {}
    public function edit() {}
    public function update() {}
    public function destroy() {}
}
PHP
        );

        $partialFindings = $this->scanTargets([$routesPartial, $partialController], ['AUTH_UNPROTECTED_ROUTE']);
        $this->assertCount(1, $partialFindings);
        $this->assertSame(Severity::CRITICAL, $partialFindings[0]->severity->value);

        // Vulnerable #2: ->except(['index']) leaves index() unprotected under bare auth
        $routesExcept = new ScanTarget(
            'routes/web.php',
            'routes/web.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use App\Http\Controllers\Admin\ExceptAdminPostController;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Auth::routes();

Route::prefix('admin')->middleware('auth')->group(function () {
    Route::resource('posts', ExceptAdminPostController::class);
});
PHP
        );
        $exceptController = new ScanTarget(
            'app/Http/Controllers/Admin/ExceptAdminPostController.php',
            'app/Http/Controllers/Admin/ExceptAdminPostController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers\Admin;

class ExceptAdminPostController
{
    public function __construct()
    {
        $this->middleware('role:admin')->except(['index']);
    }

    public function index() {}
    public function store() {}
    public function destroy() {}
}
PHP
        );

        $exceptFindings = $this->scanTargets([$routesExcept, $exceptController], ['AUTH_UNPROTECTED_ROUTE']);
        $this->assertCount(1, $exceptFindings);
        $this->assertSame(Severity::CRITICAL, $exceptFindings[0]->severity->value);
    }

    public function testAssignmentInConditionAuthSecretAndParamGetenvBypasses(): void
    {
        // Vulnerable: auth/secret/token/key/signature variables, auth contexts (authorize/verify/authenticate/check),
        // and already-defined parameter overwrites with getenv()/filter_var() MUST be caught as HIGH CWE-481
        $vuln = new ScanTarget(
            'app/Services/WebhookAuthService.php',
            'app/Services/WebhookAuthService.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Services;

class WebhookAuthService
{
    public function authorize(string $secret): bool
    {
        if ($secret = getenv('WEBHOOK_SECRET')) {
            return true;
        }
        return false;
    }

    public function verifyApiKey(string $apiKey): bool
    {
        if ($apiKey = getenv('APP_API_KEY')) {
            return true;
        }
        return false;
    }

    public function authenticate(string $bearerToken): bool
    {
        if ($bearerToken = getenv('SERVICE_TOKEN')) {
            return true;
        }
        return false;
    }

    public function checkWebhook(string $header): bool
    {
        if ($header = getenv('WEBHOOK_HEADER')) {
            return true;
        }
        return false;
    }

    public function process(string $raw, string $expectedCode): bool
    {
        if ($webhookSecret = getenv('WEBHOOK_SECRET')) {
            return true;
        }
        if ($userToken = filter_var($raw, FILTER_DEFAULT)) {
            return true;
        }
        if ($expectedSignature = getenv('HMAC_SIGNATURE')) {
            return true;
        }
        if ($hmac = getenv('HMAC_KEY')) {
            return true;
        }
        if ($otp = filter_var($raw, FILTER_VALIDATE_INT)) {
            return true;
        }
        if ($expectedCode = getenv('EXPECTED_CODE')) {
            return true;
        }
        return false;
    }
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_ASSIGNMENT_IN_CONDITION']);
        $this->assertCount(10, $vulnFindings);
        foreach ($vulnFindings as $finding) {
            $this->assertSame(Severity::HIGH, $finding->severity->value);
            $this->assertSame('CWE-481', $finding->cwe);
        }

        // Safe: in-place parameter parse/validate (`parse_url`, `filter_var`, `realpath`) and local non-auth vars
        // (including words like $monkey / $design that merely contain 'key' / 'sig' as non-word substrings)
        $safe = new ScanTarget(
            'app/Console/Commands/SafeParserIdioms.php',
            'app/Console/Commands/SafeParserIdioms.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Console\Commands;

class SafeParserIdioms
{
    public function handle(string $url, string $email, string $path): void
    {
        if (! $url = parse_url($url)) {
            return;
        }
        if (! $email = filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return;
        }
        if (! $path = realpath($path)) {
            return;
        }

        $monkey = '';
        if ($monkey = getenv('APP_MASCOT')) {
            // ok - not an auth variable or parameter
        }
        $design = '';
        if ($design = getenv('APP_THEME')) {
            // ok - not an auth variable or parameter
        }
    }
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['PHP_ASSIGNMENT_IN_CONDITION']));
    }

    public function testLivewireBladeLargeTemplateNoJitExhaustionAndSvgPlaceholderNoCrash(): void
    {
        $component = new ScanTarget(
            'app/Livewire/RichNotice.php',
            'app/Livewire/RichNotice.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Livewire;

use Livewire\Component;

class RichNotice extends Component
{
    public $html = '';
    public $icon = 'heroicon-o-bell';
    public $linkUrl = '';

    public function render()
    {
        return view('livewire.rich-notice');
    }
}
PHP
        );

        // Include stray unclosed `{!! syntax` + 30KB HTML filler + real `{!! $html !!}` + `@svg(/* $icon */ ...)` placeholder + large `href="{{ $linkUrl }}"`
        $largeBlade = new ScanTarget(
            'resources/views/livewire/rich-notice.blade.php',
            'resources/views/livewire/rich-notice.blade.php',
            TargetType::sourceFile(),
            'blade',
            "<p>Note: use {!! syntax and <a href=\"{{ unclosed</p>\n"
            . str_repeat("<div class=\"filler\">Static content block for large Blade template test.</div>\n", 450)
            . "<div>{!! \$html !!}</div>\n"
            . "@svg(/* \$icon */ ...)\n"
            . "<a href=\"{{ \$linkUrl }}\">Visit</a>\n"
        );

        $findings = $this->scanTargets([$component, $largeBlade], ['LARAVEL_INERTIA_LIVEWIRE']);
        $this->assertSame(PREG_NO_ERROR, preg_last_error());

        $flaggedProps = array_map(static function (Finding $f): string {
            return (string) ($f->metadata['property'] ?? '');
        }, $findings);
        $this->assertContains('html', $flaggedProps, 'Large Blade template with stray unclosed `{!!` must still detect real `{!! $html !!}` XSS.');
        $this->assertContains('linkUrl', $flaggedProps, 'Large Blade template with stray unclosed `{{` must still detect real `href="{{ $linkUrl }}"`.');
        $this->assertNotContains('icon', $flaggedProps, 'Variadic placeholder `@svg(/* $icon */ ...)` must not crash or false-positive.');
    }

    /**
     * @param list<ScanTarget> $targets
     * @param list<string> $onlyRules
     * @return list<Finding>
     */
    private function scanTargets(array $targets, array $onlyRules): array
    {
        $config = Config::fromArray(['only_rules' => $onlyRules]);
        $engine = new ScannerEngine(DefaultRuleSet::createRegistry());

        return $engine->scan($targets, $config)->findings;
    }
}
