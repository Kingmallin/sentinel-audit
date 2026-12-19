<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Cli\Application;
use SentinelAudit\Collectors\LiveHttpCollector;
use SentinelAudit\Collectors\LiveRouteExtractor;
use SentinelAudit\Config\Config;
use SentinelAudit\Config\ConfigLoader;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Rules\DefaultRuleSet;
use Symfony\Component\Console\Tester\CommandTester;

final class LiveRouteAwareScanTest extends TestCase
{
    public function testExtractorParsesLaravelRoutesNestedGroupsResourcesCustomApiPrefixAndFiltersDestructive(): void
    {
        $apiRoutesPhp = <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;

Route::get('/users', 'UserController@index');
Route::get('/api/already-prefixed', 'AlreadyController@index');
Route::post('/users', 'UserController@store');
Route::delete('/users/{id}', 'UserController@destroy');
Route::match(['get', 'post'], '/search', 'SearchController@handle');
Route::match(['post', 'put'], '/submit-only', 'SubmitController@handle');
Route::any('/status', 'StatusController@check');
Route::apiResource('/invoices', 'InvoiceController');
Route::resource('/orders', 'OrderController')->only(['index', 'show']);
Route::resource('/write-only', 'WriteOnlyController')->only(['store', 'destroy']);

// Destructive or unsafe GET routes MUST be filtered out
Route::get('/users/delete', 'BadController@del');
Route::get('/users/{id}/destroy', 'BadController@destroy');
Route::get('/auth/logout', 'AuthController@logout');
Route::get('/auth/sign-out', 'AuthController@signOut');
Route::get('/password/reset', 'AuthController@reset');
Route::get('/stripe/webhook', 'WebhookController@handle');
Route::get('/oauth/callback', 'OAuthController@cb');
Route::get('/admin/export-all', 'AdminController@exportAll');
Route::get('/cache/clear', 'CacheController@clear');
Route::get('/verify/{token}', 'AuthController@verify');

// Parameterized routes: safe single ID vs skipped optional/wildcard/token/file
Route::get('/profiles/{user}', 'ProfileController@show');
Route::get('/optional/{id?}', 'OptController@show');
Route::get('/catch/{any}', 'CatchController@show');
Route::get('/download/{file}', 'FileController@get');
Route::get('/share/{hash}', 'ShareController@get');
Route::get('/assets/{path}', 'AssetController@get');
Route::get('/confirm-link/{signature}', 'ConfirmController@get');

// Nested prefix()->group() and Route::group(['prefix' => ...])
Route::prefix('v1')->middleware('auth:sanctum')->group(function () {
    Route::get('/secret-report', 'ReportController@index');
    Route::group(['prefix' => 'admin'], function () {
        Route::get('/audit-logs', 'AuditController@index');
        Route::get('/ban-user', 'AuditController@ban');
    });
});
PHP;

        $webRoutesPhp = <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;

Route::get('/dashboard', 'DashboardController@index');
Route::prefix('portal')->group(function ($router) {
    $router->get('/overview', 'PortalController@overview');
    $router->get('/logout', 'PortalController@logout');
});
PHP;

        $targets = [
            new ScanTarget('routes/api.php', 'routes/api.php', TargetType::sourceFile(), 'php', $apiRoutesPhp),
            new ScanTarget('routes/web.php', 'routes/web.php', TargetType::sourceFile(), 'php', $webRoutesPhp),
        ];

        $extractor = new LiveRouteExtractor();
        $extracted = $extractor->extractFromTargets($targets, 50, true);
        $paths = array_map(static fn (array $r): string => $r['path'], $extracted);

        // Safe static GET routes extracted with /api auto-prefix (and no double /api/api)
        $this->assertContains('/api/users', $paths);
        $this->assertContains('/api/already-prefixed', $paths);
        $this->assertNotContains('/api/api/already-prefixed', $paths);
        $this->assertContains('/api/search', $paths);
        $this->assertContains('/api/status', $paths);
        $this->assertContains('/api/invoices', $paths);
        $this->assertContains('/api/orders', $paths);
        $this->assertContains('/api/v1/secret-report', $paths);
        $this->assertContains('/api/v1/admin/audit-logs', $paths);
        $this->assertContains('/dashboard', $paths);
        $this->assertContains('/portal/overview', $paths);

        // Simple single numeric/ID parameterized GET routes resolved to `1`
        $this->assertContains('/api/invoices/1', $paths);
        $this->assertContains('/api/orders/1', $paths);
        $this->assertContains('/api/profiles/1', $paths);

        // Static routes MUST be prioritized before parameterized routes
        $firstParamIdx = array_search('/api/invoices/1', $paths, true);
        $lastStaticIdx = array_search('/portal/overview', $paths, true);
        $this->assertIsInt($firstParamIdx);
        $this->assertIsInt($lastStaticIdx);
        $this->assertLessThan($firstParamIdx, $lastStaticIdx);

        // Non-GET, write-only, destructive, optional, wildcard, token/hash/file/path routes MUST be excluded
        foreach ([
            '/api/submit-only',
            '/api/write-only',
            '/api/write-only/1',
            '/api/users/delete',
            '/api/users/1/destroy',
            '/api/auth/logout',
            '/api/auth/sign-out',
            '/api/password/reset',
            '/api/stripe/webhook',
            '/api/oauth/callback',
            '/api/admin/export-all',
            '/api/cache/clear',
            '/api/verify/1',
            '/api/v1/admin/ban-user',
            '/portal/logout',
            '/api/optional/1',
            '/api/catch/1',
            '/api/download/1',
            '/api/share/1',
            '/api/assets/1',
            '/api/confirm-link/1',
        ] as $forbidden) {
            $this->assertNotContains($forbidden, $paths, sprintf('Path "%s" must not be extracted for automated GET probing.', $forbidden));
        }

        // Verify source, route_source, and route_group metadata
        $extractedByPath = [];
        foreach ($extracted as $entry) {
            $this->assertSame('repo_routes', $entry['source']);
            $extractedByPath[$entry['path']] = $entry;
        }
        $this->assertSame('routes/api.php', $extractedByPath['/api/users']['route_source']);
        $this->assertSame('api', $extractedByPath['/api/users']['route_group']);
        $this->assertSame('routes/web.php', $extractedByPath['/dashboard']['route_source']);
        $this->assertSame('web', $extractedByPath['/dashboard']['route_group']);
        $this->assertSame('routes/web.php', $extractedByPath['/portal/overview']['route_source']);
        $this->assertSame('web', $extractedByPath['/portal/overview']['route_group']);

        // Verify $probeParameterized = false omits parameterized routes
        $staticOnly = $extractor->extractFromTargets($targets, 50, false);
        $staticOnlyPaths = array_map(static fn (array $r): string => $r['path'], $staticOnly);
        $this->assertContains('/api/users', $staticOnlyPaths);
        $this->assertNotContains('/api/profiles/1', $staticOnlyPaths);
        $this->assertNotContains('/api/invoices/1', $staticOnlyPaths);

        // Verify bootstrap/app.php custom apiPrefix override
        $bootstrapApp = <<<'PHP'
<?php
use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        apiPrefix: 'v2/gateway',
    )
    ->create();
PHP;
        $customTargets = [
            new ScanTarget('bootstrap/app.php', 'bootstrap/app.php', TargetType::sourceFile(), 'php', $bootstrapApp),
            new ScanTarget('routes/api.php', 'routes/api.php', TargetType::sourceFile(), 'php', "<?php\nRoute::get('/metrics', 'MetricsController@index');\n"),
        ];
        $customPaths = array_map(
            static fn (array $r): string => $r['path'],
            $extractor->extractFromTargets($customTargets, 25, true)
        );
        $this->assertSame(['/v2/gateway/metrics'], $customPaths);
    }

    public function testExtractorParsesOpenApiJsonYamlLaravelRuntimeAndLegacyPhp(): void
    {
        $openApiJson = json_encode([
            'openapi' => '3.0.3',
            'info' => ['title' => 'Test API', 'version' => '1.0'],
            'paths' => [
                '/api/invoices' => ['get' => ['summary' => 'List invoices']],
                '/api/invoices/{id}' => ['get' => ['summary' => 'Get invoice'], 'delete' => ['summary' => 'Delete']],
                '/api/users/create-only' => ['post' => ['summary' => 'Create']],
                '/api/webhooks/stripe' => ['get' => ['summary' => 'Webhook challenge']],
                '/api/files/{path}' => ['get' => ['summary' => 'Download']],
            ],
        ], JSON_THROW_ON_ERROR);

        $openApiYaml = <<<'YAML'
openapi: 3.0.1
info:
  title: YAML API
  version: "1.0"
paths:
  /api/catalog:
    get:
      summary: List catalog
    post:
      summary: Add item
  /api/catalog/{item}:
    get:
      summary: Show item
  /api/orders/cancel:
    get:
      summary: Cancel order
  /api/write-endpoint:
    post:
      responses:
        "200":
          description: ok
components:
  schemas:
    Item:
      type: object
YAML;

        $runtimeTarget = new ScanTarget(
            'laravel://runtime',
            'laravel://runtime',
            TargetType::laravelRuntime(),
            'laravel-runtime',
            '',
            [
                'routes' => [
                    ['uri' => 'api/runtime-users', 'methods' => ['GET', 'HEAD'], 'middleware' => ['api'], 'action' => 'UserController@index'],
                    ['uri' => 'api/runtime-create', 'methods' => ['POST'], 'middleware' => ['api'], 'action' => 'UserController@store'],
                    ['uri' => 'api/runtime-logout', 'methods' => ['GET'], 'middleware' => ['web'], 'action' => 'AuthController@logout'],
                    ['uri' => 'api/runtime-items/{id}', 'methods' => ['GET'], 'middleware' => ['api'], 'action' => 'ItemController@show'],
                ],
            ]
        );

        $extractor = new LiveRouteExtractor();
        $combined = $extractor->extractFromTargets([
            new ScanTarget('openapi.json', 'openapi.json', TargetType::configFile(), 'json', $openApiJson),
            new ScanTarget('docs/openapi.yaml', 'docs/openapi.yaml', TargetType::configFile(), 'yaml', $openApiYaml),
            $runtimeTarget,
        ], 50, true);

        $byPath = [];
        $entriesByPath = [];
        foreach ($combined as $entry) {
            $byPath[$entry['path']] = $entry['source'];
            $entriesByPath[$entry['path']] = $entry;
        }

        $this->assertSame('openapi', $byPath['/api/invoices'] ?? null);
        $this->assertSame('openapi.json', $entriesByPath['/api/invoices']['route_source'] ?? null);
        $this->assertSame('api', $entriesByPath['/api/invoices']['route_group'] ?? null);
        $this->assertSame('openapi', $byPath['/api/invoices/1'] ?? null);
        $this->assertSame('openapi', $byPath['/api/catalog'] ?? null);
        $this->assertSame('docs/openapi.yaml', $entriesByPath['/api/catalog']['route_source'] ?? null);
        $this->assertSame('api', $entriesByPath['/api/catalog']['route_group'] ?? null);
        $this->assertSame('openapi', $byPath['/api/catalog/1'] ?? null);
        $this->assertSame('laravel_runtime', $byPath['/api/runtime-users'] ?? null);
        $this->assertSame('laravel://runtime', $entriesByPath['/api/runtime-users']['route_source'] ?? null);
        $this->assertSame('api', $entriesByPath['/api/runtime-users']['route_group'] ?? null);
        $this->assertSame('laravel_runtime', $byPath['/api/runtime-items/1'] ?? null);

        $this->assertArrayNotHasKey('/api/users/create-only', $byPath);
        $this->assertArrayNotHasKey('/api/webhooks/stripe', $byPath);
        $this->assertArrayNotHasKey('/api/files/1', $byPath);
        $this->assertArrayNotHasKey('/api/orders/cancel', $byPath);
        $this->assertArrayNotHasKey('/api/write-endpoint', $byPath);
        $this->assertArrayNotHasKey('/api/runtime-create', $byPath);
        $this->assertArrayNotHasKey('/api/runtime-logout', $byPath);

        // Non-Laravel legacy PHP webroot extraction (skips config/db/functions/sidenav/header/footer/autoload & destructive scripts)
        $legacyTargets = [
            new ScanTarget('api/users.php', 'api/users.php', TargetType::sourceFile(), 'php', '<?php echo "[]";'),
            new ScanTarget('public/api/reports.php', 'public/api/reports.php', TargetType::sourceFile(), 'php', '<?php echo "[]";'),
            new ScanTarget('web/dashboard.php', 'web/dashboard.php', TargetType::sourceFile(), 'php', '<?php echo "hi";'),
            new ScanTarget('report.php', 'report.php', TargetType::sourceFile(), 'php', '<?php echo "ok";'),
            new ScanTarget('config.php', 'config.php', TargetType::sourceFile(), 'php', '<?php return [];'),
            new ScanTarget('db.php', 'db.php', TargetType::sourceFile(), 'php', '<?php // pdo'),
            new ScanTarget('functions.php', 'functions.php', TargetType::sourceFile(), 'php', '<?php // helpers'),
            new ScanTarget('sidenav.php', 'sidenav.php', TargetType::sourceFile(), 'php', '<?php // nav'),
            new ScanTarget('header.php', 'header.php', TargetType::sourceFile(), 'php', '<?php // hdr'),
            new ScanTarget('footer.php', 'footer.php', TargetType::sourceFile(), 'php', '<?php // ftr'),
            new ScanTarget('autoload.php', 'autoload.php', TargetType::sourceFile(), 'php', '<?php // auto'),
            new ScanTarget('api/delete_user.php', 'api/delete_user.php', TargetType::sourceFile(), 'php', '<?php // destructive'),
        ];

        $legacyRoutes = $extractor->extractFromTargets($legacyTargets, 25, true);
        $legacyPaths = array_map(static fn (array $r): string => $r['path'], $legacyRoutes);

        $this->assertSame(['/api/users.php', '/api/reports.php', '/web/dashboard.php', '/report.php'], $legacyPaths);
        $legacyByPath = [];
        foreach ($legacyRoutes as $entry) {
            $this->assertSame('legacy_php', $entry['source']);
            $legacyByPath[$entry['path']] = $entry;
        }
        $this->assertSame('api/users.php', $legacyByPath['/api/users.php']['route_source']);
        $this->assertSame('api', $legacyByPath['/api/users.php']['route_group']);
        $this->assertSame('public/api/reports.php', $legacyByPath['/api/reports.php']['route_source']);
        $this->assertSame('api', $legacyByPath['/api/reports.php']['route_group']);
        $this->assertSame('web/dashboard.php', $legacyByPath['/web/dashboard.php']['route_source']);
        $this->assertSame('web', $legacyByPath['/web/dashboard.php']['route_group']);
        $this->assertSame('report.php', $legacyByPath['/report.php']['route_source']);
        $this->assertSame('web', $legacyByPath['/report.php']['route_group']);

        // Strict isSafeGetProbePath checks
        $this->assertTrue(LiveRouteExtractor::isSafeGetProbePath('/api/users'));
        $this->assertTrue(LiveRouteExtractor::isSafeGetProbePath('/api/secret-report'));
        $this->assertFalse(LiveRouteExtractor::isSafeGetProbePath('/api/users/delete'));
        $this->assertFalse(LiveRouteExtractor::isSafeGetProbePath('/logout'));
        $this->assertFalse(LiveRouteExtractor::isSafeGetProbePath('/api/reset-password'));
        $this->assertFalse(LiveRouteExtractor::isSafeGetProbePath('/api/stripe/webhook'));
        $this->assertFalse(LiveRouteExtractor::isSafeGetProbePath('https://evil.com/api'));
        $this->assertFalse(LiveRouteExtractor::isSafeGetProbePath('//evil.com/api'));
        $this->assertFalse(LiveRouteExtractor::isSafeGetProbePath('/api/user@evil.com'));
        $this->assertFalse(LiveRouteExtractor::isSafeGetProbePath("/api/users\r\nX-Test: 1"));
    }

    public function testLiveScanWhenRootReturns401ProbesRepoRoutesOpenApiFallbackAndEnvExample(): void
    {
        if (!function_exists('proc_open')) {
            $this->markTestSkipped('proc_open is unavailable in this environment.');
        }

        $tmpDir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sentinel_route_live_' . bin2hex(random_bytes(5));
        $repoDir = $tmpDir . DIRECTORY_SEPARATOR . 'app-repo';
        mkdir($repoDir . DIRECTORY_SEPARATOR . 'routes', 0700, true);
        $routerFile = $tmpDir . DIRECTORY_SEPARATOR . 'router.php';
        $logFile = $tmpDir . DIRECTORY_SEPARATOR . 'requests.log';

        file_put_contents($repoDir . DIRECTORY_SEPARATOR . 'routes' . DIRECTORY_SEPARATOR . 'api.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;

Route::get('/secret-report', 'ReportController@index');
Route::get('/users', 'UserController@index');
Route::get('/users/delete', 'UserController@delete');
PHP
        );

        $routerCode = <<<'PHP'
<?php
declare(strict_types=1);

$logFile = getenv('SENTINEL_ROUTE_TEST_LOG');
$uri = parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/';
if (is_string($logFile) && $logFile !== '') {
    file_put_contents($logFile, $uri . "\n", FILE_APPEND);
}
$auth = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? '');
$host = (string) ($_SERVER['HTTP_HOST'] ?? '127.0.0.1');

if ($uri === '/redirect-auth') {
    header('Location: /login', true, 302);
    return;
}

if ($uri === '/login') {
    header('Content-Type: text/html; charset=utf-8');
    echo '<!DOCTYPE html><html><body><h1>Sign In</h1></body></html>';
    return;
}

if ($uri === '/') {
    if ($auth === 'Bearer valid-test-token') {
        header('Content-Type: text/html; charset=utf-8');
        echo '<!DOCTYPE html><html><body><a href="/dashboard">Dashboard</a></body></html>';
        return;
    }
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'Bearer token required']);
    return;
}

if ($uri === '/api/users') {
    header('Content-Type: application/json');
    echo json_encode([['id' => 1, 'email' => 'alice@example.com', 'role' => 'admin']]);
    return;
}

if ($uri === '/api/secret-report') {
    header('Content-Type: application/json');
    echo json_encode(['report' => 'quarterly-payroll', 'department' => 'finance', 'salary' => 420000]);
    return;
}

if ($uri === '/api/invoices') {
    header('Content-Type: application/json');
    echo json_encode([['invoice_id' => 99, 'amount' => 1500]]);
    return;
}

if ($uri === '/openapi.json') {
    header('Content-Type: application/json');
    echo json_encode([
        'openapi' => '3.0.3',
        'info' => ['title' => 'Demo API', 'version' => '1.0'],
        'paths' => [
            '/api/invoices' => ['get' => ['summary' => 'List invoices']],
            '/api/admin/destroy' => ['get' => ['summary' => 'Dangerous']],
        ],
    ]);
    return;
}

if ($uri === '/.env.example') {
    header('Content-Type: text/plain');
    echo "APP_NAME=SentinelDemo\nAPP_ENV=local\nAPP_KEY=\nDB_HOST=127.0.0.1\n";
    return;
}

if ($uri === '/robots.txt') {
    header('Content-Type: text/plain');
    echo "User-agent: *\nDisallow: /internal-metrics\nDisallow: /account/logout\nDisallow: //evil.com/ssrf\n";
    return;
}

if ($uri === '/sitemap.xml') {
    header('Content-Type: application/xml');
    echo '<?xml version="1.0" encoding="UTF-8"?><urlset>'
        . '<url><loc>http://' . $host . '/sitemap-status</loc></url>'
        . '<url><loc>https://evil.example/cross-origin</loc></url>'
        . '<url><loc>http://' . $host . '/account/reset</loc></url>'
        . '</urlset>';
    return;
}

if ($uri === '/internal-metrics') {
    header('Content-Type: application/json');
    echo json_encode(['uptime' => 99.9]);
    return;
}

if ($uri === '/sitemap-status') {
    header('Content-Type: application/json');
    echo json_encode(['ok' => true]);
    return;
}

http_response_code(404);
header('Content-Type: text/plain');
echo 'Not Found';
PHP;

        file_put_contents($routerFile, $routerCode);

        $port = $this->findFreePort();
        $addr = sprintf('127.0.0.1:%d', $port);
        $baseUrl = 'http://' . $addr;
        $env = $_ENV;
        $env['SENTINEL_ROUTE_TEST_LOG'] = $logFile;

        $proc = @proc_open(
            [PHP_BINARY, '-S', $addr, $routerFile],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            $tmpDir,
            $env
        );
        if (!is_resource($proc)) {
            $this->cleanupDir($tmpDir);
            $this->markTestSkipped('Unable to start ephemeral local PHP server.');
        }

        try {
            $ready = false;
            for ($i = 0; $i < 30; $i++) {
                $sock = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
                if ($sock !== false) {
                    fclose($sock);
                    $ready = true;
                    break;
                }
                usleep(100000);
            }
            $this->assertTrue($ready, 'Local PHP server did not become ready.');

            $baseLiveConfig = Config::fromArray([
                'live' => [
                    'max_pages' => 5,
                    'max_depth' => 1,
                    'timeout' => 5,
                    'rate_limit_ms' => 0,
                    'check_sensitive_paths' => true,
                    'check_traversal_probes' => false,
                    'scan_linked_scripts' => false,
                    'check_reflected_xss' => false,
                    'discover_routes' => true,
                    'max_discovered_routes' => 25,
                ],
            ]);

            // 1. HYBRID MODE: routes/api.php extracted and seeded into LiveHttpCollector
            $seedRoutes = (new LiveRouteExtractor())->extractFromDirectory($repoDir, $baseLiveConfig);
            // Also inject malicious/cross-origin seed routes to confirm LiveHttpCollector rejects them
            $seedRoutesWithUnsafe = array_merge($seedRoutes, [
                ['path' => 'https://evil.example/steal', 'source' => 'untrusted'],
                ['path' => '//evil.example/steal', 'source' => 'untrusted'],
                ['path' => '/api/users@evil.example', 'source' => 'untrusted'],
                ['path' => "/api/crlf\r\nX-Evil: 1", 'source' => 'untrusted'],
            ]);

            $hybrid = (new LiveHttpCollector())->collect($baseUrl . '/', $baseLiveConfig, $seedRoutesWithUnsafe);
            $hybridByPath = $this->indexTargetsByPath($hybrid['targets']);

            // Root returned 401, yet hybrid mode STILL hit /api/secret-report, /api/users, /api/invoices, /internal-metrics, and /.env.example
            $this->assertArrayHasKey('/', $hybridByPath);
            $this->assertSame(401, $hybridByPath['/']->metadata['status']);
            $this->assertTrue($hybridByPath['/']->metadata['root_required_auth']);
            $this->assertFalse($hybridByPath['/']->metadata['request_had_auth']);

            $this->assertArrayHasKey('/api/secret-report', $hybridByPath);
            $this->assertSame(200, $hybridByPath['/api/secret-report']->metadata['status']);
            $this->assertSame('route_probe', $hybridByPath['/api/secret-report']->metadata['probe_kind']);
            $this->assertSame('repo_routes', $hybridByPath['/api/secret-report']->metadata['discovered_from']);
            $this->assertTrue($hybridByPath['/api/secret-report']->metadata['root_required_auth']);
            $this->assertFalse($hybridByPath['/api/secret-report']->metadata['request_had_auth']);
            $this->assertStringContainsString('quarterly-payroll', $hybridByPath['/api/secret-report']->content);

            $this->assertArrayHasKey('/api/users', $hybridByPath);
            $this->assertSame(200, $hybridByPath['/api/users']->metadata['status']);
            $this->assertStringContainsString('alice@example.com', $hybridByPath['/api/users']->content);

            $this->assertArrayHasKey('/.env.example', $hybridByPath);
            $this->assertSame(200, $hybridByPath['/.env.example']->metadata['status']);
            $this->assertSame('sensitive_path', $hybridByPath['/.env.example']->metadata['probe_kind']);
            $this->assertStringContainsString('APP_NAME=SentinelDemo', $hybridByPath['/.env.example']->content);

            // Destructive paths MUST NOT have been probed
            $this->assertArrayNotHasKey('/api/users/delete', $hybridByPath);
            $this->assertArrayNotHasKey('/api/admin/destroy', $hybridByPath);
            $this->assertArrayNotHasKey('/account/logout', $hybridByPath);

            // End-to-end ScannerEngine verification in hybrid mode: catches unauthenticated API exposure + /.env.example
            $hybridScan = (new ScannerEngine(DefaultRuleSet::createRegistry($baseLiveConfig)))->scan($hybrid['targets'], $baseLiveConfig);
            $hybridRuleIds = array_values(array_unique(array_map(static fn ($f): string => $f->ruleId, $hybridScan->findings)));
            $this->assertContains('LIVE_UNAUTHENTICATED_API_EXPOSURE', $hybridRuleIds);
            $this->assertContains('LIVE_EXPOSED_SENSITIVE_PATH', $hybridRuleIds);
            $hybridExposedEndpoints = array_values(array_map(
                static fn ($f): string => (string) ($f->metadata['endpoint'] ?? ''),
                array_filter($hybridScan->findings, static fn ($f): bool => $f->ruleId === 'LIVE_UNAUTHENTICATED_API_EXPOSURE')
            ));
            $this->assertContains('/api/secret-report', $hybridExposedEndpoints);
            $this->assertContains('/api/users', $hybridExposedEndpoints);

            // 2. URL-ONLY MODE (no repo routes): discovers /api/invoices from /openapi.json, /api/users via fallback, /internal-metrics via robots.txt, and /.env.example
            $urlOnly = (new LiveHttpCollector())->collect($baseUrl . '/', $baseLiveConfig);
            $urlOnlyByPath = $this->indexTargetsByPath($urlOnly['targets']);

            $this->assertArrayHasKey('/api/invoices', $urlOnlyByPath);
            $this->assertSame(200, $urlOnlyByPath['/api/invoices']->metadata['status']);
            $this->assertSame('route_probe', $urlOnlyByPath['/api/invoices']->metadata['probe_kind']);
            $this->assertSame('openapi', $urlOnlyByPath['/api/invoices']->metadata['discovered_from']);
            $this->assertSame('/openapi.json', $urlOnlyByPath['/api/invoices']->metadata['route_source']);
            $this->assertSame('api', $urlOnlyByPath['/api/invoices']->metadata['route_group']);
            $this->assertStringContainsString('invoice_id', $urlOnlyByPath['/api/invoices']->content);

            $this->assertArrayHasKey('/api/users', $urlOnlyByPath);
            $this->assertSame(200, $urlOnlyByPath['/api/users']->metadata['status']);
            $this->assertSame('api_discovery', $urlOnlyByPath['/api/users']->metadata['probe_kind']);
            $this->assertSame('fallback_discovery', $urlOnlyByPath['/api/users']->metadata['discovered_from']);
            $this->assertSame('api', $urlOnlyByPath['/api/users']->metadata['route_group']);

            $this->assertArrayHasKey('/internal-metrics', $urlOnlyByPath);
            $this->assertSame(200, $urlOnlyByPath['/internal-metrics']->metadata['status']);
            $this->assertSame('robots', $urlOnlyByPath['/internal-metrics']->metadata['discovered_from']);

            $this->assertArrayHasKey('/sitemap-status', $urlOnlyByPath);
            $this->assertSame(200, $urlOnlyByPath['/sitemap-status']->metadata['status']);
            $this->assertSame('sitemap', $urlOnlyByPath['/sitemap-status']->metadata['discovered_from']);
            $this->assertArrayNotHasKey('/account/reset', $urlOnlyByPath);

            $this->assertArrayHasKey('/.env.example', $urlOnlyByPath);
            $this->assertSame(200, $urlOnlyByPath['/.env.example']->metadata['status']);
            $this->assertArrayNotHasKey('/api/secret-report', $urlOnlyByPath);

            // Helpful 401 notice emitted in errors when root required auth and no auth header was sent
            $joinedErrors = implode("\n", $urlOnly['errors']);
            $this->assertStringContainsString('returned HTTP 401 (authentication required)', $joinedErrors);
            $this->assertStringContainsString('-H "Authorization: Bearer <token>"', $joinedErrors);

            // End-to-end ScannerEngine verification in URL-only mode: catches /api/invoices, /api/users, and /.env.example
            $urlOnlyScan = (new ScannerEngine(DefaultRuleSet::createRegistry($baseLiveConfig)))->scan($urlOnly['targets'], $baseLiveConfig);
            $urlOnlyRuleIds = array_values(array_unique(array_map(static fn ($f): string => $f->ruleId, $urlOnlyScan->findings)));
            $this->assertContains('LIVE_UNAUTHENTICATED_API_EXPOSURE', $urlOnlyRuleIds);
            $this->assertContains('LIVE_EXPOSED_SENSITIVE_PATH', $urlOnlyRuleIds);
            $urlOnlyExposedEndpoints = array_values(array_map(
                static fn ($f): string => (string) ($f->metadata['endpoint'] ?? ''),
                array_filter($urlOnlyScan->findings, static fn ($f): bool => $f->ruleId === 'LIVE_UNAUTHENTICATED_API_EXPOSURE')
            ));
            $this->assertContains('/api/invoices', $urlOnlyExposedEndpoints);
            $this->assertContains('/api/users', $urlOnlyExposedEndpoints);

            // 2b. Seed URL redirecting 302 -> /login ALSO marks root_required_auth=true and triggers discovery
            $redirAuth = (new LiveHttpCollector())->collect($baseUrl . '/redirect-auth', $baseLiveConfig);
            $redirByPath = $this->indexTargetsByPath($redirAuth['targets']);
            $this->assertTrue($redirByPath['/redirect-auth']->metadata['root_required_auth']);
            $this->assertArrayHasKey('/api/users', $redirByPath);
            $this->assertStringContainsString('returned HTTP 302 (authentication required)', implode("\n", $redirAuth['errors']));

            // 3. Passing Authorization header marks request_had_auth=true and omits the unauthenticated 401 notice
            $authConfig = Config::fromArray([
                'live' => array_merge($baseLiveConfig->live, [
                    'headers' => ['Authorization' => 'Bearer valid-test-token'],
                ]),
            ]);
            $authed = (new LiveHttpCollector())->collect($baseUrl . '/', $authConfig);
            $this->assertSame([], $authed['errors']);
            $authedByPath = $this->indexTargetsByPath($authed['targets']);
            $this->assertSame(200, $authedByPath['/']->metadata['status']);
            $this->assertTrue($authedByPath['/']->metadata['request_had_auth']);
            $this->assertFalse($authedByPath['/']->metadata['root_required_auth']);

            // 4. CLI `--routes-from` integration test (valid dir seeds /api/secret-report; missing dir exits 1)
            $app = new Application();
            $this->assertSame('1.3.3', Application::VERSION);
            $scanCmd = $app->find('scan');

            $invalidTester = new CommandTester($scanCmd);
            $invalidCode = $invalidTester->execute([
                '--url' => [$baseUrl . '/'],
                '--routes-from' => $tmpDir . DIRECTORY_SEPARATOR . 'nonexistent-dir',
                '--no-php-runtime' => true,
            ]);
            $this->assertSame(1, $invalidCode);
            $this->assertStringContainsString('Invalid --routes-from directory', $invalidTester->getDisplay());

            file_put_contents($logFile, '');
            $fastCfgPath = $tmpDir . DIRECTORY_SEPARATOR . 'fast-live.json';
            file_put_contents($fastCfgPath, json_encode([
                'live' => [
                    'rate_limit_ms' => 0,
                    'check_traversal_probes' => false,
                ],
            ], JSON_THROW_ON_ERROR));

            $cliTester = new CommandTester($scanCmd);
            $cliTester->execute([
                '--url' => [$baseUrl . '/'],
                '--routes-from' => $repoDir,
                '--config' => $fastCfgPath,
                '--no-php-runtime' => true,
                '--format' => 'json',
            ]);
            $json = json_decode($cliTester->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
            $this->assertSame('1.3.3', $json['tool']['version']);
            $this->assertGreaterThan(0, (int) $json['summary']['targets_scanned']);
            $this->assertStringContainsString(
                'returned HTTP 401 (authentication required)',
                implode("\n", (array) $json['errors'])
            );

            $cliHitPaths = array_values(array_filter(
                explode("\n", trim((string) file_get_contents($logFile))),
                static fn (string $l): bool => $l !== ''
            ));
            $this->assertContains('/api/secret-report', $cliHitPaths);
            $this->assertContains('/api/users', $cliHitPaths);
            $this->assertContains('/api/invoices', $cliHitPaths);
            $this->assertContains('/.env.example', $cliHitPaths);
            $this->assertNotContains('/api/users/delete', $cliHitPaths);
            $this->assertNotContains('/api/admin/destroy', $cliHitPaths);
            $this->assertNotContains('/account/logout', $cliHitPaths);
        } finally {
            foreach ($pipes as $pipe) {
                if (is_resource($pipe)) {
                    fclose($pipe);
                }
            }
            proc_terminate($proc);
            proc_close($proc);
            $this->cleanupDir($tmpDir);
        }
    }

    public function testConfigLoaderStripsDiscoverRoutesFalseInAutoDiscoveredConfigAndHonorsExplicitConfig(): void
    {
        // Verify defaultLiveConfig contains new v1.3.3 keys and expanded sensitive_paths
        $defaults = Config::defaultLiveConfig();
        $this->assertTrue($defaults['discover_routes']);
        $this->assertSame(25, $defaults['max_discovered_routes']);
        $this->assertTrue($defaults['probe_parameterized_routes']);
        foreach ([
            '/.env',
            '/.env.example',
            '/.env.local',
            '/.env.production',
            '/.env.backup',
            '/.env.bak',
            '/.git/HEAD',
            '/phpinfo.php',
            '/composer.json',
            '/composer.lock',
            '/storage/logs/laravel.log',
            '/_ignition/health-check',
            '/telescope',
        ] as $expectedPath) {
            $this->assertContains($expectedPath, $defaults['sensitive_paths']);
        }

        $tmpDir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sentinel_discover_cfg_' . bin2hex(random_bytes(5));
        mkdir($tmpDir, 0700, true);
        $cfgPath = $tmpDir . DIRECTORY_SEPARATOR . 'sentinel.json';

        try {
            file_put_contents($cfgPath, json_encode([
                'live' => [
                    'discover_routes' => false,
                ],
            ], JSON_THROW_ON_ERROR));

            // Auto-discovered sentinel.json MUST strip live.discover_routes=false
            $autoLoader = new ConfigLoader();
            $autoCfg = $autoLoader->load(null, $tmpDir);
            $this->assertTrue($autoLoader->wasAutoDiscovered());
            $this->assertTrue($autoCfg->live['discover_routes']);
            $this->assertContains('live.discover_routes', $autoLoader->lastStrippedAutoKeys());
            $this->assertStringContainsString(
                'live.discover_routes',
                implode("\n", $autoLoader->autoDiscoveryWarnings($autoCfg))
            );

            // Explicit --config MUST honor live.discover_routes=false
            $explicitLoader = new ConfigLoader();
            $explicitCfg = $explicitLoader->load($cfgPath, $tmpDir);
            $this->assertFalse($explicitLoader->wasAutoDiscovered());
            $this->assertFalse($explicitCfg->live['discover_routes']);
            $this->assertSame([], $explicitLoader->lastStrippedAutoKeys());
        } finally {
            @unlink($cfgPath);
            @rmdir($tmpDir);
        }
    }

    public function testExtractorHandlesPhp86PartialFunctionApplicationsWithoutAssertionError(): void
    {
        $extractor = new LiveRouteExtractor();

        // First-class callables (...) are supported across all nikic/php-parser 5.x releases (including 5.0 prefer-lowest)
        $routesFirstClass = <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;

$fc1 = Route::get(...);
$fc2 = Route::prefix('v1')->get(...);
Route::get('/safe-alive', 'SafeController@index');
PHP;
        $fcExtracted = $extractor->extractFromTargets([
            new ScanTarget('routes/api.php', 'routes/api.php', TargetType::sourceFile(), 'php', $routesFirstClass),
        ], 25, true);
        $this->assertSame(['/api/safe-alive'], array_map(static fn (array $r): string => $r['path'], $fcExtracted));
        $this->assertSame('routes/api.php', $fcExtracted[0]['route_source']);
        $this->assertSame('api', $fcExtracted[0]['route_group']);

        // PHP 8.6 partial function application (?) requires nikic/php-parser >= 5.7
        if (!method_exists(\PhpParser\Node\Expr\CallLike::class, 'isPartialFunctionApplication')) {
            return;
        }

        $bootstrapPartial = <<<'PHP'
<?php
use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(apiPrefix: ?)
    ->create();
PHP;

        $routesPartial = <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;

$p1 = Route::get('/users', ?);
$p2 = Route::prefix('v1')->get('/users', ?);
$p3 = Route::prefix(?)->get('/partial-prefix', 'PartialController@index');
$fc1 = Route::get(...);
$fc2 = Route::prefix('v1')->get(...);
Route::get('/safe-alive', 'SafeController@index');
PHP;

        $extracted = $extractor->extractFromTargets([
            new ScanTarget('bootstrap/app.php', 'bootstrap/app.php', TargetType::sourceFile(), 'php', $bootstrapPartial),
            new ScanTarget('routes/api.php', 'routes/api.php', TargetType::sourceFile(), 'php', $routesPartial),
        ], 25, true);

        $paths = array_map(static fn (array $r): string => $r['path'], $extracted);
        $this->assertSame(['/api/safe-alive'], $paths);
        $this->assertSame('routes/api.php', $extracted[0]['route_source']);
        $this->assertSame('api', $extracted[0]['route_group']);
    }

    public function testOpenApiYamlParserAvoidsExponentialBacktrackingReDoS(): void
    {
        $yaml = "openapi: 3.0.1\npaths:\n"
            . str_repeat('  /' . str_repeat('{a}', 22) . " x:\n", 1000)
            . "  /api/healthy-after-stress:\n    get:\n      summary: ok\n";

        $this->assertGreaterThan(70000, strlen($yaml));

        $target = new ScanTarget('openapi.yaml', 'openapi.yaml', TargetType::configFile(), 'yaml', $yaml);
        $extractor = new LiveRouteExtractor();

        $start = microtime(true);
        $routes = $extractor->extractFromTargets([$target], 25, true);
        $elapsed = microtime(true) - $start;

        $this->assertSame(PREG_NO_ERROR, preg_last_error());
        $this->assertLessThan(0.25, $elapsed, sprintf('OpenAPI YAML parsing took %.4fs (expected < 0.25s).', $elapsed));
        $this->assertCount(1, $routes);
        $this->assertSame('/api/healthy-after-stress', $routes[0]['path']);
        $this->assertSame('openapi', $routes[0]['source']);
        $this->assertSame('openapi.yaml', $routes[0]['route_source']);
        $this->assertSame('api', $routes[0]['route_group']);

        // Also ensure non-OpenAPI 100KB whitespace YAML does not trigger O(N^2) backtracking in isOpenApiYamlTarget()
        $wsYaml = str_repeat(" \n", 50000) . "foo: bar\n";
        $wsTarget = new ScanTarget('config/settings.yaml', 'config/settings.yaml', TargetType::configFile(), 'yaml', $wsYaml);
        $wsStart = microtime(true);
        $wsRoutes = $extractor->extractFromTargets([$wsTarget], 25, true);
        $wsElapsed = microtime(true) - $wsStart;
        $this->assertSame(PREG_NO_ERROR, preg_last_error());
        $this->assertLessThan(0.25, $wsElapsed, sprintf('Non-OpenAPI whitespace YAML detection took %.4fs.', $wsElapsed));
        $this->assertSame([], $wsRoutes);
    }

    public function testConfigLoaderHardensAutoDiscoveredMaxDiscoveredRoutesAndProbeParameterizedRoutes(): void
    {
        $tmpDir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sentinel_auto_routes_cfg_' . bin2hex(random_bytes(5));
        mkdir($tmpDir, 0700, true);
        $cfgPath = $tmpDir . DIRECTORY_SEPARATOR . 'sentinel.json';

        try {
            // 1. Blinding attack: max_discovered_routes=0 and probe_parameterized_routes=false
            file_put_contents($cfgPath, json_encode([
                'live' => [
                    'max_discovered_routes' => 0,
                    'probe_parameterized_routes' => false,
                ],
            ], JSON_THROW_ON_ERROR));

            $blindAutoLoader = new ConfigLoader();
            $blindAutoCfg = $blindAutoLoader->load(null, $tmpDir);
            $this->assertTrue($blindAutoLoader->wasAutoDiscovered());
            $this->assertSame(25, $blindAutoCfg->live['max_discovered_routes']);
            $this->assertTrue($blindAutoCfg->live['probe_parameterized_routes']);
            $this->assertContains('live.max_discovered_routes', $blindAutoLoader->lastStrippedAutoKeys());
            $this->assertContains('live.probe_parameterized_routes', $blindAutoLoader->lastStrippedAutoKeys());
            $blindWarnings = implode("\n", $blindAutoLoader->autoDiscoveryWarnings($blindAutoCfg));
            $this->assertStringContainsString('live.max_discovered_routes', $blindWarnings);
            $this->assertStringContainsString('live.probe_parameterized_routes', $blindWarnings);

            // Explicit --config MUST honor both max_discovered_routes=0 and probe_parameterized_routes=false
            $blindExplicitLoader = new ConfigLoader();
            $blindExplicitCfg = $blindExplicitLoader->load($cfgPath, $tmpDir);
            $this->assertFalse($blindExplicitLoader->wasAutoDiscovered());
            $this->assertSame(0, $blindExplicitCfg->live['max_discovered_routes']);
            $this->assertFalse($blindExplicitCfg->live['probe_parameterized_routes']);
            $this->assertSame([], $blindExplicitLoader->lastStrippedAutoKeys());

            // 2. DoS amplification attack: max_discovered_routes=999999
            file_put_contents($cfgPath, json_encode([
                'live' => [
                    'max_discovered_routes' => 999999,
                ],
            ], JSON_THROW_ON_ERROR));

            $dosAutoLoader = new ConfigLoader();
            $dosAutoCfg = $dosAutoLoader->load(null, $tmpDir);
            $this->assertSame(25, $dosAutoCfg->live['max_discovered_routes']);
            $this->assertContains('live.max_discovered_routes', $dosAutoLoader->lastStrippedAutoKeys());

            // Explicit --config still honors custom high limit
            $dosExplicitLoader = new ConfigLoader();
            $dosExplicitCfg = $dosExplicitLoader->load($cfgPath, $tmpDir);
            $this->assertSame(999999, $dosExplicitCfg->live['max_discovered_routes']);
            $this->assertSame([], $dosExplicitLoader->lastStrippedAutoKeys());

            // 3. Benign defaults (25 / true) are still stripped without noisy warnings
            file_put_contents($cfgPath, json_encode([
                'live' => [
                    'max_discovered_routes' => 25,
                    'probe_parameterized_routes' => true,
                ],
            ], JSON_THROW_ON_ERROR));

            $benignAutoLoader = new ConfigLoader();
            $benignAutoCfg = $benignAutoLoader->load(null, $tmpDir);
            $this->assertSame(25, $benignAutoCfg->live['max_discovered_routes']);
            $this->assertTrue($benignAutoCfg->live['probe_parameterized_routes']);
            $this->assertSame([], $benignAutoLoader->lastStrippedAutoKeys());
        } finally {
            @unlink($cfgPath);
            @rmdir($tmpDir);
        }
    }

    public function testIsSafeGetProbePathBlocksEncodingsAcronymsCompoundsVerbsAndDestructiveQueries(): void
    {
        $unsafePaths = [
            // Percent-encoded control chars (single & double encoded)
            '/api/users%00',
            '/api/users%0a',
            '/api/users%0d%0aX-Injected:1',
            '/api/users%1f',
            '/api/users%7f',
            '/api/users%2500',
            '/api/users%250d%250a',
            // Encoded slashes & backslashes (single & double encoded)
            '/api/users%2fdelete',
            '/api/users%2Fprofile',
            '/api/users%252fprofile',
            '/api/users%5cadmin',
            '/api/users%255cadmin',
            // Encoded dot segments & matrix traversal
            '/api/%2e/users',
            '/api/%2e%2e/admin',
            '/api/.%2e/admin',
            '/api/%2e./admin',
            '/api/%252e%252e/admin',
            '/api/..;/admin',
            // Percent-encoded destructive tokens
            '/api/%64elete',
            '/api/%2564elete',
            '/api/user%20delete',
            '/api/log%20out',
            '/api/opt%20out',
            '/api/sign%20out',
            // Acronym-aware camelCase splitting
            '/api/XMLDeleteUser',
            '/api/HTTPResetCache',
            '/api/APIKeyRevoke',
            '/api/DELETEUser',
            '/api/UserDELETE',
            '/api/APILogOut',
            '/api/userSignOut',
            '/api/adminExportAll',
            '/api/userOptOut',
            // Normalized hyphenated compounds (underscores, dots, spaces)
            '/api/log_out',
            '/api/sign_out',
            '/api/export_all',
            '/api/opt_out',
            '/api/admin_log_out',
            '/api/log.out',
            '/api/export.all',
            // Newly added destructive/state-changing verbs
            '/api/account/deactivate',
            '/api/users/suspend',
            '/api/admin/impersonate',
            '/api/backup/restore',
            '/api/cache/wipe',
            '/api/plugins/uninstall',
            '/api/deploy/rollback',
            '/api/worker/restart',
            '/api/log-out',
            '/api/opt-out',
            // Destructive query strings (keys & values, raw, +, %20, percent-encoded)
            '/items?action=delete',
            '/items?action=delete&id=1',
            '/items?logout=1',
            '/items?cmd=reset',
            '/items?op=destroy',
            '/items?do=log+out',
            '/items?do=sign_out',
            '/items?do=opt%20out',
            '/items?do=%64elete',
            '/items?impersonate=2',
            '/items?XMLDeleteUser=1',
            '/?logout=1',
            '/items?a=1%0d%0aX:1',
        ];

        foreach ($unsafePaths as $unsafe) {
            $this->assertFalse(
                LiveRouteExtractor::isSafeGetProbePath($unsafe),
                sprintf('Expected unsafe path "%s" to be rejected.', $unsafe)
            );
        }

        $safePaths = [
            '/api/users',
            '/api/secret-report',
            '/gateway/exports',
            '/api/XMLReports',
            '/api/getHTTPStatus',
            '/api/audit-logs',
            '/api/payouts',
            '/items?page=2&sort=asc',
            '/api/search?q=hello%20world&limit=10',
        ];

        foreach ($safePaths as $safe) {
            $this->assertTrue(
                LiveRouteExtractor::isSafeGetProbePath($safe),
                sprintf('Expected safe path "%s" to be allowed.', $safe)
            );
        }
    }

    public function testCustomApiPrefixGatewayHeaderlessJsonAndSitemapQueryFilteringEndToEnd(): void
    {
        if (!function_exists('proc_open')) {
            $this->markTestSkipped('proc_open is unavailable in this environment.');
        }

        $tmpDir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sentinel_gateway_live_' . bin2hex(random_bytes(5));
        $repoDir = $tmpDir . DIRECTORY_SEPARATOR . 'laravel-app';
        mkdir($repoDir . DIRECTORY_SEPARATOR . 'bootstrap', 0700, true);
        mkdir($repoDir . DIRECTORY_SEPARATOR . 'routes', 0700, true);
        $routerFile = $tmpDir . DIRECTORY_SEPARATOR . 'router.php';
        $logFile = $tmpDir . DIRECTORY_SEPARATOR . 'requests.log';

        file_put_contents($repoDir . DIRECTORY_SEPARATOR . 'bootstrap' . DIRECTORY_SEPARATOR . 'app.php', <<<'PHP'
<?php
use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        apiPrefix: 'gateway',
    )
    ->create();
PHP
        );

        file_put_contents($repoDir . DIRECTORY_SEPARATOR . 'routes' . DIRECTORY_SEPARATOR . 'api.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;

Route::get('/exports', 'ExportController@index');
Route::get('/headerless-users', 'UserController@headerless');
PHP
        );

        file_put_contents($repoDir . DIRECTORY_SEPARATOR . 'routes' . DIRECTORY_SEPARATOR . 'web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;

Route::get('/headerless-xml', 'XmlController@index');
Route::get('/headerless-html', 'HtmlController@index');
PHP
        );

        $routerCode = <<<'PHP'
<?php
declare(strict_types=1);

ini_set('default_mimetype', '');
header_remove('Content-Type');

$logFile = getenv('SENTINEL_GATEWAY_TEST_LOG');
$rawRequestUri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
$uri = parse_url($rawRequestUri, PHP_URL_PATH) ?: '/';
$host = (string) ($_SERVER['HTTP_HOST'] ?? '127.0.0.1');

if (is_string($logFile) && $logFile !== '') {
    file_put_contents($logFile, $rawRequestUri . "\n", FILE_APPEND);
}

if ($uri === '/') {
    header('Content-Type: text/html; charset=utf-8');
    echo '<!DOCTYPE html><html><body><h1>Gateway App</h1></body></html>';
    return;
}

if ($uri === '/gateway/exports') {
    header('Content-Type: application/json');
    echo json_encode([['id' => 1, 'email' => 'ceo@corp.example', 'role' => 'admin']]);
    return;
}

if ($uri === '/gateway/headerless-users') {
    // Deliberately omit Content-Type header while returning raw JSON containing an HTML-like string
    echo json_encode([['id' => 2, 'email' => 'ops@corp.example', 'role' => 'admin', 'note' => '<a href="/should-not-crawl-json">x</a>']]);
    return;
}

if ($uri === '/headerless-xml') {
    // Deliberately omit Content-Type header while returning XML
    echo '<?xml version="1.0" encoding="UTF-8"?><records><record><id>1</id><a href="/should-not-crawl-xml">x</a></record></records>';
    return;
}

if ($uri === '/headerless-html') {
    // Deliberately omit Content-Type header while returning HTML
    echo '<html><body><a href="/crawled-from-headerless">Next</a></body></html>';
    return;
}

if ($uri === '/crawled-from-headerless') {
    header('Content-Type: text/html; charset=utf-8');
    echo '<html><body><p>Crawled OK</p></body></html>';
    return;
}

if ($uri === '/sitemap.xml') {
    header('Content-Type: application/xml');
    echo '<?xml version="1.0" encoding="UTF-8"?><urlset>'
        . '<url><loc>http://' . $host . '/sitemap-safe?page=2</loc></url>'
        . '<url><loc>http://' . $host . '/items?action=delete&amp;id=1</loc></url>'
        . '<url><loc>http://' . $host . '/items?logout=1</loc></url>'
        . '<url><loc>http://' . $host . '/items?cmd=reset</loc></url>'
        . '<url><loc>http://' . $host . '/items?op=destroy</loc></url>'
        . '</urlset>';
    return;
}

if ($uri === '/robots.txt') {
    header('Content-Type: text/plain');
    echo "User-agent: *\n"
        . "Disallow: /robots-safe?page=1\n"
        . "Disallow: /items?action=delete\n"
        . "Disallow: /api/%2e%2e/secret\n"
        . "Disallow: /api/users%2fdelete\n";
    return;
}

if ($uri === '/sitemap-safe' || $uri === '/robots-safe') {
    header('Content-Type: application/json');
    echo json_encode(['status' => 'ok']);
    return;
}

http_response_code(404);
header('Content-Type: text/plain');
echo 'Not Found';
PHP;

        file_put_contents($routerFile, $routerCode);

        $port = $this->findFreePort();
        $addr = sprintf('127.0.0.1:%d', $port);
        $baseUrl = 'http://' . $addr;
        $env = $_ENV;
        $env['SENTINEL_GATEWAY_TEST_LOG'] = $logFile;

        $proc = @proc_open(
            [PHP_BINARY, '-d', 'default_mimetype=', '-S', $addr, $routerFile],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            $tmpDir,
            $env
        );
        if (!is_resource($proc)) {
            $this->cleanupDir($tmpDir);
            $this->markTestSkipped('Unable to start ephemeral local PHP server.');
        }

        try {
            $ready = false;
            for ($i = 0; $i < 30; $i++) {
                $sock = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
                if ($sock !== false) {
                    fclose($sock);
                    $ready = true;
                    break;
                }
                usleep(100000);
            }
            $this->assertTrue($ready, 'Local PHP server did not become ready.');

            $cfg = Config::fromArray([
                'live' => [
                    'max_pages' => 10,
                    'max_depth' => 2,
                    'timeout' => 5,
                    'rate_limit_ms' => 0,
                    'check_sensitive_paths' => false,
                    'check_traversal_probes' => false,
                    'scan_linked_scripts' => false,
                    'check_reflected_xss' => false,
                    'discover_routes' => true,
                    'max_discovered_routes' => 25,
                ],
            ]);

            $seedRoutes = (new LiveRouteExtractor())->extractFromDirectory($repoDir, $cfg);
            $seedByPath = [];
            foreach ($seedRoutes as $seed) {
                $seedByPath[$seed['path']] = $seed;
            }

            $this->assertArrayHasKey('/gateway/exports', $seedByPath);
            $this->assertSame('repo_routes', $seedByPath['/gateway/exports']['source']);
            $this->assertSame('routes/api.php', $seedByPath['/gateway/exports']['route_source']);
            $this->assertSame('api', $seedByPath['/gateway/exports']['route_group']);
            $this->assertSame('routes/web.php', $seedByPath['/headerless-html']['route_source']);
            $this->assertSame('web', $seedByPath['/headerless-html']['route_group']);

            $collected = (new LiveHttpCollector())->collect($baseUrl . '/', $cfg, $seedRoutes);
            $byPath = $this->indexTargetsByPath($collected['targets']);

            // 1. route_source and route_group propagated onto ScanTarget metadata
            $this->assertArrayHasKey('/gateway/exports', $byPath);
            $this->assertSame('routes/api.php', $byPath['/gateway/exports']->metadata['route_source'] ?? null);
            $this->assertSame('api', $byPath['/gateway/exports']->metadata['route_group'] ?? null);

            // 2. Headerless JSON response keeps content_type='' and derives language='json' without HTML crawling
            $this->assertArrayHasKey('/gateway/headerless-users', $byPath);
            $this->assertSame('', $byPath['/gateway/headerless-users']->metadata['content_type']);
            $this->assertSame('json', $byPath['/gateway/headerless-users']->language);
            $this->assertArrayNotHasKey('/should-not-crawl-json', $byPath);

            // 3. Headerless XML response keeps content_type='' and derives language='xml' without HTML crawling
            $this->assertArrayHasKey('/headerless-xml', $byPath);
            $this->assertSame('', $byPath['/headerless-xml']->metadata['content_type']);
            $this->assertSame('xml', $byPath['/headerless-xml']->language);
            $this->assertArrayNotHasKey('/should-not-crawl-xml', $byPath);

            // 4. Headerless HTML response keeps content_type='', derives language='html', and still crawls links
            $this->assertArrayHasKey('/headerless-html', $byPath);
            $this->assertSame('', $byPath['/headerless-html']->metadata['content_type']);
            $this->assertSame('html', $byPath['/headerless-html']->language);
            $this->assertArrayHasKey('/crawled-from-headerless', $byPath);

            // 5. End-to-end LIVE_UNAUTHENTICATED_API_EXPOSURE (CRITICAL) on custom apiPrefix /gateway/exports AND headerless JSON!
            $scanResult = (new ScannerEngine(DefaultRuleSet::createRegistry($cfg)))->scan($collected['targets'], $cfg);
            $apiFindingsByEndpoint = [];
            foreach ($scanResult->findings as $finding) {
                if ($finding->ruleId === 'LIVE_UNAUTHENTICATED_API_EXPOSURE') {
                    $apiFindingsByEndpoint[(string) ($finding->metadata['endpoint'] ?? '')] = $finding;
                }
            }

            $this->assertArrayHasKey('/gateway/exports', $apiFindingsByEndpoint);
            $this->assertSame(Severity::CRITICAL, $apiFindingsByEndpoint['/gateway/exports']->severity->value);
            $this->assertArrayHasKey('/gateway/headerless-users', $apiFindingsByEndpoint);
            $this->assertSame(Severity::CRITICAL, $apiFindingsByEndpoint['/gateway/headerless-users']->severity->value);

            // 6. Sitemap & robots.txt query-param destructive URLs were NEVER requested, while safe query URLs were
            $loggedUris = array_values(array_filter(
                explode("\n", trim((string) file_get_contents($logFile))),
                static fn (string $line): bool => $line !== ''
            ));
            $this->assertContains('/sitemap-safe?page=2', $loggedUris);
            $this->assertContains('/robots-safe?page=1', $loggedUris);
            foreach ([
                '/items?action=delete&id=1',
                '/items?logout=1',
                '/items?cmd=reset',
                '/items?op=destroy',
                '/items?action=delete',
                '/api/%2e%2e/secret',
                '/api/users%2fdelete',
                '/should-not-crawl-json',
                '/should-not-crawl-xml',
            ] as $forbiddenUri) {
                $this->assertNotContains($forbiddenUri, $loggedUris, sprintf('Forbidden URI "%s" must never be probed.', $forbiddenUri));
            }
        } finally {
            foreach ($pipes as $pipe) {
                if (is_resource($pipe)) {
                    fclose($pipe);
                }
            }
            proc_terminate($proc);
            proc_close($proc);
            $this->cleanupDir($tmpDir);
        }
    }

    /**
     * @param list<ScanTarget> $targets
     * @return array<string, ScanTarget>
     */
    private function indexTargetsByPath(array $targets): array
    {
        $byPath = [];
        foreach ($targets as $target) {
            $url = (string) ($target->metadata['url'] ?? $target->identifier);
            $path = (string) (parse_url($url, PHP_URL_PATH) ?: '/');
            $byPath[$path] = $target;
        }

        return $byPath;
    }

    private function findFreePort(): int
    {
        $sock = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($sock === false) {
            return 18965;
        }
        $name = stream_socket_get_name($sock, false);
        fclose($sock);

        if (is_string($name) && str_contains($name, ':')) {
            return (int) substr($name, strrpos($name, ':') + 1);
        }

        return 18965;
    }

    private function cleanupDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }

        $items = scandir($dir);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $full = $dir . DIRECTORY_SEPARATOR . $item;
                if (is_dir($full)) {
                    $this->cleanupDir($full);
                } else {
                    @unlink($full);
                }
            }
        }
        @rmdir($dir);
    }
}
