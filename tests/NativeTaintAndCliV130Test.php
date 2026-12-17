<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Cli\Application;
use SentinelAudit\Collectors\ComposerAuditCollector;
use SentinelAudit\Collectors\GitDiffResolver;
use SentinelAudit\Collectors\LiveHttpCollector;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\InlineSuppressionParser;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Reporters\HtmlReporter;
use SentinelAudit\Rules\DefaultRuleSet;
use Symfony\Component\Console\Tester\CommandTester;

/**
 * Validates v1.3.0 native multi-hop taint engine, inline suppression reason/comment parsing,
 * CLI UX flags (--summary, --group-by, --changed, --since, explain, smart init),
 * self-contained HTML reporting (including zero-finding self-dogfooding), and ComposerAuditCollector.
 */
final class NativeTaintAndCliV130Test extends TestCase
{
    public function testNativeMultiHopTaintDiDtoHelperReturnAndSanitizers(): void
    {
        $repoInterface = new ScanTarget(
            'app/Contracts/ReportRepoInterface.php',
            'app/Contracts/ReportRepoInterface.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Contracts;

interface ReportRepoInterface {
    public function queryByFilter(string $filter): array;
}
PHP
        );

        $repoImpl = new ScanTarget(
            'app/Repositories/ReportRepo.php',
            'app/Repositories/ReportRepo.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Repositories;

use App\Contracts\ReportRepoInterface;
use Illuminate\Support\Facades\DB;

class ReportRepo implements ReportRepoInterface {
    public function queryByFilter(string $filter): array {
        return DB::select("SELECT * FROM reports WHERE " . $filter);
    }

    public function runToolSafe(string $arg): string {
        return (string) shell_exec('report-cli ' . escapeshellarg($arg));
    }

    public function runToolUnsafe(string $arg): string {
        return (string) shell_exec('report-cli ' . $arg);
    }

    public function readFileSafe(string $file): void {
        readfile('/srv/exports/' . basename($file));
    }
}
PHP
        );

        $helper = new ScanTarget(
            'app/Support/InputNormalizer.php',
            'app/Support/InputNormalizer.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Support;

class InputNormalizer {
    public static function clean(string $raw): string {
        return trim($raw);
    }

    public static function currentFilter(): string {
        return (string) ($_GET['filter'] ?? '');
    }
}
PHP
        );

        $dto = new ScanTarget(
            'app/Dto/SearchDto.php',
            'app/Dto/SearchDto.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Dto;

class SearchDto {
    public string $term;
    public function __construct(string $term) {
        $this->term = $term;
    }
    public function getTerm(): string {
        return $this->term;
    }
}
PHP
        );

        $service = new ScanTarget(
            'app/Services/ReportService.php',
            'app/Services/ReportService.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Services;

use App\Contracts\ReportRepoInterface;
use App\Dto\SearchDto;
use App\Support\InputNormalizer;

class ReportService {
    private ReportRepoInterface $repo;

    public function __construct(ReportRepoInterface $repo) {
        $this->repo = $repo;
    }

    public function fetch(string $filter): array {
        $norm = InputNormalizer::clean($filter);
        return $this->repo->queryByFilter($norm);
    }

    public function fetchFromDto(SearchDto $dto): array {
        return $this->repo->queryByFilter($dto->getTerm());
    }
}
PHP
        );

        $vulnController = new ScanTarget(
            'app/Http/Controllers/ReportController.php',
            'app/Http/Controllers/ReportController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use App\Dto\SearchDto;
use App\Repositories\ReportRepo;
use App\Services\ReportService;
use App\Support\InputNormalizer;
use Illuminate\Http\Request;

class ReportController {
    private ReportService $service;
    private ReportRepo $repo;

    public function __construct(ReportService $service, ReportRepo $repo) {
        $this->service = $service;
        $this->repo = $repo;
    }

    // 1. 3-hop chain via constructor DI ($this->service -> ReportService -> ReportRepoInterface -> ReportRepo -> DB::select)
    public function multiHop(Request $request) {
        $q = $request->search; // Laravel magic Request property
        return $this->service->fetch($q);
    }

    // 2. Helper sourceToReturn -> Service -> Repo
    public function fromHelper() {
        $f = InputNormalizer::currentFilter();
        return $this->service->fetch($f);
    }

    // 3. DTO construction -> Service -> Repo
    public function fromDto(Request $request) {
        $dto = new SearchDto($request->query('q'));
        return $this->service->fetchFromDto($dto);
    }

    // 4. CMDi sink must report CWE-78 (not hardcoded CWE-89!)
    public function cmdi(Request $request) {
        return $this->repo->runToolUnsafe($request->input('arg'));
    }

    // 5. SAFE calls: escapeshellarg & basename in callee + allowlist guard & (int) reassignment in caller -> 0 findings!
    public function safeActions(Request $request) {
        $this->repo->runToolSafe($request->input('arg'));
        $this->repo->readFileSafe($request->input('file'));

        $id = $_GET['id'];
        $id = (int) $id;
        $this->service->fetch((string) $id);

        $col = $request->input('col');
        if (!in_array($col, ['name', 'created_at'], true)) {
            return [];
        }
        return $this->service->fetch($col);
    }
}
PHP
        );

        $findings = $this->scanTargets(
            [$repoInterface, $repoImpl, $helper, $dto, $service, $vulnController],
            ['PHP_CROSS_FILE_TAINT']
        );

        // Expect 4 findings inside ReportController (multiHop, fromHelper, fromDto, cmdi) and ZERO in safeActions!
        $controllerFindings = array_values(array_filter(
            $findings,
            static fn ($f): bool => $f->target === 'app/Http/Controllers/ReportController.php'
        ));
        $this->assertCount(4, $controllerFindings, 'Expected 4 cross-file findings in ReportController: ' . json_encode(array_map(static fn ($f) => $f->line . ':' . $f->description, $controllerFindings)));

        $cwes = array_map(static fn ($f): ?string => $f->cwe, $controllerFindings);
        $this->assertContains('CWE-89', $cwes);
        $this->assertContains('CWE-78', $cwes);

        // Verify multi-hop taint_path metadata is populated
        $hasMultiHop = false;
        foreach ($controllerFindings as $f) {
            if (isset($f->metadata['taint_path']) && is_array($f->metadata['taint_path']) && count($f->metadata['taint_path']) >= 2) {
                $hasMultiHop = true;
                break;
            }
        }
        $this->assertTrue($hasMultiHop, 'Expected multi-hop taint_path metadata on cross-file finding.');
    }

    public function testIntraProceduralReassignmentElvisConcatAndSymfonyPsr7Sources(): void
    {
        $vuln = new ScanTarget(
            'app/Http/LegacyTaintVuln.php',
            'app/Http/LegacyTaintVuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Psr\Http\Message\ServerRequestInterface;
use Symfony\Component\HttpFoundation\Request as SymfonyRequest;

class LegacyTaintVuln {
    public function elvisAndConcat($pdo) {
        $q = $_GET['q'] ?: 'default';
        $sql = "SELECT * FROM items WHERE name = '";
        $sql .= $q . "'";
        return $pdo->query($sql);
    }

    public function symfonyBag(SymfonyRequest $request, $pdo) {
        $name = $request->query->get('name');
        return $pdo->query("SELECT * FROM items WHERE name = '$name'");
    }

    public function psr7Request(ServerRequestInterface $request, $pdo) {
        $params = $request->getQueryParams();
        return $pdo->query("SELECT * FROM items WHERE name = '" . $params['name'] . "'");
    }
}
PHP
        );

        $safe = new ScanTarget(
            'app/Http/LegacyTaintSafe.php',
            'app/Http/LegacyTaintSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
class LegacyTaintSafe {
    public function reassignedToSafe($pdo) {
        $id = $_GET['id'];
        $id = (int) $id;
        echo $id;

        $q = $_GET['q'];
        $q = htmlspecialchars($q, ENT_QUOTES, 'UTF-8');
        echo $q;

        $allowed = ['a', 'b'];
        $sort = $_GET['sort'];
        if (!in_array($sort, $allowed, true)) {
            return;
        }
        echo $sort;
    }
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_DYNAMIC_DB_QUERY']);
        $this->assertGreaterThanOrEqual(3, count($vulnFindings));

        $safeFindings = $this->scanTargets([$safe], ['PHP_XSS_OUTPUT']);
        $this->assertSame([], $safeFindings);
    }

    public function testInlineSuppressionReasonCommentsBladeAndStringSafety(): void
    {
        $parser = new InlineSuppressionParser();
        $code = <<<'PHP'
<?php
// sentinel-ignore PHP_WEAK_CRYPTO_HASH -- non-security ETag checksum
$etag = md5($body);
$tok = sha1($seed); // sentinel-ignore: PHP_WEAK_CRYPTO_HASH -- legacy fixture
$msg = "sentinel-ignore: PHP_XSS_OUTPUT";
echo $_GET['q'];
PHP;
        $parsed = $parser->parse($code);

        // Line 3 suppressed by standalone line 2 comment with reason
        $m3 = $parser->matchSuppression($parsed, 'PHP_WEAK_CRYPTO_HASH', 3);
        $this->assertNotNull($m3);
        $this->assertSame('non-security ETag checksum', $m3['reason']);

        // Other rule on line 3 is NOT suppressed (reason words must NOT become wildcard or rule IDs!)
        $this->assertNull($parser->matchSuppression($parsed, 'PHP_XSS_OUTPUT', 3));

        // Line 4 trailing colon syntax with reason
        $m4 = $parser->matchSuppression($parsed, 'PHP_WEAK_CRYPTO_HASH', 4);
        $this->assertNotNull($m4);
        $this->assertSame('legacy fixture', $m4['reason']);

        // Line 5/6 string literal MUST NOT suppress PHP_XSS_OUTPUT!
        $this->assertNull($parser->matchSuppression($parsed, 'PHP_XSS_OUTPUT', 5));
        $this->assertNull($parser->matchSuppression($parsed, 'PHP_XSS_OUTPUT', 6));

        // HTML & Blade comments strip closing delimiters before `--` reason splitting
        $tpl = "<!-- sentinel-ignore-next-line: BLADE_UNESCAPED_OUTPUT -- HTMLPurifier safe -->\n{!! \$html !!}\n{{-- sentinel-ignore-next-line BLADE_UNESCAPED_OUTPUT -- static SVG --}}\n{!! \$svg !!}\n";
        $tplParsed = $parser->parse($tpl);
        $mHtml = $parser->matchSuppression($tplParsed, 'BLADE_UNESCAPED_OUTPUT', 2);
        $this->assertNotNull($mHtml);
        $this->assertSame('HTMLPurifier safe', $mHtml['reason']);
        $mBlade = $parser->matchSuppression($tplParsed, 'BLADE_UNESCAPED_OUTPUT', 4);
        $this->assertNotNull($mBlade);
        $this->assertSame('static SVG', $mBlade['reason']);

        // End-to-end ScannerEngine breakdown test
        $target = new ScanTarget('app/SuppressDemo.php', 'app/SuppressDemo.php', TargetType::sourceFile(), 'php', <<<'PHP'
<?php
// sentinel-ignore PHP_WEAK_CRYPTO_HASH -- file ETag only
$etag = md5($password);
echo $_GET['q'];
PHP
        );
        $config = new Config(null, null, ['.'], true, 2097152, [], ['php-laravel' => true], [], [], [], null, true, [], [], [], [], [], ['PHP_WEAK_CRYPTO_HASH', 'PHP_XSS_OUTPUT']);
        $registry = DefaultRuleSet::createRegistry($config);
        $result = (new ScannerEngine($registry))->scan([$target], $config);

        $this->assertCount(1, $result->findings);
        $this->assertSame('PHP_XSS_OUTPUT', $result->findings[0]->ruleId);
        $this->assertSame(1, $result->suppressedCount);
        $this->assertSame(1, $result->suppressedBreakdown['inline']);
        $this->assertSame('file ETag only', $result->suppressedDetails[0]['reason']);
    }

    public function testCliSummaryGroupByExplainRulesAndSmartInit(): void
    {
        $fixtureDir = __DIR__ . '/Fixtures/vulnerable-app';
        $app = new Application();

        // 1. --summary & --group-by=rule|file|severity
        $scanCmd = $app->find('scan');
        $summaryTester = new CommandTester($scanCmd);
        $summaryTester->execute([
            'targets' => [$fixtureDir],
            '--summary' => true,
            '--no-php-runtime' => true,
        ]);
        $summaryOut = $summaryTester->getDisplay();
        $this->assertStringContainsString('Summary:', $summaryOut);
        $this->assertStringContainsString('FORM_DB_ACTION_INPUT', $summaryOut);

        $groupTester = new CommandTester($scanCmd);
        $groupTester->execute([
            'targets' => [$fixtureDir],
            '--group-by' => 'rule',
            '--only' => 'forms-db',
            '--no-php-runtime' => true,
        ]);
        $this->assertStringContainsString('FORM_DB_ACTION_INPUT', $groupTester->getDisplay());

        // 2. explain command (case-insensitive + --json + unknown rule suggestions)
        $explainCmd = $app->find('explain');
        $explainTester = new CommandTester($explainCmd);
        $exitOk = $explainTester->execute(['rule' => 'php_dynamic_db_query']);
        $this->assertSame(0, $exitOk);
        $explainText = $explainTester->getDisplay();
        $this->assertStringContainsString('PHP_DYNAMIC_DB_QUERY', $explainText);
        $this->assertStringContainsString('CWE-89', $explainText);
        $this->assertStringContainsString('Vulnerable', $explainText);
        $this->assertStringContainsString('Safe', $explainText);

        $explainJsonTester = new CommandTester($explainCmd);
        $explainJsonTester->execute(['rule' => 'PHP_RUNTIME_CVE', '--json' => true]);
        $decoded = json_decode($explainJsonTester->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame('PHP_RUNTIME_CVE', $decoded['id']);
        $this->assertNotEmpty($decoded['vulnerable_example']);

        $unknownTester = new CommandTester($explainCmd);
        $exitFail = $unknownTester->execute(['rule' => 'PHP_DYNAMIC_DB_QUERRY']);
        $this->assertSame(1, $exitFail);
        $this->assertStringContainsString('PHP_DYNAMIC_DB_QUERY', $unknownTester->getDisplay());

        // 3. rules --pack & --json
        $rulesTester = new CommandTester($app->find('rules'));
        $this->assertSame(0, $rulesTester->execute(['--pack' => 'forms-db', '--json' => true]));
        $rulesJson = json_decode($rulesTester->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertCount(5, $rulesJson);

        // 4. Smart init auto-detection on a temp Laravel + Doctrine + Inertia repo (--dry-run)
        $tmpProject = sys_get_temp_dir() . '/sentinel_smart_init_' . bin2hex(random_bytes(4));
        mkdir($tmpProject . '/routes', 0775, true);
        try {
            file_put_contents($tmpProject . '/composer.json', json_encode([
                'require' => [
                    'php' => '^8.3',
                    'laravel/framework' => '^12.0',
                    'laravel-doctrine/orm' => '^3.0',
                    'inertiajs/inertia-laravel' => '^2.0',
                ],
            ]));
            file_put_contents($tmpProject . '/package.json', json_encode([
                'dependencies' => ['vue' => '^3.4'],
            ]));
            file_put_contents($tmpProject . '/routes/web.php', "<?php\nRoute::get('/health', fn() => 'ok');\nRoute::post('/stripe/webhook', [Hook::class, 'handle']);\n");

            $initTester = new CommandTester($app->find('init'));
            $initExit = $initTester->execute(['--path' => $tmpProject, '--dry-run' => true]);
            $this->assertSame(0, $initExit);
            $initOut = $initTester->getDisplay();
            $this->assertStringContainsString('Laravel', $initOut);
            $this->assertStringContainsString('Doctrine', $initOut);
            $this->assertStringContainsString('/health', $initOut);
            $this->assertStringNotContainsString('/stripe/webhook', $initOut);
            $this->assertFileDoesNotExist($tmpProject . '/sentinel.json');
        } finally {
            @unlink($tmpProject . '/routes/web.php');
            @rmdir($tmpProject . '/routes');
            @unlink($tmpProject . '/composer.json');
            @unlink($tmpProject . '/package.json');
            @rmdir($tmpProject);
        }
    }

    public function testHtmlReporterSecurityCspEscapingAndSelfDogfooding(): void
    {
        $xssFixture = new ScanTarget(
            'app/Http/XssPayload.php',
            'app/Http/XssPayload.php',
            TargetType::sourceFile(),
            'php',
            "<?php\necho \$_GET['q']; // </script><img src=x onerror=alert(1)>\n"
        );
        $config = new Config(null, null, ['.'], true, 2097152, [], ['php-laravel' => true], [], [], [], null, true, [], [], [], [], [], ['PHP_XSS_OUTPUT']);
        $registry = DefaultRuleSet::createRegistry($config);
        $result = (new ScannerEngine($registry))->scan([$xssFixture], $config);

        $html = (new HtmlReporter($registry))->render($result);

        // 1. Offline & CSP guarantees
        $this->assertStringContainsString('Content-Security-Policy', $html);
        $this->assertStringContainsString("default-src 'none'", $html);
        $this->assertDoesNotMatchRegularExpression('/<(?:script|link)\b[^>]+https?:\/\//i', $html);

        // 2. Payload safely escaped in embedded JSON (no raw `</script><img`)
        $this->assertStringNotContainsString('</script><img', $html);

        // 3. Self-dogfood: scan the generated HTML report with Sentinel's own JS DOM sink rule -> 0 findings!
        $reportTarget = new ScanTarget('sentinel-report.html', 'sentinel-report.html', TargetType::sourceFile(), 'html', $html);
        $dogfoodFindings = $this->scanTargets([$reportTarget], ['JS_DANGEROUS_DOM_SINK', 'FRONTEND_TOKEN_IN_STORAGE']);
        $this->assertSame([], $dogfoodFindings);
    }

    public function testGitDiffResolverChangedSinceAndFlagInjectionRejection(): void
    {
        $tmpRepo = sys_get_temp_dir() . '/sentinel_git_' . bin2hex(random_bytes(4));
        mkdir($tmpRepo, 0775, true);

        try {
            $runGit = static function (array $args) use ($tmpRepo): void {
                $proc = proc_open(array_merge(['git', '-C', $tmpRepo], $args), [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
                if (is_resource($proc)) {
                    stream_get_contents($pipes[1]);
                    stream_get_contents($pipes[2]);
                    fclose($pipes[1]);
                    fclose($pipes[2]);
                    proc_close($proc);
                }
            };

            $runGit(['init', '-q']);
            $runGit(['config', 'user.email', 'test@example.com']);
            $runGit(['config', 'user.name', 'Test']);

            file_put_contents($tmpRepo . '/clean.php', "<?php\necho 'ok';\n");
            file_put_contents($tmpRepo . '/old_vuln.php', "<?php\necho \$_GET['old'];\n");
            $runGit(['add', '.']);
            $runGit(['commit', '-q', '-m', 'init']);

            // Modify clean.php to introduce vuln, and add untracked new.php
            file_put_contents($tmpRepo . '/clean.php', "<?php\necho \$_GET['changed'];\n");
            file_put_contents($tmpRepo . '/new.php', "<?php\neval(\$_POST['x']);\n");

            $resolver = new GitDiffResolver();
            $resolved = $resolver->resolve($tmpRepo, true, null);
            $basenames = array_map('basename', $resolved['files']);
            $this->assertContains('clean.php', $basenames);
            $this->assertContains('new.php', $basenames);
            $this->assertNotContains('old_vuln.php', $basenames);

            // End-to-end CLI scan --changed reports ONLY changed/new files, NOT old_vuln.php!
            $app = new Application();
            $tester = new CommandTester($app->find('scan'));
            $tester->execute([
                'targets' => [$tmpRepo],
                '--changed' => true,
                '--format' => 'json',
                '--no-php-runtime' => true,
            ]);
            $json = json_decode($tester->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
            $findingTargets = array_unique(array_column($json['findings'], 'target'));
            $this->assertNotContains('old_vuln.php', $findingTargets);
            $this->assertNotEmpty($findingTargets);

            // Reject flag-injection ref starting with `-`
            $this->expectException(\InvalidArgumentException::class);
            $resolver->resolve($tmpRepo, false, '--upload-pack=evil');
        } finally {
            $this->removeDir($tmpRepo);
        }
    }

    public function testComposerAuditCollectorOfflineMockedAndErrorHandling(): void
    {
        $tmpDir = sys_get_temp_dir() . '/sentinel_ca_' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0775, true);

        try {
            $lockJson = json_encode([
                'packages' => [
                    ['name' => 'vendor/vuln-pkg', 'version' => '1.2.3'],
                ],
            ], JSON_PRETTY_PRINT);
            file_put_contents($tmpDir . '/composer.lock', (string) $lockJson);

            // 1. Advisories found (exit code 1 with valid JSON)
            $auditPayload = json_encode([
                'advisories' => [
                    'vendor/vuln-pkg' => [
                        [
                            'advisoryId' => 'PKSA-1234-5678',
                            'packageName' => 'vendor/vuln-pkg',
                            'affectedVersions' => '<1.2.4',
                            'title' => 'Remote Code Execution in vuln-pkg',
                            'cve' => 'CVE-2026-99999',
                            'link' => 'https://example.com/adv',
                            'severity' => 'critical',
                        ],
                    ],
                ],
                'abandoned' => [
                    'vendor/old-pkg' => 'vendor/new-pkg',
                ],
            ]);

            $collector = new ComposerAuditCollector(static fn (array $cmd, string $cwd): array => [
                'exitCode' => 1,
                'stdout' => (string) $auditPayload,
                'stderr' => '',
            ]);
            $collected = $collector->collect($tmpDir);
            $this->assertSame([], $collected['errors']);
            $this->assertCount(1, $collected['targets']);
            $this->assertTrue($collected['targets'][0]->isComposerAudit());

            // 2. Non-fatal error on invalid JSON
            $badCollector = new ComposerAuditCollector(static fn (array $cmd, string $cwd): array => [
                'exitCode' => 1,
                'stdout' => 'not-json',
                'stderr' => '',
            ]);
            $badResult = $badCollector->collect($tmpDir);
            $this->assertSame([], $badResult['targets']);
            $this->assertNotEmpty($badResult['errors']);
        } finally {
            @unlink($tmpDir . '/composer.lock');
            @rmdir($tmpDir);
        }
    }

    public function testLiveRemoteUrlAuthorizationSafeguardBlocksUnauthorizedDomainsAndAllowsLocalhost(): void
    {
        // Local dev / loopback targets stay frictionless
        $this->assertTrue(LiveHttpCollector::isLocalTargetUrl('http://localhost:8000'));
        $this->assertTrue(LiveHttpCollector::isLocalTargetUrl('http://127.0.0.1:8080/login'));
        $this->assertTrue(LiveHttpCollector::isLocalTargetUrl('http://[::1]:8000'));

        // *.test and *.localhost are only local when DNS resolves strictly to loopback IPs
        $loopbackResolver = static function (string $host): array {
            return ['127.0.0.1'];
        };
        $externalResolver = static function (string $host): array {
            return ['93.184.216.34'];
        };
        $emptyResolver = static function (string $host): array {
            return [];
        };
        $this->assertTrue(LiveHttpCollector::isLocalTargetUrl('https://myapp.test', $loopbackResolver));
        $this->assertTrue(LiveHttpCollector::isLocalTargetUrl('http://api.localhost', $loopbackResolver));
        $this->assertFalse(LiveHttpCollector::isLocalTargetUrl('https://myapp.test', $externalResolver));
        $this->assertFalse(LiveHttpCollector::isLocalTargetUrl('http://api.localhost', $emptyResolver));

        // *.local, 0.0.0.0, and parser-differential URLs MUST NEVER be treated as local
        $this->assertFalse(LiveHttpCollector::isLocalTargetUrl('http://intranet.local', $loopbackResolver));
        $this->assertFalse(LiveHttpCollector::isLocalTargetUrl('http://0.0.0.0:8000'));
        $this->assertFalse(LiveHttpCollector::isLocalTargetUrl('http://evil.com\\@localhost/'));
        $this->assertFalse(LiveHttpCollector::isLocalTargetUrl('http://evil.com:80@localhost/'));

        // Remote domains, private LAN, and cloud metadata IPs MUST require --authorized
        $this->assertFalse(LiveHttpCollector::isLocalTargetUrl('https://example.com'));
        $this->assertFalse(LiveHttpCollector::isLocalTargetUrl('https://staging.customer.co.uk'));
        $this->assertFalse(LiveHttpCollector::isLocalTargetUrl('http://169.254.169.254/latest/meta-data/'));
        $this->assertFalse(LiveHttpCollector::isLocalTargetUrl('http://10.0.0.1/admin'));

        $defaultCfg = new Config();
        $this->assertFalse(LiveHttpCollector::requiresAuthorizationConfirmation('http://127.0.0.1:8000', $defaultCfg));
        $this->assertTrue(LiveHttpCollector::requiresAuthorizationConfirmation('https://example.com', $defaultCfg));

        $authorizedCfg = Config::fromArray(['live' => ['authorized' => true]]);
        $this->assertFalse(LiveHttpCollector::requiresAuthorizationConfirmation('https://example.com', $authorizedCfg));

        // Direct collector guard blocks before making any HTTP call
        $blocked = (new LiveHttpCollector())->collect('https://example.com', $defaultCfg);
        $this->assertSame([], $blocked['targets']);
        $this->assertNotEmpty($blocked['errors']);
        $this->assertStringContainsString('--authorized', $blocked['errors'][0]);

        // CLI scan refuses remote URL without --authorized immediately with exit code 1
        $app = new Application();
        $tester = new CommandTester($app->find('scan'));
        $exitCode = $tester->execute(['targets' => ['https://example.com']]);
        $this->assertSame(1, $exitCode);
        $out = $tester->getDisplay();
        $this->assertStringContainsString('Authorization Required', $out);
        $this->assertStringContainsString('--authorized', $out);
        $this->assertStringContainsString('LEGAL.md', $out);
    }

    /**
     * @param list<ScanTarget> $targets
     * @param list<string> $onlyRules
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function scanTargets(array $targets, array $onlyRules): array
    {
        $config = new Config(null, null, ['.'], true, 2097152, [], ['forms-db' => true, 'auth-access' => true, 'secrets-config' => true, 'php-laravel' => true, 'vue-frontend' => true, 'live-http' => true, 'custom' => true], [], [], [], null, true, [], [], [], [], [], $onlyRules);
        $registry = DefaultRuleSet::createRegistry($config);

        return (new ScannerEngine($registry))->scan($targets, $config)->findings;
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($it as $file) {
            if ($file->isDir()) {
                @rmdir($file->getPathname());
            } else {
                @unlink($file->getPathname());
            }
        }
        @rmdir($dir);
    }
}
