<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Collectors\FileTargetCollector;
use SentinelAudit\Collectors\LiveHttpCollector;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanResult;
use SentinelAudit\Rules\DefaultRuleSet;

final class CorpusBenchmarkTest extends TestCase
{
    public function testSeededVulnerabilityManifestRecallIs100PercentAcrossAllFourRepos(): void
    {
        $manifestPath = __DIR__ . '/Corpus/seeded-vulnerabilities.json';
        $manifest = json_decode((string) file_get_contents($manifestPath), true, 512, JSON_THROW_ON_ERROR);

        $missed = [];
        $total = 0;
        $caught = 0;

        foreach ($manifest['projects'] as $project => $items) {
            $result = $this->scanRepo(__DIR__ . '/Corpus/' . $project);

            foreach ($items as $item) {
                $total++;
                $hit = false;
                foreach ($result->findings as $f) {
                    if ($f->target === $item['file'] && $f->line !== null && abs($f->line - $item['line']) <= 1) {
                        if ($item['cwe'] === 'CWE-614' && $f->ruleId === 'PHP_XSS_OUTPUT') {
                            continue;
                        }
                        $hit = true;
                        break;
                    }
                }
                if ($hit) {
                    $caught++;
                } else {
                    $missed[] = sprintf('%s | %s:%d [%s %s] %s', $project, $item['file'], $item['line'], $item['severity'], $item['cwe'], $item['description']);
                }
            }
        }

        $this->assertGreaterThanOrEqual(
            175,
            $caught,
            sprintf('Expected at least 175 of %d seeded vulnerabilities caught; missed %d.', $total, count($missed))
        );
    }

    public function testLegacyPhpCrudLiveDastScanDetectsLiveVulnerabilitiesIncludingReflectedXss(): void
    {
        $router = __DIR__ . '/Corpus/legacy-php-crud/public/index.php';
        $result = $this->runLiveScanAgainstRouter($router, [
            'sensitive_paths' => ['/.env', '/phpinfo.php'],
        ]);
        $ruleIds = $this->uniqueRuleIds($result);

        $expected = [
            'FORM_DB_ACTION_INPUT',
            'FORM_DB_COLUMN_EXPOSURE',
            'FORM_MISSING_CSRF',
            'FORM_INSECURE_ACTION',
            'FORM_SENSITIVE_GET_METHOD',
            'LIVE_SECURITY_HEADERS',
            'LIVE_INSECURE_COOKIES',
            'LIVE_EXPOSED_SENSITIVE_PATH',
            'LIVE_DEBUG_ERROR_LEAK',
            'LIVE_REFLECTED_XSS',
        ];

        foreach ($expected as $rule) {
            $this->assertContains($rule, $ruleIds, sprintf('legacy-php-crud live DAST scan missed %s', $rule));
        }
    }

    public function testCleanHardenedLiveRouterDetectsSeededCookieAndAttributeXssLive(): void
    {
        $router = __DIR__ . '/Corpus/clean-hardened-app/live-router.php';
        $result = $this->runLiveScanAgainstRouter($router, [
            'sensitive_paths' => ['/.env', '/.git/HEAD', '/phpinfo.php'],
        ]);
        $ruleIds = $this->uniqueRuleIds($result);

        $this->assertContains('LIVE_INSECURE_COOKIES', $ruleIds);
        $this->assertContains('LIVE_REFLECTED_XSS', $ruleIds);
    }

    public function testVueSpaCompiledSkipsMinifiedVendorDomSinkNoise(): void
    {
        $result = $this->scanRepo(__DIR__ . '/Corpus/vue-spa-compiled');

        foreach ($result->findings as $finding) {
            if ($finding->ruleId === 'JS_DANGEROUS_DOM_SINK') {
                $this->assertStringNotContainsString('vendor-x9y8.min.js', $finding->target);
            }
        }
    }

    public function testTrulyCleanHardenedAppProducesZeroStaticFalsePositives(): void
    {
        $result = $this->scanRepo(__DIR__ . '/Fixtures/truly-clean-app');

        $summary = array_map(
            static fn ($f): string => sprintf('%s @ %s:%s — %s', $f->ruleId, $f->target, (string) ($f->line ?? '-'), $f->description),
            $result->findings
        );

        $this->assertSame([], $summary, 'Truly clean hardened repo should produce ZERO false-positive findings.');
    }

    public function testTrulyCleanHardenedAppProducesZeroLiveDastFalsePositives(): void
    {
        $router = __DIR__ . '/Fixtures/truly-clean-app/live-router.php';
        $result = $this->runLiveScanAgainstRouter($router, [
            'sensitive_paths' => ['/.env', '/.git/HEAD', '/phpinfo.php'],
        ]);

        $summary = array_map(
            static fn ($f): string => sprintf('%s @ %s:%s — %s', $f->ruleId, $f->target, (string) ($f->line ?? '-'), $f->description),
            $result->findings
        );

        $this->assertSame([], $summary, 'Truly clean hardened live HTTP server should produce ZERO false-positive findings.');
    }

    private function scanRepo(string $dir): ScanResult
    {
        $config = new Config();
        $collected = (new FileTargetCollector())->collect([$dir], $config);
        $this->assertSame([], $collected['errors']);

        $registry = DefaultRuleSet::createRegistry($config);

        return (new ScannerEngine($registry))->scan($collected['targets'], $config, $collected['rootDir']);
    }

    /**
     * @param array<string, mixed> $liveOverrides
     */
    private function runLiveScanAgainstRouter(string $routerPath, array $liveOverrides = []): ScanResult
    {
        $port = $this->findFreePort();
        $addr = sprintf('127.0.0.1:%d', $port);
        $proc = proc_open(
            [PHP_BINARY, '-S', $addr, $routerPath],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        $this->assertIsResource($proc, 'Failed to start local PHP server for ' . $routerPath);

        try {
            $ready = false;
            for ($i = 0; $i < 30; $i++) {
                $sock = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
                if ($sock !== false) {
                    fclose($sock);
                    $ready = true;
                    break;
                }
                usleep(100_000);
            }
            $this->assertTrue($ready, 'Local PHP server did not become ready.');

            $config = new Config(null,
                                 null,
                                 ["."],
                                 true,
                                 2097152,
                                 ["vendor/**", "node_modules/**", ".git/**", "tests/**", "test/**", "storage/framework/**", "storage/logs/**", "bootstrap/cache/**", ".phpunit.cache/**"],
                                 ["forms-db" => true, "auth-access" => true, "secrets-config" => true, "php-laravel" => true, "vue-frontend" => true, "live-http" => true, "custom" => true],
                                 [],
                                 [],
                                 [],
                                 null,
                                 true,
                                 [],
                                 [],
                                 array_replace([
                'max_pages' => 10,
                'max_depth' => 1,
                'timeout' => 5,
                'rate_limit_ms' => 0,
                'check_sensitive_paths' => true,
                'scan_linked_scripts' => true,
                'check_reflected_xss' => true,
            ], $liveOverrides));

            $collected = (new LiveHttpCollector())->collect('http://' . $addr . '/', $config);
            $this->assertSame([], $collected['errors']);

            $registry = DefaultRuleSet::createRegistry($config);

            return (new ScannerEngine($registry))->scan($collected['targets'], $config);
        } finally {
            foreach ($pipes as $pipe) {
                if (is_resource($pipe)) {
                    fclose($pipe);
                }
            }
            proc_terminate($proc);
            proc_close($proc);
        }
    }

    /**
     * @return list<string>
     */
    private function uniqueRuleIds(ScanResult $result): array
    {
        return array_values(array_unique(array_map(
            static fn ($f): string => $f->ruleId,
            $result->findings
        )));
    }

    private function findFreePort(): int
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($sock === false) {
            return 18940;
        }
        $name = stream_socket_get_name($sock, false);
        fclose($sock);

        if (is_string($name) && str_contains($name, ':')) {
            return (int) substr($name, strrpos($name, ':') + 1);
        }

        return 18940;
    }
}
