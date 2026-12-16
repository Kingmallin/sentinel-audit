<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Collectors\LiveHttpCollector;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Rules\DefaultRuleSet;

final class LiveHttpScanTest extends TestCase
{
    public function testLiveHttpDastCrawlsPagesScriptsHeadersCookiesFormsAndSensitivePaths(): void
    {
        $router = __DIR__ . '/Fixtures/live-site/router.php';
        $port = $this->findFreePort();
        $addr = sprintf('127.0.0.1:%d', $port);

        $cmd = [PHP_BINARY, '-S', $addr, $router];
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];

        $proc = proc_open($cmd, $descriptors, $pipes);
        $this->assertIsResource($proc, 'Failed to start local PHP test server.');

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
            $this->assertTrue($ready, 'Local PHP test server did not become ready.');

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
                                 [
                'max_pages' => 5,
                'max_depth' => 1,
                'timeout' => 5,
                'rate_limit_ms' => 0,
                'check_sensitive_paths' => true,
                'sensitive_paths' => ['/.env', '/.git/HEAD'],
                'scan_linked_scripts' => true,
            ]);

            $collected = (new LiveHttpCollector())->collect('http://' . $addr . '/', $config);
            $this->assertSame([], $collected['errors']);
            $this->assertNotEmpty($collected['targets']);

            $registry = DefaultRuleSet::createRegistry($config);
            $result = (new ScannerEngine($registry))->scan($collected['targets'], $config);

            $ruleIds = array_values(array_unique(array_map(
                static fn ($f): string => $f->ruleId,
                $result->findings
            )));

            // Rendered DOM form checks on live page
            $this->assertContains('FORM_DB_ACTION_INPUT', $ruleIds);
            $this->assertContains('FORM_MISSING_CSRF', $ruleIds);
            // Crawled depth-1 page /admin.html
            $this->assertContains('LIVE_DEBUG_ERROR_LEAK', $ruleIds);
            $this->assertContains('FORM_SENSITIVE_GET_METHOD', $ruleIds);
            // Linked compiled JS bundle /assets/bundle.js
            $this->assertContains('SECRET_HARDCODED_CREDENTIAL', $ruleIds);
            $this->assertContains('COMPILED_EXPOSED_SOURCEMAP', $ruleIds);
            // Live HTTP headers, cookies, and /.env probe
            $this->assertContains('LIVE_SECURITY_HEADERS', $ruleIds);
            $this->assertContains('LIVE_INSECURE_COOKIES', $ruleIds);
            $this->assertContains('LIVE_EXPOSED_SENSITIVE_PATH', $ruleIds);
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

    private function findFreePort(): int
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($sock === false) {
            return 18923;
        }
        $name = stream_socket_get_name($sock, false);
        fclose($sock);

        if (is_string($name) && str_contains($name, ':')) {
            return (int) substr($name, strrpos($name, ':') + 1);
        }

        return 18923;
    }
}
