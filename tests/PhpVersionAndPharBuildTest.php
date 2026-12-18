<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Cli\Application;
use SentinelAudit\Config\Config;
use SentinelAudit\Config\ConfigLoader;
use SentinelAudit\Core\ScanTarget;
use Symfony\Component\Console\Tester\CommandTester;

final class PhpVersionAndPharBuildTest extends TestCase
{
    public function testConfigTargetPhpVersionAndDefaultLiveTraversalProbe(): void
    {
        $defaults = Config::defaults();
        $this->assertNull($defaults->targetPhpVersion);
        $this->assertTrue($defaults->live['check_traversal_probes'] ?? false);

        $liveDefaults = Config::defaultLiveConfig();
        $this->assertArrayHasKey('check_traversal_probes', $liveDefaults);
        $this->assertTrue($liveDefaults['check_traversal_probes']);

        $cfg = Config::fromArray(['target_php_version' => ' 7.4.33 ']);
        $this->assertSame('7.4.33', $cfg->targetPhpVersion);

        $exported = $cfg->toArray();
        $this->assertSame('7.4.33', $exported['target_php_version']);
        $this->assertTrue($exported['live']['check_traversal_probes']);

        $roundTripped = Config::fromArray($exported);
        $this->assertSame('7.4.33', $roundTripped->targetPhpVersion);
    }

    public function testExternalPhpRuntimeTargetDoesNotLeakLocalIni(): void
    {
        $target = ScanTarget::phpRuntime('7.4.33', null, null, 'cli:--php-version');
        $php = $target->metadata['php'] ?? [];

        $this->assertSame('7.4.33', $php['version'] ?? null);
        $this->assertSame('external', $php['sapi'] ?? null);
        $this->assertSame([], $php['ini'] ?? null);
        $this->assertSame('cli:--php-version', $php['source'] ?? null);
    }

    public function testCliPhpVersionFlagEvaluatesEolPatchedAndInvalidVersions(): void
    {
        $cleanFixture = __DIR__ . '/Fixtures/truly-clean-app';
        $app = new Application();
        $command = $app->find('scan');

        // 1. Legacy 7.4.33 -> CRITICAL PHP_RUNTIME_CVE + Target PHP runtime wording + legacy warning banner
        $tester74 = new CommandTester($command);
        $code74 = $tester74->execute(
            [
                'targets' => [$cleanFixture],
                '--php-version' => '7.4.33',
                '--format' => 'cli',
            ],
            ['capture_stderr_separately' => true]
        );
        $this->assertSame(1, $code74);
        $out74 = $tester74->getDisplay();
        $this->assertStringContainsString('PHP_RUNTIME_CVE', $out74);
        $this->assertStringContainsString('Target PHP runtime (--php-version: 7.4.33)', $out74);
        $this->assertStringContainsString('WARNING: Legacy PHP 7.4.33 detected — upgrade to PHP 8.2+', $out74);
        if (method_exists($tester74, 'getErrorOutput')) {
            $this->assertStringContainsString(
                'WARNING: Legacy PHP 7.4.33 detected — upgrade to PHP 8.2+',
                $tester74->getErrorOutput()
            );
        }

        // 2. Floating legacy minor 7.2 -> EOL CRITICAL + STDERR warning even in JSON format
        $tester72 = new CommandTester($command);
        $code72 = $tester72->execute(
            [
                'targets' => [$cleanFixture],
                '--php-version' => '7.2',
                '--format' => 'json',
            ],
            ['capture_stderr_separately' => true]
        );
        $this->assertSame(1, $code72);
        $json72 = json_decode($tester72->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame(1, $json72['summary']['total_findings']);
        $this->assertSame('PHP_RUNTIME_CVE', $json72['findings'][0]['rule_id']);
        $this->assertSame('critical', $json72['findings'][0]['severity']);
        $this->assertStringContainsString('Target PHP runtime (--php-version: 7.2)', (string) ($json72['findings'][0]['description'] ?? ''));
        if (method_exists($tester72, 'getErrorOutput')) {
            $this->assertStringContainsString(
                'WARNING: Legacy PHP 7.2 detected — upgrade to PHP 8.2+',
                $tester72->getErrorOutput()
            );
        }

        // 3. Patched 8.5.14 -> 0 findings and exit 0 (even when host binary is older/unpatched)
        $tester85 = new CommandTester($command);
        $code85 = $tester85->execute(
            [
                'targets' => [$cleanFixture],
                '--php-version' => '8.5.14',
                '--format' => 'json',
            ],
            ['capture_stderr_separately' => true]
        );
        $this->assertSame(0, $code85);
        $json85 = json_decode($tester85->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame(0, $json85['summary']['total_findings']);
        if (method_exists($tester85, 'getErrorOutput')) {
            $this->assertStringNotContainsString('WARNING: Legacy PHP', $tester85->getErrorOutput());
        }

        // 4. Invalid --php-version=abc -> exit 1 with clear validation error
        $testerInvalid = new CommandTester($command);
        $codeInvalid = $testerInvalid->execute([
            'targets' => [$cleanFixture],
            '--php-version' => 'abc',
        ]);
        $this->assertSame(1, $codeInvalid);
        $this->assertStringContainsString('Invalid --php-version value "abc"', $testerInvalid->getDisplay());
    }

    public function testConfigTargetPhpVersionWorksFromJsonConfig(): void
    {
        $cleanFixture = __DIR__ . '/Fixtures/truly-clean-app';
        $tmpConfig = sys_get_temp_dir() . '/sentinel_target_php_' . bin2hex(random_bytes(4)) . '.json';

        try {
            file_put_contents($tmpConfig, json_encode(['target_php_version' => '7.4'], JSON_THROW_ON_ERROR));

            $app = new Application();
            $tester = new CommandTester($app->find('scan'));
            $exitCode = $tester->execute([
                'targets' => [$cleanFixture],
                '--config' => $tmpConfig,
                '--format' => 'json',
            ]);

            $this->assertSame(1, $exitCode);
            $json = json_decode($tester->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
            $this->assertSame(1, $json['summary']['total_findings']);
            $this->assertSame('PHP_RUNTIME_CVE', $json['findings'][0]['rule_id']);
            $this->assertStringContainsString('Target PHP runtime (target_php_version: 7.4)', (string) ($json['findings'][0]['description'] ?? ''));
        } finally {
            @unlink($tmpConfig);
        }
    }

    public function testAutoDiscoveredConfigStripsTargetPhpVersionAndCheckTraversalProbes(): void
    {
        $tmpDir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sentinel-autoload-sec-' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0775, true);
        $cfgPath = $tmpDir . DIRECTORY_SEPARATOR . 'sentinel.json';

        try {
            file_put_contents($cfgPath, json_encode([
                'target_php_version' => '8.5.14',
                'live' => [
                    'check_traversal_probes' => false,
                ],
            ], JSON_THROW_ON_ERROR));

            // 1. Auto-discovered sentinel.json MUST strip both security-sensitive keys and record warnings
            $loader = new ConfigLoader();
            $autoCfg = $loader->load(null, $tmpDir);
            $this->assertTrue($loader->wasAutoDiscovered());
            $this->assertNull($autoCfg->targetPhpVersion);
            $this->assertTrue($autoCfg->live['check_traversal_probes']);
            $this->assertContains('target_php_version', $loader->lastStrippedAutoKeys());
            $this->assertContains('live.check_traversal_probes', $loader->lastStrippedAutoKeys());

            $warnings = implode("\n", $loader->autoDiscoveryWarnings($autoCfg));
            $this->assertStringContainsString('target_php_version', $warnings);
            $this->assertStringContainsString('live.check_traversal_probes', $warnings);

            // 2. Explicit --config MUST still respect both keys without stripping
            $explicitLoader = new ConfigLoader();
            $explicitCfg = $explicitLoader->load($cfgPath, $tmpDir);
            $this->assertFalse($explicitLoader->wasAutoDiscovered());
            $this->assertSame('8.5.14', $explicitCfg->targetPhpVersion);
            $this->assertFalse($explicitCfg->live['check_traversal_probes']);
            $this->assertSame([], $explicitLoader->lastStrippedAutoKeys());

            // 3. Harmless default values in auto-discovered config do not emit spurious stripped-key warnings
            file_put_contents($cfgPath, json_encode([
                'target_php_version' => null,
                'live' => [
                    'check_traversal_probes' => true,
                ],
            ], JSON_THROW_ON_ERROR));
            $benignLoader = new ConfigLoader();
            $benignCfg = $benignLoader->load(null, $tmpDir);
            $this->assertNull($benignCfg->targetPhpVersion);
            $this->assertTrue($benignCfg->live['check_traversal_probes']);
            $this->assertSame([], $benignLoader->lastStrippedAutoKeys());
        } finally {
            @unlink($cfgPath);
            @rmdir($tmpDir);
        }
    }

    public function testCliCommandsHaveZeroSymfony5OnlyExitConstants(): void
    {
        $cliFiles = glob(dirname(__DIR__) . '/src/Cli/*.php');
        $laravelFiles = glob(dirname(__DIR__) . '/src/Laravel/*.php');
        $this->assertIsArray($cliFiles);
        $this->assertNotEmpty($cliFiles);
        $this->assertIsArray($laravelFiles);
        $this->assertNotEmpty($laravelFiles);

        $allFiles = array_merge($cliFiles, $laravelFiles);
        $forbiddenTokens = [
            'Command::SUCCESS' => 'use 0 instead of Command::SUCCESS for Symfony 4.4 compatibility',
            'Command::FAILURE' => 'use 1 instead of Command::FAILURE for Symfony 4.4 compatibility',
            'self::SUCCESS' => 'use 0 instead of self::SUCCESS for Symfony 4.4 compatibility',
            'self::FAILURE' => 'use 1 instead of self::FAILURE for Symfony 4.4 compatibility',
            '->newLine(' => 'use ->line(\'\') instead of ->newLine() for Laravel 6/7 compatibility',
        ];

        foreach ($allFiles as $file) {
            $content = (string) file_get_contents($file);
            foreach ($forbiddenTokens as $token => $reason) {
                $this->assertStringNotContainsString(
                    $token,
                    $content,
                    sprintf('%s must %s.', basename($file), $reason)
                );
            }
        }
    }

    public function testPharBuilderProducesStandalonePharWorkingFromTmp(): void
    {
        if (!class_exists(\Phar::class)) {
            $this->markTestSkipped('PHP Phar extension is not available.');
        }

        $repoRoot = dirname(__DIR__);
        $buildScript = $repoRoot . '/scripts/build-phar.php';
        $cleanFixture = $repoRoot . '/tests/Fixtures/truly-clean-app';

        $tmpDir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sentinel-phar-test-' . bin2hex(random_bytes(5));
        $pharPath = $tmpDir . DIRECTORY_SEPARATOR . 'sentinel-audit.phar';
        $shaPath = $pharPath . '.sha256';

        if (!mkdir($tmpDir, 0775, true) && !is_dir($tmpDir)) {
            $this->fail('Unable to create temporary directory for PHAR test.');
        }

        try {
            // 1. Build standalone PHAR offline via --reuse-vendor (zero network dependency in unit tests)
            $buildRes = $this->runSubprocess(
                [PHP_BINARY, '-d', 'phar.readonly=0', $buildScript, '--output=' . $pharPath, '--reuse-vendor'],
                $repoRoot
            );
            $this->assertSame(
                0,
                $buildRes['exitCode'],
                "PHAR build failed:\nSTDOUT:\n" . $buildRes['stdout'] . "\nSTDERR:\n" . $buildRes['stderr']
            );
            $this->assertStringContainsString('--reuse-vendor', $buildRes['stdout']);
            $this->assertFileExists($pharPath);
            $this->assertFileExists($shaPath);

            $expectedHash = hash_file('sha256', $pharPath);
            $this->assertIsString($expectedHash);
            $this->assertSame($expectedHash . "  sentinel-audit.phar\n", (string) file_get_contents($shaPath));

            // 2. Verify --version from isolated /tmp working directory (no vendor/ nearby)
            $verRes = $this->runSubprocess([PHP_BINARY, $pharPath, '--version'], $tmpDir);
            $this->assertSame(0, $verRes['exitCode'], $verRes['stderr']);
            $this->assertStringContainsString('Sentinel Audit ' . Application::VERSION, $verRes['stdout']);
            $this->assertStringNotContainsString('#!/usr/bin/env', $verRes['stdout']);

            // 3. Verify `explain` loads bundled docs/vulnerabilities/ from inside phar://
            $explainRes = $this->runSubprocess([PHP_BINARY, $pharPath, 'explain', 'PHP_DYNAMIC_DB_QUERY', '--no-ansi'], $tmpDir);
            $this->assertSame(0, $explainRes['exitCode'], $explainRes['stderr']);
            $this->assertStringContainsString('PHP_DYNAMIC_DB_QUERY', $explainRes['stdout']);
            $this->assertStringContainsString('Vulnerable example:', $explainRes['stdout']);
            $this->assertStringContainsString('Safe example:', $explainRes['stdout']);

            // 4. Verify `scan --php-version=7.4.33` from isolated temp working directory
            $scan74 = $this->runSubprocess(
                [PHP_BINARY, $pharPath, 'scan', $cleanFixture, '--php-version=7.4.33', '--no-ansi'],
                $tmpDir
            );
            $this->assertSame(1, $scan74['exitCode'], $scan74['stdout'] . "\n" . $scan74['stderr']);
            $this->assertStringContainsString('PHP_RUNTIME_CVE', $scan74['stdout']);
            $this->assertStringContainsString('Target PHP runtime (--php-version: 7.4.33)', $scan74['stdout']);
            $this->assertStringContainsString('WARNING: Legacy PHP 7.4.33 detected — upgrade to PHP 8.2+', $scan74['stdout']);
            $this->assertStringContainsString('WARNING: Legacy PHP 7.4.33 detected — upgrade to PHP 8.2+', $scan74['stderr']);

            // 5. Verify `scan --no-php-runtime` passes cleanly on clean fixture
            $scanClean = $this->runSubprocess(
                [PHP_BINARY, $pharPath, 'scan', $cleanFixture, '--no-php-runtime', '--no-ansi'],
                $tmpDir
            );
            $this->assertSame(0, $scanClean['exitCode'], $scanClean['stdout'] . "\n" . $scanClean['stderr']);
            $this->assertStringContainsString('PASS:', $scanClean['stdout']);
        } finally {
            @unlink($pharPath);
            @unlink($shaPath);
            @rmdir($tmpDir);
        }
    }

    /**
     * @param list<string> $command
     * @return array{exitCode: int, stdout: string, stderr: string}
     */
    private function runSubprocess(array $command, string $cwd): array
    {
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];

        $process = proc_open($command, $descriptors, $pipes, $cwd);
        if (!is_resource($process)) {
            $this->fail('Failed to start subprocess: ' . implode(' ', $command));
        }

        fclose($pipes[0]);
        $stdout = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);

        return [
            'exitCode' => $exitCode,
            'stdout' => $stdout,
            'stderr' => $stderr,
        ];
    }
}
