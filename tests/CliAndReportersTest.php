<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Cli\Application;
use Symfony\Component\Console\Tester\CommandTester;

final class CliAndReportersTest extends TestCase
{
    public function testScanCommandProducesValidJsonAndSarifAndRespectsFailOn(): void
    {
        $fixtureDir = __DIR__ . '/Fixtures/vulnerable-app';
        $app = new Application();
        $command = $app->find('scan');

        // JSON report with default fail-on (high) -> should exit non-zero (1)
        $jsonTester = new CommandTester($command);
        $exitCode = $jsonTester->execute([
            'targets' => [$fixtureDir],
            '--format' => 'json',
        ]);
        $this->assertSame(1, $exitCode);

        $json = json_decode($jsonTester->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame('sentinel-audit/sentinel-audit', $json['tool']['name']);
        $this->assertGreaterThan(15, $json['summary']['total_findings']);
        $this->assertNotEmpty($json['findings']);

        // SARIF 2.1.0 report
        $sarifTester = new CommandTester($command);
        $sarifTester->execute([
            'targets' => [$fixtureDir],
            '--format' => 'sarif',
            '--only' => 'forms-db',
        ]);
        $sarif = json_decode($sarifTester->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame('2.1.0', $sarif['version']);
        $this->assertSame('Sentinel Audit', $sarif['runs'][0]['tool']['driver']['name']);
        $this->assertNotEmpty($sarif['runs'][0]['results']);

        // CLI report formatting
        $cliTester = new CommandTester($command);
        $cliTester->execute([
            'targets' => [$fixtureDir],
            '--format' => 'cli',
            '--only-rule' => 'FORM_DB_ACTION_INPUT',
        ]);
        $output = $cliTester->getDisplay();
        $this->assertStringContainsString('FORM_DB_ACTION_INPUT', $output);
        $this->assertStringContainsString('Summary:', $output);
    }

    public function testInitCommandGeneratesJsonConfigFile(): void
    {
        $tmpFile = sys_get_temp_dir() . '/sentinel_init_' . uniqid('', true) . '.json';
        try {
            $app = new Application();
            $tester = new CommandTester($app->find('init'));
            $exitCode = $tester->execute(['--output' => $tmpFile]);

            $this->assertSame(0, $exitCode);
            $this->assertFileExists($tmpFile);
            $decoded = json_decode((string) file_get_contents($tmpFile), true, 512, JSON_THROW_ON_ERROR);
            $this->assertArrayHasKey('packs', $decoded);
            $this->assertArrayHasKey('rules', $decoded);
            $this->assertArrayHasKey('custom_rules', $decoded);
        } finally {
            @unlink($tmpFile);
        }
    }
}
