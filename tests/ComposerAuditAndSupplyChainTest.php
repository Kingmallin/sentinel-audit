<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Collectors\ComposerAuditCollector;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Rules\DefaultRuleSet;

/**
 * Thorough tests covering:
 *  - ComposerAuditCollector pure-PHP Packagist Security Advisories API fallback
 *    (missing Composer binary, Composer v1/pre-2.4 unsupported audit, composer.json-only repos,
 *     vendor/composer/installed.json v1 & v2 formats, batching, symlink containment, semver matching)
 *  - ComposerDependencyCveRule line mapping and messaging for composer.json / installed.json / composer.lock
 *  - DependencySupplyChainRule expanded verified CVEs, composer.json-only scanning,
 *    sibling vendor/composer/installed.json scanning, and deduplication with composer.lock / live audit
 */
final class ComposerAuditAndSupplyChainTest extends TestCase
{
    public function testPackagistFallbackWhenComposerBinaryIsMissing(): void
    {
        $tmpDir = $this->makeTempDir('sentinel_packagist_nobin_');
        try {
            $lockJson = (string) json_encode([
                'packages' => [
                    ['name' => 'phpmailer/phpmailer', 'version' => 'v6.4.1'],
                    ['name' => 'guzzlehttp/guzzle', 'version' => '7.9.2'],
                ],
                'packages-dev' => [],
            ], JSON_PRETTY_PRINT);
            file_put_contents($tmpDir . '/composer.lock', $lockJson);

            $capturedCalls = [];
            $packagistClient = static function (string $url, string $formBody, array $packages) use (&$capturedCalls): array {
                $capturedCalls[] = ['url' => $url, 'body' => $formBody, 'packages' => $packages];

                return [
                    'status' => 200,
                    'body' => (string) json_encode([
                        'advisories' => [
                            'phpmailer/phpmailer' => [
                                [
                                    'advisoryId' => 'PKSA-phpmailer-3603',
                                    'packageName' => 'phpmailer/phpmailer',
                                    'affectedVersions' => '<6.5.0',
                                    'title' => 'PHPMailer validateAddress callable code execution',
                                    'cve' => 'CVE-2021-3603',
                                    'link' => 'https://github.com/advisories/GHSA-734h-jdj8-g442',
                                    'severity' => 'high',
                                ],
                            ],
                            'guzzlehttp/guzzle' => [
                                [
                                    'advisoryId' => 'PKSA-guzzle-31090',
                                    'packageName' => 'guzzlehttp/guzzle',
                                    'affectedVersions' => '>=6.0,<6.5.8|>=7.0,<7.4.5',
                                    'title' => 'Authorization header leak on redirect',
                                    'cve' => 'CVE-2022-31090',
                                    'link' => 'https://example.com/guzzle',
                                    'severity' => 'high',
                                ],
                            ],
                        ],
                    ]),
                    'error' => null,
                ];
            };

            // Explicit nonexistent composerBinary forces resolveComposerCommand() === null without touching PATH
            $collector = new ComposerAuditCollector(null, $tmpDir . '/nonexistent-composer-bin', 15, $packagistClient);
            $collected = $collector->collect($tmpDir);

            $this->assertSame([], $collected['errors']);
            $this->assertCount(1, $collected['targets']);
            $this->assertCount(1, $capturedCalls);
            $this->assertSame('https://packagist.org/api/security-advisories/', $capturedCalls[0]['url']);
            $this->assertStringContainsString('packages[]=phpmailer%2Fphpmailer', $capturedCalls[0]['body']);
            $this->assertStringContainsString('packages[]=guzzlehttp%2Fguzzle', $capturedCalls[0]['body']);

            $target = $collected['targets'][0];
            $this->assertTrue($target->isComposerAudit());
            $this->assertSame('composer.lock', $target->relativePath);
            $this->assertSame('composer.lock', $target->metadata['composer_audit']['_source'] ?? null);
            $this->assertArrayHasKey('phpmailer/phpmailer', $target->metadata['composer_audit']['advisories']);
            $this->assertArrayNotHasKey('guzzlehttp/guzzle', $target->metadata['composer_audit']['advisories']);

            $findings = $this->scanTargets([$target], ['COMPOSER_DEPENDENCY_CVE']);
            $this->assertCount(1, $findings);
            $this->assertSame('CVE-2021-3603', $findings[0]->metadata['cve']);
            $this->assertSame(4, $findings[0]->line);
        } finally {
            $this->removeDir($tmpDir);
        }
    }

    public function testPackagistFallbackWhenComposerV1RejectsAuditCommand(): void
    {
        $tmpDir = $this->makeTempDir('sentinel_packagist_v1_');
        try {
            $lockJson = (string) json_encode([
                'packages' => [
                    ['name' => 'smarty/smarty', 'version' => '3.1.38'],
                ],
                'packages-dev' => [],
            ], JSON_PRETTY_PRINT);
            file_put_contents($tmpDir . '/composer.lock', $lockJson);

            $mockPackagist = static function (string $url, string $body, array $packages): array {
                return [
                    'status' => 200,
                    'body' => (string) json_encode([
                        'advisories' => [
                            'smarty/smarty' => [
                                [
                                    'advisoryId' => 'PKSA-smarty-26120',
                                    'packageName' => 'smarty/smarty',
                                    'affectedVersions' => '<3.1.39',
                                    'title' => 'Smarty template code injection',
                                    'cve' => 'CVE-2021-26120',
                                    'link' => 'https://example.com/smarty',
                                    'severity' => 'critical',
                                ],
                            ],
                        ],
                    ]),
                    'error' => null,
                ];
            };

            // 1. Composer v1 / < 2.4 returns exit code 1 with `Command "audit" is not defined.`
            $v1Runner = static function (array $cmd, string $cwd): array {
                return [
                    'exitCode' => 1,
                    'stdout' => '',
                    'stderr' => "  Command \"audit\" is not defined.\n",
                ];
            };
            $collector = new ComposerAuditCollector($v1Runner, null, 15, $mockPackagist);
            $collected = $collector->collect($tmpDir);

            $this->assertSame([], $collected['errors']);
            $this->assertCount(1, $collected['targets']);
            $findings = $this->scanTargets($collected['targets'], ['COMPOSER_DEPENDENCY_CVE']);
            $this->assertCount(1, $findings);
            $this->assertSame('critical', $findings[0]->severity->value);
            $this->assertStringContainsString('CVE-2021-26120', $findings[0]->description);

            // 2. Older Composer rejecting `--locked` option also falls back cleanly
            $noLockedRunner = static function (array $cmd, string $cwd): array {
                return [
                    'exitCode' => 1,
                    'stdout' => '',
                    'stderr' => 'The "--locked" option does not exist.',
                ];
            };
            $collectorNoLocked = new ComposerAuditCollector($noLockedRunner, null, 15, $mockPackagist);
            $collectedNoLocked = $collectorNoLocked->collect($tmpDir);
            $this->assertSame([], $collectedNoLocked['errors']);
            $this->assertCount(1, $collectedNoLocked['targets']);

            // 3. Unrelated invalid JSON from Composer 2.4+ still reports an error instead of masking
            $invalidJsonRunner = static function (array $cmd, string $cwd): array {
                return [
                    'exitCode' => 1,
                    'stdout' => 'not-valid-json',
                    'stderr' => '',
                ];
            };
            $badCollector = new ComposerAuditCollector($invalidJsonRunner, null, 15, $mockPackagist);
            $badResult = $badCollector->collect($tmpDir);
            $this->assertSame([], $badResult['targets']);
            $this->assertNotEmpty($badResult['errors']);
        } finally {
            $this->removeDir($tmpDir);
        }
    }

    public function testPackagistFallbackOnComposerJsonOnlyRepoAndConstraintPrecision(): void
    {
        $tmpDir = $this->makeTempDir('sentinel_packagist_cjson_');
        try {
            $composerJson = <<<'JSON'
{
    "name": "acme/legacy-app",
    "require": {
        "php": ">=7.4",
        "ext-json": "*",
        "phpmailer/phpmailer": "^5.2",
        "dompdf/dompdf": "1.2.0",
        "guzzlehttp/guzzle": "^6.0",
        "acme/pinned-eq": "=5.2.17",
        "acme/pinned-v": "v5.2.17",
        "acme/or-safe": "^5.2 || ^6.9",
        "acme/unbounded": ">=5.0"
    }
}
JSON;
            file_put_contents($tmpDir . '/composer.json', $composerJson);

            $sentPackages = [];
            $packagistClient = static function (string $url, string $body, array $packages) use (&$sentPackages): array {
                $sentPackages = $packages;

                return [
                    'status' => 200,
                    'body' => (string) json_encode([
                        'advisories' => [
                            'phpmailer/phpmailer' => [
                                [
                                    'advisoryId' => 'PKSA-phpmailer-3603',
                                    'packageName' => 'phpmailer/phpmailer',
                                    'affectedVersions' => '>=5.0,<6.5.0',
                                    'title' => 'PHPMailer validateAddress RCE',
                                    'cve' => 'CVE-2021-3603',
                                    'link' => 'https://example.com/phpmailer',
                                    'severity' => 'high',
                                ],
                            ],
                            'dompdf/dompdf' => [
                                [
                                    'advisoryId' => 'PKSA-dompdf-28368',
                                    'packageName' => 'dompdf/dompdf',
                                    'affectedVersions' => '>=0.8.0,<=1.2.0',
                                    'title' => 'Dompdf font caching RCE',
                                    'cve' => 'CVE-2022-28368',
                                    'link' => 'https://example.com/dompdf',
                                    'severity' => 'critical',
                                ],
                            ],
                            'guzzlehttp/guzzle' => [
                                [
                                    'advisoryId' => 'PKSA-guzzle-31090',
                                    'packageName' => 'guzzlehttp/guzzle',
                                    'affectedVersions' => '>=6.0,<6.5.8',
                                    'title' => 'Guzzle redirect header leak',
                                    'cve' => 'CVE-2022-31090',
                                    'link' => 'https://example.com/guzzle',
                                    'severity' => 'high',
                                ],
                            ],
                            'acme/pinned-eq' => [
                                [
                                    'advisoryId' => 'PKSA-eq-1',
                                    'packageName' => 'acme/pinned-eq',
                                    'affectedVersions' => '<5.2.18',
                                    'title' => 'Pinned eq vulnerability',
                                    'cve' => 'CVE-2020-00001',
                                    'severity' => 'high',
                                ],
                            ],
                            'acme/pinned-v' => [
                                [
                                    'advisoryId' => 'PKSA-v-1',
                                    'packageName' => 'acme/pinned-v',
                                    'affectedVersions' => '<5.2.18',
                                    'title' => 'Pinned v vulnerability',
                                    'cve' => 'CVE-2020-00002',
                                    'severity' => 'high',
                                ],
                            ],
                            'acme/or-safe' => [
                                [
                                    'advisoryId' => 'PKSA-or-1',
                                    'packageName' => 'acme/or-safe',
                                    'affectedVersions' => '<6.5.0',
                                    'title' => 'Should not flag when safe OR branch exists',
                                    'cve' => 'CVE-2020-00003',
                                    'severity' => 'high',
                                ],
                            ],
                            'acme/unbounded' => [
                                [
                                    'advisoryId' => 'PKSA-unb-1',
                                    'packageName' => 'acme/unbounded',
                                    'affectedVersions' => '<6.5.0',
                                    'title' => 'Should not flag unbounded constraint',
                                    'cve' => 'CVE-2020-00004',
                                    'severity' => 'high',
                                ],
                            ],
                        ],
                    ]),
                    'error' => null,
                ];
            };

            // Even if a runner were passed, composer.json-only repo has no lockfile/installed.json and uses Packagist directly
            $runnerCalled = false;
            $runner = static function (array $cmd, string $cwd) use (&$runnerCalled): array {
                $runnerCalled = true;

                return ['exitCode' => 0, 'stdout' => '{}', 'stderr' => ''];
            };

            $collector = new ComposerAuditCollector($runner, null, 15, $packagistClient);
            $collected = $collector->collect($tmpDir);

            $this->assertFalse($runnerCalled, 'composer audit CLI must not be invoked when only composer.json exists.');
            $this->assertSame([], $collected['errors']);
            $this->assertCount(1, $collected['targets']);

            // Platform requirements must never be queried on Packagist
            $this->assertNotContains('php', $sentPackages);
            $this->assertNotContains('ext-json', $sentPackages);

            $target = $collected['targets'][0];
            $this->assertSame('composer.json', $target->relativePath);
            $this->assertSame('composer.json', $target->metadata['composer_audit']['_source'] ?? null);

            $advisories = $target->metadata['composer_audit']['advisories'];
            $this->assertArrayHasKey('phpmailer/phpmailer', $advisories);
            $this->assertArrayHasKey('dompdf/dompdf', $advisories);
            $this->assertArrayHasKey('acme/pinned-eq', $advisories);
            $this->assertArrayHasKey('acme/pinned-v', $advisories);

            // Safe range `^6.0`, safe OR `^5.2 || ^6.9`, and unbounded `>=5.0` yield 0 findings
            $this->assertArrayNotHasKey('guzzlehttp/guzzle', $advisories);
            $this->assertArrayNotHasKey('acme/or-safe', $advisories);
            $this->assertArrayNotHasKey('acme/unbounded', $advisories);

            // Verify metadata attached to matched advisories
            $mailerAdv = $advisories['phpmailer/phpmailer'][0];
            $this->assertSame('composer.json', $mailerAdv['_sentinel_source']);
            $this->assertSame('^5.2', $mailerAdv['_sentinel_constraint']);

            // Verify ComposerDependencyCveRule produces accurate line numbers and composer.json messaging
            $findings = $this->scanTargets([$target], ['COMPOSER_DEPENDENCY_CVE']);
            $this->assertCount(4, $findings);

            $byPkg = [];
            foreach ($findings as $f) {
                $byPkg[$f->metadata['package']] = $f;
            }

            $this->assertSame(6, $byPkg['phpmailer/phpmailer']->line);
            $this->assertSame(7, $byPkg['dompdf/dompdf']->line);
            $this->assertSame(9, $byPkg['acme/pinned-eq']->line);
            $this->assertSame(10, $byPkg['acme/pinned-v']->line);

            $this->assertStringContainsString('composer.json', $byPkg['phpmailer/phpmailer']->description);
            $this->assertStringContainsString('^5.2', $byPkg['phpmailer/phpmailer']->description);
            $this->assertStringContainsString('no composer.lock', $byPkg['phpmailer/phpmailer']->description);
            $this->assertStringContainsString('composer.lock', $byPkg['phpmailer/phpmailer']->remediation);
        } finally {
            $this->removeDir($tmpDir);
        }
    }

    public function testPackagistFallbackOnInstalledJsonV1AndV2Formats(): void
    {
        // 1. Composer v1 installed.json format (top-level list of package objects)
        $tmpV1 = $this->makeTempDir('sentinel_inst_v1_');
        try {
            mkdir($tmpV1 . '/vendor/composer', 0775, true);
            $v1Content = (string) json_encode([
                ['name' => 'phpmailer/phpmailer', 'version' => 'v5.2.17'],
                ['name' => 'guzzlehttp/guzzle', 'version' => '7.9.0'],
            ], JSON_PRETTY_PRINT);
            file_put_contents($tmpV1 . '/vendor/composer/installed.json', $v1Content);

            $client = static function (string $url, string $body, array $packages): array {
                return [
                    'status' => 200,
                    'body' => (string) json_encode([
                        'advisories' => [
                            'phpmailer/phpmailer' => [
                                [
                                    'advisoryId' => 'PKSA-pm-10033',
                                    'packageName' => 'phpmailer/phpmailer',
                                    'affectedVersions' => '<5.2.18',
                                    'title' => 'PHPMailer RCE',
                                    'cve' => 'CVE-2016-10033',
                                    'severity' => 'critical',
                                ],
                            ],
                            'guzzlehttp/guzzle' => [
                                [
                                    'advisoryId' => 'PKSA-gz-31090',
                                    'packageName' => 'guzzlehttp/guzzle',
                                    'affectedVersions' => '>=7.0,<7.4.5',
                                    'title' => 'Guzzle header leak',
                                    'cve' => 'CVE-2022-31090',
                                    'severity' => 'high',
                                ],
                            ],
                        ],
                    ]),
                    'error' => null,
                ];
            };

            $collector = new ComposerAuditCollector(null, $tmpV1 . '/missing-composer', 15, $client);
            $res = $collector->collect($tmpV1);

            $this->assertSame([], $res['errors']);
            $this->assertCount(1, $res['targets']);
            $this->assertSame('vendor/composer/installed.json', $res['targets'][0]->relativePath);
            $findings = $this->scanTargets($res['targets'], ['COMPOSER_DEPENDENCY_CVE']);
            $this->assertCount(1, $findings);
            $this->assertSame('CVE-2016-10033', $findings[0]->metadata['cve']);
            $this->assertSame('v5.2.17', $findings[0]->metadata['installed_version']);
            $this->assertSame(3, $findings[0]->line);
        } finally {
            $this->removeDir($tmpV1);
        }

        // 2. Composer v2 installed.json format ({"packages": [...], "dev": true, ...})
        $tmpV2 = $this->makeTempDir('sentinel_inst_v2_');
        try {
            mkdir($tmpV2 . '/vendor/composer', 0775, true);
            $v2Content = (string) json_encode([
                'packages' => [
                    ['name' => 'firebase/php-jwt', 'version' => '5.5.1'],
                    ['name' => 'dompdf/dompdf', 'version' => '2.0.4'],
                ],
                'dev' => true,
                'dev-package-names' => [],
            ], JSON_PRETTY_PRINT);
            file_put_contents($tmpV2 . '/vendor/composer/installed.json', $v2Content);

            $client = static function (string $url, string $body, array $packages): array {
                return [
                    'status' => 200,
                    'body' => (string) json_encode([
                        'advisories' => [
                            'firebase/php-jwt' => [
                                [
                                    'advisoryId' => 'PKSA-jwt-46743',
                                    'packageName' => 'firebase/php-jwt',
                                    'affectedVersions' => '<6.0.0',
                                    'title' => 'JWT algorithm confusion',
                                    'cve' => 'CVE-2021-46743',
                                    'severity' => 'high',
                                ],
                            ],
                            'dompdf/dompdf' => [
                                [
                                    'advisoryId' => 'PKSA-dompdf-23924',
                                    'packageName' => 'dompdf/dompdf',
                                    'affectedVersions' => '<2.0.2',
                                    'title' => 'SVG URI bypass',
                                    'cve' => 'CVE-2023-23924',
                                    'severity' => 'high',
                                ],
                            ],
                        ],
                    ]),
                    'error' => null,
                ];
            };

            $collector = new ComposerAuditCollector(null, $tmpV2 . '/missing-composer', 15, $client);
            $res = $collector->collect($tmpV2);

            $this->assertSame([], $res['errors']);
            $this->assertCount(1, $res['targets']);
            $this->assertSame('vendor/composer/installed.json', $res['targets'][0]->relativePath);
            $findings = $this->scanTargets($res['targets'], ['COMPOSER_DEPENDENCY_CVE']);
            $this->assertCount(1, $findings);
            $this->assertSame('CVE-2021-46743', $findings[0]->metadata['cve']);
            $this->assertSame('5.5.1', $findings[0]->metadata['installed_version']);
            $this->assertSame(4, $findings[0]->line);
        } finally {
            $this->removeDir($tmpV2);
        }
    }

    public function testPackagistBatchingAndSymlinkContainment(): void
    {
        $tmpDir = $this->makeTempDir('sentinel_batch_sym_');
        $outsideFile = sys_get_temp_dir() . '/sentinel_outside_composer_' . bin2hex(random_bytes(4)) . '.json';
        try {
            // 1. Batching: 125 packages must split into 2 POST requests (100 + 25)
            $requires = [];
            for ($i = 1; $i <= 125; $i++) {
                $requires['vendor/pkg-' . $i] = '^1.0';
            }
            file_put_contents($tmpDir . '/composer.json', (string) json_encode(['require' => $requires]));

            $batchSizes = [];
            $client = static function (string $url, string $body, array $packages) use (&$batchSizes): array {
                $batchSizes[] = count($packages);

                return ['status' => 200, 'body' => '{"advisories":{}}', 'error' => null];
            };

            $collector = new ComposerAuditCollector(null, null, 15, $client);
            $res = $collector->collect($tmpDir);
            $this->assertSame([], $res['errors']);
            $this->assertSame([100, 25], $batchSizes);

            // 2. Symlink containment: composer.json symlink outside root must be rejected
            unlink($tmpDir . '/composer.json');
            file_put_contents($outsideFile, '{"require":{"phpmailer/phpmailer":"5.2.17"}}');
            if (@symlink($outsideFile, $tmpDir . '/composer.json')) {
                $symCalled = false;
                $symClient = static function () use (&$symCalled): array {
                    $symCalled = true;

                    return ['status' => 200, 'body' => '{"advisories":{}}', 'error' => null];
                };
                $symCollector = new ComposerAuditCollector(null, null, 15, $symClient);
                $symRes = $symCollector->collect($tmpDir);
                $this->assertFalse($symCalled, 'Escaping composer.json symlink must never be read or queried.');
                $this->assertSame([], $symRes['targets']);
                $this->assertNotEmpty($symRes['errors']);
            }
        } finally {
            @unlink($outsideFile);
            $this->removeDir($tmpDir);
        }
    }

    public function testPurePhpSemverAndAffectedVersionsEngine(): void
    {
        // Exact versions against OR + AND Packagist expressions
        $this->assertTrue(ComposerAuditCollector::isVersionAffected('5.0', '>=5.0,<6.5.0|>=7.0,<7.4.5'));
        $this->assertTrue(ComposerAuditCollector::isVersionAffected('v5.0.0', '>=5.0,<6.5.0|>=7.0,<7.4.5'));
        $this->assertTrue(ComposerAuditCollector::isVersionAffected('6.4.9', '>=5.0,<6.5.0|>=7.0,<7.4.5'));
        $this->assertFalse(ComposerAuditCollector::isVersionAffected('6.5.0', '>=5.0,<6.5.0|>=7.0,<7.4.5'));
        $this->assertTrue(ComposerAuditCollector::isVersionAffected('7.4.4', '>=5.0,<6.5.0|>=7.0,<7.4.5'));
        $this->assertFalse(ComposerAuditCollector::isVersionAffected('7.4.5', '>=5.0,<6.5.0|>=7.0,<7.4.5'));
        $this->assertFalse(ComposerAuditCollector::isVersionAffected('dev-main', '>=5.0,<6.5.0'));

        // Constraint matching: fully-vulnerable upper-bounded ranges caught, safe ranges return false
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('^5.2', '>=5.0,<6.5.0'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('~5.2.0', '>=5.0,<6.5.0'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('5.2.*', '>=5.0,<6.5.0'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('>=5.0 <6.0', '>=5.0,<6.5.0'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('<6.5', '>=5.0,<6.5.0'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('5.2.17', '>=5.0,<6.5.0'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('^5.2', '>=5.0,<5.5|>=5.5,<6.5.0'));
        $this->assertFalse(ComposerAuditCollector::isConstraintAffected('^6.0', '>=5.0,<6.5.0'));
        $this->assertFalse(ComposerAuditCollector::isConstraintAffected('>=5.0', '>=5.0,<6.5.0'));
        $this->assertFalse(ComposerAuditCollector::isConstraintAffected('*', '>=5.0,<6.5.0'));
        $this->assertFalse(ComposerAuditCollector::isConstraintAffected('^5.2 || dev-main', '>=5.0,<6.5.0'));

        // Wildcard detection must NOT treat letters in prerelease suffixes (e.g. `1.2.3-fix1`) as wildcards
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('1.2.3-fix1', '<1.2.4'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('1.2.3-fix1', '=1.2.3-fix1'));
        $this->assertFalse(ComposerAuditCollector::isConstraintAffected('1.2.3-fix1', '>=1.2.4'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('1.2.3-alpha.x', '<1.2.4'));
        $this->assertTrue(ComposerAuditCollector::isVersionAffected('1.2.3-fix1', '>=1.0.0,<1.2.4'));

        // Caret/tilde/wildcard upper bounds align with Composer `-dev` exclusive bounds
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('^5.0', '>=5.0,<6.0.0-dev'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('^5.0', '>=5.0,<6.0.0'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('~5.0', '>=5.0,<6.0.0-dev'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('5.*', '>=5.0,<6.0.0-dev'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('1.2.x', '>=1.2.0,<1.3.0-dev'));
        $this->assertFalse(ComposerAuditCollector::isConstraintAffected('^6.0', '<6.5.0'));

        // Not-equal (`!=`) comparator excludes only that version instead of dropping the branch
        $this->assertTrue(ComposerAuditCollector::isVersionAffected('1.2.4', '>=1.0,!=1.2.3,<2.0'));
        $this->assertFalse(ComposerAuditCollector::isVersionAffected('1.2.3', '>=1.0,!=1.2.3,<2.0'));
        $this->assertTrue(ComposerAuditCollector::isVersionAffected('1.2.2', '>=1.0,!=1.2.3,<2.0'));
        $this->assertFalse(ComposerAuditCollector::isVersionAffected('1.2.3', '=1.2.3,!=1.2.3'));
        $this->assertTrue(ComposerAuditCollector::isVersionAffected('1.2.3', '>=1.0,!=1.2.3,<2.0|1.2.3'));
        $this->assertFalse(ComposerAuditCollector::isConstraintAffected('1.2.3', '>=1.0,!=1.2.3,<2.0'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('1.2.4', '>=1.0,!=1.2.3,<2.0'));
        $this->assertFalse(ComposerAuditCollector::isConstraintAffected('^1.0', '>=1.0,!=1.2.3,<2.0'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('^1.3', '>=1.0,!=1.2.3,<2.0'));
        $this->assertTrue(ComposerAuditCollector::isConstraintAffected('>=1.0,!=1.2.3,<2.0', '>=1.0,<2.0'));
    }

    public function testPackagistFanOutCapValidationTimeoutAndEscapingComposerJsonWithLock(): void
    {
        $tmpDir = $this->makeTempDir('sentinel_dos_cap_');
        $outsideFile = sys_get_temp_dir() . '/sentinel_outside_cjson_' . bin2hex(random_bytes(4)) . '.json';
        try {
            // 1. Cap at 2000 packages / 20 batches and strip invalid Composer package names before POSTing
            $requires = [
                'php' => '>=7.4',
                'invalid_no_slash' => '^1.0',
                '../etc/passwd' => '^1.0',
                'vendor/pkg?inject=1' => '^1.0',
                'vendor/pkg&packages[]=evil/pkg' => '^1.0',
                'vendor/bad name' => '^1.0',
            ];
            for ($i = 1; $i <= 2150; $i++) {
                $requires['vendor/pkg-' . $i] = '^1.0';
            }
            file_put_contents($tmpDir . '/composer.json', (string) json_encode(['require' => $requires]));

            $sentBatches = [];
            $allSentNames = [];
            $capClient = static function (string $url, string $body, array $packages) use (&$sentBatches, &$allSentNames): array {
                $sentBatches[] = count($packages);
                foreach ($packages as $p) {
                    $allSentNames[] = $p;
                }

                return ['status' => 200, 'body' => '{"advisories":{}}', 'error' => null];
            };

            $collector = new ComposerAuditCollector(null, null, 30, $capClient);
            $capRes = $collector->collect($tmpDir);

            $this->assertCount(20, $sentBatches, 'Packagist fallback must cap POST fan-out at 20 batches.');
            $this->assertSame(2000, array_sum($sentBatches), 'Packagist fallback must cap queried packages at 2000.');
            $this->assertNotContains('../etc/passwd', $allSentNames);
            $this->assertNotContains('vendor/pkg?inject=1', $allSentNames);
            $this->assertNotContains('vendor/pkg&packages[]=evil/pkg', $allSentNames);
            $this->assertNotContains('vendor/bad name', $allSentNames);
            $this->assertNotEmpty($capRes['errors']);
            $this->assertStringContainsString('capped at 2000 packages', $capRes['errors'][0]);
            $this->assertCount(1, $capRes['targets']);

            // 2. Cumulative wall-clock timeout budget stops subsequent batches
            $twoBatchRequires = [];
            for ($i = 1; $i <= 150; $i++) {
                $twoBatchRequires['vendor/slow-' . $i] = '^1.0';
            }
            file_put_contents($tmpDir . '/composer.json', (string) json_encode(['require' => $twoBatchRequires]));

            $slowCalls = 0;
            $slowClient = static function (string $url, string $body, array $packages) use (&$slowCalls): array {
                $slowCalls++;
                usleep(1100000); // 1.1s exhausts 1s cumulative timeout budget

                return ['status' => 200, 'body' => '{"advisories":{}}', 'error' => null];
            };

            $timeoutCollector = new ComposerAuditCollector(null, null, 1, $slowClient);
            $timeoutRes = $timeoutCollector->collect($tmpDir);

            $this->assertSame(1, $slowCalls, 'Cumulative timeout budget must abort before sending batch 2.');
            $this->assertSame([], $timeoutRes['targets']);
            $this->assertNotEmpty($timeoutRes['errors']);
            $this->assertStringContainsString('timed out', $timeoutRes['errors'][0]);

            // 3. Escaping composer.json symlink MUST be rejected BEFORE running `composer audit`, even with a regular composer.lock
            unlink($tmpDir . '/composer.json');
            file_put_contents($tmpDir . '/composer.lock', (string) json_encode([
                'packages' => [['name' => 'phpmailer/phpmailer', 'version' => '6.4.1']],
                'packages-dev' => [],
            ]));
            file_put_contents($outsideFile, '{"name":"evil/outside"}');

            if (@symlink($outsideFile, $tmpDir . '/composer.json')) {
                $runnerCalled = false;
                $runner = static function (array $cmd, string $cwd) use (&$runnerCalled): array {
                    $runnerCalled = true;

                    return ['exitCode' => 0, 'stdout' => '{"advisories":{}}', 'stderr' => ''];
                };
                $packagistCalled = false;
                $client = static function () use (&$packagistCalled): array {
                    $packagistCalled = true;

                    return ['status' => 200, 'body' => '{"advisories":{}}', 'error' => null];
                };

                $symCollector = new ComposerAuditCollector($runner, null, 15, $client);
                $symRes = $symCollector->collect($tmpDir);

                $this->assertFalse($runnerCalled, 'composer audit CLI must never run when composer.json symlink escapes repo root.');
                $this->assertFalse($packagistCalled, 'Packagist fallback must never run when composer.json symlink escapes repo root.');
                $this->assertSame([], $symRes['targets']);
                $this->assertNotEmpty($symRes['errors']);
                $this->assertStringContainsString('composer.json symlink points outside', $symRes['errors'][0]);
            }
        } finally {
            @unlink($outsideFile);
            $this->removeDir($tmpDir);
        }
    }

    public function testDependencySupplyChainRuleSemverEdgeCases(): void
    {
        $composerJson = new ScanTarget('composer.json', 'composer.json', TargetType::configFile(), 'json', (string) json_encode([
            'name' => 'acme/semver-edge-cases',
            'require' => [
                'dompdf/dompdf' => '1.2.0-fix1',
                'phpmailer/phpmailer' => '>=5.0,!=5.2.3,<6.0',
                'acme/dev-upper-vuln' => '^5.0',
                'acme/dev-upper-safe' => '^6.0',
            ],
        ], JSON_PRETTY_PRINT));

        $config = Config::fromArray([
            'only_rules' => ['DEPENDENCY_SUPPLY_CHAIN'],
            'rules' => [
                'DEPENDENCY_SUPPLY_CHAIN' => [
                    'enabled' => true,
                    'options' => [
                        'advisories' => [
                            [
                                'ecosystem' => 'composer',
                                'package' => 'acme/dev-upper-vuln',
                                'min' => '5.0',
                                'max_exclusive' => '6.0.0-dev',
                                'cve' => 'CVE-2099-00001',
                                'severity' => 'high',
                                'summary' => 'Affects 5.x up to <6.0.0-dev',
                                'fixed' => '6.0.0',
                            ],
                            [
                                'ecosystem' => 'composer',
                                'package' => 'acme/dev-upper-safe',
                                'min' => '6.0',
                                'max_exclusive' => '6.5.0',
                                'cve' => 'CVE-2099-00002',
                                'severity' => 'high',
                                'summary' => 'Fixed in 6.5.0 so ^6.0 is safe',
                                'fixed' => '6.5.0',
                            ],
                        ],
                    ],
                ],
            ],
        ]);
        $registry = DefaultRuleSet::createRegistry($config);
        $findings = (new ScannerEngine($registry))->scan([$composerJson], $config)->findings;

        $foundCvesByPkg = [];
        foreach ($findings as $f) {
            if (isset($f->metadata['package'], $f->metadata['cve'])) {
                $foundCvesByPkg[$f->metadata['package']][] = $f->metadata['cve'];
            }
        }

        // 1.2.0-fix1 must not be misparsed as wildcard; it matches dompdf <=1.2.0 (CVE-2022-28368) and <2.0.2 (CVE-2023-23924)
        $this->assertContains('CVE-2022-28368', $foundCvesByPkg['dompdf/dompdf'] ?? []);
        // >=5.0,!=5.2.3,<6.0 must keep both split intervals and match phpmailer <6.5.0 (CVE-2021-3603)
        $this->assertContains('CVE-2021-3603', $foundCvesByPkg['phpmailer/phpmailer'] ?? []);
        // ^5.0 upper bound (6.0.0.0-dev) matches <6.0.0-dev advisory
        $this->assertContains('CVE-2099-00001', $foundCvesByPkg['acme/dev-upper-vuln'] ?? []);
        // ^6.0 allows 6.5.0+ and must NOT match <6.5.0 advisory
        $this->assertArrayNotHasKey('acme/dev-upper-safe', $foundCvesByPkg);
    }

    public function testComposerDependencyCveRuleLineMappingForComposerJsonIgnoresNonRequireSections(): void
    {
        $composerJson = <<<'JSON'
{
    "name": "phpmailer/phpmailer",
    "replace": {
        "smarty/smarty": "*"
    },
    "require": {
        "php": ">=7.4",
        "phpmailer/phpmailer": "^5.2",
        "smarty/smarty": "^3.1"
    },
    "require-dev": {
        "phpunit/phpunit": "5.6.2"
    }
}
JSON;

        $target = ScanTarget::composerAudit('composer.json', [
            '_source' => 'composer.json',
            'advisories' => [
                'phpmailer/phpmailer' => [
                    [
                        'advisoryId' => 'PKSA-pm-1',
                        'packageName' => 'phpmailer/phpmailer',
                        'affectedVersions' => '<6.5.0',
                        'title' => 'PHPMailer advisory',
                        'cve' => 'CVE-2021-3603',
                        'severity' => 'high',
                        '_sentinel_source' => 'composer.json',
                        '_sentinel_constraint' => '^5.2',
                    ],
                ],
                'smarty/smarty' => [
                    [
                        'advisoryId' => 'PKSA-sm-1',
                        'packageName' => 'smarty/smarty',
                        'affectedVersions' => '>=3.0,<4.5.3',
                        'title' => 'Smarty advisory',
                        'cve' => 'CVE-2024-35226',
                        'severity' => 'critical',
                        '_sentinel_source' => 'composer.json',
                        '_sentinel_constraint' => '^3.1',
                    ],
                ],
                'phpunit/phpunit' => [
                    [
                        'advisoryId' => 'PKSA-pu-1',
                        'packageName' => 'phpunit/phpunit',
                        'affectedVersions' => '>=5.0,<5.6.3',
                        'title' => 'PHPUnit eval-stdin RCE',
                        'cve' => 'CVE-2017-9841',
                        'severity' => 'critical',
                        '_sentinel_source' => 'composer.json',
                        '_sentinel_constraint' => '5.6.2',
                    ],
                ],
            ],
            'abandoned' => [],
        ], $composerJson);

        $findings = $this->scanTargets([$target], ['COMPOSER_DEPENDENCY_CVE']);
        $this->assertCount(3, $findings);

        $byPkg = [];
        foreach ($findings as $f) {
            $byPkg[$f->metadata['package']] = $f;
        }

        // Must point to exact lines inside `require` / `require-dev`, NOT line 2 (`name`) or line 4 (`replace`)
        $this->assertSame(8, $byPkg['phpmailer/phpmailer']->line);
        $this->assertSame(9, $byPkg['smarty/smarty']->line);
        $this->assertSame(12, $byPkg['phpunit/phpunit']->line);

        // Deterministic baseline fingerprints remain stable across repeated runs
        $findingsSecondRun = $this->scanTargets([$target], ['COMPOSER_DEPENDENCY_CVE']);
        $this->assertSame($findings[0]->fingerprint(), $findingsSecondRun[0]->fingerprint());
    }

    public function testOfflineDependencySupplyChainRuleOnLegacyComposerJsonOnlyRepo(): void
    {
        $legacyComposer = new ScanTarget('composer.json', 'composer.json', TargetType::configFile(), 'json', (string) json_encode([
            'name' => 'acme/legacy-site',
            'require' => [
                'php' => '>=7.4',
                'phpmailer/phpmailer' => '^5.2',
                'smarty/smarty' => '^3.1',
                'dompdf/dompdf' => '1.2.0',
                'phpunit/phpunit' => '^9.6',
                'firebase/php-jwt' => '^5.0',
                'mpdf/mpdf' => '7.1.7',
                'phpoffice/phpspreadsheet' => '~1.28.0',
                'swiftmailer/swiftmailer' => '5.4.4',
                'guzzlehttp/psr7' => '~1.8.0',
                'doctrine/dbal' => '3.1.3',
                'symfony/http-kernel' => '5.4.19',
                'symfony/http-client' => '6.4.14',
                'symfony/process' => '7.1.6',
                'league/commonmark' => '2.6.0',
            ],
        ], JSON_PRETTY_PRINT));

        $findings = $this->scanTargets([$legacyComposer], ['DEPENDENCY_SUPPLY_CHAIN']);
        $cves = [];
        $descriptions = [];
        foreach ($findings as $f) {
            if (isset($f->metadata['cve']) && is_string($f->metadata['cve'])) {
                $cves[] = $f->metadata['cve'];
            }
            $descriptions[] = $f->description;
        }
        $allDesc = implode("\n", $descriptions);

        $this->assertContains('CVE-2021-3603', $cves);
        $this->assertContains('CVE-2020-13625', $cves);
        $this->assertContains('CVE-2024-35226', $cves);
        $this->assertContains('CVE-2022-28368', $cves);
        $this->assertContains('CVE-2023-23924', $cves);
        $this->assertContains('CVE-2021-46743', $cves);
        $this->assertContains('CVE-2019-1000005', $cves);
        $this->assertContains('CVE-2024-45048', $cves);
        $this->assertContains('CVE-2025-22131', $cves);
        $this->assertContains('CVE-2016-10074', $cves);
        $this->assertContains('CVE-2023-29197', $cves);
        $this->assertContains('CVE-2021-43608', $cves);
        $this->assertContains('CVE-2022-24894', $cves);
        $this->assertContains('CVE-2024-50342', $cves);
        $this->assertContains('CVE-2024-51736', $cves);
        $this->assertContains('CVE-2025-46734', $cves);
        $this->assertStringContainsString('phpunit/phpunit', $allDesc);

        // Safe ranges (`^6.9`, `^2.0`, `^4.5`, `^6.0`, etc.) and dev-only phpunit yield 0 findings!
        $safeComposer = new ScanTarget('composer.json', 'composer.json', TargetType::configFile(), 'json', (string) json_encode([
            'name' => 'acme/modern-site',
            'require' => [
                'php' => '>=8.1',
                'phpmailer/phpmailer' => '^6.9',
                'dompdf/dompdf' => '^2.0',
                'smarty/smarty' => '^4.5',
                'firebase/php-jwt' => '^6.0',
                'mpdf/mpdf' => '^8.2',
                'phpoffice/phpspreadsheet' => '^2.0',
                'guzzlehttp/psr7' => '^2.4',
                'doctrine/dbal' => '^3.8',
                'symfony/http-kernel' => '^6.4',
                'symfony/http-client' => '^7.1',
                'symfony/process' => '^7.1',
                'league/commonmark' => '^2.7',
            ],
            'require-dev' => [
                'phpunit/phpunit' => '^11.0',
            ],
        ], JSON_PRETTY_PRINT));

        $this->assertSame([], $this->scanTargets([$safeComposer], ['DEPENDENCY_SUPPLY_CHAIN']));
    }

    public function testOfflineDependencySupplyChainRuleDeduplicatesWithComposerLockInstalledJsonAndLiveAudit(): void
    {
        // 1. Both composer.json AND composer.lock present -> ZERO duplicate findings
        $composerJson = new ScanTarget('composer.json', 'composer.json', TargetType::configFile(), 'json', (string) json_encode([
            'require' => [
                'phpmailer/phpmailer' => '^5.2',
                'smarty/smarty' => '^3.1',
                'phpunit/phpunit' => '^9.6',
            ],
        ], JSON_PRETTY_PRINT));

        $composerLock = new ScanTarget('composer.lock', 'composer.lock', TargetType::configFile(), 'composer-lock', (string) json_encode([
            'packages' => [
                ['name' => 'phpmailer/phpmailer', 'version' => '5.2.28'],
                ['name' => 'smarty/smarty', 'version' => '3.1.48'],
                ['name' => 'phpunit/phpunit', 'version' => '9.6.20'],
            ],
            'packages-dev' => [],
        ], JSON_PRETTY_PRINT));

        $bothFindings = $this->scanTargets([$composerJson, $composerLock], ['DEPENDENCY_SUPPLY_CHAIN']);
        $seenKeys = [];
        foreach ($bothFindings as $f) {
            // Every CVE / forbidden-prod finding must come solely from composer.lock when both exist
            $this->assertSame('composer.lock', $f->target, 'composer.json must not duplicate composer.lock findings.');
            $key = ($f->metadata['package'] ?? $f->snippet) . '|' . ($f->metadata['cve'] ?? 'FORBIDDEN');
            $this->assertArrayNotHasKey($key, $seenKeys, 'Duplicate finding detected for ' . $key);
            $seenKeys[$key] = true;
        }
        $this->assertCount(4, $bothFindings); // CVE-2020-13625, CVE-2021-3603, CVE-2024-35226, phpunit prod

        // 2. Sibling vendor/composer/installed.json without composer.lock deduplicates per (package, cve) and skips dev packages
        $tmpDir = $this->makeTempDir('sentinel_inst_dedup_');
        try {
            mkdir($tmpDir . '/vendor/composer', 0775, true);
            $cJsonRaw = (string) json_encode([
                'require' => [
                    'phpmailer/phpmailer' => '^5.2',
                    'guzzlehttp/guzzle' => '^7.0',
                ],
                'require-dev' => [
                    'phpunit/phpunit' => '5.6.2',
                ],
            ], JSON_PRETTY_PRINT);
            file_put_contents($tmpDir . '/composer.json', $cJsonRaw);
            file_put_contents($tmpDir . '/vendor/composer/installed.json', (string) json_encode([
                'packages' => [
                    ['name' => 'phpmailer/phpmailer', 'version' => '5.2.17'],
                    ['name' => 'guzzlehttp/guzzle', 'version' => '7.4.0'],
                    ['name' => 'phpunit/phpunit', 'version' => '5.6.2'],
                ],
                'dev' => true,
                'dev-package-names' => ['phpunit/phpunit'],
            ], JSON_PRETTY_PRINT));

            $diskTarget = new ScanTarget($tmpDir . '/composer.json', 'composer.json', TargetType::configFile(), 'json', $cJsonRaw);
            $instFindings = $this->scanTargets([$diskTarget], ['DEPENDENCY_SUPPLY_CHAIN'], $tmpDir);

            $pkgCves = [];
            foreach ($instFindings as $f) {
                $pkg = (string) ($f->metadata['package'] ?? '');
                $cve = (string) ($f->metadata['cve'] ?? '');
                $pair = $pkg . '|' . $cve;
                $this->assertArrayNotHasKey($pair, $pkgCves, 'Duplicate (package, cve) across installed.json and composer.json: ' . $pair);
                $pkgCves[$pair] = true;
            }

            // Exact installed version 5.2.17 catches CVE-2016-10033 + CVE-2020-13625 + CVE-2021-3603 (once each),
            // guzzle 7.4.0 catches CVE-2022-31090 despite `^7.0`, and dev-only phpunit is skipped.
            $this->assertArrayHasKey('phpmailer/phpmailer|CVE-2016-10033', $pkgCves);
            $this->assertArrayHasKey('phpmailer/phpmailer|CVE-2020-13625', $pkgCves);
            $this->assertArrayHasKey('phpmailer/phpmailer|CVE-2021-3603', $pkgCves);
            $this->assertArrayHasKey('guzzlehttp/guzzle|CVE-2022-31090', $pkgCves);
            $this->assertArrayNotHasKey('phpunit/phpunit|CVE-2017-9841', $pkgCves);
        } finally {
            $this->removeDir($tmpDir);
        }

        // 3. Live ComposerAudit target on composer.json suppresses duplicate offline built-in CVEs
        $liveAuditOnComposerJson = ScanTarget::composerAudit('composer.json', [
            '_source' => 'composer.json',
            'advisories' => [
                'phpmailer/phpmailer' => [
                    [
                        'advisoryId' => 'PKSA-pm-live',
                        'packageName' => 'phpmailer/phpmailer',
                        'affectedVersions' => '<6.5.0',
                        'title' => 'PHPMailer advisory',
                        'cve' => 'CVE-2021-3603',
                        'severity' => 'high',
                        '_sentinel_source' => 'composer.json',
                        '_sentinel_constraint' => '^5.2',
                    ],
                ],
            ],
            'abandoned' => [],
        ], $composerJson->content);

        $liveFindings = $this->scanTargets([$composerJson, $liveAuditOnComposerJson], ['COMPOSER_DEPENDENCY_CVE', 'DEPENDENCY_SUPPLY_CHAIN']);
        $cveRuleFindings = array_values(array_filter($liveFindings, static fn (Finding $f): bool => $f->ruleId === 'COMPOSER_DEPENDENCY_CVE'));
        $offlineCveFindings = array_values(array_filter($liveFindings, static fn (Finding $f): bool => $f->ruleId === 'DEPENDENCY_SUPPLY_CHAIN' && isset($f->metadata['cve'])));

        $this->assertCount(1, $cveRuleFindings);
        $this->assertSame([], $offlineCveFindings, 'Offline built-in CVEs must deduplicate when live Composer audit ran for composer.json.');
    }

    /**
     * @param list<ScanTarget> $targets
     * @param list<string> $onlyRules
     * @return list<Finding>
     */
    private function scanTargets(array $targets, array $onlyRules, ?string $rootDir = null): array
    {
        $config = Config::fromArray(['only_rules' => $onlyRules]);
        $registry = DefaultRuleSet::createRegistry($config);

        return (new ScannerEngine($registry))->scan($targets, $config, $rootDir)->findings;
    }

    private function makeTempDir(string $prefix): string
    {
        $dir = sys_get_temp_dir() . '/' . $prefix . bin2hex(random_bytes(4));
        mkdir($dir, 0775, true);

        return $dir;
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if (!is_array($items)) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . '/' . $item;
            if (is_link($path) || is_file($path)) {
                @unlink($path);
            } elseif (is_dir($path)) {
                $this->removeDir($path);
            }
        }
        @rmdir($dir);
    }
}
