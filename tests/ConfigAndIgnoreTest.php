<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Collectors\FileTargetCollector;
use SentinelAudit\Config\Config;
use SentinelAudit\Config\ConfigLoader;
use SentinelAudit\Core\BaselineManager;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Rules\DefaultRuleSet;

final class ConfigAndIgnoreTest extends TestCase
{
    public function testIgnoreRulesPacksPathIgnoresAndSeverityOverrides(): void
    {
        $fixtureDir = __DIR__ . '/Fixtures/vulnerable-app';
        $config = Config::fromArray([
            'packs' => [
                'vue-frontend' => false,
            ],
            'ignore_rules' => ['PHP_DANGEROUS_CODE_EXEC'],
            'rules' => [
                'FORM_MISSING_CSRF' => false,
                'PHP_OPEN_REDIRECT' => [
                    'enabled' => true,
                    'severity' => 'critical',
                ],
            ],
            'ignore_findings' => [
                [
                    'rule' => 'CONFIG_DEBUG_ENABLED',
                    'path' => '.env',
                ],
            ],
        ]);

        $collected = (new FileTargetCollector())->collect([$fixtureDir], $config);
        $registry = DefaultRuleSet::createRegistry($config);
        $result = (new ScannerEngine($registry))->scan($collected['targets'], $config, $collected['rootDir']);

        $ruleIds = array_map(static fn ($f): string => $f->ruleId, $result->findings);

        $this->assertNotContains('VUE_V_HTML_XSS', $ruleIds, 'Disabled pack should not run.');
        $this->assertNotContains('PHP_DANGEROUS_CODE_EXEC', $ruleIds, 'ignore_rules should disable rule.');
        $this->assertNotContains('FORM_MISSING_CSRF', $ruleIds, 'Per-rule enabled=false should disable rule.');

        $openRedirects = array_values(array_filter(
            $result->findings,
            static fn ($f): bool => $f->ruleId === 'PHP_OPEN_REDIRECT'
        ));
        $this->assertNotEmpty($openRedirects);
        $this->assertSame(Severity::critical(), $openRedirects[0]->severity);

        foreach ($result->findings as $finding) {
            if ($finding->ruleId === 'CONFIG_DEBUG_ENABLED') {
                $this->assertNotSame('.env', $finding->target, 'ignore_findings should suppress .env debug finding.');
            }
        }
    }

    public function testBaselineSuppressesExistingFindings(): void
    {
        $fixtureDir = __DIR__ . '/Fixtures/vulnerable-app';
        $tmpBaseline = sys_get_temp_dir() . '/sentinel_test_baseline_' . uniqid('', true) . '.json';

        try {
            $config1 = new Config();
            $collected = (new FileTargetCollector())->collect([$fixtureDir], $config1);
            $registry = DefaultRuleSet::createRegistry($config1);

            $firstRun = (new ScannerEngine($registry))->scan($collected['targets'], $config1, $collected['rootDir']);
            $this->assertNotEmpty($firstRun->findings);

            (new BaselineManager())->save($tmpBaseline, $firstRun->findings);

            $config2 = new Config(null, null, ["."], true, 2097152, ["vendor/**", "node_modules/**", ".git/**", "tests/**", "test/**", "storage/framework/**", "storage/logs/**", "bootstrap/cache/**", ".phpunit.cache/**"], ["forms-db" => true, "auth-access" => true, "secrets-config" => true, "php-laravel" => true, "vue-frontend" => true, "live-http" => true, "custom" => true], [], [], [], $tmpBaseline);
            $secondRun = (new ScannerEngine($registry))->scan($collected['targets'], $config2, $collected['rootDir']);

            $this->assertCount(0, $secondRun->findings, 'Baseline should suppress all previously recorded findings.');
            $this->assertGreaterThanOrEqual(count($firstRun->findings), $secondRun->suppressedCount);
        } finally {
            @unlink($tmpBaseline);
        }
    }

    public function testDeclarativeCustomRulesWorkForAllTypes(): void
    {
        $config = Config::fromArray([
            'only_packs' => [],
            'packs' => [
                'forms-db' => false,
                'auth-access' => false,
                'secrets-config' => false,
                'php-laravel' => false,
                'vue-frontend' => false,
                'live-http' => false,
                'custom' => true,
            ],
            'custom_rules' => [
                [
                    'id' => 'CUSTOM_NO_BYPASS_FLAG',
                    'type' => 'regex',
                    'title' => 'No auth bypass flag',
                    'description' => 'Auth bypass flag detected.',
                    'severity' => 'critical',
                    'languages' => ['php'],
                    'pattern' => '/BYPASS_AUTH\s*=\s*true/i',
                ],
                [
                    'id' => 'CUSTOM_FORBIDDEN_INPUT',
                    'type' => 'html_input',
                    'title' => 'Forbidden raw_sql input',
                    'description' => 'Raw SQL field forbidden by org policy.',
                    'severity' => 'high',
                    'name_pattern' => '/^custom_exec$/i',
                    'input_type' => 'hidden',
                ],
                [
                    'id' => 'CUSTOM_WEBHOOK_KEY_LEN',
                    'type' => 'env_policy',
                    'title' => 'Custom webhook key length',
                    'description' => 'Partner webhook signing key must be >= 40 chars.',
                    'severity' => 'high',
                    'key_pattern' => '/^PARTNER_WEBHOOK_KEY$/',
                    'min_length' => 40,
                ],
                [
                    'id' => 'CUSTOM_REQUIRED_HEADER',
                    'type' => 'http_header',
                    'title' => 'Require Permissions-Policy header',
                    'description' => 'All live responses must include Permissions-Policy.',
                    'severity' => 'low',
                    'header' => 'Permissions-Policy',
                    'mode' => 'required',
                ],
            ],
        ]);

        $targets = [
            new ScanTarget('a.php', 'a.php', TargetType::sourceFile(), 'php', "<?php \$BYPASS_AUTH = true;\n"),
            new ScanTarget('b.html', 'b.html', TargetType::sourceFile(), 'html', '<form><input type="hidden" name="custom_exec" value="1"></form>'),
            new ScanTarget('.env', '.env', TargetType::configFile(), 'env', "PARTNER_WEBHOOK_KEY=short_key\n"),
            new ScanTarget('https://example.test/', 'https://example.test/', TargetType::livePage(), 'html', '<html></html>', [
                'url' => 'https://example.test/',
                'headers' => ['content-type' => 'text/html'],
                'probe_kind' => 'page',
            ]),
        ];

        $registry = DefaultRuleSet::createRegistry($config);
        $result = (new ScannerEngine($registry))->scan($targets, $config);

        $ids = array_map(static fn ($f): string => $f->ruleId, $result->findings);
        $this->assertContains('CUSTOM_NO_BYPASS_FLAG', $ids);
        $this->assertContains('CUSTOM_FORBIDDEN_INPUT', $ids);
        $this->assertContains('CUSTOM_WEBHOOK_KEY_LEN', $ids);
        $this->assertContains('CUSTOM_REQUIRED_HEADER', $ids);
    }

    public function testConfigLoaderLoadsJsonAndPhpFiles(): void
    {
        $tmpJson = sys_get_temp_dir() . '/sentinel_cfg_' . uniqid('', true) . '.json';
        $tmpPhp = sys_get_temp_dir() . '/sentinel_cfg_' . uniqid('', true) . '.php';

        try {
            file_put_contents($tmpJson, json_encode(['fail_on' => 'medium', 'ignore_rules' => ['VUE_V_HTML_XSS']]));
            file_put_contents($tmpPhp, "<?php return ['fail_on' => 'critical', 'include_compiled' => false];");

            $loader = new ConfigLoader();
            $jsonCfg = $loader->load($tmpJson);
            $this->assertSame(Severity::medium(), $jsonCfg->failOn);
            $this->assertSame(['VUE_V_HTML_XSS'], $jsonCfg->ignoreRules);

            $phpCfg = $loader->load($tmpPhp);
            $this->assertSame(Severity::critical(), $phpCfg->failOn);
            $this->assertFalse($phpCfg->includeCompiled);
        } finally {
            @unlink($tmpJson);
            @unlink($tmpPhp);
        }
    }
}
