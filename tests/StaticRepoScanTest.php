<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Collectors\FileTargetCollector;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Rules\DefaultRuleSet;

final class StaticRepoScanTest extends TestCase
{
    public function testScansVulnerablePhpLaravelVueAndCompiledSiteFixture(): void
    {
        $fixtureDir = __DIR__ . '/Fixtures/vulnerable-app';
        $config = new Config();

        $collected = (new FileTargetCollector())->collect([$fixtureDir], $config);
        $this->assertSame([], $collected['errors']);
        $this->assertNotEmpty($collected['targets']);

        $registry = DefaultRuleSet::createRegistry($config);
        $result = (new ScannerEngine($registry))->scan($collected['targets'], $config, $collected['rootDir']);

        $ruleIds = array_values(array_unique(array_map(
            static fn ($f): string => $f->ruleId,
            $result->findings
        )));

        $expectedRules = [
            // Forms & DB exposure
            'FORM_DB_ACTION_INPUT',
            'FORM_DB_COLUMN_EXPOSURE',
            'FORM_MISSING_CSRF',
            'FORM_INSECURE_ACTION',
            'FORM_SENSITIVE_GET_METHOD',
            // Auth & Access Control
            'AUTH_UNPROTECTED_ROUTE',
            'AUTH_CSRF_WILDCARD_EXCLUSION',
            'AUTH_WEAK_SESSION_CONFIG',
            'AUTH_PERMISSIVE_CORS',
            'AUTH_MISSING_THROTTLE',
            'AUTH_VUE_CLIENT_ONLY_GUARD',
            // Secrets & Config Hygiene
            'SECRET_WEAK_LENGTH',
            'SECRET_LOW_ENTROPY',
            'SECRET_HARDCODED_CREDENTIAL',
            'SECRET_FRONTEND_ENV_LEAK',
            'CONFIG_DEBUG_ENABLED',
            // PHP & Laravel AST
            'PHP_DYNAMIC_DB_QUERY',
            'PHP_MASS_ASSIGNMENT',
            'PHP_DANGEROUS_CODE_EXEC',
            'PHP_UNSAFE_DESERIALIZATION',
            'PHP_WEAK_CRYPTO_HASH',
            'BLADE_UNESCAPED_OUTPUT',
            'PHP_OPEN_REDIRECT',
            // Vue & Compiled Assets
            'VUE_V_HTML_XSS',
            'JS_DANGEROUS_DOM_SINK',
            'FRONTEND_TOKEN_IN_STORAGE',
            'VUE_UNSAFE_HREF_BINDING',
            'COMPILED_EXPOSED_SOURCEMAP',
        ];

        foreach ($expectedRules as $expected) {
            $this->assertContains($expected, $ruleIds, sprintf('Expected rule %s to trigger on vulnerable-app fixture.', $expected));
        }

        // Verify inline suppression worked on admin-panel.blade.php ($trustedAdminHtml)
        $this->assertGreaterThanOrEqual(1, $result->suppressedCount);
        foreach ($result->findings as $finding) {
            $this->assertStringNotContainsString(
                'trustedAdminHtml',
                (string) $finding->snippet,
                'Inline-suppressed Blade expression should not appear in findings.'
            );
            $this->assertStringNotContainsString(
                'DOMPurify.sanitize',
                (string) $finding->snippet,
                'Sanitized v-html should not be flagged.'
            );
            $this->assertStringNotContainsString(
                '/profile/update',
                $finding->description,
                'Authenticated Route::middleware("auth") routes should not be flagged.'
            );
            $this->assertStringNotContainsString(
                '"APP_KEY"',
                $finding->description,
                'Strong 32-byte base64 APP_KEY should not be flagged as weak.'
            );
        }
    }

    public function testNoCompiledOptionSkipsDistAssets(): void
    {
        $fixtureDir = __DIR__ . '/Fixtures/vulnerable-app';
        $config = new Config(null, null, ["."], false);

        $collected = (new FileTargetCollector())->collect([$fixtureDir], $config);
        foreach ($collected['targets'] as $target) {
            $this->assertStringStartsNotWith('dist/', $target->relativePath);
        }
    }
}
