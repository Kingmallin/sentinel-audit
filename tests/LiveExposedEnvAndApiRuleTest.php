<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Rules\DefaultRuleSet;

final class LiveExposedEnvAndApiRuleTest extends TestCase
{
    public function testLiveEnvVariantsAreFlaggedCriticalWithoutLeakingSecrets(): void
    {
        $secretPass = 'UltraSecretDbPass!2026#99';
        $secretApiKey = 'live_api_key_9f8e7d6c5b4a3210';

        $variants = [
            '/.env' => "APP_ENV=production\nDB_PASSWORD=" . $secretPass . "\n",
            '/.env.local' => "APP_ENV=local\nDB_PASSWORD=" . $secretPass . "\n",
            '/.env.production' => "APP_ENV=production\nAPP_KEY=base64:7xK9pLm2nQ8vR4wZ1bC6dF3gH5jM0sT9uY2aE8iO4xW=\n",
            '/.env.prod' => "APP_ENV=prod\nJWT_SECRET=" . $secretPass . "\n",
            '/.env.staging' => "APP_ENV=staging\nSTRIPE_SECRET=" . $secretApiKey . "\n",
            '/.env.stage' => "APP_ENV=stage\nMAIL_PASSWORD=" . $secretPass . "\n",
            '/.env.dev' => "APP_ENV=dev\nREDIS_PASSWORD=" . $secretPass . "\n",
            '/.env.development' => "APP_ENV=development\nSESSION_SECRET=" . $secretPass . "\n",
            '/.env.backup' => "APP_URL=https://app.example\nDB_PASS=" . $secretPass . "\n",
            '/.env.bak' => "DATABASE_URL=mysql://root:" . $secretPass . "@127.0.0.1/app\n",
            '/.env.old' => "APP_SECRET=" . $secretPass . "\n",
            '/.env.save' => "AUTH_SECRET=" . $secretPass . "\n",
            '/.env.orig' => "SECRET_KEY=" . $secretPass . "\n",
            '/.env.swp' => "DB_USERNAME=prod_user\nDB_PASSWORD=" . $secretPass . "\n",
        ];

        foreach ($variants as $path => $body) {
            $target = $this->sensitivePathTarget($path, $body);
            $findings = $this->scanTargets([$target], ['LIVE_EXPOSED_SENSITIVE_PATH']);

            $this->assertCount(1, $findings, 'Expected CRITICAL finding for exposed live env variant: ' . $path);
            $this->assertSame(Severity::critical()->value, $findings[0]->severity->value);
            $this->assertSame('CWE-538', $findings[0]->cwe);
            $this->assertStringNotContainsString($secretPass, $findings[0]->description);
            $this->assertStringNotContainsString($secretPass, (string) $findings[0]->snippet);
            $this->assertStringNotContainsString($secretApiKey, $findings[0]->description);
            $this->assertStringNotContainsString($secretApiKey, (string) $findings[0]->snippet);
        }
    }

    public function testNonLaravelLegacyPhpEnvSignaturesAreDetected(): void
    {
        $mysqlSecret = 'LegacyMysqlRoot!8877';
        $legacyApiKey = 'legacy_prod_key_83a91c22f';

        $targets = [
            $this->sensitivePathTarget('/.env', "MYSQL_PASSWORD=" . $mysqlSecret . "\nDB_USER=legacy\n"),
            $this->sensitivePathTarget('/.env', "MYSQL_ROOT_PASSWORD=" . $mysqlSecret . "\n"),
            $this->sensitivePathTarget('/.env.production', "API_KEY=" . $legacyApiKey . "\nDB_DATABASE=shop\n"),
            $this->sensitivePathTarget('/.env.backup', "export DB_PASS=" . $mysqlSecret . "\n"),
        ];

        foreach ($targets as $idx => $target) {
            $findings = $this->scanTargets([$target], ['LIVE_EXPOSED_SENSITIVE_PATH']);
            $this->assertCount(1, $findings, 'Expected detection for legacy PHP .env case #' . $idx);
            $this->assertSame(Severity::critical()->value, $findings[0]->severity->value);
            $this->assertStringNotContainsString($mysqlSecret, $findings[0]->description);
            $this->assertStringNotContainsString($mysqlSecret, (string) $findings[0]->snippet);
            $this->assertStringNotContainsString($legacyApiKey, $findings[0]->description);
            $this->assertStringNotContainsString($legacyApiKey, (string) $findings[0]->snippet);
        }
    }

    public function testEnvExampleWithPlaceholdersIsMediumWhileRealSecretsAreHigh(): void
    {
        $placeholderBody = <<<'ENV'
APP_NAME=MyApp
APP_ENV=local
APP_KEY=
APP_URL=http://localhost
DB_HOST=127.0.0.1
DB_DATABASE=app
DB_USERNAME=root
DB_PASSWORD=""
JWT_SECRET=changeme
API_KEY=your_api_key_here
STRIPE_SECRET=<stripe_secret_key>
AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}
REDIS_PASSWORD=null
MAIL_PASSWORD=password
AUTH_SECRET=secret
SESSION_SECRET=example
SECRET_KEY=xxxxxxxxxxxx
ENV;

        foreach (['/.env.example', '/.env.sample', '/.env.dist', '/.env.template'] as $path) {
            $findings = $this->scanTargets(
                [$this->sensitivePathTarget($path, $placeholderBody)],
                ['LIVE_EXPOSED_SENSITIVE_PATH']
            );
            $this->assertCount(1, $findings, 'Expected MEDIUM finding for placeholder template: ' . $path);
            $this->assertSame(Severity::medium()->value, $findings[0]->severity->value);
            $this->assertStringContainsString('public/', $findings[0]->description);
        }

        $realSecretCases = [
            'app_key' => [
                'body' => "APP_ENV=production\nAPP_KEY=base64:7xK9pLm2nQ8vR4wZ1bC6dF3gH5jM0sT9uY2aE8iO4xW=\nDB_PASSWORD=\n",
                'secret' => '7xK9pLm2nQ8vR4wZ1bC6dF3gH5jM0sT9uY2aE8iO4xW=',
            ],
            'jwt_secret' => [
                'body' => "APP_ENV=production\nJWT_SECRET=k9L2mP8qR4vW7xZ1bN5cF3gH6jT0uY2a\n",
                'secret' => 'k9L2mP8qR4vW7xZ1bN5cF3gH6jT0uY2a',
            ],
            'db_password' => [
                'body' => "DB_HOST=10.0.0.5\nDB_PASSWORD=Pr0d!DbSecret#91\n",
                'secret' => 'Pr0d!DbSecret#91',
            ],
            'api_key' => [
                'body' => "APP_ENV=staging\nAPI_KEY=live_9f8a7b6c5d4e3f2a1b\n",
                'secret' => 'live_9f8a7b6c5d4e3f2a1b',
            ],
            'stripe_secret' => [
                'body' => "APP_ENV=production\nSTRIPE_SECRET=" . 'sk_' . 'live_' . "51RealProductionKey987654\n",
                'secret' => 'sk_' . 'live_' . '51RealProductionKey987654',
            ],
            'aws_secret' => [
                'body' => "APP_ENV=production\nAWS_SECRET_ACCESS_KEY=" . 'wJalrXUtn' . 'FEMI/K7MDENG/bPxRfiCY9876543210' . "\n",
                'secret' => 'wJalrXUtn' . 'FEMI/K7MDENG/bPxRfiCY9876543210',
            ],
        ];

        foreach ($realSecretCases as $label => $case) {
            $findings = $this->scanTargets(
                [$this->sensitivePathTarget('/.env.example', $case['body'])],
                ['LIVE_EXPOSED_SENSITIVE_PATH']
            );
            $this->assertCount(1, $findings, 'Expected HIGH finding for .env.example with real secret: ' . $label);
            $this->assertSame(Severity::high()->value, $findings[0]->severity->value);
            $this->assertStringNotContainsString($case['secret'], $findings[0]->description);
            $this->assertStringNotContainsString($case['secret'], (string) $findings[0]->snippet);
        }
    }

    public function testComposerLockExposureIsMediumAndHtmlFallbacksProduceZeroFindings(): void
    {
        $lockBody = "{\n    \"_readme\": [\"This file locks the dependencies\"],\n    \"packages\": [\n        {\"name\": \"laravel/framework\", \"version\": \"v11.0.0\"}\n    ]\n}\n";
        $lockFindings = $this->scanTargets(
            [$this->sensitivePathTarget('/composer.lock', $lockBody)],
            ['LIVE_EXPOSED_SENSITIVE_PATH']
        );
        $this->assertCount(1, $lockFindings);
        $this->assertSame(Severity::medium()->value, $lockFindings[0]->severity->value);
        $this->assertStringContainsString('composer.lock', $lockFindings[0]->description);

        $spaHtml = "<!DOCTYPE html>\n<html lang=\"en\"><body><div id=\"app\">\nAPP_KEY=base64:7xK9pLm2nQ8vR4wZ1bC6dF3gH5jM0sT9uY2aE8iO4xW=\nDB_PASSWORD=RealPassword123!\n{\"packages\":[]}\n</div></body></html>";
        $safeTargets = [
            $this->sensitivePathTarget('/.env.local', $spaHtml),
            $this->sensitivePathTarget('/.env.production', $spaHtml),
            $this->sensitivePathTarget('/.env.example', $spaHtml),
            $this->sensitivePathTarget('/composer.lock', $spaHtml),
            $this->sensitivePathTarget('/composer.lock', 'Not JSON at all, just text mentioning "packages"'),
        ];

        $this->assertSame([], $this->scanTargets($safeTargets, ['LIVE_EXPOSED_SENSITIVE_PATH']));
    }

    public function testUnauthenticatedApiRuleDetectsCriticalPiiAndRootAuthBypassAndHighInventory(): void
    {
        $piiEmail = 'ceo.private@corp.example';
        $piiToken = 'eyJhbGciOiJIUzI1NiJ9.super_secret_jwt_payload.sig';
        $usersBody = json_encode([
            [
                'id' => 1,
                'email' => $piiEmail,
                'role' => 'admin',
                'access_token' => $piiToken,
            ],
            [
                'id' => 2,
                'email' => 'ops@corp.example',
                'role' => 'staff',
            ],
        ]);
        $this->assertIsString($usersBody);

        $usersTarget = $this->apiTarget('/api/users', $usersBody, [
            'probe_kind' => 'api_discovery',
        ]);
        $usersFindings = $this->scanTargets([$usersTarget], ['LIVE_UNAUTHENTICATED_API_EXPOSURE']);
        $this->assertCount(1, $usersFindings);
        $this->assertSame(Severity::critical()->value, $usersFindings[0]->severity->value);
        $this->assertSame('CWE-306', $usersFindings[0]->cwe);
        $this->assertSame('A01:2021', $usersFindings[0]->owasp);
        $this->assertStringContainsString('GET /api/users -> HTTP 200', (string) $usersFindings[0]->snippet);
        $this->assertStringContainsString('email', (string) $usersFindings[0]->snippet);
        // Zero raw PII/token value leakage in description, snippet, or metadata
        $this->assertStringNotContainsString($piiEmail, $usersFindings[0]->description);
        $this->assertStringNotContainsString($piiEmail, (string) $usersFindings[0]->snippet);
        $this->assertStringNotContainsString($piiToken, $usersFindings[0]->description);
        $this->assertStringNotContainsString($piiToken, (string) $usersFindings[0]->snippet);
        $this->assertStringNotContainsString($piiToken, (string) json_encode($usersFindings[0]->metadata));

        // Non-PII endpoint with root_required_auth => true escalates to CRITICAL
        $reportsBody = json_encode([
            'data' => [
                ['report_id' => 'Q4-2026', 'region' => 'EMEA', 'gross_margin' => 42.5],
            ],
        ]);
        $this->assertIsString($reportsBody);
        $reportsTarget = $this->apiTarget('/api/reports', $reportsBody, [
            'probe_kind' => 'route_probe',
            'root_required_auth' => true,
        ]);
        $reportsFindings = $this->scanTargets([$reportsTarget], ['LIVE_UNAUTHENTICATED_API_EXPOSURE']);
        $this->assertCount(1, $reportsFindings);
        $this->assertSame(Severity::critical()->value, $reportsFindings[0]->severity->value);
        $this->assertStringNotContainsString('Q4-2026', $reportsFindings[0]->description);
        $this->assertStringNotContainsString('Q4-2026', (string) $reportsFindings[0]->snippet);

        // Non-PII API endpoint without root_required_auth => HIGH
        $inventoryBody = json_encode([
            'items' => [
                ['sku' => 'WDG-900', 'warehouse' => 'LON-1', 'stock' => 250],
            ],
        ]);
        $this->assertIsString($inventoryBody);
        $inventoryTarget = $this->apiTarget('/api/v1/inventory', $inventoryBody, [
            'probe_kind' => 'page',
        ]);
        $inventoryFindings = $this->scanTargets([$inventoryTarget], ['LIVE_UNAUTHENTICATED_API_EXPOSURE']);
        $this->assertCount(1, $inventoryFindings);
        $this->assertSame(Severity::high()->value, $inventoryFindings[0]->severity->value);
        $this->assertStringNotContainsString('WDG-900', $inventoryFindings[0]->description);
        $this->assertStringNotContainsString('WDG-900', (string) $inventoryFindings[0]->snippet);

        // Route discovered from routes/api.php returning JSON on a non-/api/ prefix
        $repoApiTarget = $this->apiTarget('/internal/exports', $inventoryBody, [
            'probe_kind' => 'route_probe',
            'discovered_from' => 'repo_routes',
            'route_source' => 'routes/api.php',
        ]);
        $repoApiFindings = $this->scanTargets([$repoApiTarget], ['LIVE_UNAUTHENTICATED_API_EXPOSURE']);
        $this->assertCount(1, $repoApiFindings);
        $this->assertSame(Severity::high()->value, $repoApiFindings[0]->severity->value);

        // XML structured API endpoint
        $xmlBody = '<?xml version="1.0" encoding="UTF-8"?><accounts><account><id>99</id><email>billing@corp.example</email></account></accounts>';
        $xmlTarget = $this->apiTarget('/v2/accounts', $xmlBody, [
            'probe_kind' => 'api_discovery',
            'content_type' => 'application/xml',
            'headers' => ['content-type' => 'application/xml'],
        ]);
        $xmlFindings = $this->scanTargets([$xmlTarget], ['LIVE_UNAUTHENTICATED_API_EXPOSURE']);
        $this->assertCount(1, $xmlFindings);
        $this->assertSame(Severity::critical()->value, $xmlFindings[0]->severity->value);
        $this->assertStringNotContainsString('billing@corp.example', $xmlFindings[0]->description);
        $this->assertStringNotContainsString('billing@corp.example', (string) $xmlFindings[0]->snippet);
    }

    public function testUnauthenticatedApiRuleIgnoresSafePublicAuthenticatedEmptyErrorAndHtmlResponses(): void
    {
        $usersJson = json_encode([['id' => 1, 'email' => 'alice@corp.example', 'role' => 'admin']]);
        $this->assertIsString($usersJson);

        $safeTargets = [
            // Authenticated probe must NEVER be flagged
            $this->apiTarget('/api/users', $usersJson, [
                'probe_kind' => 'route_probe',
                'request_had_auth' => true,
            ]),
            // Well-known public endpoints must NOT be flagged
            $this->apiTarget('/api/health', json_encode(['status' => 'ok', 'db' => 'up', 'queue' => 'up']) ?: '{}'),
            $this->apiTarget('/api/status', json_encode(['items' => [['service' => 'web', 'state' => 'green']]]) ?: '{}'),
            $this->apiTarget('/api/products', json_encode([['id' => 1, 'title' => 'T-Shirt', 'price' => 20]]) ?: '[]'),
            $this->apiTarget('/api/v1/posts', json_encode([['id' => 1, 'title' => 'Hello', 'slug' => 'hello']]) ?: '[]'),
            $this->apiTarget('/api/docs', json_encode(['openapi' => '3.1.0', 'paths' => ['/users' => []]]) ?: '{}'),
            $this->apiTarget('/api/openapi.json', json_encode(['openapi' => '3.1.0', 'paths' => ['/users' => []]]) ?: '{}'),
            $this->apiTarget('/api/public/announcements', json_encode([['id' => 1, 'title' => 'Launch']]) ?: '[]'),
            // HTTP 200 error envelopes must NOT be flagged
            $this->apiTarget('/api/users', json_encode(['error' => 'Unauthenticated']) ?: '{}'),
            $this->apiTarget('/api/users', json_encode(['message' => 'Unauthenticated.']) ?: '{}'),
            $this->apiTarget('/api/users', json_encode(['ok' => false, 'error' => 'Invalid token', 'code' => 401]) ?: '{}'),
            $this->apiTarget('/api/graphql', json_encode(['data' => null, 'errors' => [['message' => 'Unauthorized']]]) ?: '{}'),
            // Trivial status / empty JSON payloads must NOT be flagged
            $this->apiTarget('/api/users', '{}'),
            $this->apiTarget('/api/users', '[]'),
            $this->apiTarget('/api/users', json_encode(['data' => []]) ?: '{}'),
            $this->apiTarget('/api/users', json_encode(['status' => 'ok']) ?: '{}'),
            $this->apiTarget('/api/users', json_encode(['ok' => true]) ?: '{}'),
            $this->apiTarget('/api/users', json_encode(['message' => 'API is running']) ?: '{}'),
            $this->apiTarget('/api/users', json_encode(['version' => '1.0']) ?: '{}'),
            // HTML response on /api/* must NOT be flagged
            $this->apiTarget('/api/users', '<!DOCTYPE html><html><body><h1>Login</h1></body></html>', [
                'content_type' => 'text/html; charset=utf-8',
                'headers' => ['content-type' => 'text/html; charset=utf-8'],
            ]),
            // Non-200 / 204 statuses must NOT be flagged
            $this->apiTarget('/api/users', $usersJson, ['status' => 401]),
            $this->apiTarget('/api/users', $usersJson, ['status' => 403]),
            $this->apiTarget('/api/users', $usersJson, ['status' => 404]),
            $this->apiTarget('/api/users', '', ['status' => 204]),
            // Wrong probe_kind (sensitive_path / linked_script) must NOT be flagged
            $this->apiTarget('/api/users', $usersJson, ['probe_kind' => 'sensitive_path']),
            // Non-API web route without routes/api.php metadata must NOT be flagged
            $this->apiTarget('/dashboard/stats', $usersJson, ['probe_kind' => 'page']),
        ];

        $findings = $this->scanTargets($safeTargets, ['LIVE_UNAUTHENTICATED_API_EXPOSURE']);
        $this->assertSame([], $findings, 'Expected zero false positives across all safe/public/authenticated/error/empty/HTML API targets.');
    }

    public function testUnauthenticatedApiRuleRedactsSecretsAndPiiInJsonObjectKeys(): void
    {
        $syntheticStripeKey = 'sk_' . 'live_' . '51RealProductionKey987654';
        $tokenPayload = json_encode([
            'alice@corp.example' => ['role' => 'admin'],
            $syntheticStripeKey => ['owner' => 'acme'],
        ]);
        $this->assertIsString($tokenPayload);

        $findings = $this->scanTargets(
            [$this->apiTarget('/api/tokens', $tokenPayload)],
            ['LIVE_UNAUTHENTICATED_API_EXPOSURE']
        );
        $this->assertCount(1, $findings);
        $this->assertSame(Severity::critical()->value, $findings[0]->severity->value);
        $this->assertContains('[redacted-key]', $findings[0]->metadata['keys'] ?? []);

        $serializedMetadata = (string) json_encode($findings[0]->metadata);
        foreach (['alice', 'corp.example', $syntheticStripeKey, 'acme'] as $leaked) {
            $this->assertStringNotContainsString($leaked, $findings[0]->description);
            $this->assertStringNotContainsString($leaked, (string) $findings[0]->snippet);
            $this->assertStringNotContainsString($leaked, $serializedMetadata);
        }

        // Additional raw secret prefixes, UUIDs, hex/base64 tokens, SSNs, and phones used as JSON keys
        $secretKeys = [
            'sk_' . 'test_' . '51TestSecretKey123456',
            'pk_' . 'live_' . '51PublishableKey987654',
            'pk_' . 'test_' . '51PublishableTest987654',
            'rk_' . 'live_' . '51RestrictedKey987654',
            'ghp' . '_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789',
            'gho' . '_zYxWvUtSrQpOnMlKjIhGfEdCbA9876543210',
            'github' . '_pat_11ABCDEFG1234567890_secret',
            'AKI' . 'AIOSFODNN7EXAMPLE',
            'ASI' . 'A1234567890ABCDEF',
            'AIz' . 'aSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe',
            'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig',
            'xox' . 'b-1234567890-abcdef123456',
            'xox' . 'p-9876543210-fedcba654321',
            'S' . 'G.abcdef1234567890.xyz987654321',
            'sq0' . 'atp-1234567890abcdef',
            'Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig',
            '550e8400-e29b-41d4-a716-446655440000',
            'f47ac10b58cc4372a5670e02b2c3d479',
            'k9L2mP8qR4vW7xZ1bN5cF3gH6jT0uY2a',
            '123-45-6789',
            '+1 (555) 123-4567',
        ];

        foreach ($secretKeys as $rawKey) {
            $body = json_encode([
                $rawKey => ['owner' => 'acme', 'tier' => 'enterprise'],
                'bob@corp.example' => ['owner' => 'beta', 'tier' => 'pro'],
            ]);
            $this->assertIsString($body);
            $keyFindings = $this->scanTargets(
                [$this->apiTarget('/api/keys', $body)],
                ['LIVE_UNAUTHENTICATED_API_EXPOSURE']
            );
            $this->assertCount(1, $keyFindings, 'Expected finding when raw secret/PII is used as JSON key: ' . $rawKey);
            $this->assertSame(Severity::critical()->value, $keyFindings[0]->severity->value);

            $metaJson = (string) json_encode($keyFindings[0]->metadata);
            $this->assertStringNotContainsString($rawKey, $keyFindings[0]->description);
            $this->assertStringNotContainsString($rawKey, (string) $keyFindings[0]->snippet);
            $this->assertStringNotContainsString($rawKey, $metaJson);
            $this->assertStringNotContainsString('bob', $keyFindings[0]->description);
            $this->assertStringNotContainsString('corp.example', $metaJson);
        }

        // Pure email-keyed map with scalar values still flags CRITICAL without leaking keys
        $emailMapBody = json_encode([
            'alice@corp.example' => 'active',
            'bob@corp.example' => 'suspended',
        ]);
        $this->assertIsString($emailMapBody);
        $emailMapFindings = $this->scanTargets(
            [$this->apiTarget('/api/directory', $emailMapBody)],
            ['LIVE_UNAUTHENTICATED_API_EXPOSURE']
        );
        $this->assertCount(1, $emailMapFindings);
        $this->assertSame(Severity::critical()->value, $emailMapFindings[0]->severity->value);
        $this->assertStringNotContainsString('alice', $emailMapFindings[0]->description);
        $this->assertStringNotContainsString('bob', (string) $emailMapFindings[0]->snippet);
        $this->assertStringNotContainsString('corp.example', (string) json_encode($emailMapFindings[0]->metadata));

        // Normal long snake_case/camelCase schema keys must NOT be over-redacted
        $normalLongKeysBody = json_encode([
            'aws_secret_access_key' => 'placeholder-val',
            'two_factor_recovery_codes' => ['code1'],
            'customerBillingAddressLineOne' => '10 Main St',
        ]);
        $this->assertIsString($normalLongKeysBody);
        $normalLongFindings = $this->scanTargets(
            [$this->apiTarget('/api/account', $normalLongKeysBody)],
            ['LIVE_UNAUTHENTICATED_API_EXPOSURE']
        );
        $this->assertCount(1, $normalLongFindings);
        $this->assertContains('aws_secret_access_key', $normalLongFindings[0]->metadata['keys'] ?? []);
        $this->assertContains('customerBillingAddressLineOne', $normalLongFindings[0]->metadata['keys'] ?? []);
    }

    public function testUnauthenticatedApiRuleFiltersErrorEnvelopesHttpStatusRootMetaAndHealthchecks(): void
    {
        $falsePositiveGuards = [
            // FP #1: error envelopes carrying diagnostic data payloads
            $this->apiTarget('/api/users', json_encode([
                'success' => false,
                'error' => 'Unauthenticated',
                'data' => ['reason' => 'token_expired', 'login_url' => '/login'],
            ]) ?: '{}'),
            $this->apiTarget('/api/users', json_encode([
                'status' => 'error',
                'message' => 'Unauthorized',
                'data' => ['redirect' => '/login'],
            ]) ?: '{}'),
            $this->apiTarget('/api/users', json_encode([
                'ok' => false,
                'errors' => ['missing token'],
                'data' => ['hint' => 'Send Authorization header'],
            ]) ?: '{}'),
            $this->apiTarget('/api/users', json_encode([
                'status' => 'fail',
                'data' => ['field' => 'token', 'reason' => 'invalid token'],
            ]) ?: '{}'),
            $this->apiTarget('/api/users', json_encode([
                'success' => false,
                'error' => 'Validation failed',
                'data' => [
                    ['field' => 'email', 'message' => 'Invalid email'],
                    ['field' => 'password', 'message' => 'Required'],
                ],
            ]) ?: '{}'),

            // FP #2: HTTP status-in-JSON error envelopes (numeric and numeric-string)
            $this->apiTarget('/api/users', json_encode([
                'code' => 401,
                'title' => 'Unauthorized',
                'type' => 'auth_error',
            ]) ?: '{}'),
            $this->apiTarget('/api/users', json_encode([
                'status' => '401',
                'title' => 'Unauthorized',
                'type' => 'auth_error',
            ]) ?: '{}'),
            $this->apiTarget('/api/users', json_encode([
                'statusCode' => 403,
                'title' => 'Forbidden',
                'type' => 'auth_error',
            ]) ?: '{}'),
            $this->apiTarget('/api/users', json_encode([
                'status_code' => '403',
                'detail' => 'Access denied',
            ]) ?: '{}'),
            $this->apiTarget('/api/users', json_encode([
                'code' => '500',
                'title' => 'Internal Server Error',
                'type' => 'server_error',
            ]) ?: '{}'),

            // FP #3: HATEOAS / API root metadata envelopes
            $this->apiTarget('/api', json_encode([
                'name' => 'Acme API',
                'docs_url' => '/docs',
                'version' => '1.0',
            ]) ?: '{}'),
            $this->apiTarget('/api/v1', json_encode([
                'app' => 'Acme',
                'service' => 'gateway',
                'api_version' => '1.2',
                'status' => 'ok',
                'healthy' => true,
                'uptime' => 99812,
                '_links' => ['self' => ['href' => '/api/v1'], 'docs' => ['href' => '/docs']],
                'endpoints' => ['/api/v1/health'],
            ]) ?: '{}'),
            $this->apiTarget('/api/v2', json_encode([
                'title' => 'Acme API v2',
                'description' => 'Public discovery document',
                'documentation' => '/docs',
                'openapi' => '/openapi.json',
                'swagger' => '/swagger',
                'env' => 'production',
                'message' => 'Welcome',
            ]) ?: '{}'),
            $this->apiTarget('/v1', json_encode([
                'name' => 'Acme v1',
                'version' => '1.0.0',
                'links' => ['docs' => '/docs'],
            ]) ?: '{}'),
            $this->apiTarget('/v2', json_encode([
                'name' => 'Acme v2',
                'docs_url' => '/docs',
                'timestamp' => '2026-12-18T00:00:00Z',
            ]) ?: '{}'),

            // FP #4: healthcheck / liveness / readiness endpoints
            $this->apiTarget('/api/v1/healthcheck', json_encode([
                'database' => 'ok',
                'cache' => 'ok',
                'queue' => 'ok',
            ]) ?: '{}'),
            $this->apiTarget('/api/health_check', json_encode([
                'database' => 'ok',
                'cache' => 'ok',
            ]) ?: '{}'),
            $this->apiTarget('/api/health-checks', json_encode([
                'database' => 'ok',
                'worker' => 'ok',
            ]) ?: '{}'),
            $this->apiTarget('/api/liveness', json_encode([
                'alive' => true,
                'database' => 'ok',
                'redis' => 'ok',
            ]) ?: '{}'),
            $this->apiTarget('/api/v2/readiness', json_encode([
                'ready' => true,
                'database' => 'ok',
                'queue' => 'ok',
            ]) ?: '{}'),
        ];

        $this->assertSame(
            [],
            $this->scanTargets($falsePositiveGuards, ['LIVE_UNAUTHENTICATED_API_EXPOSURE']),
            'Expected zero findings for diagnostic error envelopes, HTTP status-in-JSON errors, root API metadata, and healthcheck endpoints.'
        );

        // Error envelope carrying ACTUAL multi-record entities under data MUST still flag CRITICAL
        $partialLeakBody = json_encode([
            'success' => false,
            'error' => 'partial_failure',
            'data' => [
                ['id' => 1, 'email' => 'alice@corp.example', 'role' => 'admin'],
                ['id' => 2, 'email' => 'bob@corp.example', 'role' => 'staff'],
            ],
        ]);
        $this->assertIsString($partialLeakBody);
        $partialFindings = $this->scanTargets(
            [$this->apiTarget('/api/users', $partialLeakBody)],
            ['LIVE_UNAUTHENTICATED_API_EXPOSURE']
        );
        $this->assertCount(1, $partialFindings);
        $this->assertSame(Severity::critical()->value, $partialFindings[0]->severity->value);

        // Root /api leaking non-metadata secret field MUST still flag CRITICAL
        $rootSecretLeak = $this->apiTarget('/api', json_encode([
            'name' => 'Acme API',
            'api_key' => 'live_secret_value_12345',
        ]) ?: '{}');
        $rootSecretFindings = $this->scanTargets([$rootSecretLeak], ['LIVE_UNAUTHENTICATED_API_EXPOSURE']);
        $this->assertCount(1, $rootSecretFindings);
        $this->assertSame(Severity::critical()->value, $rootSecretFindings[0]->severity->value);
    }

    public function testUnauthenticatedApiRuleDetectsSingularWrappersSingleKeyCredentialsAndScopedPaths(): void
    {
        // FN #1: Singular entity / config wrappers
        $singularCriticalCases = [
            '/api/me' => [
                'payload' => ['user' => ['id' => 1, 'email' => 'ceo@corp.example', 'role' => 'admin', 'password_hash' => '$2y$10$RealHashValue']],
                'secret' => 'ceo@corp.example',
            ],
            '/api/orders/1' => [
                'payload' => ['order' => ['id' => 1, 'email' => 'a@b.com', 'card_number' => '4111-1111-1111-1111']],
                'secret' => '4111-1111-1111-1111',
            ],
            '/api/config' => [
                'payload' => ['config' => ['db_password' => 'Pr0dDbSecret!99', 'stripe_secret' => 'sk_' . 'live_' . '51RealProductionKey987654']],
                'secret' => 'sk_' . 'live_' . '51RealProductionKey987654',
            ],
            '/api/profile' => [
                'payload' => ['current_user' => ['id' => 7, 'phone' => '555-0199', 'address' => '10 Downing St']],
                'secret' => '555-0199',
            ],
        ];

        foreach ($singularCriticalCases as $path => $case) {
            $body = json_encode($case['payload']);
            $this->assertIsString($body);
            $findings = $this->scanTargets(
                [$this->apiTarget($path, $body)],
                ['LIVE_UNAUTHENTICATED_API_EXPOSURE']
            );
            $this->assertCount(1, $findings, 'Expected CRITICAL finding for singular wrapper on ' . $path);
            $this->assertSame(Severity::critical()->value, $findings[0]->severity->value);
            $this->assertStringNotContainsString($case['secret'], $findings[0]->description);
            $this->assertStringNotContainsString($case['secret'], (string) $findings[0]->snippet);
        }

        // Singular wrapper with >= 2 non-sensitive fields flags HIGH; trivial meta-only wrapper is ignored
        $settingsFindings = $this->scanTargets(
            [$this->apiTarget('/api/settings', json_encode(['settings' => ['db_host' => '10.0.0.5', 'db_name' => 'prod_db']]) ?: '{}')],
            ['LIVE_UNAUTHENTICATED_API_EXPOSURE']
        );
        $this->assertCount(1, $settingsFindings);
        $this->assertSame(Severity::high()->value, $settingsFindings[0]->severity->value);

        $trivialWrapperFindings = $this->scanTargets(
            [$this->apiTarget('/api/config', json_encode(['config' => ['status' => 'ok', 'version' => '1.0']]) ?: '{}')],
            ['LIVE_UNAUTHENTICATED_API_EXPOSURE']
        );
        $this->assertSame([], $trivialWrapperFindings);

        // FN #2: Single-key credential / secret responses
        $singleCredFields = [
            'access_token' => 'eyJhbGciOiJIUzI1NiJ9.payload.sig',
            'refresh_token' => 'rt_live_9876543210',
            'id_token' => 'eyJhbGciOiJSUzI1NiJ9.idtoken.sig',
            'api_key' => 'ak_live_9876543210',
            'secret' => 'prod_secret_987654',
            'secret_key' => 'sk_prod_9876543210',
            'private_key' => '-----BEGIN PRIVATE KEY-----',
            'jwt' => 'eyJhbGciOiJIUzI1NiJ9.jwt.sig',
            'password' => 'SuperSecretPass!2026',
            'password_hash' => '$2y$10$abcdefghijklmnopqrstuv',
            'client_secret' => 'cs_live_9876543210',
            'session_token' => 'st_live_9876543210',
            'auth_token' => 'at_live_9876543210',
        ];

        foreach ($singleCredFields as $field => $val) {
            $body = json_encode([$field => $val]);
            $this->assertIsString($body);
            $findings = $this->scanTargets(
                [$this->apiTarget('/api/token', $body)],
                ['LIVE_UNAUTHENTICATED_API_EXPOSURE']
            );
            $this->assertCount(1, $findings, 'Expected CRITICAL finding for single-key credential: ' . $field);
            $this->assertSame(Severity::critical()->value, $findings[0]->severity->value);
            $this->assertStringNotContainsString($val, $findings[0]->description);
            $this->assertStringNotContainsString($val, (string) $findings[0]->snippet);
        }

        // Empty single-key credential must NOT trigger
        $emptyCredTargets = [
            $this->apiTarget('/api/token', json_encode(['access_token' => '']) ?: '{}'),
            $this->apiTarget('/api/token', json_encode(['access_token' => null]) ?: '{}'),
        ];
        $this->assertSame([], $this->scanTargets($emptyCredTargets, ['LIVE_UNAUTHENTICATED_API_EXPOSURE']));

        // FN #3: Scoped info / search / status — sensitive entity paths MUST NOT be skipped
        $scopedMustFlag = [
            '/api/users/info' => [
                'body' => json_encode(['id' => 1, 'username' => 'alice', 'department' => 'engineering']) ?: '{}',
                'severity' => Severity::high()->value,
            ],
            '/api/users/search' => [
                'body' => json_encode([['id' => 1, 'username' => 'alice', 'department' => 'engineering']]) ?: '[]',
                'severity' => Severity::high()->value,
            ],
            '/api/orders/status' => [
                'body' => json_encode([['order_id' => 42, 'fulfillment' => 'shipped', 'carrier' => 'DHL']]) ?: '[]',
                'severity' => Severity::high()->value,
            ],
            '/api/customers/search' => [
                'body' => json_encode([['id' => 5, 'company' => 'Acme', 'email' => 'billing@acme.example']]) ?: '[]',
                'severity' => Severity::critical()->value,
            ],
            '/api/accounts/info' => [
                'body' => json_encode(['account' => ['id' => 9, 'email' => 'finance@corp.example', 'iban' => 'GB29NWBK60161331926819']]) ?: '{}',
                'severity' => Severity::critical()->value,
            ],
            // Generic non-auth /api/search leaking PII payload MUST flag CRITICAL
            '/api/search' => [
                'body' => json_encode([['id' => 1, 'email' => 'victim@corp.example', 'ssn' => '123-45-6789', 'phone' => '555-0199']]) ?: '[]',
                'severity' => Severity::critical()->value,
            ],
        ];

        foreach ($scopedMustFlag as $path => $case) {
            $findings = $this->scanTargets(
                [$this->apiTarget($path, $case['body'])],
                ['LIVE_UNAUTHENTICATED_API_EXPOSURE']
            );
            $this->assertCount(1, $findings, 'Expected finding on sensitive scoped path: ' . $path);
            $this->assertSame($case['severity'], $findings[0]->severity->value, 'Unexpected severity for ' . $path);
        }

        // Benign root info/status, benign non-sensitive search, and auth paths remain 0 findings
        $scopedSafeTargets = [
            $this->apiTarget('/api/status', json_encode(['database' => 'ok', 'cache' => 'ok']) ?: '{}'),
            $this->apiTarget('/api/v1/status', json_encode(['database' => 'ok', 'cache' => 'ok']) ?: '{}'),
            $this->apiTarget('/api/info', json_encode(['app' => 'Acme', 'build' => '1234', 'region' => 'eu-west-1']) ?: '{}'),
            $this->apiTarget('/api/v1/info', json_encode(['app' => 'Acme', 'build' => '1234', 'region' => 'eu-west-1']) ?: '{}'),
            $this->apiTarget('/api/search', json_encode([['id' => 1, 'title' => 'Widget', 'price' => 19.99]]) ?: '[]'),
            $this->apiTarget('/api/products/search', json_encode([['id' => 1, 'title' => 'Widget', 'price' => 19.99]]) ?: '[]'),
            $this->apiTarget('/api/login', json_encode(['email' => 'user@example.com', 'password' => 'required']) ?: '{}'),
        ];
        $this->assertSame(
            [],
            $this->scanTargets($scopedSafeTargets, ['LIVE_UNAUTHENTICATED_API_EXPOSURE']),
            'Expected zero findings for benign root status/info, benign catalog search, and auth endpoints.'
        );
    }

    public function testEnvExamplePlaceholdersWithQuotedCommentsBase64PaddingAndFrameworkDefaultsAreMedium(): void
    {
        $placeholderEnv = <<<'ENV'
APP_NAME="Acme App" # display name
APP_ENV=local
APP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= # run php artisan key:generate
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_DATABASE=db_name
DB_USERNAME=db_username
DB_USER=db_user
DB_PASSWORD="secret" # local dev
DB_PASS=db_pass
DATABASE_URL="mysql://db_user:db_password@127.0.0.1:3306/db_name" # local dev
REDIS_PASSWORD='null' # optional
MAIL_PASSWORD="" # set in prod
SESSION_SECRET= # set in prod
JWT_SECRET=changeit
AUTH_SECRET=change_me
API_KEY=change-me
SECRET_KEY=replace_me
STRIPE_SECRET=replace-me
APP_SECRET=secret_key
MYSQL_ROOT_PASSWORD=root
MYSQL_PASSWORD=homestead
AWS_SECRET_ACCESS_KEY=forge
CACHE_SECRET=your_secret
SIGNING_SECRET=mysecret
PG_PASSWORD=postgres
LEGACY_PASSWORD=mysql
FRAMEWORK_SECRET=laravel
SYMFONY_SECRET=symfony
ENV;

        $findings = $this->scanTargets(
            [$this->sensitivePathTarget('/.env.example', $placeholderEnv)],
            ['LIVE_EXPOSED_SENSITIVE_PATH']
        );
        $this->assertCount(1, $findings);
        $this->assertSame(
            Severity::medium()->value,
            $findings[0]->severity->value,
            'Placeholder .env.example with quoted comments, padded repeating base64 APP_KEY, and framework defaults must remain MEDIUM.'
        );

        // Real secrets with inline comments or inside quoted DATABASE_URL MUST still escalate to HIGH without leaking
        $realCases = [
            'quoted_secret_with_comment' => [
                'body' => "APP_ENV=production\nDB_PASSWORD=\"Pr0d!DbSecret#91\" # production db\n",
                'secret' => 'Pr0d!DbSecret#91',
            ],
            'database_url_real_secret_with_comment' => [
                'body' => "APP_ENV=production\nDATABASE_URL=\"mysql://root:Pr0d!RealSecret99@10.0.0.5:3306/app\" # prod\n",
                'secret' => 'Pr0d!RealSecret99',
            ],
            'real_app_key_with_comment' => [
                'body' => "APP_ENV=production\nAPP_KEY=base64:7xK9pLm2nQ8vR4wZ1bC6dF3gH5jM0sT9uY2aE8iO4xW= # prod key\n",
                'secret' => '7xK9pLm2nQ8vR4wZ1bC6dF3gH5jM0sT9uY2aE8iO4xW=',
            ],
        ];

        foreach ($realCases as $label => $case) {
            $realFindings = $this->scanTargets(
                [$this->sensitivePathTarget('/.env.example', $case['body'])],
                ['LIVE_EXPOSED_SENSITIVE_PATH']
            );
            $this->assertCount(1, $realFindings, 'Expected HIGH finding for real secret case: ' . $label);
            $this->assertSame(Severity::high()->value, $realFindings[0]->severity->value);
            $this->assertStringNotContainsString($case['secret'], $realFindings[0]->description);
            $this->assertStringNotContainsString($case['secret'], (string) $realFindings[0]->snippet);
        }
    }

    public function testOpenApiAndLaravelRuntimeNonApiPrefixRoutesTriggerAndLivePhpHeadersDeduplicatePerOrigin(): void
    {
        $payload = json_encode([['id' => 1, 'email' => 'ceo@corp.example', 'role' => 'admin']], JSON_THROW_ON_ERROR);

        foreach (['openapi', 'laravel_runtime'] as $source) {
            $target = $this->apiTarget('/gateway/exports', $payload, [
                'probe_kind' => 'route_probe',
                'discovered_from' => $source,
                'route_source' => $source === 'openapi' ? '/openapi.json' : 'laravel_runtime',
                'route_group' => 'api',
            ]);
            $findings = $this->scanTargets([$target], ['LIVE_UNAUTHENTICATED_API_EXPOSURE']);
            $this->assertCount(1, $findings, sprintf('Expected non-/api/ route_group=api target from %s to trigger.', $source));
            $this->assertSame(Severity::critical()->value, $findings[0]->severity->value);
        }

        // Live PHP x-powered-by header on multiple URLs of the SAME origin should emit ONCE per origin,
        // while a second distinct origin emits its own finding.
        $originA1 = new ScanTarget('http://127.0.0.1:8080/', 'http://127.0.0.1:8080/', TargetType::livePage(), 'html', '<html></html>', [
            'url' => 'http://127.0.0.1:8080/',
            'status' => 200,
            'headers' => ['x-powered-by' => 'PHP/7.4.33'],
            'probe_kind' => 'page',
        ]);
        $originA2 = new ScanTarget('http://127.0.0.1:8080/.env', 'http://127.0.0.1:8080/.env', TargetType::livePage(), 'text', '', [
            'url' => 'http://127.0.0.1:8080/.env',
            'status' => 404,
            'headers' => ['x-powered-by' => 'PHP/7.4.33'],
            'probe_kind' => 'sensitive_path',
        ]);
        $originB1 = new ScanTarget('http://127.0.0.1:9090/', 'http://127.0.0.1:9090/', TargetType::livePage(), 'html', '<html></html>', [
            'url' => 'http://127.0.0.1:9090/',
            'status' => 200,
            'headers' => ['x-powered-by' => 'PHP/7.4.33'],
            'probe_kind' => 'page',
        ]);
        $phpFindings = $this->scanTargets([$originA1, $originA2, $originB1], ['PHP_RUNTIME_CVE']);
        $targetsFlagged = array_unique(array_map(static fn (Finding $f): string => $f->target, $phpFindings));
        sort($targetsFlagged);
        $this->assertSame(['http://127.0.0.1:8080/', 'http://127.0.0.1:9090/'], $targetsFlagged);

        // Headerless HTML live page (content_type => '', language => 'html') must still be evaluated by live form rules
        $headerlessHtml = new ScanTarget('http://127.0.0.1:8080/form', 'http://127.0.0.1:8080/form', TargetType::livePage(), 'html', '<form method="POST" action="/save"><input name="title"></form>', [
            'url' => 'http://127.0.0.1:8080/form',
            'status' => 200,
            'content_type' => '',
            'headers' => [],
            'probe_kind' => 'page',
        ]);
        $formFindings = $this->scanTargets([$headerlessHtml], ['FORM_MISSING_CSRF']);
        $this->assertCount(1, $formFindings);
    }

    private function sensitivePathTarget(string $path, string $body, int $status = 200): ScanTarget
    {
        $url = 'https://target.example' . $path;

        return new ScanTarget(
            $url,
            $url,
            TargetType::livePage(),
            'text',
            $body,
            [
                'url' => $url,
                'status' => $status,
                'probe_kind' => 'sensitive_path',
                'probe_path' => $path,
            ]
        );
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function apiTarget(string $path, string $body, array $overrides = []): ScanTarget
    {
        $url = 'https://target.example' . $path;
        $meta = array_merge([
            'url' => $url,
            'final_url' => $url,
            'status' => 200,
            'content_type' => 'application/json',
            'headers' => ['content-type' => 'application/json'],
            'probe_kind' => 'api_discovery',
            'request_had_auth' => false,
        ], $overrides);

        return new ScanTarget(
            $url,
            $url,
            TargetType::livePage(),
            'json',
            $body,
            $meta
        );
    }

    /**
     * @param list<ScanTarget> $targets
     * @param list<string> $onlyRules
     * @return list<Finding>
     */
    private function scanTargets(array $targets, array $onlyRules): array
    {
        $config = Config::fromArray([
            'only_rules' => $onlyRules,
        ]);
        $registry = DefaultRuleSet::createRegistry($config);

        return (new ScannerEngine($registry))->scan($targets, $config)->findings;
    }
}
