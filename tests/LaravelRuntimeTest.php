<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Laravel\LaravelRuntimeCollector;
use SentinelAudit\Rules\DefaultRuleSet;

final class LaravelRuntimeTest extends TestCase
{
    public function testLaravelRuntimeCollectorAndRulesAuditRoutesConfigAndSecrets(): void
    {
        $mockRoute1 = new class {
            public function uri(): string { return 'admin/delete-user'; }
            public function methods(): array { return ['DELETE']; }
            public function gatherMiddleware(): array { return ['web']; }
            public function getActionName(): string { return 'AdminController@destroy'; }
        };

        $mockRoute2 = new class {
            public function uri(): string { return 'login'; }
            public function methods(): array { return ['POST']; }
            public function gatherMiddleware(): array { return ['web']; }
            public function getActionName(): string { return 'AuthController@login'; }
        };

        $mockRouter = new class([$mockRoute1, $mockRoute2]) {
            private array $routes;
            public function __construct(array $routes) { $this->routes = $routes; }
            public function getRoutes(): array { return $this->routes; }
        };

        $mockConfig = new class {
            private array $values = [
                'app.env' => 'production',
                'app.debug' => true,
                'app.key' => 'shortkey',
                'jwt.secret' => 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                'session.http_only' => false,
                'session.secure' => false,
                'session.same_site' => 'none',
                'cors.allowed_origins' => ['*'],
                'cors.supports_credentials' => true,
                'database.default' => 'mysql',
                'database.connections.mysql.password' => '1234',
            ];

            /**
             * @param mixed $default
             * @return mixed
             */
            public function get(string $key, $default = null)
            {
                return $this->values[$key] ?? $default;
            }
        };

        $mockApp = new class($mockRouter, $mockConfig) {
            private object $router;
            private object $config;

            public function __construct(object $router, object $config)
            {
                $this->router = $router;
                $this->config = $config;
            }

            public function make(string $abstract): object
            {
                return $abstract === 'router' ? $this->router : $this->config;
            }
        };

        $target = (new LaravelRuntimeCollector())->collect($mockApp);
        $config = new Config();
        $registry = DefaultRuleSet::createRegistry($config);
        $result = (new ScannerEngine($registry))->scan([$target], $config);

        $ruleIds = array_values(array_unique(array_map(
            static fn ($f): string => $f->ruleId,
            $result->findings
        )));

        $this->assertContains('AUTH_UNPROTECTED_ROUTE', $ruleIds);
        $this->assertContains('AUTH_MISSING_THROTTLE', $ruleIds);
        $this->assertContains('AUTH_WEAK_SESSION_CONFIG', $ruleIds);
        $this->assertContains('AUTH_PERMISSIVE_CORS', $ruleIds);
        $this->assertContains('SECRET_WEAK_LENGTH', $ruleIds);
        $this->assertContains('SECRET_LOW_ENTROPY', $ruleIds);
        $this->assertContains('CONFIG_DEBUG_ENABLED', $ruleIds);
    }
}
