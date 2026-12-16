<?php

declare(strict_types=1);

namespace SentinelAudit\Laravel;

use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\TargetType;

/**
 * Introspects a live Laravel application container (registered routes, middleware,
 * resolved config values, and Eloquent model protection settings) into a ScanTarget.
 */
final class LaravelRuntimeCollector
{
    /**
     * @param object $app Illuminate\Contracts\Foundation\Application instance
     */
    public function collect(object $app): ScanTarget
    {
        $routes = [];
        if (method_exists($app, 'make')) {
            try {
                $router = $app->make('router');
                if (is_object($router) && method_exists($router, 'getRoutes')) {
                    foreach ($router->getRoutes() as $route) {
                        if (!is_object($route)) {
                            continue;
                        }
                        $routes[] = [
                            'uri' => method_exists($route, 'uri') ? (string) $route->uri() : '',
                            'methods' => method_exists($route, 'methods') ? (array) $route->methods() : [],
                            'middleware' => method_exists($route, 'gatherMiddleware') ? (array) $route->gatherMiddleware() : [],
                            'action' => method_exists($route, 'getActionName') ? (string) $route->getActionName() : '',
                        ];
                    }
                }
            } catch (\Throwable) {
                // Gracefully skip router introspection if unavailable
            }
        }

        $configSnapshot = [];
        $secretsSnapshot = [];

        if (method_exists($app, 'make')) {
            try {
                $cfg = $app->make('config');
                if (is_object($cfg) && method_exists($cfg, 'get')) {
                    $configSnapshot = [
                        'app' => [
                            'env' => $cfg->get('app.env'),
                            'debug' => $cfg->get('app.debug'),
                        ],
                        'session' => [
                            'http_only' => $cfg->get('session.http_only'),
                            'secure' => $cfg->get('session.secure'),
                            'same_site' => $cfg->get('session.same_site'),
                            'encrypt' => $cfg->get('session.encrypt'),
                        ],
                        'cors' => [
                            'allowed_origins' => $cfg->get('cors.allowed_origins', []),
                            'supports_credentials' => $cfg->get('cors.supports_credentials', false),
                        ],
                    ];

                    $candidateSecretKeys = [
                        'APP_KEY' => 'app.key',
                        'JWT_SECRET' => 'jwt.secret',
                        'SANCTUM_SECRET' => 'sanctum.secret',
                        'DB_PASSWORD' => 'database.connections.' . (string) $cfg->get('database.default', 'mysql') . '.password',
                    ];

                    foreach ($candidateSecretKeys as $label => $configKey) {
                        $val = $cfg->get($configKey);
                        if (is_string($val)) {
                            $secretsSnapshot[$label] = $val;
                        }
                    }
                }
            } catch (\Throwable) {
                // Gracefully skip config introspection if unavailable
            }
        }

        return new ScanTarget(
            identifier: 'laravel://runtime',
            relativePath: 'laravel://runtime',
            type: TargetType::LaravelRuntime,
            language: 'laravel-runtime',
            content: '',
            metadata: [
                'routes' => $routes,
                'config' => $configSnapshot,
                'secrets' => $secretsSnapshot,
                'models' => $this->inspectDeclaredModels(),
                'php' => [
                    'version' => PHP_VERSION,
                    'sapi' => PHP_SAPI,
                    'ini' => [
                        'cgi.fix_pathinfo' => (string) ini_get('cgi.fix_pathinfo'),
                        'session.upload_progress.enabled' => (string) ini_get('session.upload_progress.enabled'),
                        'session.save_handler' => (string) ini_get('session.save_handler'),
                    ],
                ],
            ],
        );
    }

    /**
     * @return list<array{class: string, fillable: array<mixed>, guarded: array<mixed>}>
     */
    private function inspectDeclaredModels(): array
    {
        $models = [];
        $eloquentBase = 'Illuminate\\Database\\Eloquent\\Model';
        if (!class_exists($eloquentBase)) {
            return [];
        }

        foreach (get_declared_classes() as $class) {
            if (!is_subclass_of($class, $eloquentBase)) {
                continue;
            }
            $ref = new \ReflectionClass($class);
            if ($ref->isAbstract()) {
                continue;
            }

            $defaults = $ref->getDefaultProperties();
            $models[] = [
                'class' => $class,
                'fillable' => is_array($defaults['fillable'] ?? null) ? $defaults['fillable'] : [],
                'guarded' => is_array($defaults['guarded'] ?? null) ? $defaults['guarded'] : ['*'],
            ];
        }

        return $models;
    }
}
