<?php

declare(strict_types=1);

namespace SentinelAudit\Laravel;

use Illuminate\Support\ServiceProvider;
use SentinelAudit\Config\Config;
use SentinelAudit\Config\ConfigLoader;

/**
 * Auto-discovered Laravel ServiceProvider for sentinel-audit/sentinel-audit.
 * Publishes config/sentinel.php and registers `php artisan sentinel:scan`, `sentinel:rules`, and `sentinel:explain`.
 */
final class SentinelServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../../config/sentinel.php', 'sentinel');
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../../config/sentinel.php' => $this->app->configPath('sentinel.php'),
            ], 'sentinel-config');

            $this->commands([
                LaravelScanCommand::class,
                LaravelRulesCommand::class,
                LaravelExplainCommand::class,
            ]);
        }
    }

    /**
     * Resolves Sentinel configuration for Laravel Artisan commands with clear precedence:
     *   1. Explicit --config path (always wins)
     *   2. Published config/sentinel.php in the Laravel app (via config('sentinel'))
     *   3. Project sentinel.json / .sentinel.json in base_path() (prevents mergeConfigFrom() shadowing!)
     *   4. Merged/runtime config('sentinel') fallback
     */
    public static function resolveConfig(object $app, ?string $explicitConfigPath, ?ConfigLoader $loader = null): Config
    {
        $loader = $loader ?? new ConfigLoader();
        $basePath = method_exists($app, 'basePath') ? (string) $app->basePath() : (getcwd() ?: '.');

        if ($explicitConfigPath !== null && $explicitConfigPath !== '') {
            return $loader->load($explicitConfigPath, $basePath);
        }

        $publishedPhpConfig = method_exists($app, 'configPath')
            ? (string) $app->configPath('sentinel.php')
            : (rtrim($basePath, "/\\") . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'sentinel.php');

        $laravelConfig = self::readLaravelConfigArray($app);

        if (is_file($publishedPhpConfig)) {
            return $laravelConfig !== null
                ? Config::fromArray($laravelConfig)
                : $loader->load($publishedPhpConfig, $basePath);
        }

        if ($loader->discover($basePath) !== null) {
            return $loader->load(null, $basePath);
        }

        if ($laravelConfig !== null) {
            return Config::fromArray($laravelConfig);
        }

        return new Config();
    }

    /**
     * @return array<string, mixed>|null
     */
    private static function readLaravelConfigArray(object $app): ?array
    {
        if (method_exists($app, 'make')) {
            try {
                $cfgRepo = $app->make('config');
                if (is_object($cfgRepo) && method_exists($cfgRepo, 'get')) {
                    $val = $cfgRepo->get('sentinel');
                    if (is_array($val)) {
                        return $val;
                    }
                }
            } catch (\Throwable $e) {
                // Fall back to global helper if available
            }
        }

        if (function_exists('config')) {
            $val = config('sentinel');
            if (is_array($val)) {
                return $val;
            }
        }

        return null;
    }
}
