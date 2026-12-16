<?php

declare(strict_types=1);

namespace SentinelAudit\Laravel;

use Illuminate\Support\ServiceProvider;

/**
 * Auto-discovered Laravel ServiceProvider for kingmallin/sentinel-audit.
 * Publishes config/sentinel.php and registers `php artisan sentinel:scan` and `php artisan sentinel:rules`.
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
            ]);
        }
    }
}
