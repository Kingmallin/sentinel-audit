<?php

namespace App\Providers;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        RateLimiter::for('sensitive', function (Request $request) {
            return Limit::perMinute(5)->by($request->header('X-Forwarded-For') ?? $request->ip());
        });
    }
}
