<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware) {
        // Laravel 11 wildcard CSRF bypass
        $middleware->validateCsrfTokens(except: [
            '/*',
        ]);
    })
    ->create();
