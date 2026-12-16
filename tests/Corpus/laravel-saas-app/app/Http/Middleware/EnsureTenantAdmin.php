<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;

class EnsureTenantAdmin
{
    public function handle(Request $request, Closure $next)
    {
        if ($request->header('X-Tenant-Role') === 'admin') {
            return $next($request);
        }

        abort_unless($request->user()?->is_admin, 403);

        return $next($request);
    }
}
