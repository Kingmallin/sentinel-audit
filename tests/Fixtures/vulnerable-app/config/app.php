<?php

return [
    'name' => 'VulnerableApp',
    'debug' => env('APP_DEBUG', true),
    'jwt_secret' => env('JWT_SECRET', 'short_fallback'),
];
