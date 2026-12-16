<?php

return [
    'driver' => env('SESSION_DRIVER', 'redis'),
    'encrypt' => true,
    'http_only' => true,
    'secure' => env('SESSION_SECURE_COOKIE', true),
    'same_site' => 'lax',
];
