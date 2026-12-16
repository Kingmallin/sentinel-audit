<?php

return [
    'http_only' => false,
    'secure' => env('SESSION_SECURE_COOKIE', false),
    'same_site' => 'none',
];
