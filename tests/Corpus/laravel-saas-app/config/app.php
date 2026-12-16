<?php

return [
    'name' => 'LaravelSaaS',
    'debug' => env('APP_DEBUG', true),
    'webhook_secret' => env('WEBHOOK_SECRET', 'default_webhook_key'),
];
