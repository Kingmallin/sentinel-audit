<?php

return [
    'paths' => ['api/*'],
    'allowed_origins' => [env('FRONTEND_URL', 'https://app.hardened.example')],
    'supports_credentials' => true,
];
