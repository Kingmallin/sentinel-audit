<?php

return [
    'paths' => ['api/*'],
    'allowed_origins' => [env('FRONTEND_URL', 'https://app.clean.example')],
    'allowed_origins_patterns' => ['/^https:\/\/[a-z0-9-]+\.clean\.example$/'],
    'supports_credentials' => true,
];
