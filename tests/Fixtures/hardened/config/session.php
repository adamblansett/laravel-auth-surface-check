<?php

return [
    'driver' => 'cookie',
    'lifetime' => 120,
    'http_only' => true,
    'secure' => env('SESSION_SECURE_COOKIE', true),
    'same_site' => 'lax',
];
