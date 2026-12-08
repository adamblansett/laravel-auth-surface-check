<?php

declare(strict_types=1);

return [
    /*
    |--------------------------------------------------------------------------
    | Enabled Rules
    |--------------------------------------------------------------------------
    |
    | List of rule IDs to evaluate during an audit. Set to null or leave all
    | eight rules enabled for comprehensive auth surface verification.
    |
    */
    'enabled_rules' => [
        'LAUTH-001',
        'LAUTH-002',
        'LAUTH-003',
        'LAUTH-004',
        'LAUTH-005',
        'LAUTH-006',
        'LAUTH-007',
        'LAUTH-008',
    ],

    /*
    |--------------------------------------------------------------------------
    | Protected Route Middleware (LAUTH-008)
    |--------------------------------------------------------------------------
    |
    | Middleware prefixes/names considered sufficient protection for
    | state-changing routes (POST, PUT, PATCH, DELETE). Wildcard '*'
    | suffix matches prefixes such as 'auth:sanctum' or 'throttle:api'.
    |
    */
    'protected_middleware' => [
        'auth',
        'auth:*',
        'throttle',
        'throttle:*',
    ],

    /*
    |--------------------------------------------------------------------------
    | Public State-Changing Route Allowlist (LAUTH-008)
    |--------------------------------------------------------------------------
    |
    | URI patterns explicitly allowed to receive state-changing requests
    | without auth/throttle middleware (for example login or webhook routes).
    |
    */
    'route_allowlist' => [
        'login',
        'logout',
        'register',
        'forgot-password',
        'reset-password',
        'password/*',
        'sanctum/csrf-cookie',
        'webhook',
        'webhook/*',
        'webhooks',
        'webhooks/*',
        '*/webhook',
        '*/webhooks/*',
    ],

    /*
    |--------------------------------------------------------------------------
    | Severity Score Weights
    |--------------------------------------------------------------------------
    |
    | Points deducted from 100 per finding of the corresponding severity.
    |
    */
    'severity_weights' => [
        'critical' => 25,
        'high' => 15,
        'medium' => 8,
        'low' => 4,
    ],

    /*
    |--------------------------------------------------------------------------
    | Default Fail-On Threshold
    |--------------------------------------------------------------------------
    |
    | Optional default severity threshold for `php artisan auth:surface:check`.
    | Supported values: null, 'low', 'medium', 'high', 'critical'.
    |
    */
    'fail_on' => null,
];
