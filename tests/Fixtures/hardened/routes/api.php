<?php

use Illuminate\Support\Facades\Route;

Route::post('/login', 'AuthController@login');
Route::post('/webhooks/stripe', 'WebhookController@stripe');

Route::middleware(['auth:sanctum', 'throttle:api'])->group(function () {
    Route::post('/orders', 'OrderController@store');
    Route::delete('/orders/{id}', 'OrderController@destroy');
});

Route::put('/profile', 'ProfileController@update')->middleware('auth:sanctum');
Route::get('/health', 'HealthController@index');
