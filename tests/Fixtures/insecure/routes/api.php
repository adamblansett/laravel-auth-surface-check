<?php

use Illuminate\Support\Facades\Route;

Route::post('/admin/users', 'AdminUserController@store');
Route::delete('/admin/users/{id}', 'AdminUserController@destroy');
