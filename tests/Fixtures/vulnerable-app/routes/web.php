<?php

use App\Http\Controllers\UserController;
use Illuminate\Support\Facades\Route;

// Unprotected sensitive mutating route
Route::delete('/admin/users/{id}', [UserController::class, 'destroy']);

// Login route missing throttle
Route::post('/login', [UserController::class, 'login']);

// Properly protected route group (should NOT be flagged)
Route::middleware(['auth', 'throttle:60,1'])->group(function () {
    Route::post('/profile/update', [UserController::class, 'update']);
    Route::delete('/account/sessions/{id}', [UserController::class, 'revokeSession']);
});
