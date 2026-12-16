<?php

use App\Http\Controllers\ArticleController;
use Illuminate\Support\Facades\Route;

// Public health and rate-limited auth endpoints
Route::get('/health', fn () => ['ok' => true]);
Route::post('/login', [ArticleController::class, 'login'])->middleware('throttle:5,1');

// Authenticated endpoints
Route::middleware(['auth:sanctum', 'throttle:60,1'])->group(function () {
    Route::get('/articles', [ArticleController::class, 'index']);
    Route::post('/articles', [ArticleController::class, 'store']);
    Route::delete('/articles/{article}', [ArticleController::class, 'destroy']);
});
