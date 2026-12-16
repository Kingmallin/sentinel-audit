<?php

use App\Http\Controllers\ArticleController;
use App\Http\Controllers\CommentController;
use App\Http\Controllers\EditorialController;
use App\Http\Controllers\ProfileController;
use Illuminate\Support\Facades\Route;

// Public health and rate-limited auth endpoints
Route::get('/health', fn () => ['ok' => true]);
Route::post('/login', [ArticleController::class, 'login'])->middleware('throttle:5,1');

// Authenticated endpoints
Route::middleware(['auth:sanctum', 'throttle:60,1'])->group(function () {
    Route::get('/articles', [ArticleController::class, 'index']);
    Route::post('/articles', [ArticleController::class, 'store']);
    Route::delete('/articles/{article}', [ArticleController::class, 'destroy']);
    Route::get('/articles/{article}/comments', [CommentController::class, 'index']);
    Route::post('/articles/{article}/comments', [CommentController::class, 'store']);
    Route::put('/comments/{comment}', [CommentController::class, 'update']);
    Route::post('/comments/attachments', [CommentController::class, 'attach']);
});

Route::post('/password/reset', [ArticleController::class, 'resetPassword']);
Route::get('/leave', [CommentController::class, 'leave']);
Route::get('/unsubscribe', [CommentController::class, 'unsubscribe']);
Route::get('/email/confirm', [ProfileController::class, 'confirmEmail']);

Route::middleware(['auth:sanctum', 'throttle:60,1'])->group(function () {
    Route::put('/profile', [ProfileController::class, 'update']);
    Route::post('/profile/avatar', [ProfileController::class, 'avatar']);
    Route::get('/profile/file', [ProfileController::class, 'file']);
    Route::post('/profile/convert', [ProfileController::class, 'convert']);
    Route::get('/users/search', [ProfileController::class, 'search']);
});

Route::post('/partner/hook', [EditorialController::class, 'partnerHook'])->middleware('throttle:sensitive');
Route::middleware(['auth:sanctum', 'throttle:sensitive'])->group(function () {
    Route::get('/me', [EditorialController::class, 'me']);
    Route::get('/editorial', [EditorialController::class, 'index']);
    Route::get('/editorial/media', [EditorialController::class, 'media']);
    Route::post('/editorial/preview', [EditorialController::class, 'linkPreview']);
    Route::put('/editorial/settings', [EditorialController::class, 'settings']);
    Route::post('/articles/{article}/publish', [EditorialController::class, 'publish']);
});
