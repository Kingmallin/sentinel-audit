<?php

use App\Http\Controllers\AccountController;
use App\Http\Controllers\BillingController;
use App\Http\Controllers\DocumentController;
use App\Http\Controllers\TeamController;
use App\Http\Controllers\WebhookController;
use App\Http\Controllers\WorkspaceController;
use App\Http\Middleware\EnsureTenantAdmin;
use Illuminate\Support\Facades\Route;

// Unprotected sensitive routes
Route::post('/admin/tenants/bulk', [BillingController::class, 'bulkAction']);
Route::get('/admin/billing/export', [BillingController::class, 'export']);

// Auth endpoints missing rate limit
Route::post('/api/login', [BillingController::class, 'login']);
Route::post('/forgot-password', [BillingController::class, 'forgot']);

// Properly protected routes (should NOT be flagged)
Route::middleware(['auth:sanctum', 'throttle:30,1'])->group(function () {
    Route::post('/tenants/invite', [BillingController::class, 'invite']);
    Route::delete('/tenants/members/{id}', [BillingController::class, 'removeMember']);
});

// Account
Route::post('/login', [AccountController::class, 'login']);
Route::post('/password/email', [AccountController::class, 'sendReset']);
Route::get('/admin/impersonate/{id}', [AccountController::class, 'impersonate']);

// Webhooks
Route::post('/webhooks/payment', [WebhookController::class, 'payment'])->middleware('throttle:60,1');

// Documents
Route::middleware(['auth:sanctum', 'throttle:60,1'])->group(function () {
    Route::put('/profile', [AccountController::class, 'updateProfile']);
    Route::get('/documents/search', [DocumentController::class, 'search']);
    Route::get('/documents/download', [DocumentController::class, 'download']);
    Route::get('/documents/{id}', [DocumentController::class, 'show']);
    Route::post('/documents', [DocumentController::class, 'upload']);
    Route::post('/documents/import', [DocumentController::class, 'importFromUrl']);
    Route::post('/documents/{id}/comments', [DocumentController::class, 'comment']);
    Route::post('/documents/thumbnail', [DocumentController::class, 'thumbnail']);
    Route::get('/documents/draft/restore', [DocumentController::class, 'restoreDraft']);
});

Route::get('/admin/documents/{id}', [DocumentController::class, 'show'])->middleware(['auth:sanctum', EnsureTenantAdmin::class]);

// Team
Route::post('/otp/verify', [TeamController::class, 'verifyOtp']);
Route::get('/admin/team/export', [TeamController::class, 'export']);
Route::middleware(['auth:sanctum', 'throttle:60,1'])->group(function () {
    Route::get('/team', [TeamController::class, 'index']);
    Route::post('/team/email-preview', [TeamController::class, 'previewEmail']);
    Route::post('/team/redeem', [TeamController::class, 'redeemCredit']);
    Route::get('/team/{id}/delete', [TeamController::class, 'destroy']);
});

// Workspace
Route::post('/workspace/login', [WorkspaceController::class, 'login'])->middleware('throttle:5,1');
Route::post('/workspace/forgot', [WorkspaceController::class, 'forgot'])->middleware('throttle:5,1');
Route::get('/workspace/api-user', [WorkspaceController::class, 'apiUser'])->middleware('throttle:60,1');
Route::middleware(['auth:sanctum', 'throttle:60,1'])->prefix('workspace')->group(function () {
    Route::get('/report', [WorkspaceController::class, 'report']);
    Route::get('/people', [WorkspaceController::class, 'people']);
    Route::get('/invoices', [WorkspaceController::class, 'invoices']);
    Route::post('/import', [WorkspaceController::class, 'import'])->withoutMiddleware(['auth:sanctum']);
    Route::post('/documents/{document}/action', [WorkspaceController::class, 'documentAction']);
    Route::put('/preferences', [WorkspaceController::class, 'savePreferences']);
    Route::put('/email', [WorkspaceController::class, 'changeEmail']);
});
