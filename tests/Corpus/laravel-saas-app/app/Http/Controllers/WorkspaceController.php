<?php

namespace App\Http\Controllers;

use App\Jobs\ExtractImport;
use App\Models\Document;
use App\Models\Profile;
use App\Models\User;
use App\Services\ReportService;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Illuminate\Validation\Rule;

class WorkspaceController
{
    public function report(Request $request, ReportService $reports)
    {
        return $reports->run('tenants', $request->get('sort', 'id'));
    }

    public function people(Request $request)
    {
        return Profile::matching($request->get('q', ''))->get();
    }

    public function import(Request $request)
    {
        ExtractImport::dispatch($request->input('archive'));

        return response()->noContent();
    }

    public function invoices(Request $request)
    {
        return Cache::remember('workspace.invoices', 3600, function () use ($request) {
            return DB::table('invoices')->where('tenant_id', $request->user()->tenant_id)->get();
        });
    }

    public function documentAction(Request $request, Document $document)
    {
        $action = $request->input('action');

        return $document->{$action}();
    }

    public function savePreferences(Request $request)
    {
        $changes = $request->collect()->except('_token')->toArray();
        User::where('id', Auth::id())->update($changes);

        return response()->noContent();
    }

    public function changeEmail(Request $request)
    {
        $data = $request->validate([
            'email' => ['required', 'email', Rule::unique('users')->ignore($request->input('id'))],
        ]);
        Auth::user()->update($data);

        return back();
    }

    public function login(Request $request)
    {
        $user = User::where('email', $request->input('email'))->firstOrFail();
        abort_unless(Hash::check($request->input('password'), $user->password), 422);

        Auth::login($user);
        $request->session()->regenerate();

        return $user->two_factor_secret ? redirect('/two-factor') : redirect('/dashboard');
    }

    public function forgot(Request $request)
    {
        $token = bin2hex(random_bytes(32));
        DB::table('password_resets')->insert(['email' => $request->input('email'), 'token' => hash('sha256', $token)]);
        $link = $request->getSchemeAndHttpHost() . '/reset/' . $token;

        Mail::raw("Reset your password: {$link}", fn ($mail) => $mail->to($request->input('email')));

        return response()->noContent();
    }

    public function apiUser(Request $request)
    {
        $token = $request->bearerToken();
        $header = json_decode(JWT::urlsafeB64Decode(explode('.', $token)[0]));

        return JWT::decode($token, new Key(config('jwt.public_key'), $header->alg));
    }
}
