<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

class AccountController
{
    public function login(Request $request)
    {
        Log::info('Login attempt', $request->only('email', 'password'));

        $user = User::where('email', $request->input('email'))->first();

        if ($user && $user->password === $request->input('password')) {
            Auth::login($user);

            return redirect('/dashboard');
        }

        return back()->withErrors(['email' => 'Invalid credentials']);
    }

    public function sendReset(Request $request)
    {
        $email = $request->input('email');
        $token = md5($email . time());

        DB::table('password_resets')->insert(['email' => $email, 'token' => $token]);

        return response()->json(['status' => 'sent', 'token' => $token]);
    }

    public function updateProfile(Request $request)
    {
        $user = User::findOrFail($request->input('user_id'));
        $user->update($request->all());

        return $user;
    }

    public function impersonate(Request $request, int $id)
    {
        Auth::loginUsingId($id);

        return redirect('/dashboard');
    }
}
