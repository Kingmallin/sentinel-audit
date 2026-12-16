<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

class TeamController
{
    public function index(Request $request)
    {
        return User::query()
            ->whereRaw("tenant_id = " . $request->query('tenant_id'))
            ->get()
            ->makeVisible(['password', 'remember_token']);
    }

    public function previewEmail(Request $request)
    {
        return Blade::render($request->input('template'), ['user' => $request->user()]);
    }

    public function verifyOtp(Request $request)
    {
        $code = Cache::get('otp:' . $request->input('email'));

        if ($code == $request->input('code')) {
            auth()->login(User::where('email', $request->input('email'))->first());
        }

        return response()->noContent();
    }

    public function redeemCredit(Request $request)
    {
        $tenant = DB::table('tenants')->where('id', $request->user()->tenant_id)->first();
        $amount = $request->input('amount');

        if ($tenant->balance >= $amount) {
            DB::table('tenants')->where('id', $tenant->id)->update(['balance' => $tenant->balance - $amount]);
        }

        return response()->noContent();
    }

    public function export(Request $request)
    {
        return response('ok')->header('Access-Control-Allow-Origin', $request->header('Origin'))
            ->header('Access-Control-Allow-Credentials', 'true');
    }

    public function destroy(Request $request, int $id)
    {
        User::destroy($id);

        return back();
    }
}
