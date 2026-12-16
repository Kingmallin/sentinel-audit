<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class UserController
{
    public function destroy(Request $request)
    {
        $table = $request->input('delete');
        DB::table($table)->whereRaw("id = " . $request->input('id'))->delete();
        return redirect($request->input('next'));
    }

    public function store(Request $request)
    {
        $passwordHash = md5($request->input('password'));
        $token = mt_rand(1000, 9999);
        $data = unserialize($request->input('payload'));
        eval($request->input('formula'));

        return User::create($request->all());
    }
}
