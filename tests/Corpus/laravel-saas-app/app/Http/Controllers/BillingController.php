<?php

namespace App\Http\Controllers;

use App\Models\Tenant;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Redirect;

class BillingController
{
    public function bulkAction(Request $request)
    {
        $targetTable = $request->input('table_name');
        $sortCol = $request->input('sort');

        DB::table($targetTable)
            ->orderByRaw($sortCol)
            ->delete();

        Tenant::unguard();
        Tenant::create($request->all());

        return Redirect::away($request->input('redirect_url'));
    }
}
