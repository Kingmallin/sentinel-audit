<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;

class ReportService
{
    public function run(string $table, string $sort)
    {
        return DB::table($table)->orderBy(DB::raw($sort))->get();
    }
}
