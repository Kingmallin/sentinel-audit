<?php

namespace App\Support;

use Illuminate\Support\Facades\Http;
use Mews\Purifier\Facades\Purifier;

final class Guard
{
    public static function html(string $value): string
    {
        return html_entity_decode(Purifier::clean($value));
    }

    public static function column(string $value): string
    {
        abort_unless(preg_match('/^[a-z_]+$/m', $value) === 1, 422);

        return $value;
    }

    public static function path(string $name): string
    {
        $base = storage_path('app/public');
        $path = realpath($base . '/' . $name);
        abort_unless($path !== false && str_starts_with($path, $base), 404);

        return $path;
    }

    public static function fetch(string $url): string
    {
        $address = gethostbyname((string) parse_url($url, PHP_URL_HOST));
        $public = filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
        abort_if($public === false, 422);

        return Http::withOptions(['allow_redirects' => false])->get($url)->body();
    }
}
