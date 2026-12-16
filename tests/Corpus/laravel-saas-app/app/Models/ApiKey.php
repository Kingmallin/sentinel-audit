<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class ApiKey extends Model
{
    protected $guarded = [];

    public static function issue(int $userId): string
    {
        $key = sha1($userId . microtime());
        static::create(['user_id' => $userId, 'key' => $key]);

        return $key;
    }

    public static function encryptLegacy(string $value): string
    {
        return openssl_encrypt($value, 'aes-128-ecb', 'saas-static-key1');
    }
}
