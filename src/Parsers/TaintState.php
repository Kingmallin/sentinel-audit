<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

/**
 * Sink-specific taint bitmask constants (strict PHP 7.4+ compatible).
 * Enables sanitizer-aware taint tracking where e.g. `htmlspecialchars()` clears HTML
 * taint while preserving SQL/SHELL taint, whereas `intval()` / `(int)` clears all
 * injection bits while optionally preserving NUMERIC taint for numeric-DoS / amount sinks.
 */
final class TaintState
{
    public const NONE = 0;
    public const SQL = 1;
    public const HTML = 2;
    public const SHELL = 4;
    public const PATH = 8;
    public const SSRF = 16;
    public const CODE = 32;
    public const REDIRECT = 64;
    public const HEADER = 128;
    public const DESERIALIZE = 256;
    public const NUMERIC = 512;

    /** All string/injection taint bits (cleared by numeric casts like `(int)` / `intval()`). */
    public const ALL_INJECTION = 511;

    /** Every taint bit including numeric user-controlled values (for DoS bounds / payment amounts). */
    public const ALL = 1023;

    public static function maskForSinkKind(string $kind): int
    {
        switch (strtolower($kind)) {
            case 'sqli':
                return self::SQL;
            case 'xss':
                return self::HTML;
            case 'cmdi':
                return self::SHELL;
            case 'path':
            case 'lfi':
                return self::PATH;
            case 'ssrf':
                return self::SSRF;
            case 'code':
            case 'ssti':
                return self::CODE;
            case 'redirect':
                return self::REDIRECT;
            case 'header':
                return self::HEADER;
            case 'deserialize':
                return self::DESERIALIZE;
            case 'numeric':
                return self::NUMERIC;
            default:
                return self::ALL_INJECTION;
        }
    }

    public static function cweForSinkKind(string $kind): string
    {
        switch (strtolower($kind)) {
            case 'sqli':
                return 'CWE-89';
            case 'xss':
                return 'CWE-79';
            case 'cmdi':
                return 'CWE-78';
            case 'path':
            case 'lfi':
                return 'CWE-22';
            case 'ssrf':
                return 'CWE-918';
            case 'code':
            case 'ssti':
                return 'CWE-94';
            case 'redirect':
                return 'CWE-601';
            case 'header':
                return 'CWE-113';
            case 'deserialize':
                return 'CWE-502';
            default:
                return 'CWE-20';
        }
    }

    /**
     * Returns the bitmask of taint kinds cleared by a given PHP sanitizer function name (lowercase).
     */
    public static function clearMaskForFunction(string $lowerFn): int
    {
        // Numeric / boolean / hash / length functions neutralize all injection sinks (keep NUMERIC for intval/floatval/abs)
        if (in_array($lowerFn, ['intval', 'floatval', 'doubleval', 'abs'], true)) {
            return self::ALL_INJECTION;
        }
        if (in_array($lowerFn, ['boolval', 'count', 'sizeof', 'strlen', 'mb_strlen', 'md5', 'sha1', 'hash', 'hash_hmac', 'password_hash', 'crc32'], true)) {
            return self::ALL;
        }

        // HTML/XSS escapers
        if (in_array($lowerFn, ['htmlspecialchars', 'htmlentities', 'e'], true)) {
            return self::HTML;
        }

        // URL encoders neutralize HTML and CRLF header injection, but do NOT prevent host-position SSRF
        // or open-redirect (e.g. `Http::get('http://' . urlencode($host))` or `header('Location: //' . urlencode($host))`).
        // Path-segment SSRF safety (after an untainted origin + '/') is applied contextually in concat evaluation.
        if (in_array($lowerFn, ['urlencode', 'rawurlencode'], true)) {
            return self::HTML | self::HEADER;
        }

        // Shell argument escaper
        if ($lowerFn === 'escapeshellarg') {
            return self::SHELL;
        }

        // Path traversal sanitizer
        if ($lowerFn === 'basename') {
            return self::PATH;
        }

        // SQL escaping (still keep other sinks tainted)
        if (in_array($lowerFn, ['mysqli_real_escape_string', 'pg_escape_string', 'sqlite_escape_string'], true)) {
            return self::SQL;
        }

        return self::NONE;
    }

    /**
     * Returns the bitmask of taint kinds cleared by a static/method sanitizer call (e.g. PDO::quote, Purifier::clean, Str::slug).
     * Requires a matching DB/PDO/Connection receiver hint for `quote()`, Purifier receiver for `clean()`, and Str receiver for `slug`/`uuid`/`ulid`.
     */
    public static function clearMaskForMethod(string $lowerClassOrReceiver, string $lowerMethod): int
    {
        $recv = strtolower(ltrim($lowerClassOrReceiver, '\\'));
        $lastSlash = strrpos($recv, '\\');
        if ($lastSlash !== false) {
            $recv = substr($recv, $lastSlash + 1);
        }

        if ($lowerMethod === 'quote') {
            if (
                $recv !== ''
                && (
                    in_array($recv, ['pdo', 'db', 'connection', 'conn', 'database', 'mysqli', 'dbal', 'entitymanager', 'em', 'sqlite', 'sqlite3', 'pgsql'], true)
                    || str_contains($recv, 'pdo')
                    || str_contains($recv, 'db')
                    || str_contains($recv, 'conn')
                    || str_contains($recv, 'mysqli')
                    || str_contains($recv, 'sqlite')
                )
            ) {
                return self::SQL;
            }

            return self::NONE;
        }

        if ($lowerMethod === 'clean' && ($recv === 'purifier' || str_contains($recv, 'purif'))) {
            return self::HTML;
        }

        if (
            in_array($lowerMethod, ['slug', 'uuid', 'ulid'], true)
            && ($recv === 'str' || $recv === 'stringable' || $recv === 'of')
        ) {
            return self::ALL_INJECTION;
        }

        return self::NONE;
    }

    /**
     * Returns true when a URL prefix preview (with untainted dynamic expressions represented as `__BASE__`)
     * establishes an untainted origin + path/query boundary before a `urlencode()`/`rawurlencode()` segment.
     * Rejects host-position prefixes such as `http://`, `https://`, `//`, `http:///`, `https://host` (no `/`),
     * or bare `__BASE__` (no `/` or `?`).
     */
    public static function isSafeSsrfUrlEncodedPrefix(string $preview): bool
    {
        $trimmed = ltrim($preview);
        if (stripos($trimmed, 'location:') === 0) {
            $trimmed = ltrim(substr($trimmed, 9));
        }
        if ($trimmed === '') {
            return false;
        }

        // 1. Explicit http(s):// + non-empty host + path ('/') or query ('?') boundary
        if (preg_match('#^https?://[^/?\#\s]+[/?][^\r\n]*$#i', $trimmed) === 1) {
            return true;
        }

        // 2. Untainted dynamic base URL expression (__BASE__) followed by single '/' (not '//') or '?'
        if (preg_match('#^__BASE__[^/\s]*(?:/(?!/)|\?)#', $trimmed) === 1) {
            return true;
        }

        // 3. Relative path starting with a single '/' (NOT protocol-relative '//')
        if (preg_match('#^/(?!/)#', $trimmed) === 1) {
            return true;
        }

        return false;
    }
}
