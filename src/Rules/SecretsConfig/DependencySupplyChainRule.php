<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;

/**
 * Offline dependency & supply-chain security analyzer for composer.json, composer.lock,
 * package.json, and package-lock.json. Flags insecure transport/TLS settings, wildcard
 * plugin execution, remote pipe install scripts, dev/debug packages in production,
 * missing npm lockfile integrity hashes, and curated high-impact CVEs.
 */
final class DependencySupplyChainRule extends AbstractRule
{
    private const SUPPORTED_FILES = [
        'composer.json',
        'composer.lock',
        'package.json',
        'package-lock.json',
    ];

    private const MAX_INSTALLED_JSON_BYTES = 10485760; // 10 MiB

    /** @var list<string> */
    private const PROD_FORBIDDEN_COMPOSER_PACKAGES = [
        'phpunit/phpunit',
        'barryvdh/laravel-debugbar',
        'spatie/laravel-ignition',
        'facade/ignition',
    ];

    /**
     * Curated offline critical/high CVE ranges for PHP/Composer packages.
     *
     * @var list<array{
     *   package: string,
     *   min: ?string,
     *   max_exclusive: ?string,
     *   max_inclusive: ?string,
     *   cve: string,
     *   severity: string,
     *   summary: string,
     *   fixed: string
     * }>
     */
    private const COMPOSER_ADVISORIES = [
        [
            'package' => 'laravel/framework',
            'min' => null,
            'max_exclusive' => '10.48.29',
            'max_inclusive' => null,
            'cve' => 'CVE-2025-27515',
            'severity' => Severity::CRITICAL,
            'summary' => 'File validation wildcard bypass enabling malicious file uploads on Laravel < 10.48.29',
            'fixed' => '10.48.29',
        ],
        [
            'package' => 'laravel/framework',
            'min' => '11.0.0',
            'max_exclusive' => null,
            'max_inclusive' => '11.44.0',
            'cve' => 'CVE-2025-27515',
            'severity' => Severity::CRITICAL,
            'summary' => 'File validation wildcard bypass enabling malicious file uploads on Laravel 11.0.0 - 11.44.0',
            'fixed' => '11.44.1',
        ],
        [
            'package' => 'laravel/reverb',
            'min' => null,
            'max_exclusive' => '1.7.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2026-23524',
            'severity' => Severity::CRITICAL,
            'summary' => 'Remote Code Execution via unsafe unserialize() on Redis Pub/Sub messages in laravel/reverb < 1.7.0 (CVSS 9.8)',
            'fixed' => '1.7.0',
        ],
        [
            'package' => 'symfony/http-foundation',
            'min' => null,
            'max_exclusive' => '5.4.46',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50345',
            'severity' => Severity::HIGH,
            'summary' => 'HTTP Request/Host header and PathInfo handling vulnerability in symfony/http-foundation < 5.4.46',
            'fixed' => '5.4.46',
        ],
        [
            'package' => 'symfony/http-foundation',
            'min' => '6.0.0',
            'max_exclusive' => '6.4.14',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50345',
            'severity' => Severity::HIGH,
            'summary' => 'HTTP Request/Host header and PathInfo handling vulnerability in symfony/http-foundation 6.0.0 - < 6.4.14',
            'fixed' => '6.4.14',
        ],
        [
            'package' => 'symfony/http-foundation',
            'min' => '7.0.0',
            'max_exclusive' => '7.1.7',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50345',
            'severity' => Severity::HIGH,
            'summary' => 'HTTP Request/Host header and PathInfo handling vulnerability in symfony/http-foundation 7.0.0 - < 7.1.7',
            'fixed' => '7.1.7',
        ],
        [
            'package' => 'symfony/runtime',
            'min' => null,
            'max_exclusive' => '5.4.46',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50340',
            'severity' => Severity::HIGH,
            'summary' => 'Untrusted argv/query-string environment override (register_argc_argv) in symfony/runtime < 5.4.46',
            'fixed' => '5.4.46',
        ],
        [
            'package' => 'symfony/runtime',
            'min' => '6.0.0',
            'max_exclusive' => '6.4.14',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50340',
            'severity' => Severity::HIGH,
            'summary' => 'Untrusted argv/query-string environment override (register_argc_argv) in symfony/runtime 6.0.0 - < 6.4.14',
            'fixed' => '6.4.14',
        ],
        [
            'package' => 'symfony/runtime',
            'min' => '7.0.0',
            'max_exclusive' => '7.1.7',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50340',
            'severity' => Severity::HIGH,
            'summary' => 'Untrusted argv/query-string environment override (register_argc_argv) in symfony/runtime 7.0.0 - < 7.1.7',
            'fixed' => '7.1.7',
        ],
        [
            'package' => 'twig/twig',
            'min' => '2.0.0',
            'max_exclusive' => '2.16.1',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45411',
            'severity' => Severity::HIGH,
            'summary' => 'Template sandbox / inclusion security bypass in twig/twig 2.0.0 - < 2.16.1',
            'fixed' => '2.16.1',
        ],
        [
            'package' => 'twig/twig',
            'min' => '3.0.0',
            'max_exclusive' => '3.11.2',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45411',
            'severity' => Severity::HIGH,
            'summary' => 'Template sandbox / inclusion security bypass in twig/twig 3.0.0 - < 3.11.2',
            'fixed' => '3.11.2',
        ],
        [
            'package' => 'twig/twig',
            'min' => '3.12.0',
            'max_exclusive' => '3.14.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45411',
            'severity' => Severity::HIGH,
            'summary' => 'Template sandbox / inclusion security bypass in twig/twig 3.12.0 - < 3.14.0',
            'fixed' => '3.14.0',
        ],
        [
            'package' => 'guzzlehttp/guzzle',
            'min' => '6.0.0',
            'max_exclusive' => '6.5.8',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-31090',
            'severity' => Severity::HIGH,
            'summary' => 'Cross-origin Authorization and Cookie header leakage on redirect in guzzlehttp/guzzle 6.0.0 - < 6.5.8',
            'fixed' => '6.5.8',
        ],
        [
            'package' => 'guzzlehttp/guzzle',
            'min' => '7.0.0',
            'max_exclusive' => '7.4.5',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-31090',
            'severity' => Severity::HIGH,
            'summary' => 'Cross-origin Authorization and Cookie header leakage on redirect in guzzlehttp/guzzle 7.0.0 - < 7.4.5',
            'fixed' => '7.4.5',
        ],
        [
            'package' => 'phpmailer/phpmailer',
            'min' => null,
            'max_exclusive' => '5.2.18',
            'max_inclusive' => null,
            'cve' => 'CVE-2016-10033',
            'severity' => Severity::CRITICAL,
            'summary' => 'Remote Code Execution via unsanitized Sender/From parameter injection into sendmail in phpmailer/phpmailer < 5.2.18',
            'fixed' => '5.2.20',
        ],
        [
            'package' => 'phpmailer/phpmailer',
            'min' => null,
            'max_exclusive' => '6.1.6',
            'max_inclusive' => null,
            'cve' => 'CVE-2020-13625',
            'severity' => Severity::HIGH,
            'summary' => 'Output escaping bug in attachment filenames containing double quotes allowing MIME filter bypass in phpmailer/phpmailer < 6.1.6',
            'fixed' => '6.1.6',
        ],
        [
            'package' => 'phpmailer/phpmailer',
            'min' => null,
            'max_exclusive' => '6.5.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2021-3603',
            'severity' => Severity::HIGH,
            'summary' => 'Arbitrary function call / code execution via validateAddress() pattern callable handling in phpmailer/phpmailer < 6.5.0',
            'fixed' => '6.5.0',
        ],
        [
            'package' => 'dompdf/dompdf',
            'min' => '0.8.0',
            'max_exclusive' => null,
            'max_inclusive' => '1.2.0',
            'cve' => 'CVE-2022-28368',
            'severity' => Severity::CRITICAL,
            'summary' => 'Remote Code Execution via malicious CSS @font-face font caching in dompdf/dompdf 0.8.0 - 1.2.0',
            'fixed' => '1.2.1',
        ],
        [
            'package' => 'dompdf/dompdf',
            'min' => null,
            'max_exclusive' => '2.0.2',
            'max_inclusive' => null,
            'cve' => 'CVE-2023-23924',
            'severity' => Severity::HIGH,
            'summary' => 'SVG image URI validation bypass enabling phar:// deserialization in dompdf/dompdf < 2.0.2',
            'fixed' => '2.0.2',
        ],
        [
            'package' => 'mpdf/mpdf',
            'min' => null,
            'max_exclusive' => '7.1.8',
            'max_inclusive' => null,
            'cve' => 'CVE-2019-1000005',
            'severity' => Severity::HIGH,
            'summary' => 'Deserialization of untrusted data via phar:// image paths in ImageProcessor::getImage() in mpdf/mpdf < 7.1.8',
            'fixed' => '7.1.8',
        ],
        [
            'package' => 'phpoffice/phpspreadsheet',
            'min' => null,
            'max_exclusive' => '1.29.1',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45048',
            'severity' => Severity::HIGH,
            'summary' => 'XML External Entity (XXE) filter bypass via single-quoted XML encoding declaration in phpoffice/phpspreadsheet < 1.29.1',
            'fixed' => '1.29.1',
        ],
        [
            'package' => 'phpoffice/phpspreadsheet',
            'min' => '2.0.0',
            'max_exclusive' => '2.2.1',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45048',
            'severity' => Severity::HIGH,
            'summary' => 'XML External Entity (XXE) filter bypass via single-quoted XML encoding declaration in phpoffice/phpspreadsheet 2.0.0 - < 2.2.1',
            'fixed' => '2.2.1',
        ],
        [
            'package' => 'phpoffice/phpspreadsheet',
            'min' => null,
            'max_exclusive' => '1.29.8',
            'max_inclusive' => null,
            'cve' => 'CVE-2025-22131',
            'severity' => Severity::HIGH,
            'summary' => 'Cross-Site Scripting (XSS) via unsanitized sheet names in HTML generateNavigation() export in phpoffice/phpspreadsheet < 1.29.8',
            'fixed' => '1.29.8',
        ],
        [
            'package' => 'phpoffice/phpspreadsheet',
            'min' => '2.0.0',
            'max_exclusive' => '2.1.7',
            'max_inclusive' => null,
            'cve' => 'CVE-2025-22131',
            'severity' => Severity::HIGH,
            'summary' => 'Cross-Site Scripting (XSS) via unsanitized sheet names in HTML generateNavigation() export in phpoffice/phpspreadsheet 2.0.0 - < 2.1.7',
            'fixed' => '2.1.7',
        ],
        [
            'package' => 'phpoffice/phpspreadsheet',
            'min' => '2.2.0',
            'max_exclusive' => '2.3.6',
            'max_inclusive' => null,
            'cve' => 'CVE-2025-22131',
            'severity' => Severity::HIGH,
            'summary' => 'Cross-Site Scripting (XSS) via unsanitized sheet names in HTML generateNavigation() export in phpoffice/phpspreadsheet 2.2.0 - < 2.3.6',
            'fixed' => '2.3.6',
        ],
        [
            'package' => 'phpoffice/phpspreadsheet',
            'min' => '3.0.0',
            'max_exclusive' => '3.8.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2025-22131',
            'severity' => Severity::HIGH,
            'summary' => 'Cross-Site Scripting (XSS) via unsanitized sheet names in HTML generateNavigation() export in phpoffice/phpspreadsheet 3.0.0 - < 3.8.0',
            'fixed' => '3.8.0',
        ],
        [
            'package' => 'smarty/smarty',
            'min' => null,
            'max_exclusive' => '3.1.39',
            'max_inclusive' => null,
            'cve' => 'CVE-2021-26120',
            'severity' => Severity::CRITICAL,
            'summary' => 'Remote Code Injection via crafted {function name=...} template tag in smarty/smarty < 3.1.39',
            'fixed' => '3.1.39',
        ],
        [
            'package' => 'smarty/smarty',
            'min' => null,
            'max_exclusive' => '3.1.48',
            'max_inclusive' => null,
            'cve' => 'CVE-2023-28447',
            'severity' => Severity::HIGH,
            'summary' => 'Improper JavaScript escaping enabling Cross-Site Scripting (XSS) in smarty/smarty < 3.1.48',
            'fixed' => '3.1.48',
        ],
        [
            'package' => 'smarty/smarty',
            'min' => '4.0.0',
            'max_exclusive' => '4.3.1',
            'max_inclusive' => null,
            'cve' => 'CVE-2023-28447',
            'severity' => Severity::HIGH,
            'summary' => 'Improper JavaScript escaping enabling Cross-Site Scripting (XSS) in smarty/smarty 4.0.0 - < 4.3.1',
            'fixed' => '4.3.1',
        ],
        [
            'package' => 'smarty/smarty',
            'min' => '3.0.0',
            'max_exclusive' => '4.5.3',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-35226',
            'severity' => Severity::CRITICAL,
            'summary' => 'PHP code injection via malicious {extends} tag filename pattern in smarty/smarty 3.0.0 - < 4.5.3 (unpatched in EOL Smarty 3.x)',
            'fixed' => '4.5.3',
        ],
        [
            'package' => 'smarty/smarty',
            'min' => '5.0.0',
            'max_exclusive' => '5.1.1',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-35226',
            'severity' => Severity::CRITICAL,
            'summary' => 'PHP code injection via malicious {extends} tag filename pattern in smarty/smarty 5.0.0 - < 5.1.1',
            'fixed' => '5.1.1',
        ],
        [
            'package' => 'firebase/php-jwt',
            'min' => null,
            'max_exclusive' => '6.0.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2021-46743',
            'severity' => Severity::HIGH,
            'summary' => 'Key/algorithm type confusion enabling JWT signature verification bypass in firebase/php-jwt < 6.0.0',
            'fixed' => '6.0.0',
        ],
        [
            'package' => 'phpunit/phpunit',
            'min' => null,
            'max_exclusive' => '4.8.28',
            'max_inclusive' => null,
            'cve' => 'CVE-2017-9841',
            'severity' => Severity::CRITICAL,
            'summary' => 'Remote Code Execution via exposed Util/PHP/eval-stdin.php in phpunit/phpunit < 4.8.28',
            'fixed' => '4.8.28',
        ],
        [
            'package' => 'phpunit/phpunit',
            'min' => '5.0.0',
            'max_exclusive' => '5.6.3',
            'max_inclusive' => null,
            'cve' => 'CVE-2017-9841',
            'severity' => Severity::CRITICAL,
            'summary' => 'Remote Code Execution via exposed Util/PHP/eval-stdin.php in phpunit/phpunit 5.0.0 - < 5.6.3',
            'fixed' => '5.6.3',
        ],
        [
            'package' => 'swiftmailer/swiftmailer',
            'min' => '4.0.0',
            'max_exclusive' => '5.4.5',
            'max_inclusive' => null,
            'cve' => 'CVE-2016-10074',
            'severity' => Severity::CRITICAL,
            'summary' => 'Remote Code Execution via unsanitized mail transport parameter injection in swiftmailer/swiftmailer 4.0.0 - < 5.4.5',
            'fixed' => '5.4.5',
        ],
        [
            'package' => 'guzzlehttp/psr7',
            'min' => null,
            'max_exclusive' => '1.8.4',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-24775',
            'severity' => Severity::HIGH,
            'summary' => 'Improper HTTP header parsing permitting CRLF/newline injection in guzzlehttp/psr7 < 1.8.4',
            'fixed' => '1.8.4',
        ],
        [
            'package' => 'guzzlehttp/psr7',
            'min' => '2.0.0',
            'max_exclusive' => '2.1.1',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-24775',
            'severity' => Severity::HIGH,
            'summary' => 'Improper HTTP header parsing permitting CRLF/newline injection in guzzlehttp/psr7 2.0.0 - < 2.1.1',
            'fixed' => '2.1.1',
        ],
        [
            'package' => 'guzzlehttp/psr7',
            'min' => null,
            'max_exclusive' => '1.9.1',
            'max_inclusive' => null,
            'cve' => 'CVE-2023-29197',
            'severity' => Severity::HIGH,
            'summary' => 'Incomplete HTTP header validation allowing newline injection / response splitting in guzzlehttp/psr7 < 1.9.1',
            'fixed' => '1.9.1',
        ],
        [
            'package' => 'guzzlehttp/psr7',
            'min' => '2.0.0',
            'max_exclusive' => '2.4.5',
            'max_inclusive' => null,
            'cve' => 'CVE-2023-29197',
            'severity' => Severity::HIGH,
            'summary' => 'Incomplete HTTP header validation allowing newline injection / response splitting in guzzlehttp/psr7 2.0.0 - < 2.4.5',
            'fixed' => '2.4.5',
        ],
        [
            'package' => 'doctrine/dbal',
            'min' => '3.0.0',
            'max_exclusive' => '3.1.4',
            'max_inclusive' => null,
            'cve' => 'CVE-2021-43608',
            'severity' => Severity::HIGH,
            'summary' => 'SQL injection in LIMIT/OFFSET clause generation when uncast inputs are passed in doctrine/dbal 3.0.0 - < 3.1.4',
            'fixed' => '3.1.4',
        ],
        [
            'package' => 'symfony/http-kernel',
            'min' => null,
            'max_exclusive' => '4.4.50',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-24894',
            'severity' => Severity::HIGH,
            'summary' => 'HttpCache reverse proxy stores and serves Set-Cookie headers across clients (session hijacking) in symfony/http-kernel < 4.4.50',
            'fixed' => '4.4.50',
        ],
        [
            'package' => 'symfony/http-kernel',
            'min' => '5.0.0',
            'max_exclusive' => '5.4.20',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-24894',
            'severity' => Severity::HIGH,
            'summary' => 'HttpCache reverse proxy stores and serves Set-Cookie headers across clients (session hijacking) in symfony/http-kernel 5.0.0 - < 5.4.20',
            'fixed' => '5.4.20',
        ],
        [
            'package' => 'symfony/http-kernel',
            'min' => '6.0.0',
            'max_exclusive' => '6.0.20',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-24894',
            'severity' => Severity::HIGH,
            'summary' => 'HttpCache reverse proxy stores and serves Set-Cookie headers across clients (session hijacking) in symfony/http-kernel 6.0.0 - < 6.0.20',
            'fixed' => '6.0.20',
        ],
        [
            'package' => 'symfony/http-kernel',
            'min' => '6.1.0',
            'max_exclusive' => '6.1.12',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-24894',
            'severity' => Severity::HIGH,
            'summary' => 'HttpCache reverse proxy stores and serves Set-Cookie headers across clients (session hijacking) in symfony/http-kernel 6.1.0 - < 6.1.12',
            'fixed' => '6.1.12',
        ],
        [
            'package' => 'symfony/http-kernel',
            'min' => '6.2.0',
            'max_exclusive' => '6.2.6',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-24894',
            'severity' => Severity::HIGH,
            'summary' => 'HttpCache reverse proxy stores and serves Set-Cookie headers across clients (session hijacking) in symfony/http-kernel 6.2.0 - < 6.2.6',
            'fixed' => '6.2.6',
        ],
        [
            'package' => 'symfony/http-client',
            'min' => '4.3.0',
            'max_exclusive' => '5.4.47',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50342',
            'severity' => Severity::HIGH,
            'summary' => 'NoPrivateNetworkHttpClient SSRF internal address/port enumeration bypass in symfony/http-client 4.3.0 - < 5.4.47',
            'fixed' => '5.4.47',
        ],
        [
            'package' => 'symfony/http-client',
            'min' => '6.0.0',
            'max_exclusive' => '6.4.15',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50342',
            'severity' => Severity::HIGH,
            'summary' => 'NoPrivateNetworkHttpClient SSRF internal address/port enumeration bypass in symfony/http-client 6.0.0 - < 6.4.15',
            'fixed' => '6.4.15',
        ],
        [
            'package' => 'symfony/http-client',
            'min' => '7.0.0',
            'max_exclusive' => '7.1.8',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50342',
            'severity' => Severity::HIGH,
            'summary' => 'NoPrivateNetworkHttpClient SSRF internal address/port enumeration bypass in symfony/http-client 7.0.0 - < 7.1.8',
            'fixed' => '7.1.8',
        ],
        [
            'package' => 'symfony/process',
            'min' => null,
            'max_exclusive' => '5.4.46',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-51736',
            'severity' => Severity::HIGH,
            'summary' => 'Windows command execution hijack via current-working-directory cmd.exe lookup in symfony/process < 5.4.46',
            'fixed' => '5.4.46',
        ],
        [
            'package' => 'symfony/process',
            'min' => '6.0.0',
            'max_exclusive' => '6.4.14',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-51736',
            'severity' => Severity::HIGH,
            'summary' => 'Windows command execution hijack via current-working-directory cmd.exe lookup in symfony/process 6.0.0 - < 6.4.14',
            'fixed' => '6.4.14',
        ],
        [
            'package' => 'symfony/process',
            'min' => '7.0.0',
            'max_exclusive' => '7.1.7',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-51736',
            'severity' => Severity::HIGH,
            'summary' => 'Windows command execution hijack via current-working-directory cmd.exe lookup in symfony/process 7.0.0 - < 7.1.7',
            'fixed' => '7.1.7',
        ],
        [
            'package' => 'league/commonmark',
            'min' => '1.5.0',
            'max_exclusive' => '2.7.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2025-46734',
            'severity' => Severity::HIGH,
            'summary' => 'Cross-Site Scripting (XSS) via unsafe HTML attribute injection in the Attributes extension of league/commonmark 1.5.0 - < 2.7.0',
            'fixed' => '2.7.0',
        ],
    ];

    /**
     * Curated offline critical/high CVE ranges for JS/npm packages.
     *
     * @var list<array{
     *   package: string,
     *   min: ?string,
     *   max_exclusive: ?string,
     *   max_inclusive: ?string,
     *   cve: string,
     *   severity: string,
     *   summary: string,
     *   fixed: string
     * }>
     */
    private const NPM_ADVISORIES = [
        [
            'package' => 'axios',
            'min' => '1.3.2',
            'max_exclusive' => '1.7.4',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-39338',
            'severity' => Severity::HIGH,
            'summary' => 'Server-Side Request Forgery (SSRF) and credential leakage in axios 1.3.2 - < 1.7.4',
            'fixed' => '1.7.4',
        ],
        [
            'package' => 'dompurify',
            'min' => '2.0.0',
            'max_exclusive' => '2.5.4',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45801',
            'severity' => Severity::HIGH,
            'summary' => 'Prototype pollution / mXSS sanitization bypass in dompurify 2.0.0 - < 2.5.4',
            'fixed' => '2.5.4',
        ],
        [
            'package' => 'dompurify',
            'min' => '3.0.0',
            'max_exclusive' => '3.1.3',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45801',
            'severity' => Severity::HIGH,
            'summary' => 'Prototype pollution / mXSS sanitization bypass in dompurify 3.0.0 - < 3.1.3',
            'fixed' => '3.1.3',
        ],
        [
            'package' => 'vite',
            'min' => '4.0.0',
            'max_exclusive' => '4.5.10',
            'max_inclusive' => null,
            'cve' => 'CVE-2025-30208',
            'severity' => Severity::HIGH,
            'summary' => 'Arbitrary file read bypass via `@fs` and `?raw??` query in vite 4.0.0 - < 4.5.10',
            'fixed' => '4.5.10',
        ],
        [
            'package' => 'vite',
            'min' => '5.0.0',
            'max_exclusive' => '5.4.15',
            'max_inclusive' => null,
            'cve' => 'CVE-2025-30208',
            'severity' => Severity::HIGH,
            'summary' => 'Arbitrary file read bypass via `@fs` and `?raw??` query in vite 5.0.0 - < 5.4.15',
            'fixed' => '5.4.15',
        ],
        [
            'package' => 'vite',
            'min' => '6.0.0',
            'max_exclusive' => null,
            'max_inclusive' => '6.2.2',
            'cve' => 'CVE-2025-30208',
            'severity' => Severity::HIGH,
            'summary' => 'Arbitrary file read bypass via `@fs` and `?raw??` query in vite 6.0.0 - 6.2.2',
            'fixed' => '6.2.3',
        ],
        [
            'package' => 'lodash',
            'min' => null,
            'max_exclusive' => '4.17.21',
            'max_inclusive' => null,
            'cve' => 'CVE-2021-23337',
            'severity' => Severity::HIGH,
            'summary' => 'Command injection and prototype pollution vulnerabilities in lodash < 4.17.21',
            'fixed' => '4.17.21',
        ],
        [
            'package' => 'jsonwebtoken',
            'min' => null,
            'max_exclusive' => '9.0.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-23529',
            'severity' => Severity::CRITICAL,
            'summary' => 'Arbitrary file write / RCE and algorithm verification flaws in jsonwebtoken < 9.0.0',
            'fixed' => '9.0.0',
        ],
        [
            'package' => 'serialize-javascript',
            'min' => null,
            'max_exclusive' => '3.1.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2020-7660',
            'severity' => Severity::CRITICAL,
            'summary' => 'Remote Code Execution via unsafe serialization in serialize-javascript < 3.1.0',
            'fixed' => '3.1.0',
        ],
    ];

    public function id(): string
    {
        return 'DEPENDENCY_SUPPLY_CHAIN';
    }

    public function title(): string
    {
        return 'Dependency supply-chain risk or vulnerable locked package';
    }

    public function description(): string
    {
        return 'Detects insecure Composer/npm supply-chain settings (disabled TLS/HTTPS, wildcard allow-plugins, remote pipe install scripts, missing integrity hashes, dev tools in production) and curated critical CVEs.';
    }

    public function category(): Category
    {
        return Category::secretsConfig();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-1104';
    }

    public function owasp(): ?string
    {
        return 'A06:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if (!$target->isFile()) {
            return false;
        }

        $base = strtolower(basename(str_replace('\\', '/', $target->relativePath)));

        return in_array($base, self::SUPPORTED_FILES, true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $decoded = json_decode($target->content, true);
        if (!is_array($decoded)) {
            return [];
        }

        $base = strtolower(basename(str_replace('\\', '/', $target->relativePath)));
        $customAdvisories = $this->loadCustomAdvisories($context);

        switch ($base) {
            case 'composer.json':
                return $this->analyzeComposerJson($target, $decoded, $customAdvisories['composer'], $context);
            case 'composer.lock':
                return $this->analyzeComposerLock($target, $decoded, $customAdvisories['composer'], $context);
            case 'package.json':
                return $this->analyzePackageJson($target, $decoded, $customAdvisories['npm']);
            case 'package-lock.json':
                return $this->analyzePackageLockJson($target, $decoded, $customAdvisories['npm']);
            default:
                return [];
        }
    }

    /**
     * @param array<string, mixed> $data
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $extraAdvisories
     * @return list<Finding>
     */
    private function analyzeComposerJson(ScanTarget $target, array $data, array $extraAdvisories, ScanContext $context): array
    {
        $findings = [];
        $config = isset($data['config']) && is_array($data['config']) ? $data['config'] : [];
        $hasSiblingLock = $this->hasSiblingComposerLock($target, $context);
        $hasLiveAudit = $this->hasLiveComposerAudit($target, $context);

        if (($config['secure-http'] ?? null) === false) {
            $line = $this->findLine($target, '"secure-http"');
            $findings[] = $this->finding(
                $target,
                'composer.json sets "config.secure-http": false, allowing Composer to download packages over unencrypted HTTP (MITM supply-chain tampering).',
                'Remove "secure-http": false or set it to true and use HTTPS repository URLs.',
                $line,
                $line !== null ? $target->lineAt($line) : '"secure-http": false',
                Severity::critical()
            );
        }

        if (($config['disable-tls'] ?? null) === true) {
            $line = $this->findLine($target, '"disable-tls"');
            $findings[] = $this->finding(
                $target,
                'composer.json sets "config.disable-tls": true, disabling TLS encryption and certificate verification for package downloads.',
                'Remove "disable-tls": true so Composer verifies TLS certificates for all package registries.',
                $line,
                $line !== null ? $target->lineAt($line) : '"disable-tls": true',
                Severity::critical()
            );
        }

        $allowPlugins = $config['allow-plugins'] ?? null;
        $hasWildcardAllowPlugins = $allowPlugins === true
            || (is_array($allowPlugins) && ($allowPlugins['*'] ?? null) === true);
        if ($hasWildcardAllowPlugins) {
            $line = $this->findLine($target, '"allow-plugins"');
            $isMapWildcard = is_array($allowPlugins);
            $findings[] = $this->finding(
                $target,
                $isMapWildcard
                    ? 'composer.json sets "config.allow-plugins": {"*": true} (wildcard), permitting any transitive Composer dependency to execute arbitrary PHP plugin code during install/update.'
                    : 'composer.json sets "config.allow-plugins": true (wildcard), permitting any transitive Composer dependency to execute arbitrary PHP plugin code during install/update.',
                'Replace wildcard allow-plugins with an explicit allowlist map such as {"vendor/trusted-plugin": true}.',
                $line,
                $line !== null ? $target->lineAt($line) : ($isMapWildcard ? '"allow-plugins": {"*": true}' : '"allow-plugins": true'),
                Severity::high()
            );
        }

        // Insecure http:// URLs in repositories
        if (isset($data['repositories']) && is_array($data['repositories'])) {
            foreach ($data['repositories'] as $repo) {
                if (!is_array($repo) || !isset($repo['url']) || !is_string($repo['url'])) {
                    continue;
                }
                if ($this->isInsecureHttpUrl($repo['url'])) {
                    $line = $this->findLine($target, $repo['url']);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('composer.json configures a non-localhost plaintext HTTP repository URL ("%s"), exposing dependency downloads to MITM tampering.', $repo['url']),
                        'Use HTTPS for all remote Composer repositories.',
                        $line,
                        $line !== null ? $target->lineAt($line) : $repo['url'],
                        Severity::high()
                    );
                }
            }
        }

        // minimum-stability: dev without prefer-stable: true
        $minStability = isset($data['minimum-stability']) && is_string($data['minimum-stability'])
            ? strtolower(trim($data['minimum-stability']))
            : '';
        $preferStable = ($data['prefer-stable'] ?? false) === true;
        if ($minStability === 'dev' && !$preferStable) {
            $line = $this->findLine($target, '"minimum-stability"');
            $findings[] = $this->finding(
                $target,
                'composer.json sets "minimum-stability": "dev" without "prefer-stable": true, allowing unstable development branches to be pulled into production builds.',
                'Set "minimum-stability": "stable" or enable "prefer-stable": true.',
                $line,
                $line !== null ? $target->lineAt($line) : '"minimum-stability": "dev"',
                Severity::medium()
            );
        }

        // Unpinned wildcard or dev branch constraints, forbidden dev packages, and offline CVEs in production `require` (NEVER require-dev)
        $requireStart = $this->findLine($target, '"require"') ?? 1;
        $localPathRepoInfo = $this->collectLocalPathRepositoryInfo($target, $data, $context);
        $seenPackageCves = [];

        $offlineAdvisories = [];
        if (!$hasSiblingLock) {
            $offlineAdvisories = $hasLiveAudit
                ? $extraAdvisories
                : array_merge(self::COMPOSER_ADVISORIES, $extraAdvisories);
        }

        // Check sibling vendor/composer/installed.json safely when no sibling composer.lock exists
        if (!$hasSiblingLock && $offlineAdvisories !== []) {
            $this->analyzeSiblingInstalledJson($target, $data, $offlineAdvisories, $context, $requireStart, $seenPackageCves, $findings);
        }

        if (isset($data['require']) && is_array($data['require'])) {
            foreach ($data['require'] as $pkg => $constraint) {
                if (!is_string($pkg) || !is_string($constraint)) {
                    continue;
                }
                // Skip platform requirements (`php`, `ext-*`, `lib-*`, `composer-*-api`)
                if (!str_contains($pkg, '/')) {
                    continue;
                }
                $lowerPkg = strtolower(trim($pkg));

                // Dev/debug-only packages in production `require` when no sibling composer.lock exists
                if (!$hasSiblingLock && in_array($lowerPkg, self::PROD_FORBIDDEN_COMPOSER_PACKAGES, true)) {
                    $line = $this->findLine($target, '"' . $pkg . '"', $requireStart);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Development/debugging package "%s" (%s) is declared in production "require" in composer.json instead of "require-dev".', $pkg, $constraint),
                        sprintf('Move "%s" to "require-dev" (`composer remove %s && composer require --dev %s`) and deploy with `--no-dev`.', $pkg, $pkg, $pkg),
                        $line,
                        sprintf('"%s": "%s" (production)', $pkg, $constraint),
                        Severity::high()
                    );
                }

                if ($this->isLocalPathRepositoryPackage($pkg, $localPathRepoInfo)) {
                    continue;
                }

                $norm = strtolower(trim($constraint));
                if (
                    $norm === '*'
                    || str_starts_with($norm, 'dev-')
                    || str_contains($norm, '@dev')
                    || preg_match('/(?:^|[\s|,])dev-/i', $norm) === 1
                    || preg_match('/-dev(?:$|[\s|,])/i', $norm) === 1
                ) {
                    $line = $this->findLine($target, '"' . $pkg . '"', $requireStart);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Production Composer dependency "%s" uses an unpinned constraint "%s" in "require", risking unreviewed breaking or compromised updates.', $pkg, $constraint),
                        sprintf('Pin "%s" to a tagged semver constraint (for example "^1.0") instead of "%s".', $pkg, $constraint),
                        $line,
                        $line !== null ? $target->lineAt($line) : sprintf('"%s": "%s"', $pkg, $constraint),
                        Severity::medium()
                    );
                }

                // Offline curated CVE checks on composer.json constraints when no sibling composer.lock exists
                if (!$hasSiblingLock && $offlineAdvisories !== []) {
                    foreach ($this->matchConstraintAdvisories($lowerPkg, $constraint, $offlineAdvisories) as $adv) {
                        $dedupeKey = $lowerPkg . '|' . strtoupper($adv['cve']);
                        if (isset($seenPackageCves[$dedupeKey])) {
                            continue;
                        }
                        $seenPackageCves[$dedupeKey] = true;

                        $line = $this->findLine($target, '"' . $pkg . '"', $requireStart);
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Composer dependency "%s" constraint "%s" in composer.json (no composer.lock present) is vulnerable to %s: %s.', $pkg, $constraint, $adv['cve'], $adv['summary']),
                            sprintf('Update "%s" in composer.json to version %s or newer and generate a composer.lock.', $pkg, $adv['fixed']),
                            $line,
                            sprintf('"%s": "%s" (%s)', $pkg, $constraint, $adv['cve']),
                            Severity::tryFrom($adv['severity']) ?? Severity::high(),
                            sprintf('Vulnerable Composer package "%s" (%s)', $pkg, $adv['cve']),
                            [
                                'package' => $pkg,
                                'constraint' => $constraint,
                                'cve' => $adv['cve'],
                                'fixed_version' => $adv['fixed'],
                                'source' => 'composer.json',
                            ]
                        );
                    }
                }
            }
        }

        // Remote pipe-to-shell scripts in composer.json `scripts`
        if (isset($data['scripts']) && is_array($data['scripts'])) {
            $scriptsStart = $this->findLine($target, '"scripts"') ?? 1;
            foreach ($this->flattenScriptCommands($data['scripts']) as $entry) {
                if ($this->hasRemotePipeShell($entry['command'])) {
                    $line = $this->findLine($target, $entry['command'], $scriptsStart)
                        ?? $this->findLine($target, '"' . $entry['hook'] . '"', $scriptsStart);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Composer script "%s" pipes a remote download directly into a shell interpreter (%s), creating a critical supply-chain RCE risk.', $entry['hook'], $this->truncateSnippet($entry['command'], 90)),
                        'Avoid curling/wget-piping remote scripts into sh/bash; vendor pinned, checksum-verified tooling instead.',
                        $line,
                        $line !== null ? $target->lineAt($line) : $entry['command'],
                        Severity::critical()
                    );
                }
            }
        }

        return $findings;
    }

    /**
     * @param array<string, mixed> $data
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $extraAdvisories
     * @return list<Finding>
     */
    private function analyzeComposerLock(ScanTarget $target, array $data, array $extraAdvisories, ScanContext $context): array
    {
        $findings = [];
        // Deduplicate with live COMPOSER_DEPENDENCY_CVE ONLY when live composer audit ran for THIS exact composer.lock path
        $advisories = $this->hasLiveComposerAudit($target, $context)
            ? $extraAdvisories
            : array_merge(self::COMPOSER_ADVISORIES, $extraAdvisories);
        /** @var array{prod: array<string, int>, dev: array<string, int>}|null $lineIndex */
        $lineIndex = null;

        // Production packages ONLY for dev/debug package check & CVEs
        $prodPackages = isset($data['packages']) && is_array($data['packages']) ? $data['packages'] : [];
        foreach ($prodPackages as $pkg) {
            if (!is_array($pkg)) {
                continue;
            }
            $name = isset($pkg['name']) && is_string($pkg['name']) ? trim($pkg['name']) : '';
            if ($name === '') {
                continue;
            }
            $lowerName = strtolower($name);
            $version = isset($pkg['version']) && is_string($pkg['version']) ? trim($pkg['version']) : '';

            // 1. Dev/debug-only packages installed in production `packages`
            if (in_array($lowerName, self::PROD_FORBIDDEN_COMPOSER_PACKAGES, true)) {
                $pkgLine = $this->resolveComposerLockLine($target, $lineIndex, $lowerName, false);
                $findings[] = $this->finding(
                    $target,
                    sprintf('Development/debugging package "%s" (%s) is installed in production "packages" in composer.lock instead of "packages-dev".', $name, $version !== '' ? $version : 'unknown'),
                    sprintf('Move "%s" to "require-dev" (`composer remove %s && composer require --dev %s`) and deploy with `--no-dev`.', $name, $name, $name),
                    $pkgLine,
                    sprintf('"%s": "%s" (production)', $name, $version),
                    Severity::high()
                );
            }

            // 2. Offline curated CVE checks (skipped when live `composer audit` ran)
            if ($version !== '' && $advisories !== []) {
                foreach ($this->matchAdvisories($lowerName, $version, $advisories) as $adv) {
                    $pkgLine = $this->resolveComposerLockLine($target, $lineIndex, $lowerName, false);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Locked Composer package "%s" version %s is vulnerable to %s: %s.', $name, $version, $adv['cve'], $adv['summary']),
                        sprintf('Upgrade "%s" to version %s or newer and regenerate composer.lock.', $name, $adv['fixed']),
                        $pkgLine,
                        sprintf('"%s": "%s" (%s)', $name, $version, $adv['cve']),
                        Severity::tryFrom($adv['severity']) ?? Severity::high(),
                        sprintf('Vulnerable Composer package "%s" (%s)', $name, $adv['cve']),
                        [
                            'package' => $name,
                            'version' => $version,
                            'cve' => $adv['cve'],
                            'fixed_version' => $adv['fixed'],
                        ]
                    );
                }
            }

            // 3. Insecure http:// or git:// dist/source URLs
            $this->checkComposerLockUrls($target, $pkg, $name, $lowerName, false, $lineIndex, $findings);
        }

        // Also check `packages-dev` ONLY for insecure plaintext download URLs (never flag dev packages as prod)
        $devPackages = isset($data['packages-dev']) && is_array($data['packages-dev']) ? $data['packages-dev'] : [];
        foreach ($devPackages as $pkg) {
            if (!is_array($pkg)) {
                continue;
            }
            $name = isset($pkg['name']) && is_string($pkg['name']) ? trim($pkg['name']) : '';
            if ($name === '') {
                continue;
            }
            $this->checkComposerLockUrls($target, $pkg, $name, strtolower($name), true, $lineIndex, $findings);
        }

        return $findings;
    }

    /**
     * @param array<string, mixed> $pkg
     * @param array{prod: array<string, int>, dev: array<string, int>}|null $lineIndex
     * @param list<Finding> $findings
     */
    private function checkComposerLockUrls(
        ScanTarget $target,
        array $pkg,
        string $name,
        string $lowerName,
        bool $isDev,
        ?array &$lineIndex,
        array &$findings
    ): void {
        foreach (['dist', 'source'] as $origin) {
            if (!isset($pkg[$origin]) || !is_array($pkg[$origin])) {
                continue;
            }
            $url = $pkg[$origin]['url'] ?? null;
            if (!is_string($url) || !$this->isInsecureHttpUrl($url)) {
                continue;
            }
            $pkgLine = $this->resolveComposerLockLine($target, $lineIndex, $lowerName, $isDev);
            $line = $this->findUrlNearLine($target, $url, $pkgLine, 120) ?? $pkgLine;
            $findings[] = $this->finding(
                $target,
                sprintf('Composer lock entry for "%s" fetches %s artifact over unencrypted HTTP/Git transport ("%s").', $name, $origin, $url),
                'Switch the repository/mirror URL to HTTPS and re-lock dependencies.',
                $line,
                $line !== null ? $target->lineAt($line) : $url,
                Severity::high()
            );
        }
    }

    /**
     * @param array<string, mixed> $data
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $extraAdvisories
     * @return list<Finding>
     */
    private function analyzePackageJson(ScanTarget $target, array $data, array $extraAdvisories): array
    {
        $findings = [];
        $advisories = array_merge(self::NPM_ADVISORIES, $extraAdvisories);

        // 1. Malicious lifecycle scripts (preinstall / postinstall / install / prepare / etc.)
        if (isset($data['scripts']) && is_array($data['scripts'])) {
            $scriptsStart = $this->findLine($target, '"scripts"') ?? 1;
            foreach ($data['scripts'] as $hook => $cmd) {
                if (!is_string($hook) || !is_string($cmd)) {
                    continue;
                }
                if ($this->hasRemotePipeShell($cmd)) {
                    $line = $this->findLine($target, '"' . $hook . '"', $scriptsStart)
                        ?? $this->findLine($target, $cmd, $scriptsStart);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('package.json script "%s" pipes a remote download directly into a shell (%s), posing a critical supply-chain RCE risk.', $hook, $this->truncateSnippet($cmd, 90)),
                        'Remove remote curl|sh / wget|bash commands from npm lifecycle hooks and ship verified package dependencies instead.',
                        $line,
                        $line !== null ? $target->lineAt($line) : sprintf('"%s": "%s"', $hook, $cmd),
                        Severity::critical()
                    );
                }
            }
        }

        // 2. Non-localhost http:// dependency URLs & exact vulnerable pins
        $depSections = ['dependencies', 'devDependencies', 'optionalDependencies', 'overrides', 'resolutions'];
        foreach ($depSections as $section) {
            if (!isset($data[$section]) || !is_array($data[$section])) {
                continue;
            }
            $sectionStart = $this->findLine($target, '"' . $section . '"') ?? 1;
            foreach ($data[$section] as $pkg => $spec) {
                if (!is_string($pkg) || !is_string($spec)) {
                    continue;
                }
                $trimmedSpec = trim($spec);
                if ($this->isInsecureHttpUrl($trimmedSpec)) {
                    $line = $this->findLine($target, $trimmedSpec, $sectionStart)
                        ?? $this->findLine($target, '"' . $pkg . '"', $sectionStart);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('package.json "%s.%s" references a non-localhost plaintext HTTP URL ("%s").', $section, $pkg, $trimmedSpec),
                        'Use an HTTPS URL or a verified npm registry semver version.',
                        $line,
                        $line !== null ? $target->lineAt($line) : sprintf('"%s": "%s"', $pkg, $trimmedSpec),
                        Severity::high()
                    );
                    continue;
                }

                // Only check exact pinned versions in package.json (including npm aliases like "my-axios": "npm:axios@1.6.5")
                // so semver ranges like ^1.6.0 (resolved safely in lockfile) do not false-positive
                $resolvedPkg = $pkg;
                $exactVersion = null;
                if (preg_match('/^npm:(.+)@=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/i', $trimmedSpec, $am) === 1) {
                    $resolvedPkg = trim($am[1]);
                    $exactVersion = $am[2];
                } elseif (preg_match('/^=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/', $trimmedSpec, $m) === 1) {
                    $exactVersion = $m[1];
                }

                if ($exactVersion !== null) {
                    $lowerPkg = strtolower($resolvedPkg);
                    foreach ($this->matchAdvisories($lowerPkg, $exactVersion, $advisories) as $adv) {
                        $line = $this->findLine($target, '"' . $pkg . '"', $sectionStart);
                        $displayPkg = strtolower($resolvedPkg) !== strtolower($pkg)
                            ? sprintf('%s (alias for %s)', $pkg, $resolvedPkg)
                            : $pkg;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('package.json pins "%s" to vulnerable version %s (%s: %s).', $displayPkg, $exactVersion, $adv['cve'], $adv['summary']),
                            sprintf('Upgrade "%s" to version %s or newer.', $resolvedPkg, $adv['fixed']),
                            $line,
                            sprintf('"%s": "%s" (%s)', $pkg, $trimmedSpec, $adv['cve']),
                            Severity::tryFrom($adv['severity']) ?? Severity::high(),
                            sprintf('Vulnerable npm dependency "%s" (%s)', $resolvedPkg, $adv['cve']),
                            [
                                'package' => $resolvedPkg,
                                'version' => $exactVersion,
                                'cve' => $adv['cve'],
                                'fixed_version' => $adv['fixed'],
                            ]
                        );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * @param array<string, mixed> $data
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $extraAdvisories
     * @return list<Finding>
     */
    private function analyzePackageLockJson(ScanTarget $target, array $data, array $extraAdvisories): array
    {
        $findings = [];
        $advisories = array_merge(self::NPM_ADVISORIES, $extraAdvisories);
        $seenCves = [];
        /** @var array{keys: array<string, int>, resolved: array<string, int>}|null $lineIndex */
        $lineIndex = null;

        // Lockfile v2 / v3 `packages` map
        if (isset($data['packages']) && is_array($data['packages'])) {
            foreach ($data['packages'] as $pkgPath => $meta) {
                if (!is_string($pkgPath) || $pkgPath === '' || !is_array($meta)) {
                    continue;
                }
                if (!empty($meta['link']) || !empty($meta['inBundle'])) {
                    continue;
                }

                // Prefer explicit `$meta['name']` over `$pkgPath` so npm aliases (e.g. "node_modules/my-http": {"name": "axios"}) match real package advisories
                $pkgName = (isset($meta['name']) && is_string($meta['name']) && trim($meta['name']) !== '')
                    ? trim($meta['name'])
                    : $this->extractNpmPackageName($pkgPath);
                if ($pkgName === '') {
                    continue;
                }

                $this->inspectNpmLockEntry($target, $pkgName, $pkgPath, $meta, $advisories, $seenCves, $lineIndex, $findings);
            }

            return $findings;
        }

        // Lockfile v1 recursive `dependencies` tree
        if (isset($data['dependencies']) && is_array($data['dependencies'])) {
            $this->walkNpmV1Dependencies($target, $data['dependencies'], $advisories, $seenCves, $lineIndex, $findings);
        }

        return $findings;
    }

    /**
     * @param array<string, mixed> $dependencies
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $advisories
     * @param array<string, bool> $seenCves
     * @param array{keys: array<string, int>, resolved: array<string, int>}|null $lineIndex
     * @param list<Finding> $findings
     */
    private function walkNpmV1Dependencies(
        ScanTarget $target,
        array $dependencies,
        array $advisories,
        array &$seenCves,
        ?array &$lineIndex,
        array &$findings
    ): void {
        foreach ($dependencies as $pkgKey => $meta) {
            if (!is_string($pkgKey) || !is_array($meta)) {
                continue;
            }
            $pkgName = (isset($meta['name']) && is_string($meta['name']) && trim($meta['name']) !== '')
                ? trim($meta['name'])
                : $pkgKey;
            $this->inspectNpmLockEntry($target, $pkgName, $pkgKey, $meta, $advisories, $seenCves, $lineIndex, $findings);

            if (isset($meta['dependencies']) && is_array($meta['dependencies'])) {
                $this->walkNpmV1Dependencies($target, $meta['dependencies'], $advisories, $seenCves, $lineIndex, $findings);
            }
        }
    }

    /**
     * @param array<string, mixed> $meta
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $advisories
     * @param array<string, bool> $seenCves
     * @param array{keys: array<string, int>, resolved: array<string, int>}|null $lineIndex
     * @param list<Finding> $findings
     */
    private function inspectNpmLockEntry(
        ScanTarget $target,
        string $pkgName,
        string $lookupKey,
        array $meta,
        array $advisories,
        array &$seenCves,
        ?array &$lineIndex,
        array &$findings
    ): void {
        $resolved = isset($meta['resolved']) && is_string($meta['resolved']) ? trim($meta['resolved']) : '';
        $integrity = isset($meta['integrity']) && is_string($meta['integrity']) ? trim($meta['integrity']) : '';
        $version = isset($meta['version']) && is_string($meta['version']) ? trim($meta['version']) : '';

        // Handle npm v1 alias version specs like "npm:axios@1.6.0"
        if (str_starts_with(strtolower($version), 'npm:') && preg_match('/^npm:(.+)@([^@]+)$/i', $version, $am) === 1) {
            $pkgName = trim($am[1]);
            $version = trim($am[2]);
        }

        if ($resolved !== '') {
            if ($this->isInsecureHttpUrl($resolved)) {
                $entryLine = $this->resolveNpmLockLine($target, $lineIndex, $lookupKey);
                $line = $this->findUrlNearLine($target, $resolved, $entryLine, 25)
                    ?? ($lineIndex['resolved'][$resolved] ?? null)
                    ?? $entryLine;
                $findings[] = $this->finding(
                    $target,
                    sprintf('package-lock.json resolves "%s" over unencrypted HTTP/Git transport ("%s"), exposing builds to MITM tampering.', $pkgName, $resolved),
                    'Switch to HTTPS registry URLs and regenerate package-lock.json.',
                    $line,
                    $line !== null ? $target->lineAt($line) : $resolved,
                    Severity::high()
                );
            } elseif (str_starts_with(strtolower($resolved), 'https://registry.npmjs.org/') && $integrity === '') {
                $entryLine = $this->resolveNpmLockLine($target, $lineIndex, $lookupKey);
                $line = $this->findUrlNearLine($target, $resolved, $entryLine, 25)
                    ?? ($lineIndex['resolved'][$resolved] ?? null)
                    ?? $entryLine;
                $findings[] = $this->finding(
                    $target,
                    sprintf('package-lock.json entry for "%s" (%s) from registry.npmjs.org is missing an SRI "integrity" hash.', $pkgName, $version !== '' ? $version : 'unknown'),
                    'Regenerate package-lock.json with a modern npm version so every registry artifact includes a SHA-512 integrity hash.',
                    $line,
                    sprintf('"%s": missing integrity', $pkgName),
                    Severity::medium()
                );
            }
        }

        if ($version !== '') {
            $lowerPkg = strtolower($pkgName);
            foreach ($this->matchAdvisories($lowerPkg, $version, $advisories) as $adv) {
                $dedupeKey = $lowerPkg . '@' . $version . '|' . $adv['cve'];
                if (isset($seenCves[$dedupeKey])) {
                    continue;
                }
                $seenCves[$dedupeKey] = true;

                $entryLine = $this->resolveNpmLockLine($target, $lineIndex, $lookupKey);
                $findings[] = $this->finding(
                    $target,
                    sprintf('Locked npm package "%s" version %s is vulnerable to %s: %s.', $pkgName, $version, $adv['cve'], $adv['summary']),
                    sprintf('Upgrade "%s" to version %s or newer and update package-lock.json.', $pkgName, $adv['fixed']),
                    $entryLine,
                    sprintf('"%s": "%s" (%s)', $pkgName, $version, $adv['cve']),
                    Severity::tryFrom($adv['severity']) ?? Severity::high(),
                    sprintf('Vulnerable npm dependency "%s" (%s)', $pkgName, $adv['cve']),
                    [
                        'package' => $pkgName,
                        'version' => $version,
                        'cve' => $adv['cve'],
                        'fixed_version' => $adv['fixed'],
                    ]
                );
            }
        }
    }

    /**
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $advisories
     * @return list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}>
     */
    private function matchAdvisories(string $lowerPackage, string $rawVersion, array $advisories): array
    {
        $normalized = $this->normalizeCanonicalVersion($rawVersion, false);
        if ($normalized === null) {
            return [];
        }

        $matched = [];
        foreach ($advisories as $adv) {
            if (strtolower($adv['package']) !== $lowerPackage) {
                continue;
            }
            if ($adv['min'] !== null) {
                $minVer = $this->normalizeCanonicalVersion($adv['min'], true, true);
                if ($minVer !== null && version_compare($normalized, $minVer, '<')) {
                    continue;
                }
            }
            if ($adv['max_exclusive'] !== null) {
                $maxExcl = $this->normalizeCanonicalVersion($adv['max_exclusive'], true, true);
                if ($maxExcl !== null && !version_compare($normalized, $maxExcl, '<')) {
                    continue;
                }
            }
            if ($adv['max_inclusive'] !== null) {
                $maxIncl = $this->normalizeCanonicalVersion($adv['max_inclusive'], true, true);
                if ($maxIncl !== null && !version_compare($normalized, $maxIncl, '<=')) {
                    continue;
                }
            }
            $matched[] = $adv;
        }

        return $matched;
    }

    /**
     * Matches a `composer.json` constraint against offline Composer advisories:
     * - Exact pins (`5.2.17`, `=6.1.0`, `v1.2.0`): evaluated directly against advisory ranges.
     * - Upper-bounded ranges (`^5.2`, `~5.2.0`, `5.2.*`, `<6.5`, `>=5.0 <6.0`): matched ONLY when
     *   every permitted OR branch is upper-bounded and completely within an advisory range (cannot reach fixed version).
     *
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $advisories
     * @return list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}>
     */
    private function matchConstraintAdvisories(string $lowerPackage, string $rawConstraint, array $advisories): array
    {
        $branches = $this->parseComposerConstraintIntervals($rawConstraint);
        if ($branches === []) {
            return [];
        }

        // Every branch must be upper-bounded; otherwise composer update can reach a patched version
        foreach ($branches as $branch) {
            if ($branch['upper'] === null) {
                return [];
            }
        }

        // Group package advisories by CVE so multi-branch CVEs report once per CVE with the best matching branch metadata
        $byCve = [];
        foreach ($advisories as $adv) {
            if (strtolower($adv['package']) !== $lowerPackage) {
                continue;
            }
            $cveKey = strtoupper($adv['cve']);
            if (!isset($byCve[$cveKey])) {
                $byCve[$cveKey] = [];
            }
            $byCve[$cveKey][] = $adv;
        }

        $matched = [];
        foreach ($byCve as $entries) {
            $advIntervals = [];
            foreach ($entries as $entry) {
                $iv = $this->advisoryToInterval($entry);
                if ($iv !== null) {
                    $advIntervals[] = ['interval' => $iv, 'advisory' => $entry];
                }
            }
            if ($advIntervals === []) {
                continue;
            }

            $allBranchesVulnerable = true;
            $representative = null;

            foreach ($branches as $branch) {
                $branchMatchedAdv = null;
                $isExact = $branch['lower'] !== null
                    && $branch['upper'] !== null
                    && $branch['lowerInclusive']
                    && $branch['upperInclusive']
                    && version_compare($branch['lower'], $branch['upper']) === 0;

                foreach ($advIntervals as $item) {
                    $iv = $item['interval'];
                    if ($isExact) {
                        if ($branch['lower'] !== null && $this->isVersionInInterval($branch['lower'], $iv)) {
                            $branchMatchedAdv = $item['advisory'];
                            break;
                        }
                    } elseif ($this->isRangeCoveredByInterval($branch, $iv)) {
                        $branchMatchedAdv = $item['advisory'];
                        break;
                    }
                }

                if ($branchMatchedAdv === null) {
                    $allBranchesVulnerable = false;
                    break;
                }
                $representative = $branchMatchedAdv;
            }

            if ($allBranchesVulnerable && $representative !== null) {
                $matched[] = $representative;
            }
        }

        return $matched;
    }

    /**
     * Safely reads sibling `vendor/composer/installed.json` (verifying realpath containment and size cap)
     * when no sibling composer.lock exists, and checks installed production packages against offline advisories.
     *
     * @param array<string, mixed> $composerJsonData
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $advisories
     * @param array<string, bool> $seenPackageCves
     * @param list<Finding> $findings
     */
    private function analyzeSiblingInstalledJson(
        ScanTarget $target,
        array $composerJsonData,
        array $advisories,
        ScanContext $context,
        int $requireStart,
        array &$seenPackageCves,
        array &$findings
    ): void {
        $realRoot = null;
        $projectDir = null;

        if ($context->rootDir !== null) {
            $resolvedRoot = realpath($context->rootDir);
            if ($resolvedRoot === false) {
                return;
            }
            $realRoot = $resolvedRoot;
            $subDir = $this->composerProjectDir($target->relativePath);
            $projectDir = $subDir === ''
                ? $realRoot
                : $realRoot . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $subDir);
        } elseif ($this->isAbsolutePath($target->identifier) && is_file($target->identifier)) {
            $resolvedDir = realpath(dirname($target->identifier));
            if ($resolvedDir === false) {
                return;
            }
            $realRoot = $resolvedDir;
            $projectDir = $resolvedDir;
        } else {
            return;
        }

        $installedPath = $projectDir . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'composer' . DIRECTORY_SEPARATOR . 'installed.json';
        if (!is_file($installedPath)) {
            return;
        }

        $realInstalled = realpath($installedPath);
        if ($realInstalled === false || !$this->isPathWithin($realInstalled, $realRoot)) {
            return;
        }

        $size = @filesize($realInstalled);
        if ($size === false || $size <= 0 || $size > self::MAX_INSTALLED_JSON_BYTES) {
            return;
        }

        $raw = @file_get_contents($realInstalled, false, null, 0, self::MAX_INSTALLED_JSON_BYTES);
        if (!is_string($raw) || $raw === '') {
            return;
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return;
        }

        // Identify dev-only packages to skip (Composer v2 `dev-package-names` + composer.json `require-dev` only)
        $devPackages = [];
        if (isset($decoded['dev-package-names']) && is_array($decoded['dev-package-names'])) {
            foreach ($decoded['dev-package-names'] as $devName) {
                if (is_string($devName) && trim($devName) !== '') {
                    $devPackages[strtolower(trim($devName))] = true;
                }
            }
        }

        $prodRequireNames = [];
        if (isset($composerJsonData['require']) && is_array($composerJsonData['require'])) {
            foreach ($composerJsonData['require'] as $reqName => $_constraint) {
                if (is_string($reqName) && str_contains($reqName, '/')) {
                    $prodRequireNames[strtolower(trim($reqName))] = true;
                }
            }
        }
        if (isset($composerJsonData['require-dev']) && is_array($composerJsonData['require-dev'])) {
            foreach ($composerJsonData['require-dev'] as $devReqName => $_constraint) {
                if (is_string($devReqName) && str_contains($devReqName, '/')) {
                    $lowerDev = strtolower(trim($devReqName));
                    if (!isset($prodRequireNames[$lowerDev])) {
                        $devPackages[$lowerDev] = true;
                    }
                }
            }
        }

        // Support both Composer v2 ({"packages": [...]}) and Composer v1 ([{...}, ...])
        $pkgList = isset($decoded['packages']) && is_array($decoded['packages'])
            ? $decoded['packages']
            : $decoded;

        foreach ($pkgList as $pkg) {
            if (!is_array($pkg)) {
                continue;
            }
            $name = isset($pkg['name']) && is_string($pkg['name']) ? trim($pkg['name']) : '';
            if ($name === '' || !str_contains($name, '/')) {
                continue;
            }
            $lowerName = strtolower($name);
            if (isset($devPackages[$lowerName])) {
                continue;
            }

            $version = isset($pkg['version']) && is_string($pkg['version']) ? trim($pkg['version']) : '';
            if ($version === '' && isset($pkg['version_normalized']) && is_string($pkg['version_normalized'])) {
                $version = trim($pkg['version_normalized']);
            }
            if ($version === '') {
                continue;
            }

            foreach ($this->matchAdvisories($lowerName, $version, $advisories) as $adv) {
                $dedupeKey = $lowerName . '|' . strtoupper($adv['cve']);
                if (isset($seenPackageCves[$dedupeKey])) {
                    continue;
                }
                $seenPackageCves[$dedupeKey] = true;

                $line = isset($prodRequireNames[$lowerName])
                    ? $this->findLine($target, '"' . $name . '"', $requireStart)
                    : null;

                $findings[] = $this->finding(
                    $target,
                    sprintf('Installed Composer package "%s" version %s (from vendor/composer/installed.json) is vulnerable to %s: %s.', $name, $version, $adv['cve'], $adv['summary']),
                    sprintf('Upgrade "%s" to version %s or newer and generate a composer.lock.', $name, $adv['fixed']),
                    $line,
                    sprintf('"%s": "%s" (%s)', $name, $version, $adv['cve']),
                    Severity::tryFrom($adv['severity']) ?? Severity::high(),
                    sprintf('Vulnerable Composer package "%s" (%s)', $name, $adv['cve']),
                    [
                        'package' => $name,
                        'version' => $version,
                        'cve' => $adv['cve'],
                        'fixed_version' => $adv['fixed'],
                        'source' => 'vendor/composer/installed.json',
                    ]
                );
            }
        }
    }

    /**
     * @param array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string} $adv
     * @return array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}|null
     */
    private function advisoryToInterval(array $adv): ?array
    {
        $lower = $adv['min'] !== null ? $this->normalizeCanonicalVersion($adv['min'], true, true) : null;
        $upper = null;
        $upperInc = false;

        if ($adv['max_exclusive'] !== null) {
            $upper = $this->normalizeCanonicalVersion($adv['max_exclusive'], true, true);
            $upperInc = false;
        } elseif ($adv['max_inclusive'] !== null) {
            $upper = $this->normalizeCanonicalVersion($adv['max_inclusive'], true, true);
            $upperInc = true;
        }

        if ($upper === null && $lower === null) {
            return null;
        }

        return [
            'lower' => $lower,
            'lowerInclusive' => true,
            'upper' => $upper,
            'upperInclusive' => $upperInc,
        ];
    }

    /**
     * @return list<array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}>
     */
    private function parseComposerConstraintIntervals(string $constraint): array
    {
        $trimmed = trim($constraint);
        if ($trimmed === '') {
            return [];
        }

        $orBranches = preg_split('/\s*\|\|?\s*/', $trimmed);
        if (!is_array($orBranches)) {
            return [];
        }

        $intervals = [];
        foreach ($orBranches as $branch) {
            $branch = trim($branch);
            if ($branch === '') {
                continue;
            }
            if (preg_match('/\bas\b/i', $branch) === 1) {
                return [];
            }

            $parsed = $this->parseConstraintAndBranch($branch);
            if ($parsed === null || $parsed === []) {
                return [];
            }
            foreach ($parsed as $interval) {
                $intervals[] = $interval;
            }
        }

        return $intervals;
    }

    /**
     * @return list<array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}>|null
     */
    private function parseConstraintAndBranch(string $branch): ?array
    {
        $cleaned = (string) preg_replace('/@(?:stable|rc|beta|alpha|dev)\b/i', '', $branch);
        $cleaned = trim($cleaned);
        if ($cleaned === '') {
            return null;
        }

        $cleaned = (string) preg_replace('/(>=|<=|==|!=|>|<|=|\^|~)\s+/', '$1', $cleaned);

        // Hyphen range: `5.0 - 5.9`
        if (preg_match('/^([^\s,]+)\s+-\s+([^\s,]+)$/', $cleaned, $hm) === 1) {
            $low = $this->normalizeCanonicalVersion($hm[1], true);
            if ($low === null) {
                return null;
            }
            $high = $this->parseHyphenUpper($hm[2]);
            if ($high === null) {
                return null;
            }

            $intersected = $this->intersectVersionIntervals(
                ['lower' => $low, 'lowerInclusive' => true, 'upper' => null, 'upperInclusive' => false],
                $high
            );

            return $intersected !== null ? [$intersected] : [];
        }

        $tokens = preg_split('/[\s,]+/', $cleaned);
        if (!is_array($tokens) || $tokens === []) {
            return null;
        }

        $currentIntervals = [['lower' => null, 'lowerInclusive' => false, 'upper' => null, 'upperInclusive' => false]];
        foreach ($tokens as $tok) {
            $tok = trim($tok);
            if ($tok === '') {
                continue;
            }
            $tokIntervals = $this->parseSingleConstraintToken($tok);
            if ($tokIntervals === null) {
                return null;
            }

            $nextIntervals = [];
            foreach ($currentIntervals as $currIv) {
                foreach ($tokIntervals as $tokIv) {
                    $intersected = $this->intersectVersionIntervals($currIv, $tokIv);
                    if ($intersected !== null) {
                        $nextIntervals[] = $intersected;
                        if (count($nextIntervals) > 64) {
                            return null;
                        }
                    }
                }
            }

            if ($nextIntervals === []) {
                return [];
            }

            $currentIntervals = $nextIntervals;
        }

        return $currentIntervals;
    }

    /**
     * @return list<array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}>|null
     */
    private function parseSingleConstraintToken(string $token): ?array
    {
        if ($token === '*' || strtolower($token) === 'x' || $token === '*.*' || $token === '*.*.*') {
            return [['lower' => null, 'lowerInclusive' => false, 'upper' => null, 'upperInclusive' => false]];
        }

        if (preg_match('/^(>=|<=|==|!=|>|<|=)(.+)$/', $token, $m) === 1) {
            $op = $m[1];
            $rawVer = trim($m[2]);

            if ($this->isWildcardVersionToken($rawVer)) {
                $wild = $this->parseWildcardConstraintToken($rawVer);
                if ($wild === null) {
                    return null;
                }
                if ($op === '=' || $op === '==') {
                    return [$wild];
                }
                if ($op === '!=') {
                    $complement = [];
                    if ($wild['lower'] !== null) {
                        $complement[] = [
                            'lower' => null,
                            'lowerInclusive' => false,
                            'upper' => $wild['lower'],
                            'upperInclusive' => !$wild['lowerInclusive'],
                        ];
                    }
                    if ($wild['upper'] !== null) {
                        $complement[] = [
                            'lower' => $wild['upper'],
                            'lowerInclusive' => !$wild['upperInclusive'],
                            'upper' => null,
                            'upperInclusive' => false,
                        ];
                    }

                    return $complement;
                }
                if ($op === '>=') {
                    return [['lower' => $wild['lower'], 'lowerInclusive' => true, 'upper' => null, 'upperInclusive' => false]];
                }
                if ($op === '<') {
                    return [['lower' => null, 'lowerInclusive' => false, 'upper' => $wild['lower'], 'upperInclusive' => false]];
                }
                if ($op === '<=') {
                    return [['lower' => null, 'lowerInclusive' => false, 'upper' => $wild['upper'], 'upperInclusive' => false]];
                }
                if ($op === '>') {
                    return [['lower' => $wild['upper'], 'lowerInclusive' => true, 'upper' => null, 'upperInclusive' => false]];
                }
            }

            $ver = $this->normalizeCanonicalVersion($rawVer, true);
            if ($ver === null) {
                return null;
            }

            switch ($op) {
                case '>=':
                    return [['lower' => $ver, 'lowerInclusive' => true, 'upper' => null, 'upperInclusive' => false]];
                case '>':
                    return [['lower' => $ver, 'lowerInclusive' => false, 'upper' => null, 'upperInclusive' => false]];
                case '<=':
                    return [['lower' => null, 'lowerInclusive' => false, 'upper' => $ver, 'upperInclusive' => true]];
                case '<':
                    return [['lower' => null, 'lowerInclusive' => false, 'upper' => $ver, 'upperInclusive' => false]];
                case '=':
                case '==':
                    return [['lower' => $ver, 'lowerInclusive' => true, 'upper' => $ver, 'upperInclusive' => true]];
                case '!=':
                    return [
                        ['lower' => null, 'lowerInclusive' => false, 'upper' => $ver, 'upperInclusive' => false],
                        ['lower' => $ver, 'lowerInclusive' => false, 'upper' => null, 'upperInclusive' => false],
                    ];
            }
        }

        if (str_starts_with($token, '^')) {
            $raw = ltrim(trim(substr($token, 1)), 'vV');
            if (preg_match('/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?/', $raw, $m) !== 1) {
                return null;
            }
            $lower = $this->normalizeCanonicalVersion($raw, true);
            if ($lower === null) {
                return null;
            }
            $major = (int) $m[1];
            $hasMinor = isset($m[2]) && $m[2] !== '';
            $minor = $hasMinor ? (int) $m[2] : 0;
            $hasPatch = isset($m[3]) && $m[3] !== '';
            $patch = $hasPatch ? (int) $m[3] : 0;

            if ($major > 0 || !$hasMinor) {
                $upper = sprintf('%d.0.0.0-dev', $major + 1);
            } elseif ($minor > 0 || !$hasPatch) {
                $upper = sprintf('0.%d.0.0-dev', $minor + 1);
            } else {
                $upper = sprintf('0.0.%d.0-dev', $patch + 1);
            }

            return [['lower' => $lower, 'lowerInclusive' => true, 'upper' => $upper, 'upperInclusive' => false]];
        }

        if (str_starts_with($token, '~')) {
            $raw = ltrim(trim(substr($token, 1)), 'vV');
            if (preg_match('/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?/', $raw, $m) !== 1) {
                return null;
            }
            $lower = $this->normalizeCanonicalVersion($raw, true);
            if ($lower === null) {
                return null;
            }
            $major = (int) $m[1];
            $hasMinor = isset($m[2]) && $m[2] !== '';
            $minor = $hasMinor ? (int) $m[2] : 0;
            $hasPatch = isset($m[3]) && $m[3] !== '';
            $patch = $hasPatch ? (int) $m[3] : 0;
            $hasBuild = isset($m[4]) && $m[4] !== '';

            if ($hasBuild) {
                $upper = sprintf('%d.%d.%d.0-dev', $major, $minor, $patch + 1);
            } elseif ($hasPatch) {
                $upper = sprintf('%d.%d.0.0-dev', $major, $minor + 1);
            } else {
                $upper = sprintf('%d.0.0.0-dev', $major + 1);
            }

            return [['lower' => $lower, 'lowerInclusive' => true, 'upper' => $upper, 'upperInclusive' => false]];
        }

        if ($this->isWildcardVersionToken($token)) {
            $wild = $this->parseWildcardConstraintToken($token);

            return $wild !== null ? [$wild] : null;
        }

        $exact = $this->normalizeCanonicalVersion($token, true);
        if ($exact === null) {
            return null;
        }

        return [['lower' => $exact, 'lowerInclusive' => true, 'upper' => $exact, 'upperInclusive' => true]];
    }

    private function isWildcardVersionToken(string $token): bool
    {
        $clean = ltrim(trim($token), 'vV');
        if ($clean === '' || str_contains($clean, '-') || str_contains($clean, '+')) {
            return false;
        }

        return preg_match('/(?:^|\.)[xX*](?:$|\.)/', $clean) === 1;
    }

    /**
     * @return array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}|null
     */
    private function parseWildcardConstraintToken(string $token): ?array
    {
        $clean = ltrim(trim($token), 'vV');
        $parts = explode('.', $clean);
        $fixed = [];
        foreach ($parts as $part) {
            $lp = strtolower($part);
            if ($lp === '*' || $lp === 'x') {
                break;
            }
            if (!ctype_digit($part)) {
                return null;
            }
            $fixed[] = (int) $part;
        }
        if ($fixed === []) {
            return ['lower' => null, 'lowerInclusive' => false, 'upper' => null, 'upperInclusive' => false];
        }
        $count = count($fixed);
        if ($count === 1) {
            return ['lower' => sprintf('%d.0.0.0', $fixed[0]), 'lowerInclusive' => true, 'upper' => sprintf('%d.0.0.0-dev', $fixed[0] + 1), 'upperInclusive' => false];
        }
        if ($count === 2) {
            return ['lower' => sprintf('%d.%d.0.0', $fixed[0], $fixed[1]), 'lowerInclusive' => true, 'upper' => sprintf('%d.%d.0.0-dev', $fixed[0], $fixed[1] + 1), 'upperInclusive' => false];
        }

        return ['lower' => sprintf('%d.%d.%d.0', $fixed[0], $fixed[1], $fixed[2]), 'lowerInclusive' => true, 'upper' => sprintf('%d.%d.%d.0-dev', $fixed[0], $fixed[1], $fixed[2] + 1), 'upperInclusive' => false];
    }

    /**
     * @return array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}|null
     */
    private function parseHyphenUpper(string $rawHigh): ?array
    {
        $clean = ltrim(trim($rawHigh), 'vV');
        if (preg_match('/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[-.](.+))?$/', $clean, $m) !== 1) {
            return null;
        }
        $hasMinor = isset($m[2]) && $m[2] !== '';
        $hasPatch = isset($m[3]) && $m[3] !== '';
        $hasExtra = isset($m[5]) && $m[5] !== '';

        if (!$hasPatch && !$hasExtra) {
            $major = (int) $m[1];
            if (!$hasMinor) {
                return ['lower' => null, 'lowerInclusive' => false, 'upper' => sprintf('%d.0.0.0-dev', $major + 1), 'upperInclusive' => false];
            }

            return ['lower' => null, 'lowerInclusive' => false, 'upper' => sprintf('%d.%d.0.0-dev', $major, ((int) $m[2]) + 1), 'upperInclusive' => false];
        }

        $norm = $this->normalizeCanonicalVersion($clean, true);
        if ($norm === null) {
            return null;
        }

        return ['lower' => null, 'lowerInclusive' => false, 'upper' => $norm, 'upperInclusive' => true];
    }

    /**
     * @param array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool} $a
     * @param array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool} $b
     * @return array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}|null
     */
    private function intersectVersionIntervals(array $a, array $b): ?array
    {
        if ($a['lower'] === null) {
            $lower = $b['lower'];
            $lowerInc = $b['lowerInclusive'];
        } elseif ($b['lower'] === null) {
            $lower = $a['lower'];
            $lowerInc = $a['lowerInclusive'];
        } else {
            $cmp = version_compare($a['lower'], $b['lower']);
            if ($cmp > 0) {
                $lower = $a['lower'];
                $lowerInc = $a['lowerInclusive'];
            } elseif ($cmp < 0) {
                $lower = $b['lower'];
                $lowerInc = $b['lowerInclusive'];
            } else {
                $lower = $a['lower'];
                $lowerInc = $a['lowerInclusive'] && $b['lowerInclusive'];
            }
        }

        if ($a['upper'] === null) {
            $upper = $b['upper'];
            $upperInc = $b['upperInclusive'];
        } elseif ($b['upper'] === null) {
            $upper = $a['upper'];
            $upperInc = $a['upperInclusive'];
        } else {
            $cmp = version_compare($a['upper'], $b['upper']);
            if ($cmp < 0) {
                $upper = $a['upper'];
                $upperInc = $a['upperInclusive'];
            } elseif ($cmp > 0) {
                $upper = $b['upper'];
                $upperInc = $b['upperInclusive'];
            } else {
                $upper = $a['upper'];
                $upperInc = $a['upperInclusive'] && $b['upperInclusive'];
            }
        }

        if ($lower !== null && $upper !== null) {
            $cmpBounds = version_compare($lower, $upper);
            if ($cmpBounds > 0 || ($cmpBounds === 0 && (!$lowerInc || !$upperInc))) {
                return null;
            }
        }

        return ['lower' => $lower, 'lowerInclusive' => $lowerInc, 'upper' => $upper, 'upperInclusive' => $upperInc];
    }

    /**
     * @param array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool} $iv
     */
    private function isVersionInInterval(string $canonicalVersion, array $iv): bool
    {
        if ($iv['lower'] !== null) {
            $cmpLow = version_compare($canonicalVersion, $iv['lower']);
            if ($iv['lowerInclusive'] ? $cmpLow < 0 : $cmpLow <= 0) {
                return false;
            }
        }
        if ($iv['upper'] !== null) {
            $cmpHigh = version_compare($canonicalVersion, $iv['upper']);
            if ($iv['upperInclusive'] ? $cmpHigh > 0 : $cmpHigh >= 0) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool} $branch
     * @param array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool} $affected
     */
    private function isRangeCoveredByInterval(array $branch, array $affected): bool
    {
        if ($branch['upper'] === null) {
            return false;
        }

        if ($affected['upper'] !== null) {
            $cmpUpper = version_compare($branch['upper'], $affected['upper']);
            if ($cmpUpper > 0) {
                return false;
            }
            if ($cmpUpper === 0 && $branch['upperInclusive'] && !$affected['upperInclusive']) {
                return false;
            }
        }

        if ($affected['lower'] === null) {
            return true;
        }

        if ($branch['lower'] !== null) {
            $cmpLower = version_compare($branch['lower'], $affected['lower']);
            if ($cmpLower > 0) {
                return true;
            }

            return $cmpLower === 0 && (!$branch['lowerInclusive'] || $affected['lowerInclusive']);
        }

        $cmpOverlap = version_compare($affected['lower'], $branch['upper']);

        return $cmpOverlap < 0 || ($cmpOverlap === 0 && $branch['upperInclusive'] && $affected['lowerInclusive']);
    }

    private function normalizeCanonicalVersion(string $version, bool $allowSingleMajor, bool $allowDevSuffix = false): ?string
    {
        $clean = ltrim(trim($version), 'vV');
        if ($clean === '') {
            return null;
        }
        $plusPos = strpos($clean, '+');
        if ($plusPos !== false) {
            $clean = substr($clean, 0, $plusPos);
        }
        $lowerClean = strtolower($clean);
        if (str_starts_with($lowerClean, 'dev-') || str_contains($lowerClean, '9999999')) {
            return null;
        }
        if (!$allowDevSuffix && str_ends_with($lowerClean, '-dev')) {
            return null;
        }

        $pattern = $allowSingleMajor
            ? '/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z][0-9A-Za-z.-]*)|\.?((?:alpha|beta|rc|patch|pl|dev)[0-9A-Za-z.-]*))?$/i'
            : '/^(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z][0-9A-Za-z.-]*)|\.?((?:alpha|beta|rc|patch|pl|dev)[0-9A-Za-z.-]*))?$/i';

        if (preg_match($pattern, $clean, $m) !== 1) {
            return null;
        }

        $major = (int) $m[1];
        $minor = isset($m[2]) && $m[2] !== '' ? (int) $m[2] : 0;
        $patch = isset($m[3]) && $m[3] !== '' ? (int) $m[3] : 0;
        $build = isset($m[4]) && $m[4] !== '' ? (int) $m[4] : 0;
        $pre = '';
        if (isset($m[5]) && $m[5] !== '') {
            $pre = '-' . $m[5];
        } elseif (isset($m[6]) && $m[6] !== '') {
            $pre = '-' . $m[6];
        }

        return sprintf('%d.%d.%d.%d%s', $major, $minor, $patch, $build, $pre);
    }

    /**
     * @return array{
     *   composer: list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}>,
     *   npm: list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}>
     * }
     */
    private function loadCustomAdvisories(ScanContext $context): array
    {
        $raw = $this->option($context, 'advisories', []);
        $result = ['composer' => [], 'npm' => []];
        if (!is_array($raw)) {
            return $result;
        }

        foreach ($raw as $item) {
            if (!is_array($item) || !isset($item['package']) || !is_string($item['package'])) {
                continue;
            }
            $pkg = trim($item['package']);
            if ($pkg === '') {
                continue;
            }
            $min = isset($item['min']) && is_string($item['min']) ? ltrim(trim($item['min']), 'vV') : null;
            $maxExcl = null;
            if (isset($item['max_exclusive']) && is_string($item['max_exclusive'])) {
                $maxExcl = ltrim(trim($item['max_exclusive']), 'vV');
            } elseif (isset($item['lt']) && is_string($item['lt'])) {
                $maxExcl = ltrim(trim($item['lt']), 'vV');
            } elseif (isset($item['below']) && is_string($item['below'])) {
                $maxExcl = ltrim(trim($item['below']), 'vV');
            }
            $maxIncl = null;
            if (isset($item['max_inclusive']) && is_string($item['max_inclusive'])) {
                $maxIncl = ltrim(trim($item['max_inclusive']), 'vV');
            } elseif (isset($item['lte']) && is_string($item['lte'])) {
                $maxIncl = ltrim(trim($item['lte']), 'vV');
            }

            if ($maxExcl === null && $maxIncl === null) {
                continue;
            }

            $entry = [
                'package' => $pkg,
                'min' => $min,
                'max_exclusive' => $maxExcl,
                'max_inclusive' => $maxIncl,
                'cve' => isset($item['cve']) && is_string($item['cve']) && $item['cve'] !== '' ? trim($item['cve']) : 'CUSTOM-ADVISORY',
                'severity' => $this->normalizeAdvisorySeverity($item['severity'] ?? null),
                'summary' => isset($item['summary']) && is_string($item['summary']) && $item['summary'] !== '' ? trim($item['summary']) : 'Vulnerable package version matched configured advisory rule',
                'fixed' => isset($item['fixed']) && is_string($item['fixed']) && $item['fixed'] !== '' ? trim($item['fixed']) : ($maxExcl ?? 'latest'),
            ];

            $ecosystem = isset($item['ecosystem']) && is_string($item['ecosystem']) ? strtolower(trim($item['ecosystem'])) : '';
            if ($ecosystem === 'composer') {
                $result['composer'][] = $entry;
            } elseif ($ecosystem === 'npm') {
                $result['npm'][] = $entry;
            } else {
                // Infer by vendor/pkg slash convention when not explicitly set
                if (str_contains($pkg, '/') && !str_starts_with($pkg, '@')) {
                    $result['composer'][] = $entry;
                } else {
                    $result['npm'][] = $entry;
                }
            }
        }

        return $result;
    }

    private function extractNpmPackageName(string $pkgPath): string
    {
        $pos = strrpos($pkgPath, 'node_modules/');
        if ($pos !== false) {
            return substr($pkgPath, $pos + strlen('node_modules/'));
        }

        return trim($pkgPath, '/');
    }

    /**
     * @param array<string|int, mixed> $scripts
     * @return list<array{hook: string, command: string}>
     */
    private function flattenScriptCommands(array $scripts, string $parentHook = ''): array
    {
        $commands = [];
        foreach ($scripts as $key => $value) {
            $hook = is_string($key) ? $key : $parentHook;
            if (is_string($value)) {
                $commands[] = ['hook' => $hook !== '' ? $hook : 'script', 'command' => $value];
            } elseif (is_array($value)) {
                $commands = array_merge($commands, $this->flattenScriptCommands($value, $hook));
            }
        }

        return $commands;
    }

    private function isInsecureHttpUrl(string $url): bool
    {
        $trimmed = trim($url);
        $lower = strtolower($trimmed);
        if (
            !str_starts_with($lower, 'http://')
            && !str_starts_with($lower, 'git+http://')
            && !str_starts_with($lower, 'git://')
        ) {
            return false;
        }

        $parseTarget = str_starts_with($lower, 'git+') ? substr($trimmed, 4) : $trimmed;
        $host = parse_url($parseTarget, PHP_URL_HOST);
        if (!is_string($host) || $host === '') {
            return true;
        }

        $lowerHost = strtolower(trim($host, '[]'));
        if (in_array($lowerHost, ['localhost', '127.0.0.1', '::1'], true) || str_ends_with($lowerHost, '.localhost')) {
            return false;
        }

        return true;
    }

    private function hasRemotePipeShell(string $command): bool
    {
        if (preg_match('/\b(?:bash|sh|zsh)\s+-c\s+["\']?\$\(\s*(?:curl|wget)\b/i', $command) === 1) {
            return true;
        }

        // Split independent command lists (`&&`, `||`, `;`, newline) while preserving single-pipe `|` pipelines
        // so multi-stage pipes like `curl ... | base64 -d | bash` are caught without cross-command FPs.
        $pipelines = preg_split('/(?:&&|\|\||;|\r?\n)/', $command);
        if (!is_array($pipelines)) {
            $pipelines = [$command];
        }

        foreach ($pipelines as $pipeline) {
            $stages = explode('|', $pipeline);
            if (count($stages) < 2) {
                continue;
            }

            $sawRemoteFetch = false;
            foreach ($stages as $stage) {
                $trimmedStage = trim($stage);
                if ($trimmedStage === '') {
                    continue;
                }

                if (!$sawRemoteFetch) {
                    if (preg_match('/\b(?:curl|wget)\b/i', $trimmedStage) === 1) {
                        $sawRemoteFetch = true;
                    }
                    continue;
                }

                // Any downstream shell interpreter stage (including after base64 -d / gunzip / etc.)
                if (preg_match('/^(?:(?:sudo|env)\s+(?:[A-Z_][A-Z0-9_]*=\S+\s+)*)*(?:\/(?:usr\/)?(?:local\/)?bin\/)?(?:sh|bash|zsh|ash|dash|ksh)\b/i', $trimmedStage) === 1) {
                    return true;
                }

                // Downstream scripting interpreter (php/node/python/perl): flag ONLY when executing stdin
                // or inline eval, NOT when running a local script file (e.g. `node -r dotenv/config scripts/gen.js`).
                if (preg_match('/^(?:(?:sudo|env)\s+(?:[A-Z_][A-Z0-9_]*=\S+\s+)*)*(?:\/(?:usr\/)?(?:local\/)?bin\/)?(php|node|python3?|perl)\b(.*)$/i', $trimmedStage, $m) === 1) {
                    $interp = strtolower($m[1]);
                    $afterInterp = trim($m[2]);
                    if ($this->interpreterStageExecutesStdinOrInline($interp, $afterInterp)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Parses arguments after `php` / `node` / `python` / `perl` in a downstream pipe stage.
     * - Treats `-r` as inline eval ONLY for `php` and `perl` (in `node`, `-r <mod>` is `--require`!).
     * - Flags long flags without a local script filename (e.g. `node --input-type=module`).
     * - Exempts local script invocations like `node -r dotenv/config scripts/gen.js` or `node scripts/gen-types.js`.
     */
    private function interpreterStageExecutesStdinOrInline(string $interp, string $afterInterp): bool
    {
        // Strip shell redirections like `2>&1`, `>/dev/null`, `> out.txt`
        $cleaned = (string) preg_replace('/(?:\d?>&?\d+|\d?>>?\s*\S+|<\s*\S+)/', '', $afterInterp);
        $cleaned = trim($cleaned);
        if ($cleaned === '') {
            return true;
        }

        $tokens = $this->tokenizeShellArgs($cleaned);
        if ($tokens === []) {
            return true;
        }

        $isPhp = $interp === 'php';
        $isNode = $interp === 'node';
        $isPython = str_starts_with($interp, 'python');
        $isPerl = $interp === 'perl';

        $count = count($tokens);
        for ($i = 0; $i < $count; $i++) {
            $tok = $tokens[$i];

            if ($tok === '-' || $tok === '--') {
                return true;
            }

            if ($isPhp) {
                if (preg_match('/^-[a-zA-Z]*[rRBE]/', $tok) === 1) {
                    return true;
                }
                if (in_array($tok, ['-f', '--file'], true)) {
                    // Explicit local script file (`php -f script.php`)
                    return !isset($tokens[$i + 1]) || $tokens[$i + 1] === '-';
                }
                if (in_array($tok, ['-c', '-d', '-z', '-n'], true)) {
                    if ($tok !== '-n') {
                        $i++;
                    }
                    continue;
                }
                if (str_starts_with($tok, '-')) {
                    continue;
                }

                // Positional local script file (e.g. `php scripts/parse.php`)
                return false;
            }

            if ($isNode) {
                if (
                    $tok === '-e'
                    || $tok === '--eval'
                    || $tok === '-p'
                    || $tok === '--print'
                    || str_starts_with($tok, '--eval=')
                    || str_starts_with($tok, '--print=')
                    || preg_match('/^-[a-zA-Z]*[ep]/', $tok) === 1
                ) {
                    return true;
                }
                // Options that consume the next token as their value (NOT a script filename!)
                if (in_array($tok, ['-r', '--require', '--import', '--loader', '--experimental-loader', '--input-type', '--conditions', '-C', '--env-file', '--env-file-if-exists', '--max-old-space-size', '--inspect', '--inspect-brk'], true)) {
                    $i++;
                    continue;
                }
                // Any other short or long flag (e.g. `--input-type=module`, `--no-warnings`, `--experimental-strip-types`)
                if (str_starts_with($tok, '-')) {
                    continue;
                }

                // Positional local script file (e.g. `scripts/gen.js`)
                return false;
            }

            if ($isPython) {
                if ($tok === '-c' || preg_match('/^-[a-zA-Z]*c/', $tok) === 1) {
                    return true;
                }
                if ($tok === '-m') {
                    // Running a stdlib/local module such as `python3 -m json.tool`
                    return !isset($tokens[$i + 1]);
                }
                if (in_array($tok, ['-W', '-X', '-Q'], true)) {
                    $i++;
                    continue;
                }
                if (str_starts_with($tok, '-')) {
                    continue;
                }

                return false;
            }

            if ($isPerl) {
                if (preg_match('/^-[a-zA-Z]*[eEr]/', $tok) === 1) {
                    return true;
                }
                if (in_array($tok, ['-I', '-M', '-m', '-x'], true)) {
                    $i++;
                    continue;
                }
                if (str_starts_with($tok, '-')) {
                    continue;
                }

                return false;
            }
        }

        // Only flags remained and no local script file argument -> executes stdin!
        return true;
    }

    /**
     * @return list<string>
     */
    private function tokenizeShellArgs(string $input): array
    {
        $tokens = [];
        if (preg_match_all('/\'[^\']*\'|"[^"]*"|\S+/', $input, $m) > 0) {
            foreach ($m[0] as $t) {
                $tokens[] = $t;
            }
        }

        return $tokens;
    }

    /**
     * @param mixed $raw
     */
    private function normalizeAdvisorySeverity($raw): string
    {
        if (!is_string($raw)) {
            return Severity::HIGH;
        }

        $norm = strtolower(trim($raw));
        if ($norm === 'moderate') {
            return Severity::MEDIUM;
        }
        if (Severity::tryFrom($norm) !== null) {
            return $norm;
        }

        return Severity::HIGH;
    }

    private function hasLiveComposerAudit(ScanTarget $target, ScanContext $context): bool
    {
        $targetDir = $this->composerProjectDir($target->relativePath);

        foreach ($context->targetsByPath as $candidate) {
            if (
                $candidate->isComposerAudit()
                || $candidate->type === TargetType::composerAudit()
                || $candidate->type->value === TargetType::COMPOSER_AUDIT
            ) {
                if ($this->composerProjectDir($candidate->relativePath) === $targetDir) {
                    return true;
                }
            }
        }

        return false;
    }

    private function hasSiblingComposerLock(ScanTarget $target, ScanContext $context): bool
    {
        $targetDir = $this->composerProjectDir($target->relativePath);
        $expectedLock = $targetDir === '' ? 'composer.lock' : ($targetDir . '/composer.lock');

        foreach ($context->targetsByPath as $candidate) {
            if (!$candidate->isFile()) {
                continue;
            }
            $normCandidate = strtolower(ltrim(str_replace('\\', '/', $candidate->relativePath), './'));
            if ($normCandidate === $expectedLock) {
                return true;
            }
        }

        return false;
    }

    private function composerProjectDir(string $relativePath): string
    {
        $norm = strtolower(ltrim(str_replace('\\', '/', $relativePath), './'));
        if ($norm === 'vendor/composer/installed.json') {
            return '';
        }
        $installedSuffix = '/vendor/composer/installed.json';
        if (str_ends_with($norm, $installedSuffix)) {
            return substr($norm, 0, -strlen($installedSuffix));
        }

        $dir = dirname($norm);

        return ($dir === '.' || $dir === '/' || $dir === '') ? '' : trim($dir, '/');
    }

    private function isAbsolutePath(string $path): bool
    {
        return str_starts_with($path, '/')
            || str_starts_with($path, '\\')
            || (strlen($path) >= 3 && ctype_alpha($path[0]) && $path[1] === ':' && ($path[2] === '/' || $path[2] === '\\'));
    }

    private function isPathWithin(string $path, string $dir): bool
    {
        $normPath = str_replace('\\', '/', $path);
        $normDir = rtrim(str_replace('\\', '/', $dir), '/');

        if (DIRECTORY_SEPARATOR === '\\') {
            $normPath = strtolower($normPath);
            $normDir = strtolower($normDir);
        }

        if ($normDir === '') {
            return str_starts_with($normPath, '/');
        }

        return $normPath === $normDir || str_starts_with($normPath, $normDir . '/');
    }

    /**
     * Collects metadata about local `"type": "path"` repositories declared in composer.json
     * so monorepo/local packages using `@dev` or `*` constraints are not false-positived.
     *
     * @param array<string, mixed> $data
     * @return array{
     *   exactPackages: array<string, bool>,
     *   pathBasenames: array<string, bool>,
     *   pathTails: list<string>,
     *   hasUnresolvedGlob: bool,
     *   rootVendor: ?string
     * }
     */
    private function collectLocalPathRepositoryInfo(ScanTarget $target, array $data, ScanContext $context): array
    {
        $info = [
            'exactPackages' => [],
            'pathBasenames' => [],
            'pathTails' => [],
            'hasUnresolvedGlob' => false,
            'rootVendor' => null,
        ];

        if (isset($data['name']) && is_string($data['name']) && str_contains($data['name'], '/')) {
            $info['rootVendor'] = strtolower(explode('/', trim($data['name']), 2)[0]);
        }

        if (!isset($data['repositories']) || !is_array($data['repositories'])) {
            return $info;
        }

        $baseDir = $context->rootDir;
        if ($baseDir === null && is_file($target->identifier)) {
            $baseDir = dirname($target->identifier);
        }

        $globPatterns = [];
        foreach ($data['repositories'] as $repoKey => $repo) {
            if (!is_array($repo)) {
                continue;
            }
            $type = isset($repo['type']) && is_string($repo['type']) ? strtolower(trim($repo['type'])) : '';
            if ($type !== 'path') {
                continue;
            }

            if (is_string($repoKey) && trim($repoKey) !== '') {
                $lk = strtolower(trim($repoKey));
                if (str_contains($lk, '/')) {
                    $info['exactPackages'][$lk] = true;
                } else {
                    $info['pathBasenames'][$lk] = true;
                }
            }

            $url = isset($repo['url']) && is_string($repo['url']) ? trim($repo['url']) : '';
            if ($url === '') {
                continue;
            }

            $normUrl = strtolower(trim(str_replace('\\', '/', $url), '/'));
            $normUrl = (string) preg_replace('/^(?:\.\/)+/', '', $normUrl);

            if (str_contains($normUrl, '*')) {
                $globPatterns[] = $url;
            } else {
                $info['pathTails'][] = $normUrl;
                $resolvedExact = false;

                // Resolve exact vendor/package from scanned targets first
                foreach ($context->targetsByPath as $relPath => $otherTarget) {
                    if ($otherTarget === $target) {
                        continue;
                    }
                    $normRel = strtolower(ltrim(str_replace('\\', '/', $relPath), './'));
                    if ($normRel === $normUrl . '/composer.json') {
                        $decodedOther = json_decode($otherTarget->content, true);
                        if (is_array($decodedOther) && isset($decodedOther['name']) && is_string($decodedOther['name']) && trim($decodedOther['name']) !== '') {
                            $info['exactPackages'][strtolower(trim($decodedOther['name']))] = true;
                            $resolvedExact = true;
                            break;
                        }
                    }
                }

                if (!$resolvedExact && $baseDir !== null) {
                    $pkgComposer = rtrim($baseDir, '/\\') . DIRECTORY_SEPARATOR . $url . DIRECTORY_SEPARATOR . 'composer.json';
                    if ($this->registerComposerJsonNameFromFile($pkgComposer, $info['exactPackages'])) {
                        $resolvedExact = true;
                    }
                }

                // Only record basename fallback when exact vendor/package could NOT be read from composer.json
                // (and isLocalPathRepositoryPackage restricts basename matching strictly to rootVendor).
                if (!$resolvedExact) {
                    $base = basename($normUrl);
                    if ($base !== '' && $base !== '.' && $base !== '..') {
                        $info['pathBasenames'][$base] = true;
                    }
                }
            }
        }

        if ($globPatterns !== []) {
            $foundAnyFromGlob = false;

            // Inspect already-collected composer.json targets in ScanContext
            foreach ($context->targetsByPath as $relPath => $otherTarget) {
                if ($otherTarget === $target) {
                    continue;
                }
                $normRel = strtolower(ltrim(str_replace('\\', '/', $relPath), '/'));
                if (!str_ends_with($normRel, '/composer.json')) {
                    continue;
                }
                $pkgDir = substr($normRel, 0, -strlen('/composer.json'));
                foreach ($globPatterns as $pattern) {
                    $normPat = strtolower(trim(str_replace('\\', '/', $pattern), '/'));
                    $normPat = (string) preg_replace('/^(?:\.\/)+/', '', $normPat);
                    if (fnmatch($normPat, $pkgDir)) {
                        $decodedOther = json_decode($otherTarget->content, true);
                        if (is_array($decodedOther) && isset($decodedOther['name']) && is_string($decodedOther['name'])) {
                            $info['exactPackages'][strtolower(trim($decodedOther['name']))] = true;
                            $foundAnyFromGlob = true;
                        }
                    }
                }
            }

            // Also inspect on-disk glob matches when rootDir is available
            if ($baseDir !== null) {
                foreach ($globPatterns as $pattern) {
                    $fullGlob = rtrim($baseDir, '/\\') . DIRECTORY_SEPARATOR . ltrim($pattern, '/\\') . DIRECTORY_SEPARATOR . 'composer.json';
                    $matches = glob($fullGlob);
                    if (is_array($matches)) {
                        foreach ($matches as $filePath) {
                            if ($this->registerComposerJsonNameFromFile($filePath, $info['exactPackages'])) {
                                $foundAnyFromGlob = true;
                            }
                        }
                    }
                }
            }

            if (!$foundAnyFromGlob) {
                $info['hasUnresolvedGlob'] = true;
            }
        }

        return $info;
    }

    /**
     * @param array<string, bool> $exactPackages
     */
    private function registerComposerJsonNameFromFile(string $filePath, array &$exactPackages): bool
    {
        if (!is_file($filePath) || !is_readable($filePath)) {
            return false;
        }
        $raw = @file_get_contents($filePath);
        if (!is_string($raw) || $raw === '') {
            return false;
        }
        $decoded = json_decode($raw, true);
        if (is_array($decoded) && isset($decoded['name']) && is_string($decoded['name']) && trim($decoded['name']) !== '') {
            $exactPackages[strtolower(trim($decoded['name']))] = true;

            return true;
        }

        return false;
    }

    /**
     * @param array{
     *   exactPackages: array<string, bool>,
     *   pathBasenames: array<string, bool>,
     *   pathTails: list<string>,
     *   hasUnresolvedGlob: bool,
     *   rootVendor: ?string
     * } $info
     */
    private function isLocalPathRepositoryPackage(string $pkg, array $info): bool
    {
        $lowerPkg = strtolower(trim($pkg));
        if (isset($info['exactPackages'][$lowerPkg])) {
            return true;
        }

        $parts = explode('/', $lowerPkg, 2);
        $vendor = $parts[0] ?? '';
        $shortName = $parts[1] ?? '';

        // Full vendor/package tail match (e.g. `packages/acme/framework` matches `acme/framework`, NEVER `laravel/framework`)
        foreach ($info['pathTails'] as $tail) {
            if ($tail === $lowerPkg || str_ends_with($tail, '/' . $lowerPkg)) {
                return true;
            }
        }

        // Basename & unresolved-glob fallback ONLY within the root composer.json's own vendor
        // (prevents cross-vendor basename collisions like `packages/framework` exempting `laravel/framework`)
        if ($info['rootVendor'] !== null && $vendor === $info['rootVendor']) {
            if ($shortName !== '' && isset($info['pathBasenames'][$shortName])) {
                return true;
            }
            if ($info['hasUnresolvedGlob']) {
                return true;
            }
        }

        return false;
    }

    /**
     * Lazily builds a single-pass O(M) line index for composer.lock on first finding.
     *
     * @param array{prod: array<string, int>, dev: array<string, int>}|null $lineIndex
     */
    private function resolveComposerLockLine(ScanTarget $target, ?array &$lineIndex, string $lowerPackage, bool $isDev): ?int
    {
        if ($lineIndex === null) {
            $lineIndex = $this->buildComposerLockLineIndex($target);
        }

        $section = $isDev ? 'dev' : 'prod';
        if (isset($lineIndex[$section][$lowerPackage])) {
            return $lineIndex[$section][$lowerPackage];
        }

        $other = $isDev ? 'prod' : 'dev';

        return $lineIndex[$other][$lowerPackage] ?? null;
    }

    /**
     * @return array{prod: array<string, int>, dev: array<string, int>}
     */
    private function buildComposerLockLineIndex(ScanTarget $target): array
    {
        $index = ['prod' => [], 'dev' => []];
        $section = 'prod';

        foreach ($target->lines() as $idx => $line) {
            $lineNum = $idx + 1;
            $hasDevHeader = preg_match('/"packages-dev"\s*:/', $line) === 1;
            $hasProdHeader = preg_match('/"packages"\s*:/', $line) === 1;

            if ($hasDevHeader && !$hasProdHeader) {
                $section = 'dev';
            } elseif ($hasProdHeader && !$hasDevHeader) {
                $section = 'prod';
            }

            if (str_contains($line, '"name"') && preg_match_all('/"name"\s*:\s*"([^"]+)"/i', $line, $matches) > 0) {
                foreach ($matches[1] as $pkgName) {
                    $lower = strtolower(str_replace('\\/', '/', $pkgName));
                    if ($hasDevHeader && $hasProdHeader) {
                        if (!isset($index['prod'][$lower])) {
                            $index['prod'][$lower] = $lineNum;
                        }
                        if (!isset($index['dev'][$lower])) {
                            $index['dev'][$lower] = $lineNum;
                        }
                    } elseif (!isset($index[$section][$lower])) {
                        $index[$section][$lower] = $lineNum;
                    }
                }
            }
        }

        return $index;
    }

    /**
     * Lazily builds a single-pass O(M) line index for package-lock.json on first finding.
     *
     * @param array{keys: array<string, int>, resolved: array<string, int>}|null $lineIndex
     */
    private function resolveNpmLockLine(ScanTarget $target, ?array &$lineIndex, string $lookupKey): ?int
    {
        if ($lineIndex === null) {
            $lineIndex = $this->buildNpmLockLineIndex($target);
        }

        return $lineIndex['keys'][$lookupKey] ?? $this->findLine($target, '"' . $lookupKey . '"');
    }

    /**
     * @return array{keys: array<string, int>, resolved: array<string, int>}
     */
    private function buildNpmLockLineIndex(ScanTarget $target): array
    {
        $keys = [];
        $resolved = [];

        foreach ($target->lines() as $idx => $line) {
            $lineNum = $idx + 1;
            if (preg_match_all('/"([^"]+)"\s*:\s*(?:\{|$)/', $line, $km) > 0) {
                foreach ($km[1] as $rawKey) {
                    $k = str_replace('\\/', '/', $rawKey);
                    if (!isset($keys[$k])) {
                        $keys[$k] = $lineNum;
                    }
                }
            }
            if (str_contains($line, '"resolved"') && preg_match('/"resolved"\s*:\s*"([^"]+)"/', $line, $rm) === 1) {
                $url = str_replace('\\/', '/', $rm[1]);
                if (!isset($resolved[$url])) {
                    $resolved[$url] = $lineNum;
                }
            }
        }

        return ['keys' => $keys, 'resolved' => $resolved];
    }

    /**
     * Bounded O(1) scan near an already-resolved package line to pinpoint the exact URL line.
     */
    private function findUrlNearLine(ScanTarget $target, string $url, ?int $startLine, int $maxSpan): ?int
    {
        if ($url === '' || $startLine === null) {
            return null;
        }
        $lines = $target->lines();
        $total = count($lines);
        $escapedUrl = str_replace('/', '\\/', $url);
        $end = min($total, $startLine - 1 + $maxSpan);

        for ($i = max(0, $startLine - 1); $i < $end; $i++) {
            if (str_contains($lines[$i], $url) || str_contains($lines[$i], $escapedUrl)) {
                return $i + 1;
            }
        }

        return null;
    }

    private function findLine(ScanTarget $target, string $needle, int $startLine = 1): ?int
    {
        if ($needle === '') {
            return null;
        }
        $lines = $target->lines();
        $total = count($lines);
        for ($i = max(0, $startLine - 1); $i < $total; $i++) {
            if (str_contains($lines[$i], $needle)) {
                return $i + 1;
            }
        }

        return null;
    }
}
