<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Collectors\LiveHttpCollector;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Rules\DefaultRuleSet;

final class TraversalAndEncodedEnvTest extends TestCase
{
    public function testLocalFilesystemSinksPositiveAndNegative(): void
    {
        $vuln = new ScanTarget(
            'app/Http/Controllers/FileVulnController.php',
            'app/Http/Controllers/FileVulnController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\File;

class FileVulnController
{
    public function readVariants(Request $request)
    {
        $f = $request->input('file');
        $a = file_get_contents(__DIR__ . '/' . $f);
        $b = file_get_contents(storage_path('docs/' . $f));
        $c = file_get_contents('uploads/' . $f);
        $d = file_get_contents('/var/www/files/' . $f);
        $e = file_get_contents('./data/' . $f);
        $g = file_get_contents(sys_get_temp_dir() . DIRECTORY_SEPARATOR . $f);
        $h = file_get_contents(dirname(__FILE__) . '/' . $f);
        $i = file_get_contents(base_path($f));
        $j = file_get_contents(public_path($f));
        $k = file_get_contents(resource_path($f));
        $l = file_get_contents(app_path($f));
        $m = file_get_contents(config_path($f));
        $n = file('/var/www/uploads/' . $f);
        copy('/var/www/uploads/' . $f, '/tmp/fixed.txt');
        copy('/tmp/fixed.txt', '/var/www/uploads/' . $f);
        rename('/var/www/uploads/' . $f, '/tmp/renamed.txt');
        rename('/tmp/fixed.txt', '/var/www/uploads/' . $f);
        readgzfile('/var/www/uploads/' . $f);
        parse_ini_file('/var/www/configs/' . $f);
        highlight_file('/var/www/src/' . $f);
        show_source('/var/www/src/' . $f);
        $spl1 = new \SplFileObject('/var/www/uploads/' . $f);
        File::get('/var/www/uploads/' . $f);
        File::sharedGet('/var/www/uploads/' . $f);
        File::lines('/var/www/uploads/' . $f);
        File::delete('/var/www/uploads/' . $f);
        File::put('/var/www/uploads/' . $f, 'data');
        File::append('/var/www/uploads/' . $f, 'data');
        File::copy('/var/www/uploads/' . $f, '/tmp/out.txt');
        File::copy('/tmp/in.txt', '/var/www/uploads/' . $f);
        File::move('/var/www/uploads/' . $f, '/tmp/moved.txt');
        File::move('/tmp/in.txt', '/var/www/uploads/' . $f);

        return [$a, $b, $c, $d, $e, $g, $h, $i, $j, $k, $l, $m, $n, $spl1];
    }
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_PATH_TRAVERSAL_LFI']);
        // 12 file_get_contents + 1 file + 2 copy + 2 rename + 4 (readgzfile/parse_ini_file/highlight_file/show_source)
        // + 1 SplFileObject + 10 File::* = 32 findings
        $this->assertCount(32, $vulnFindings, 'Expected all 32 local filesystem sink calls to be detected.');

        // Also test unqualified `new SplFileObject($tainted)` in global namespace
        $splGlobal = new ScanTarget(
            'scripts/spl.php',
            'scripts/spl.php',
            TargetType::sourceFile(),
            'php',
            "<?php\n\$f = new SplFileObject('/var/www/data/' . \$_GET['name']);\n"
        );
        $this->assertCount(1, $this->scanTargets([$splGlobal], ['PHP_PATH_TRAVERSAL_LFI']));

        // Partition check: bare URL arg to file_get_contents() belongs to PHP_SSRF_AND_TLS, NOT PHP_PATH_TRAVERSAL_LFI
        $urlOnly = new ScanTarget(
            'app/Services/Fetcher.php',
            'app/Services/Fetcher.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function fetchUrl() {
    $a = file_get_contents($_GET['url']);
    $b = file_get_contents('https://api.example.com/items/' . $_GET['id']);
    $c = file_get_contents('http://' . $_GET['host'] . '/feed');
    return [$a, $b, $c];
}
PHP
        );
        $this->assertSame([], $this->scanTargets([$urlOnly], ['PHP_PATH_TRAVERSAL_LFI']), 'URL file_get_contents() must not duplicate into PHP_PATH_TRAVERSAL_LFI.');
        $this->assertNotEmpty($this->scanTargets([$urlOnly], ['PHP_SSRF_AND_TLS']), 'Bare/host URL file_get_contents() must remain owned by PHP_SSRF_AND_TLS.');

        // Safe counterparts must produce ZERO findings
        $safe = new ScanTarget(
            'app/Http/Controllers/FileSafeController.php',
            'app/Http/Controllers/FileSafeController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use App\Models\File as FileModel;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\File;

class FileSafeController
{
    public function readSafe(Request $request)
    {
        $raw = $request->input('file');
        $safeName = basename($raw);
        $a = file_get_contents('/var/www/uploads/' . $safeName);
        $b = file_get_contents(__DIR__ . '/static.json');
        $c = file_get_contents('php://input');
        $d = new \SplFileObject('/var/www/uploads/' . $safeName);
        $e = File::get('/var/www/uploads/' . $safeName);
        $models = FileModel::get(['id', 'name']);

        $baseDir = '/var/www/uploads';
        $realBase = realpath($baseDir);
        $real = realpath($baseDir . DIRECTORY_SEPARATOR . $raw);
        if ($real !== false && $realBase !== false && str_starts_with($real, $realBase . DIRECTORY_SEPARATOR)) {
            $f = file_get_contents($real);
            $g = new \SplFileObject($real);
            $h = File::get($real);
            copy($real, '/tmp/export.txt');
        }

        return [$a, $b, $c, $d, $e, $models];
    }
}
PHP
        );
        $this->assertSame([], $this->scanTargets([$safe], ['PHP_PATH_TRAVERSAL_LFI']));
    }

    public function testIncompleteSinglePassTraversalFiltersPositiveAndNegative(): void
    {
        $vuln = new ScanTarget(
            'app/FiltersVuln.php',
            'app/FiltersVuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function filterVuln() {
    $a = str_replace('../', '', $_GET['a']);
    $b = str_ireplace('../', '', $_GET['b']);
    $c = str_replace(['../', '..\\'], '', $_GET['c']);
    $d = str_ireplace(['../', '..\\'], '', $_GET['d']);
    $e = preg_replace('#\.\./#', '', $_GET['e']);
    $f = preg_replace('/\.\.[\/\\\\]/', '', $_GET['f']);
    return [$a, $b, $c, $d, $e, $f];
}
PHP
        );

        $findings = $this->scanTargets([$vuln], ['PHP_PATH_TRAVERSAL_LFI']);
        $this->assertCount(6, $findings, 'All 6 single-pass traversal filters (str_replace/str_ireplace string & array, preg_replace) must be detected.');
        foreach ($findings as $f) {
            $this->assertSame(Severity::high()->value, $f->severity->value);
        }

        $safe = new ScanTarget(
            'app/FiltersSafe.php',
            'app/FiltersSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function filterSafe() {
    $path = $_GET['file'];
    while (str_contains($path, '..')) {
        $path = str_replace(['../', '..\\'], '', $path);
    }

    $other = $_GET['other'];
    do {
        $prev = $other;
        $other = preg_replace('#\.\./#', '', $other);
    } while ($other !== $prev);

    $cleanBase = basename($_GET['name']);
    $alnum = preg_replace('/[^a-zA-Z0-9._-]/', '', $_GET['slug']);

    $baseDir = '/var/www/uploads';
    $real = realpath($baseDir . '/' . $_GET['doc']);
    if ($real !== false && str_starts_with($real, realpath($baseDir) . DIRECTORY_SEPARATOR)) {
        return file_get_contents($real);
    }

    return [$path, $other, $cleanBase, $alnum];
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['PHP_PATH_TRAVERSAL_LFI']));
    }

    public function testDecodeAfterCheckAndDoubleDecodePositiveAndNegative(): void
    {
        $cases = [
            'str_contains_then_urldecode' => <<<'PHP'
<?php
function f1() {
    $file = $_GET['file'];
    if (str_contains($file, '..')) {
        return;
    }
    $decoded = urldecode($file);
    readfile('/var/www/uploads/' . $decoded);
}
PHP,
            'strpos_then_rawurldecode' => <<<'PHP'
<?php
function f2() {
    $file = $_GET['file'];
    if (strpos($file, '..') !== false) {
        return;
    }
    $file = rawurldecode($file);
    return file_get_contents('/var/www/uploads/' . $file);
}
PHP,
            'basename_then_urldecode' => <<<'PHP'
<?php
function f3() {
    $safe = basename($_GET['file']);
    $decoded = urldecode($safe);
    readfile('/var/www/uploads/' . $decoded);
}
PHP,
            'inline_urldecode_basename' => <<<'PHP'
<?php
function f4() {
    readfile('/var/www/uploads/' . urldecode(basename($_GET['file'])));
}
PHP,
            'preg_match_dotdot_then_rawurldecode' => <<<'PHP'
<?php
function f5() {
    $file = $_GET['file'];
    if (preg_match('/\.\./', $file)) {
        return;
    }
    $file = rawurldecode($file);
    return new \SplFileObject('/var/www/uploads/' . $file);
}
PHP,
            'nested_double_urldecode' => <<<'PHP'
<?php
function f6() {
    $file = urldecode(urldecode($_GET['file']));
    readfile('/var/www/uploads/' . $file);
}
PHP,
            'sequential_double_decode' => <<<'PHP'
<?php
function f7() {
    $once = rawurldecode($_GET['file']);
    $twice = urldecode($once);
    return file_get_contents('/var/www/uploads/' . $twice);
}
PHP,
        ];

        foreach ($cases as $label => $code) {
            $target = new ScanTarget('app/' . $label . '.php', 'app/' . $label . '.php', TargetType::sourceFile(), 'php', $code);
            $findings = $this->scanTargets([$target], ['PHP_PATH_TRAVERSAL_LFI']);
            $decodeFindings = array_values(array_filter($findings, static function (Finding $f): bool {
                $desc = strtolower($f->description);

                return str_contains($desc, 'decod') && (str_contains($desc, 'percent-encoded') || str_contains($desc, 'double-encoded'));
            }));
            $this->assertNotEmpty($decodeFindings, 'Expected decode-after-check/double-decode finding for case: ' . $label);
            $this->assertSame(Severity::high()->value, $decodeFindings[0]->severity->value);
        }

        // Safe counterpart: decode ONCE BEFORE validation (realpath + prefix check, or basename after decode)
        $safe = new ScanTarget(
            'app/DecodeBeforeValidationSafe.php',
            'app/DecodeBeforeValidationSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function safeDecodeBeforeRealpath() {
    $decoded = rawurldecode($_GET['file']);
    if (str_contains($decoded, '..')) {
        return null;
    }
    $baseDir = '/var/www/uploads';
    $realBase = realpath($baseDir);
    $real = realpath($baseDir . DIRECTORY_SEPARATOR . $decoded);
    if ($real !== false && $realBase !== false && str_starts_with($real, $realBase . DIRECTORY_SEPARATOR)) {
        return file_get_contents($real);
    }
    return null;
}

function safeDecodeBeforeBasename() {
    $decoded = rawurldecode($_GET['file']);
    $safe = basename($decoded);
    return file_get_contents('/var/www/uploads/' . $safe);
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['PHP_PATH_TRAVERSAL_LFI']));
    }

    public function testUnresolvedContainmentChecksWithoutRealpathPositiveAndNegative(): void
    {
        $vuln = new ScanTarget(
            'app/ContainmentVuln.php',
            'app/ContainmentVuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Http\Request;

function badStartsWith() {
    $file = $_GET['file'];
    $candidatePath = '/var/www/uploads/' . $file;
    if (str_starts_with($candidatePath, '/var/www/uploads/')) {
        return $candidatePath;
    }
    return null;
}

function badStrpos(Request $request) {
    $file = $request->input('file');
    $candidate = storage_path('uploads/' . $file);
    if (strpos($candidate, storage_path('uploads') . DIRECTORY_SEPARATOR) === 0) {
        return $candidate;
    }
    return null;
}

function badRealBaseUnresolvedCandidate() {
    $realBase = realpath('/var/www/uploads');
    $candidate = $realBase . '/' . $_GET['file'];
    if (!str_starts_with($candidate, $realBase . '/')) {
        return null;
    }
    return $candidate;
}
PHP
        );

        $findings = $this->scanTargets([$vuln], ['PHP_PATH_TRAVERSAL_LFI']);
        $this->assertCount(3, $findings, 'All 3 unresolved prefix containment checks without realpath() must be flagged.');
        foreach ($findings as $f) {
            $this->assertSame(Severity::high()->value, $f->severity->value);
            $this->assertStringContainsString('realpath', strtolower($f->description));
        }

        $safe = new ScanTarget(
            'app/ContainmentSafe.php',
            'app/ContainmentSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Http\Request;

function goodRealpathStartsWith(string $baseDir, Request $request) {
    $fullPath = $baseDir . '/' . $request->input('file');
    $real = realpath($fullPath);
    if ($real !== false && str_starts_with($real, realpath($baseDir) . DIRECTORY_SEPARATOR)) {
        return file_get_contents($real);
    }
    return null;
}

function goodRealpathStrposGuard(string $baseDir) {
    $fullPath = $baseDir . '/' . $_GET['file'];
    $real = realpath($fullPath);
    if ($real === false || strpos($real, realpath($baseDir) . DIRECTORY_SEPARATOR) !== 0) {
        return null;
    }
    readfile($real);
}

function nonPathPrefixChecks(Request $request) {
    $a = str_starts_with($_GET['url'], 'https://example.com/');
    $b = str_starts_with($request->file('avatar')->getClientMimeType(), 'image/');
    $c = str_starts_with($_GET['auth'], 'Bearer ');
    $d = str_starts_with($_GET['file'], '/');
    return [$a, $b, $c, $d];
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['PHP_PATH_TRAVERSAL_LFI']));
    }

    public function testNginxMergeSlashesOffVsOn(): void
    {
        $vulnServer = new ScanTarget(
            'docker/nginx-merge-off.conf',
            'docker/nginx-merge-off.conf',
            TargetType::configFile(),
            'conf',
            <<<'NGINX'
server {
    root /var/www/public;
    merge_slashes off;
    location ~ /\. {
        deny all;
    }
    location ~ \.php$ {
        fastcgi_pass php:9000;
    }
}
NGINX
        );

        $vulnMinimal = new ScanTarget(
            'docker/http.conf',
            'docker/http.conf',
            TargetType::configFile(),
            'conf',
            "http {\n    merge_slashes off;\n}\n"
        );

        $safeOn = new ScanTarget(
            'docker/nginx-merge-on.conf',
            'docker/nginx-merge-on.conf',
            TargetType::configFile(),
            'conf',
            <<<'NGINX'
server {
    root /var/www/public;
    merge_slashes on;
    location ~ /\. {
        deny all;
    }
    location ~ \.php$ {
        fastcgi_pass php:9000;
    }
}
NGINX
        );

        $safeOmitted = new ScanTarget(
            'docker/nginx-default.conf',
            'docker/nginx-default.conf',
            TargetType::configFile(),
            'conf',
            <<<'NGINX'
server {
    root /var/www/public;
    # merge_slashes off;
    location ~ /\. {
        deny all;
    }
    location ~ \.php$ {
        fastcgi_pass php:9000;
    }
}
NGINX
        );

        $findingsServer = $this->scanTargets([$vulnServer], ['INFRA_CONFIG_HARDENING']);
        $this->assertCount(1, $findingsServer);
        $this->assertSame(Severity::high()->value, $findingsServer[0]->severity->value);
        $this->assertSame('CWE-22', $findingsServer[0]->cwe);
        $this->assertStringContainsString('merge_slashes off', $findingsServer[0]->description);

        $findingsMinimal = $this->scanTargets([$vulnMinimal], ['INFRA_CONFIG_HARDENING']);
        $this->assertCount(1, $findingsMinimal);
        $this->assertSame('CWE-22', $findingsMinimal[0]->cwe);

        $this->assertSame([], $this->scanTargets([$safeOn, $safeOmitted], ['INFRA_CONFIG_HARDENING']));
    }

    public function testLiveExposedSensitivePathRuleEncodedTraversalAndSpaFallbackGuard(): void
    {
        $secretToken = 'SuperSecretProdValue987654321!';
        $awsSecret = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';

        $envBodies = [
            "APP_ENV=production\nAPP_KEY=base64:abcdef1234567890\nDB_PASSWORD=" . $secretToken . "\n",
            "AWS_SECRET_ACCESS_KEY=" . $awsSecret . "\n",
            "JWT_SECRET=" . $secretToken . "\n",
            "DB_HOST=10.0.0.12\n",
        ];

        $bypassPaths = [
            '/%2eenv',
            '/.%65nv',
            '/%2e%65%6e%76',
            '/..%2f.env',
            '/%2e%2e/%2e%2e/.env',
            '/%252e%252e%252f.env',
            '/..;/.env',
            '/../../../../../..//.env',
            '/static../.env',
        ];

        foreach ($bypassPaths as $idx => $probePath) {
            $body = $envBodies[$idx % count($envBodies)];
            $url = 'https://target.example' . $probePath;
            $target = new ScanTarget(
                $url,
                $url,
                TargetType::livePage(),
                'text',
                $body,
                [
                    'url' => $url,
                    'status' => 200,
                    'probe_kind' => 'sensitive_path',
                    'probe_path' => $probePath,
                ]
            );

            $findings = $this->scanTargets([$target], ['LIVE_EXPOSED_SENSITIVE_PATH']);
            $this->assertCount(1, $findings, 'Expected .env detection for encoded/traversal path: ' . $probePath);
            $this->assertSame(Severity::critical()->value, $findings[0]->severity->value);
            $this->assertStringContainsString($probePath, $findings[0]->description);
            // Raw secret values must NEVER appear in finding messages or snippets
            $this->assertStringNotContainsString($secretToken, $findings[0]->description);
            $this->assertStringNotContainsString($secretToken, (string) $findings[0]->snippet);
            $this->assertStringNotContainsString($awsSecret, $findings[0]->description);
            $this->assertStringNotContainsString($awsSecret, (string) $findings[0]->snippet);
        }

        // SPA / HTML 200 fallback pages must produce ZERO findings even if they mention env keys
        $spaFallback1 = new ScanTarget(
            'https://target.example/%2eenv',
            'https://target.example/%2eenv',
            TargetType::livePage(),
            'text',
            "<!DOCTYPE html>\n<html lang=\"en\"><body><div id=\"app\">\nAPP_ENV=production\nAPP_KEY=demo\n</div></body></html>",
            [
                'url' => 'https://target.example/%2eenv',
                'status' => 200,
                'probe_kind' => 'sensitive_path',
                'probe_path' => '/%2eenv',
            ]
        );
        $spaFallback2 = new ScanTarget(
            'https://target.example/static../.env',
            'https://target.example/static../.env',
            TargetType::livePage(),
            'text',
            "<html><head><title>SPA</title></head><body>\nDB_PASSWORD=placeholder\n</body></html>",
            [
                'url' => 'https://target.example/static../.env',
                'status' => 200,
                'probe_kind' => 'sensitive_path',
                'probe_path' => '/static../.env',
            ]
        );
        $plainNoKeys = new ScanTarget(
            'https://target.example/%2eenv',
            'https://target.example/%2eenv',
            TargetType::livePage(),
            'text',
            "OK - not an env file\n",
            [
                'url' => 'https://target.example/%2eenv',
                'status' => 200,
                'probe_kind' => 'sensitive_path',
                'probe_path' => '/%2eenv',
            ]
        );
        $notFoundEnv = new ScanTarget(
            'https://target.example/%2eenv',
            'https://target.example/%2eenv',
            TargetType::livePage(),
            'text',
            "APP_KEY=base64:1234\n",
            [
                'url' => 'https://target.example/%2eenv',
                'status' => 404,
                'probe_kind' => 'sensitive_path',
                'probe_path' => '/%2eenv',
            ]
        );

        $this->assertSame([], $this->scanTargets([$spaFallback1, $spaFallback2, $plainNoKeys, $notFoundEnv], ['LIVE_EXPOSED_SENSITIVE_PATH']));
    }

    public function testLiveHttpCollectorTransmitsRawPathsAndRespectsCheckTraversalProbesOption(): void
    {
        if (!function_exists('proc_open')) {
            $this->markTestSkipped('proc_open is unavailable in this environment.');
        }

        $tmpDir = sys_get_temp_dir() . '/sentinel_raw_path_' . bin2hex(random_bytes(6));
        mkdir($tmpDir, 0700, true);
        $logFile = $tmpDir . '/requests.log';
        $routerFile = $tmpDir . '/router.php';

        $routerCode = <<<'PHP'
<?php
declare(strict_types=1);

$logFile = getenv('SENTINEL_TEST_LOG');
$rawUri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
if (is_string($logFile) && $logFile !== '') {
    file_put_contents($logFile, $rawUri . "\n", FILE_APPEND);
}

if ($rawUri === '/' || $rawUri === '/index.html') {
    header('Content-Type: text/html; charset=utf-8');
    echo <<<'HTML'
<!DOCTYPE html>
<html>
<head>
  <link rel="stylesheet" href="/static/app.css">
  <link rel="canonical" href="/articles/welcome">
</head>
<body>
  <script src="/assets/bundle.js"></script>
  <img src="/media/logo.png" alt="logo">
  <img src="/extra/capped.png" alt="capped">
</body>
</html>
HTML;
    return;
}

if ($rawUri === '/assets/bundle.js') {
    header('Content-Type: application/javascript');
    echo "console.log('ok');";
    return;
}

// Simulate a reverse-proxy/web-server blocking plain /.env (404), but vulnerable to encoded/unnormalized/alias paths
if ($rawUri === '/%2eenv' || $rawUri === '/../../../../../..//.env' || $rawUri === '/static../.env') {
    header('Content-Type: text/plain');
    echo "APP_ENV=production\nAPP_KEY=base64:dummykey1234567890\nDB_PASSWORD=LiveTestSecretValue999!\n";
    return;
}

// Simulate an SPA 200 HTML fallback on /%2e%65%6e%76 (must NOT trigger a finding)
if ($rawUri === '/%2e%65%6e%76') {
    header('Content-Type: text/html; charset=utf-8');
    echo "<!DOCTYPE html><html><body><div id=\"app\">\nAPP_ENV=production\n</div></body></html>";
    return;
}

http_response_code(404);
header('Content-Type: text/plain');
echo 'Not Found';
PHP;

        file_put_contents($routerFile, $routerCode);

        $port = $this->findFreePort();
        $addr = sprintf('127.0.0.1:%d', $port);
        $env = $_ENV;
        $env['SENTINEL_TEST_LOG'] = $logFile;

        $proc = @proc_open(
            [PHP_BINARY, '-S', $addr, $routerFile],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            $tmpDir,
            $env
        );
        if (!is_resource($proc)) {
            @unlink($routerFile);
            @rmdir($tmpDir);
            $this->markTestSkipped('Unable to start ephemeral local PHP server.');
        }

        try {
            $ready = false;
            for ($i = 0; $i < 30; $i++) {
                $sock = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
                if ($sock !== false) {
                    fclose($sock);
                    $ready = true;
                    break;
                }
                usleep(100_000);
            }
            $this->assertTrue($ready, 'Local PHP server did not become ready.');

            // Run 1: default check_traversal_probes (true)
            $configEnabled = $this->liveConfig([
                'sensitive_paths' => ['/.env'],
            ]);
            $collected = (new LiveHttpCollector())->collect('http://' . $addr . '/', $configEnabled);
            $this->assertSame([], $collected['errors']);

            $receivedPaths = array_values(array_filter(
                explode("\n", trim((string) file_get_contents($logFile))),
                static fn (string $l): bool => $l !== ''
            ));

            // Confirm CURLOPT_PATH_AS_IS actually transmitted unnormalized/encoded paths verbatim
            $this->assertContains('/%2eenv', $receivedPaths);
            $this->assertContains('/.%65nv', $receivedPaths);
            $this->assertContains('/%2e%65%6e%76', $receivedPaths);
            $this->assertContains('/..%2f.env', $receivedPaths);
            $this->assertContains('/%2e%2e/%2e%2e/.env', $receivedPaths);
            $this->assertContains('/%252e%252e%252f.env', $receivedPaths);
            $this->assertContains('/..;/.env', $receivedPaths);
            $this->assertContains('/../../../../../..//.env', $receivedPaths);
            // Static asset prefixes discovered (capped at 3: static, assets, media — NOT extra, NOT canonical /articles)
            $this->assertContains('/static../.env', $receivedPaths);
            $this->assertContains('/assets../.env', $receivedPaths);
            $this->assertContains('/media../.env', $receivedPaths);
            $this->assertNotContains('/extra../.env', $receivedPaths);
            $this->assertNotContains('/articles../.env', $receivedPaths);

            // Scan collected targets and verify LIVE_EXPOSED_SENSITIVE_PATH catches all 3 exposed bypasses and ignores SPA fallback
            $registry = DefaultRuleSet::createRegistry($configEnabled);
            $result = (new ScannerEngine($registry))->scan($collected['targets'], $configEnabled);
            $envFindings = array_values(array_filter(
                $result->findings,
                static fn (Finding $f): bool => $f->ruleId === 'LIVE_EXPOSED_SENSITIVE_PATH'
            ));

            $this->assertCount(3, $envFindings);
            $hitPaths = array_map(
                static fn (Finding $f): string => (string) ($f->metadata['probe_path'] ?? ''),
                $envFindings
            );
            $this->assertContains('/%2eenv', $hitPaths);
            $this->assertContains('/../../../../../..//.env', $hitPaths);
            $this->assertContains('/static../.env', $hitPaths);
            $this->assertNotContains('/%2e%65%6e%76', $hitPaths);
            foreach ($envFindings as $f) {
                $this->assertStringNotContainsString('LiveTestSecretValue999!', $f->description);
                $this->assertStringNotContainsString('LiveTestSecretValue999!', (string) $f->snippet);
            }

            // Run 2: check_traversal_probes => false must NOT send encoded/traversal/alias probes
            file_put_contents($logFile, '');
            $configDisabled = $this->liveConfig([
                'sensitive_paths' => ['/.env'],
                'check_traversal_probes' => false,
            ]);
            $collectedDisabled = (new LiveHttpCollector())->collect('http://' . $addr . '/', $configDisabled);
            $this->assertSame([], $collectedDisabled['errors']);

            $receivedDisabled = array_values(array_filter(
                explode("\n", trim((string) file_get_contents($logFile))),
                static fn (string $l): bool => $l !== ''
            ));
            $this->assertContains('/.env', $receivedDisabled);
            $this->assertNotContains('/%2eenv', $receivedDisabled);
            $this->assertNotContains('/../../../../../..//.env', $receivedDisabled);
            $this->assertNotContains('/static../.env', $receivedDisabled);

            $registryDisabled = DefaultRuleSet::createRegistry($configDisabled);
            $resultDisabled = (new ScannerEngine($registryDisabled))->scan($collectedDisabled['targets'], $configDisabled);
            $envFindingsDisabled = array_values(array_filter(
                $resultDisabled->findings,
                static fn (Finding $f): bool => $f->ruleId === 'LIVE_EXPOSED_SENSITIVE_PATH'
            ));
            $this->assertSame([], $envFindingsDisabled);
        } finally {
            foreach ($pipes as $pipe) {
                if (is_resource($pipe)) {
                    fclose($pipe);
                }
            }
            proc_terminate($proc);
            proc_close($proc);
            @unlink($logFile);
            @unlink($routerFile);
            @rmdir($tmpDir);
        }
    }

    public function testNonFilesystemPrefixChecksDoNotFalsePositiveWhileRealContainmentFires(): void
    {
        $safe = new ScanTarget(
            'app/Http/Controllers/RedirectAndRouteController.php',
            'app/Http/Controllers/RedirectAndRouteController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class RedirectAndRouteController
{
    public function checkPrefixes(Request $request)
    {
        $redirect = $request->input('redirect');
        $next = $_GET['next'];
        $slug = $request->input('slug');
        $route = $request->input('route');
        $uri = $request->input('uri');
        $href = $request->input('href');
        $returnUrl = $request->input('returnUrl');
        $callback = $request->input('callback');
        $section = $_GET['section'];

        $checks = [
            str_starts_with($redirect, '/dashboard/'),
            strpos($next, '/app/') === 0,
            str_starts_with($request->input('url'), '/admin/'),
            str_starts_with($slug, 'blog/'),
            strpos($_GET['next'], '/dashboard/') === 0,
            str_starts_with($route, '/api/v1/'),
            str_starts_with($uri, '/uploads/'),
            str_starts_with($href, '/storage/'),
            str_starts_with($returnUrl, '/settings/'),
            str_starts_with($callback, '/oauth/'),
            str_starts_with($section, '/dashboard/'),
            str_starts_with($request->input('next'), '/uploads/'),
        ];

        return $checks;
    }
}
PHP
        );
        $this->assertSame(
            [],
            $this->scanTargets([$safe], ['PHP_PATH_TRAVERSAL_LFI']),
            'Non-filesystem str_starts_with()/strpos() route, redirect, URL, and slug checks must produce 0 findings.'
        );

        // Filename prefix check (no directory separator) even when variable flows into readfile() must NOT emit unresolved containment
        $filenamePrefix = new ScanTarget(
            'app/Reports.php',
            'app/Reports.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function readReport() {
    $file = $_GET['file'];
    if (str_starts_with($file, 'report_')) {
        readfile('/var/www/reports/' . $file);
    }
}
PHP
        );
        $filenameFindings = $this->scanTargets([$filenamePrefix], ['PHP_PATH_TRAVERSAL_LFI']);
        $containmentOnly = array_values(array_filter($filenameFindings, static function (Finding $f): bool {
            return str_contains(strtolower($f->description), 'prefix containment');
        }));
        $this->assertSame([], $containmentOnly, 'Non-directory filename prefix check must not fire unresolved containment.');

        // Vulnerable real filesystem containment checks MUST still be caught
        $vuln = new ScanTarget(
            'app/Http/Controllers/ContainmentRegressionController.php',
            'app/Http/Controllers/ContainmentRegressionController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class ContainmentRegressionController
{
    public function osPrefix()
    {
        $full = '/var/www/uploads/' . $_GET['file'];
        if (str_starts_with($full, '/var/www/uploads/')) {
            return $full;
        }
        return null;
    }

    public function storageHelper(Request $request)
    {
        $file = $request->input('file');
        $full = storage_path('uploads/' . $file);
        if (str_starts_with($full, storage_path('uploads/'))) {
            return $full;
        }
        return null;
    }

    public function inlineStrpos()
    {
        $f = $_GET['f'];
        if (strpos('/var/www/files/' . $f, '/var/www/files/') === 0) {
            return $f;
        }
        return null;
    }

    public function sinkBacked(string $baseDir, Request $request)
    {
        $candidate = $baseDir . '/' . $request->input('file');
        if (str_starts_with($candidate, $baseDir . '/')) {
            return readfile($candidate);
        }
        return null;
    }
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_PATH_TRAVERSAL_LFI']);
        $containmentFindings = array_values(array_filter($vulnFindings, static function (Finding $f): bool {
            return str_contains(strtolower($f->description), 'realpath');
        }));
        $this->assertCount(4, $containmentFindings, 'All 4 unresolved filesystem containment patterns (OS path, helper, inline strpos, sink-backed) must be detected.');
        foreach ($containmentFindings as $f) {
            $this->assertSame(Severity::high()->value, $f->severity->value);
        }
    }

    public function testFileGetContentsAndFopenPartitionBetweenTraversalAndSsrf(): void
    {
        $localOnly = new ScanTarget(
            'app/LocalFileReads.php',
            'app/LocalFileReads.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function readLocalFiles() {
    $file = $_GET['file'];
    $a = file_get_contents('/var/www/uploads/' . $file);
    $b = file_get_contents(storage_path('docs/' . $file));
    $c = file_get_contents('uploads/' . $file);
    $d = file_get_contents('./data/' . $file);
    $e = file_get_contents(__DIR__ . '/' . $file);
    $f = file_get_contents(sprintf('/var/www/files/%s', $file));
    $dir = storage_path('docs');
    $g = file_get_contents("$dir/$file");
    return [$a, $b, $c, $d, $e, $f, $g];
}
PHP
        );

        $this->assertCount(
            7,
            $this->scanTargets([$localOnly], ['PHP_PATH_TRAVERSAL_LFI']),
            'All 7 local file_get_contents() reads must be caught by PHP_PATH_TRAVERSAL_LFI.'
        );
        $this->assertSame(
            [],
            $this->scanTargets([$localOnly], ['PHP_SSRF_AND_TLS']),
            'Local file_get_contents() reads must NOT double-fire as PHP_SSRF_AND_TLS.'
        );

        // Explicit remote URLs passed to fopen() must not false-positive as path traversal
        $remoteFopen = new ScanTarget(
            'app/RemoteStreams.php',
            'app/RemoteStreams.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function openRemoteStreams() {
    $h1 = fopen('https://api.example.com/items/' . $_GET['id'], 'r');
    $h2 = fopen('http://api.example.com/items/' . $_GET['id'], 'r');
    $h3 = fopen('ftp://files.example.com/pub/' . $_GET['id'], 'r');
    $url = 'https://api.example.com/items/';
    $url = $url . $_GET['id'];
    $h4 = fopen($url, 'r');
    return [$h1, $h2, $h3, $h4];
}
PHP
        );
        $this->assertSame(
            [],
            $this->scanTargets([$remoteFopen], ['PHP_PATH_TRAVERSAL_LFI']),
            'fopen() with explicit http/https/ftp URL schemes must not false-positive as path traversal.'
        );

        // Local fopen() including file:// wrapper must still fire PHP_PATH_TRAVERSAL_LFI
        $localFopen = new ScanTarget(
            'app/LocalStreams.php',
            'app/LocalStreams.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function openLocalStreams() {
    $h1 = fopen('/var/www/uploads/' . $_GET['file'], 'r');
    $h2 = fopen('file:///var/www/uploads/' . $_GET['file'], 'r');
    return [$h1, $h2];
}
PHP
        );
        $this->assertCount(2, $this->scanTargets([$localFopen], ['PHP_PATH_TRAVERSAL_LFI']));

        // Flow-sensitive reassignment from local path to remote URL in the same scope partitions cleanly
        $mixedScope = new ScanTarget(
            'app/MixedReads.php',
            'app/MixedReads.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function mixedRead() {
    $target = storage_path('uploads');
    $local = file_get_contents($target . '/' . $_GET['file']);
    $target = $_GET['url'];
    $remote = file_get_contents($target);
    $protoRel = file_get_contents('//' . $_GET['host'] . '/feed');
    return [$local, $remote, $protoRel];
}
PHP
        );
        $this->assertCount(1, $this->scanTargets([$mixedScope], ['PHP_PATH_TRAVERSAL_LFI']));
        $this->assertCount(2, $this->scanTargets([$mixedScope], ['PHP_SSRF_AND_TLS']));
    }

    public function testNonFacadeFileClassesDoNotFalsePositiveWhileLaravelFileFacadeFires(): void
    {
        $nonFacade = new ScanTarget(
            'app/Http/Controllers/AppFileModelController.php',
            'app/Http/Controllers/AppFileModelController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use App\File;
use Illuminate\Http\Request;

class AppFileModelController
{
    public function index(Request $request)
    {
        $rows = File::get($request->input('cols'));
        File::delete($request->input('id'));
        File::put($request->input('key'), 'val');
        return $rows;
    }
}
PHP
        );
        $customNamespace = new ScanTarget(
            'app/Http/Controllers/MediaFileController.php',
            'app/Http/Controllers/MediaFileController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use App\Domain\Media\File;
use Illuminate\Http\Request;

class MediaFileController
{
    public function remove(Request $request)
    {
        File::delete($request->input('id'));
        File::get($request->input('cols'));
    }
}
PHP
        );
        $this->assertSame(
            [],
            $this->scanTargets([$nonFacade, $customNamespace], ['PHP_PATH_TRAVERSAL_LFI']),
            'Non-facade App\\File and custom namespaced File classes must not false-positive as Laravel File facade.'
        );

        $realFacade = new ScanTarget(
            'app/Http/Controllers/RealFileFacadeController.php',
            'app/Http/Controllers/RealFileFacadeController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Filesystem\Filesystem;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\File as Fs;

class RealFileFacadeController
{
    public function read(Request $request)
    {
        $f = $request->input('f');
        $a = File::get('/var/www/uploads/' . $f);
        $b = Fs::delete('/var/www/uploads/' . $f);
        $c = \File::get('/var/www/uploads/' . $f);
        $d = Filesystem::get('/var/www/uploads/' . $f);
        return [$a, $b, $c, $d];
    }
}
PHP
        );
        $globalRootFacade = new ScanTarget(
            'scripts/global_file.php',
            'scripts/global_file.php',
            TargetType::sourceFile(),
            'php',
            "<?php\nFile::get('/var/www/uploads/' . \$_GET['f']);\n"
        );
        $this->assertCount(4, $this->scanTargets([$realFacade], ['PHP_PATH_TRAVERSAL_LFI']));
        $this->assertCount(1, $this->scanTargets([$globalRootFacade], ['PHP_PATH_TRAVERSAL_LFI']));
    }

    public function testStrReplaceEllipsisAndDotNormalizationDoNotFalsePositive(): void
    {
        $safe = new ScanTarget(
            'app/Http/Controllers/TextNormalizeController.php',
            'app/Http/Controllers/TextNormalizeController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class TextNormalizeController
{
    public function normalize(Request $request)
    {
        $a = str_replace('...', '…', $request->input('bio'));
        $b = str_replace('..', '.', $request->input('slug'));
        $c = str_replace('...', '', $request->input('bio'));
        $d = str_ireplace('...', '…', $request->input('text'));
        $e = str_replace(['...', '..'], ['…', '.'], $request->input('slug'));
        $f = str_replace(['foo', '..'], ['', '.'], $request->input('slug'));
        return [$a, $b, $c, $d, $e, $f];
    }
}
PHP
        );
        $this->assertSame(
            [],
            $this->scanTargets([$safe], ['PHP_PATH_TRAVERSAL_LFI']),
            'Non-empty dot normalization and ellipsis str_replace() calls must produce 0 findings.'
        );

        $vuln = new ScanTarget(
            'app/Http/Controllers/WeakFilterController.php',
            'app/Http/Controllers/WeakFilterController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class WeakFilterController
{
    public function filter(Request $request)
    {
        $file = $request->input('file');
        $a = str_replace('../', '', $file);
        $b = str_replace('..', '', $file);
        $c = str_replace(['../', '..\\'], '', $file);
        $d = str_replace(['../', '..\\'], ['', ''], $file);
        $e = str_ireplace('./../', '', $file);
        $f = str_replace(['...', '../'], ['…', ''], $file);
        return [$a, $b, $c, $d, $e, $f];
    }
}
PHP
        );
        $this->assertCount(
            6,
            $this->scanTargets([$vuln], ['PHP_PATH_TRAVERSAL_LFI']),
            'Single-pass str_replace()/str_ireplace() stripping traversal sequences to empty string must still fire.'
        );
    }

    public function testSelfReassignedLocalPathVariablesDetectedWithoutRecursionOrSsrfDuplicate(): void
    {
        $vuln = new ScanTarget(
            'app/SelfReassignVuln.php',
            'app/SelfReassignVuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function readSelfReassignedHelper() {
    $path = storage_path('uploads');
    $path = $path . '/' . $_GET['file'];
    return file_get_contents($path);
}

function readSelfReassignedSuffix() {
    $path = '/var/www/uploads/' . $_GET['file'];
    $path = $path . '.pdf';
    return file_get_contents($path);
}

function readAssignConcatAndSelfReassign() {
    $path = storage_path('uploads');
    $path .= '/' . $_GET['file'];
    $path = $path . '.txt';
    return file_get_contents($path);
}

function containmentSelfReassigned() {
    $full = storage_path('uploads');
    $full = $full . '/' . $_GET['file'];
    if (str_starts_with($full, storage_path('uploads') . '/')) {
        return $full;
    }
    return null;
}
PHP
        );

        $traversalFindings = $this->scanTargets([$vuln], ['PHP_PATH_TRAVERSAL_LFI']);
        $this->assertCount(
            4,
            $traversalFindings,
            'All 3 self-reassigned local file_get_contents() paths and 1 self-reassigned unresolved containment must be detected.'
        );
        $this->assertSame(
            [],
            $this->scanTargets([$vuln], ['PHP_SSRF_AND_TLS']),
            'Self-reassigned local paths in file_get_contents() must NOT trigger bogus PHP_SSRF_AND_TLS findings.'
        );

        $safe = new ScanTarget(
            'app/SelfReassignSafe.php',
            'app/SelfReassignSafe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
function readSelfReassignedSafe() {
    $path = storage_path('uploads');
    $path = $path . '/' . basename($_GET['file']);
    $path = $path . '.pdf';
    return file_get_contents($path);
}
PHP
        );
        $this->assertSame([], $this->scanTargets([$safe], ['PHP_PATH_TRAVERSAL_LFI']));
        $this->assertSame([], $this->scanTargets([$safe], ['PHP_SSRF_AND_TLS']));
    }

    /**
     * @param list<ScanTarget> $targets
     * @param list<string> $onlyRules
     * @return list<Finding>
     */
    private function scanTargets(array $targets, array $onlyRules): array
    {
        $config = new Config(
            null,
            null,
            ['.'],
            true,
            2097152,
            [],
            [
                'forms-db' => true,
                'auth-access' => true,
                'secrets-config' => true,
                'php-laravel' => true,
                'vue-frontend' => true,
                'live-http' => true,
                'custom' => true,
            ],
            [],
            [],
            [],
            null,
            true,
            [],
            [],
            [],
            [],
            [],
            $onlyRules
        );

        $registry = DefaultRuleSet::createRegistry($config);

        return (new ScannerEngine($registry))->scan($targets, $config)->findings;
    }

    /**
     * @param array<string, mixed> $liveOverrides
     */
    private function liveConfig(array $liveOverrides): Config
    {
        return new Config(
            null,
            null,
            ['.'],
            true,
            2097152,
            [],
            [
                'forms-db' => true,
                'auth-access' => true,
                'secrets-config' => true,
                'php-laravel' => true,
                'vue-frontend' => true,
                'live-http' => true,
                'custom' => true,
            ],
            [],
            [],
            [],
            null,
            true,
            [],
            [],
            array_replace([
                'max_pages' => 5,
                'max_depth' => 0,
                'timeout' => 5,
                'rate_limit_ms' => 0,
                'check_sensitive_paths' => true,
                'scan_linked_scripts' => false,
                'check_reflected_xss' => false,
            ], $liveOverrides)
        );
    }

    private function findFreePort(): int
    {
        $sock = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($sock === false) {
            return 18977;
        }
        $name = stream_socket_get_name($sock, false);
        fclose($sock);

        if (is_string($name) && str_contains($name, ':')) {
            return (int) substr($name, strrpos($name, ':') + 1);
        }

        return 18977;
    }
}
