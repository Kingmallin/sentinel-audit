<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Rules\DefaultRuleSet;

final class LegacyPhpAndRatchetAuditTest extends TestCase
{
    public function testPlaintextPasswordPersistenceAndSqlComparison(): void
    {
        $vuln = new ScanTarget(
            'legacy/auth.php',
            'legacy/auth.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
// 1. Plaintext INSERT via $_POST['password']
$email = $_POST['email'];
$password = $_POST['password'];
$sql1 = "INSERT INTO user_info (email, password) VALUES ('$email', '$password')";

// 2. Plaintext UPDATE via escaped $_POST['pwd'] (escaping is NOT hashing)
$admin_password = mysqli_real_escape_string($con, $_POST['pwd']);
$sql2 = "UPDATE admin_info SET admin_password = '$admin_password' WHERE admin_id = 1";

// 3. Plaintext SELECT comparison via $_POST['pass']
$pass = $_POST['pass'];
$sql3 = "SELECT * FROM admin_info WHERE admin_email = '$email' AND admin_password = '$pass'";

// 4. Direct concatenation of $_POST['password'] into SELECT
mysqli_query($con, "SELECT * FROM users WHERE email = '$email' AND password = '" . $_POST['password'] . "'");

// 5. Multi-step .= SQL building with $user_pass
$user_pass = $_POST['user_pass'];
$sql5 = "SELECT * FROM users WHERE email = '$email'";
$sql5 .= " AND password = '$user_pass'";

// 6. Laravel $request->input('password') raw INSERT
function registerRaw(\Illuminate\Http\Request $request)
{
    $raw = $request->input('password');
    \Illuminate\Support\Facades\DB::insert("INSERT INTO users (email, password) VALUES ('a@b.com', '$raw')");
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_WEAK_CRYPTO_HASH']);
        $plaintextFindings = array_values(array_filter(
            $vulnFindings,
            static function (Finding $f): bool {
                return $f->severity->value === Severity::CRITICAL && $f->cwe === 'CWE-256';
            }
        ));

        $this->assertCount(6, $plaintextFindings, 'Expected all 6 plaintext password SQL persistence/comparison patterns to emit Critical CWE-256 findings.');
        foreach ($plaintextFindings as $f) {
            $this->assertStringContainsString('password_hash', $f->remediation);
            $this->assertStringContainsString('password_verify', $f->remediation);
        }

        // Safe counterparts: password_hash(), password_verify(), Hash::make(), Hash::check(), bcrypt() -> 0 findings
        $safe = new ScanTarget(
            'legacy/safe_auth.php',
            'legacy/safe_auth.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

$email = $_POST['email'];
$password = $_POST['password'];
$hash = password_hash($password, PASSWORD_DEFAULT);
$stmt = $pdo->prepare("INSERT INTO users (email, password) VALUES (?, ?)");
$stmt->execute([$email, $hash]);

$stmt2 = $pdo->prepare("SELECT id, password FROM users WHERE email = ?");
$stmt2->execute([$email]);
$row = $stmt2->fetch();
if ($row && password_verify($password, $row['password'])) {
    session_regenerate_id(true);
    $_SESSION['uid'] = $row['id'];
}

function safeLaravel(Request $request, $user)
{
    $hashed1 = Hash::make($request->input('password'));
    $hashed2 = bcrypt($request->input('password'));
    $sql = "INSERT INTO users (email, password) VALUES ('a@b.com', '$hashed1')";
    $sql2 = "UPDATE users SET password = '$hashed2' WHERE id = 1";
    return Hash::check($request->input('password'), $user->password) ? [$sql, $sql2] : null;
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['PHP_WEAK_CRYPTO_HASH']));

        // Already-hashed with md5() must ONLY trigger the weak-hash check (High CWE-328), NEVER double-flag as Critical CWE-256 plaintext
        $md5Only = new ScanTarget(
            'legacy/md5_auth.php',
            'legacy/md5_auth.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
$email = $_POST['email'];
$password = md5($_POST['password']);
$sql1 = "INSERT INTO users (email, password) VALUES ('$email', '$password')";

$pass2 = $_POST['password'];
$pass2 = md5($pass2);
$sql2 = "SELECT * FROM users WHERE email = '$email' AND password = '$pass2'";
PHP
        );

        $md5Findings = $this->scanTargets([$md5Only], ['PHP_WEAK_CRYPTO_HASH']);
        $this->assertNotEmpty($md5Findings, 'md5() on passwords must still be flagged as weak hash.');
        $doubleFlagged = array_values(array_filter(
            $md5Findings,
            static function (Finding $f): bool {
                return $f->cwe === 'CWE-256' || $f->severity->value === Severity::CRITICAL;
            }
        ));
        $this->assertSame([], $doubleFlagged, 'Already-md5-hashed passwords must NOT be double-flagged as Critical plaintext password storage.');
    }

    public function testPlaintextPaymentCardAndCvvPersistenceInSql(): void
    {
        $vuln = new ScanTarget(
            'checkout_process.php',
            'checkout_process.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
// 1. Raw mysqli_query INSERT storing cardnumber and cvv
mysqli_query($con, "INSERT INTO orders_info (user_id, cardname, cardnumber, expdate, cvv) VALUES ('$uid', '$name', '$card', '$exp', '$cvv')");

// 2. Raw PDO UPDATE storing card_number and cvv2
$pdo->query("UPDATE payments SET card_number = '$pan', cvv2 = '$code' WHERE id = $id");

// 3. Laravel DB::insert with placeholders storing cc_number and security_code
\Illuminate\Support\Facades\DB::insert("INSERT INTO billing (cc_number, security_code) VALUES (?, ?)", [$cc, $sec]);

// 4. Multi-step concatenated SQL storing credit_card_number and card_cvv
$sql = "INSERT INTO cards (credit_card_number, card_cvv) ";
$sql .= "VALUES ('" . $pan . "', '" . $cvc . "')";

// 5. Parameterized UPDATE writing cvc
$stmt = $pdo->prepare("UPDATE orders SET cvc = :cvc WHERE id = :id");
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_SENSITIVE_DATA_EXPOSURE']);
        $pciFindings = array_values(array_filter(
            $vulnFindings,
            static function (Finding $f): bool {
                return $f->severity->value === Severity::CRITICAL && $f->cwe === 'CWE-312';
            }
        ));

        $this->assertCount(5, $pciFindings, 'Expected all 5 PCI-DSS card PAN / CVV SQL persistence patterns to emit Critical CWE-312 findings.');

        // Safe counterparts: tokenized payment metadata & NULL/empty redaction cleanup -> 0 findings
        $safe = new ScanTarget(
            'checkout_tokenized.php',
            'checkout_tokenized.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
$stmt = $pdo->prepare("INSERT INTO payment_methods (user_id, payment_method_id, stripe_token, card_last4, card_brand, exp_month) VALUES (?, ?, ?, ?, ?, ?)");
$stmt->execute([$uid, $pmId, $stripeToken, $last4, $brand, $expMonth]);

mysqli_query($con, "UPDATE orders SET payment_method_id = '$pmId', card_last4 = '$last4', card_brand = '$brand', exp_month = '$expMonth' WHERE id = $id");

// Cleanup migration wiping legacy columns to NULL / empty string
$pdo->prepare("UPDATE orders_info SET cvv = NULL, card_number = '' WHERE id = ?")->execute([$id]);

// Read-only SELECT is not persisting card data
$pdo->prepare("SELECT card_last4, exp_month FROM payment_methods WHERE user_id = ?")->execute([$uid]);
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['PHP_SENSITIVE_DATA_EXPOSURE']));
    }

    public function testSessionFixationRawPhpAndLaravel(): void
    {
        // 1. Procedural raw PHP login verifying password_verify() without session_regenerate_id()
        $rawVuln1 = new ScanTarget(
            'login.php',
            'login.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
session_start();
if (isset($_POST['email'], $_POST['password'])) {
    $stmt = $pdo->prepare('SELECT id, password FROM users WHERE email = ?');
    $stmt->execute([$_POST['email']]);
    $user = $stmt->fetch();
    if ($user && password_verify($_POST['password'], $user['password'])) {
        $_SESSION['uid'] = $user['id'];
        $_SESSION['logged_in'] = true;
    }
}
PHP
        );

        // 2. Procedural raw PHP admin login checking SQL SELECT ... WHERE ... password without session_regenerate_id()
        $rawVuln2 = new ScanTarget(
            'admin/login.php',
            'admin/login.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
session_start();
$email = $_POST['email'];
$pass = md5($_POST['password']);
$res = mysqli_query($con, "SELECT * FROM admin_info WHERE admin_email = '$email' AND admin_password = '$pass'");
if ($row = mysqli_fetch_assoc($res)) {
    $_SESSION['admin_id'] = $row['admin_id'];
    $_SESSION['admin_name'] = $row['admin_name'];
}
PHP
        );

        // 3. Laravel Auth::attempt() and Auth::guard('admin')->attempt() without ->regenerate()
        $laravelVuln = new ScanTarget(
            'app/Http/Controllers/AuthController.php',
            'app/Http/Controllers/AuthController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class AuthController
{
    public function store(Request $request)
    {
        if (Auth::attempt($request->only('email', 'password'))) {
            return redirect()->intended('/dashboard');
        }
        return back();
    }

    public function adminSignIn(Request $request)
    {
        if (Auth::guard('admin')->attempt($request->only('email', 'password'))) {
            return redirect('/admin');
        }
        return back();
    }
}
PHP
        );

        foreach ([$rawVuln1, $rawVuln2] as $target) {
            $findings = $this->byCwe($this->scanTargets([$target], ['PHP_AUTH_SESSION_FLAW']), 'CWE-384');
            $this->assertCount(1, $findings, 'Expected 1 CWE-384 session fixation finding for ' . $target->relativePath);
            $this->assertSame(Severity::MEDIUM, $findings[0]->severity->value);
        }

        $laravelFindings = $this->byCwe($this->scanTargets([$laravelVuln], ['PHP_AUTH_SESSION_FLAW']), 'CWE-384');
        $this->assertCount(2, $laravelFindings, 'Expected 2 CWE-384 findings for Auth::attempt() and Auth::guard()->attempt() without regenerate().');
        foreach ($laravelFindings as $f) {
            $this->assertSame(Severity::MEDIUM, $f->severity->value);
        }

        // Safe counterparts: calling session_regenerate_id(true) or ->regenerate(), or stateless api guard -> 0 findings
        $rawSafe = new ScanTarget(
            'login_safe.php',
            'login_safe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
session_start();
if (isset($_POST['email'], $_POST['password'])) {
    $stmt = $pdo->prepare('SELECT id, password FROM users WHERE email = ?');
    $stmt->execute([$_POST['email']]);
    $user = $stmt->fetch();
    if ($user && password_verify($_POST['password'], $user['password'])) {
        session_regenerate_id(true);
        $_SESSION['uid'] = $user['id'];
    }
}
PHP
        );

        $laravelSafe = new ScanTarget(
            'app/Http/Controllers/SafeAuthController.php',
            'app/Http/Controllers/SafeAuthController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class SafeAuthController
{
    public function store(Request $request)
    {
        if (Auth::attempt($request->only('email', 'password'))) {
            $request->session()->regenerate();
            return redirect()->intended('/dashboard');
        }
        return back();
    }

    public function adminSignIn(Request $request)
    {
        if (Auth::guard('admin')->attempt($request->only('email', 'password'))) {
            session()->regenerate();
            return redirect('/admin');
        }
        return back();
    }

    public function apiToken(Request $request)
    {
        $token = Auth::guard('api')->attempt($request->only('email', 'password'));
        return ['token' => $token];
    }
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$rawSafe, $laravelSafe], ['PHP_AUTH_SESSION_FLAW']));
    }

    public function testDestructiveGetHandlersCsrf(): void
    {
        $vuln = new ScanTarget(
            'manage_items.php',
            'manage_items.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
if (isset($_GET['action']) && $_GET['action'] == 'delete') {
    $id = (int) $_GET['id'];
    mysqli_query($con, "DELETE FROM products WHERE product_id = $id");
}

if (isset($_GET['del_id'])) {
    $stmt = $pdo->prepare("DELETE FROM users WHERE id = ?");
    $stmt->execute([(int) $_GET['del_id']]);
}

if (isset($_GET['remove'])) {
    unlink('/var/www/uploads/' . basename($_GET['remove']));
}

if (isset($_GET['disable'])) {
    mysqli_query($con, "UPDATE users SET active = 0 WHERE id = " . (int) $_GET['disable']);
}

if (isset($_GET['purge_dir'])) {
    rmdir('/var/www/cache/' . basename($_GET['purge_dir']));
}

if (isset($_GET['drop_tmp'])) {
    mysqli_query($con, "DROP TABLE tmp_exports");
}
PHP
        );

        $vulnFindings = $this->byCwe($this->scanTargets([$vuln], ['PHP_AUTH_SESSION_FLAW']), 'CWE-352');
        $this->assertCount(6, $vulnFindings, 'Expected all 6 destructive $_GET handlers without CSRF verification to be flagged.');
        foreach ($vulnFindings as $f) {
            $this->assertSame(Severity::HIGH, $f->severity->value);
        }

        // Safe counterparts: $_POST handlers, read-only SELECT on $_GET, nested POST inside GET view, and CSRF-verified GET -> 0 findings
        $safe = new ScanTarget(
            'manage_items_safe.php',
            'manage_items_safe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
if (isset($_POST['delete'])) {
    $stmt = $pdo->prepare("DELETE FROM products WHERE product_id = ?");
    $stmt->execute([(int) $_POST['id']]);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_GET['id'])) {
    $stmt = $pdo->prepare("DELETE FROM products WHERE product_id = ?");
    $stmt->execute([(int) $_GET['id']]);
}

if (isset($_GET['id'])) {
    $stmt = $pdo->prepare("SELECT * FROM products WHERE product_id = ?");
    $stmt->execute([(int) $_GET['id']]);
    if (isset($_POST['confirm_delete'])) {
        $pdo->prepare("DELETE FROM products WHERE product_id = ?")->execute([(int) $_GET['id']]);
    }
}

if (isset($_GET['delete']) && hash_equals($_SESSION['csrf_token'], (string) ($_GET['csrf'] ?? ''))) {
    $pdo->prepare("DELETE FROM products WHERE product_id = ?")->execute([(int) $_GET['delete']]);
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['PHP_AUTH_SESSION_FLAW']));
    }

    public function testPreAuthAdminMutationsBeforeGuardInclude(): void
    {
        $vulnUploadInsert = new ScanTarget(
            'admin/add_products.php',
            'admin/add_products.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
session_start();
include("../db.php");

if (isset($_POST['btn_save'])) {
    move_uploaded_file($_FILES['picture']['tmp_name'], "../product_images/" . basename($_FILES['picture']['name']));
    $stmt = $pdo->prepare("INSERT INTO products (title) VALUES (?)");
    $stmt->execute([$_POST['title']]);
}

include "sidenav.php";
include "topheader.php";
PHP
        );

        $vulnDelete = new ScanTarget(
            'admin/manageuser.php',
            'admin/manageuser.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
include("../db.php");
if (isset($_POST['delete_user'])) {
    $pdo->prepare("DELETE FROM users WHERE id = ?")->execute([(int) $_POST['id']]);
}
include "auth.php";
PHP
        );

        $vulnUnlink = new ScanTarget(
            'admin_files.php',
            'admin_files.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
if (isset($_POST['remove_file'])) {
    unlink('/var/www/uploads/' . basename($_POST['file']));
}
require "session.php";
PHP
        );

        foreach ([$vulnUploadInsert, $vulnDelete, $vulnUnlink] as $t) {
            $findings = $this->byCwe($this->scanTargets([$t], ['PHP_AUTH_SESSION_FLAW']), 'CWE-862');
            $this->assertCount(1, $findings, 'Expected pre-auth admin mutation finding for ' . $t->relativePath);
            $this->assertSame(Severity::CRITICAL, $findings[0]->severity->value);
        }

        // Safe counterparts
        $safeAuthFirst = new ScanTarget(
            'admin/add_products_safe.php',
            'admin/add_products_safe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
include "auth.php";
include("../db.php");
if (isset($_POST['btn_save'])) {
    move_uploaded_file($_FILES['picture']['tmp_name'], "../product_images/" . basename($_FILES['picture']['name']));
    $pdo->prepare("INSERT INTO products (title) VALUES (?)")->execute([$_POST['title']]);
}
include "sidenav.php";
PHP
        );

        $safeSessionCheckFirst = new ScanTarget(
            'admin/manageuser_safe.php',
            'admin/manageuser_safe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
session_start();
if (!isset($_SESSION['admin_id'])) {
    header("Location: login.php");
    exit;
}
include("../db.php");
if (isset($_POST['delete_user'])) {
    $pdo->prepare("DELETE FROM users WHERE id = ?")->execute([(int) $_POST['id']]);
}
include "sidenav.php";
PHP
        );

        $safeReadOnly = new ScanTarget(
            'admin/orders_list.php',
            'admin/orders_list.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
include("../db.php");
$rows = $pdo->query("SELECT * FROM orders")->fetchAll();
include "sidenav.php";
PHP
        );

        $excludedRegister = new ScanTarget(
            'admin/register.php',
            'admin/register.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
include("../db.php");
if (isset($_POST['reg'])) {
    $pdo->prepare("INSERT INTO admin_info (email, password) VALUES (?, ?)")->execute([$_POST['email'], password_hash($_POST['password'], PASSWORD_DEFAULT)]);
}
include "header.php";
PHP
        );

        $this->assertSame([], $this->scanTargets([$safeAuthFirst, $safeSessionCheckFirst, $safeReadOnly, $excludedRegister], ['PHP_AUTH_SESSION_FLAW']));
    }

    public function testRatchetMessageComponentAuthAndBroadcast(): void
    {
        $vulnRatchet = new ScanTarget(
            'src/Chat.php',
            'src/Chat.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace MyApp;

use Ratchet\ConnectionInterface;
use Ratchet\MessageComponentInterface;

class Chat implements MessageComponentInterface
{
    protected $clients;

    public function __construct()
    {
        $this->clients = new \SplObjectStorage();
    }

    public function onOpen(ConnectionInterface $conn)
    {
        $this->clients->attach($conn);
        echo "New connection ({$conn->resourceId})\n";
    }

    public function onMessage(ConnectionInterface $from, $msg)
    {
        $data = json_decode($msg, true);
        $chat = new ChatModel();
        $chat->setUserId($data['userId']);
        $chat->saveChatMessage($data['msg']);

        foreach ($this->clients as $client) {
            if ($from !== $client) {
                $client->send($msg);
            }
        }
    }

    public function onClose(ConnectionInterface $conn)
    {
        $this->clients->detach($conn);
    }

    public function onError(ConnectionInterface $conn, \Exception $e)
    {
        $conn->close();
    }
}
PHP
        );

        $vulnFindings = $this->scanTargets([$vulnRatchet], ['PHP_AUTH_SESSION_FLAW']);
        $this->assertCount(3, $vulnFindings, 'Expected 3 findings: unauthenticated onOpen(), unscoped broadcast, and client-trusted userId.');

        $cweList = array_map(static function (Finding $f): ?string {
            return $f->cwe;
        }, $vulnFindings);
        $this->assertContains('CWE-306', $cweList);
        $this->assertContains('CWE-862', $cweList);
        foreach ($vulnFindings as $f) {
            $this->assertSame(Severity::HIGH, $f->severity->value);
        }

        // Safe counterpart: authenticated onOpen with close() + connection-bound $from->userId + scoped room map
        $safeRatchet = new ScanTarget(
            'src/SecureChat.php',
            'src/SecureChat.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace MyApp;

use Ratchet\ConnectionInterface;
use Ratchet\MessageComponentInterface;

class SecureChat implements MessageComponentInterface
{
    protected $clients;
    protected $rooms = [];

    public function __construct()
    {
        $this->clients = new \SplObjectStorage();
    }

    public function onOpen(ConnectionInterface $conn)
    {
        parse_str($conn->httpRequest->getUri()->getQuery(), $query);
        $user = $this->verifyToken($query['token'] ?? '');
        if ($user === null) {
            $conn->close();
            return;
        }
        $conn->userId = $user['id'];
        $conn->roomId = (int) ($query['room'] ?? 0);
        $this->clients->attach($conn);
        $this->rooms[$conn->roomId][$conn->resourceId] = $conn;
    }

    public function onMessage(ConnectionInterface $from, $msg)
    {
        $data = json_decode($msg, true);
        $chat = new ChatModel();
        $chat->setUserId($from->userId);
        $chat->saveChatMessage($data['msg'] ?? '');

        foreach ($this->rooms[$from->roomId] as $client) {
            if ($from !== $client) {
                $client->send(json_encode(['from' => $from->userId, 'msg' => $data['msg'] ?? '']));
            }
        }

        foreach ($this->clients as $client) {
            if ($client->roomId === $from->roomId && $client !== $from) {
                $client->send(json_encode(['from' => $from->userId, 'msg' => $data['msg'] ?? '']));
            }
        }
    }

    public function onClose(ConnectionInterface $conn)
    {
        $this->clients->detach($conn);
    }

    public function onError(ConnectionInterface $conn, \Exception $e)
    {
        $conn->close();
    }
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safeRatchet], ['PHP_AUTH_SESSION_FLAW']));
    }

    public function testFormSensitiveGetMethodOnsubmitFpFix(): void
    {
        $safeAjaxForms = new ScanTarget(
            'views/login_ajax.html',
            'views/login_ajax.html',
            TargetType::sourceFile(),
            'html',
            <<<'HTML'
<form onsubmit="return false" id="login">
    <input type="email" name="email">
    <input type="password" name="password">
    <button type="submit">Sign In</button>
</form>

<form onsubmit="submitLogin(this); return false;" id="signup">
    <input type="password" name="passwd">
</form>

<form onsubmit="event.preventDefault(); handleAjaxPost()">
    <input type="password" name="password">
</form>

<form method="POST" action="/login">
    <input type="password" name="password">
</form>
HTML
        );

        $this->assertSame([], $this->scanTargets([$safeAjaxForms], ['FORM_SENSITIVE_GET_METHOD']));

        $vulnForms = new ScanTarget(
            'views/login_get.html',
            'views/login_get.html',
            TargetType::sourceFile(),
            'html',
            <<<'HTML'
<form id="implicit_get" action="/login">
    <input type="password" name="password">
</form>

<form method="get" action="/login">
    <input type="password" name="password">
</form>

<form method="GET" onsubmit="return validateLogin()">
    <input type="password" name="password">
</form>

<form method="GET" onsubmit="if (!valid()) return false;">
    <input type="text" name="api_key">
</form>
HTML
        );

        $vulnFindings = $this->scanTargets([$vulnForms], ['FORM_SENSITIVE_GET_METHOD']);
        $this->assertCount(4, $vulnFindings, 'Genuine GET / implicit-GET / conditional-validator forms with sensitive fields must still be flagged.');
    }

    public function testDynamicDbQuerySessionAndRemoteAddrFpFix(): void
    {
        $safe = new ScanTarget(
            'legacy/cart_safe.php',
            'legacy/cart_safe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
session_start();
$ip_add = getenv('REMOTE_ADDR');
$server_ip = $_SERVER['REMOTE_ADDR'];
$uid = $_SESSION['uid'];

// Pure $_SESSION and REMOTE_ADDR interpolations (mysqli, PDO, Laravel DB)
mysqli_query($con, "SELECT * FROM cart WHERE user_id = '{$_SESSION['uid']}'");
mysqli_query($con, "DELETE FROM cart WHERE user_id = '$uid'");
mysqli_query($con, "SELECT * FROM cart WHERE ip_add = '$ip_add'");
mysqli_query($con, "SELECT * FROM cart WHERE ip_add = '$server_ip' AND user_id = '$uid'");
mysqli_query($con, "SELECT * FROM cart WHERE ip_add = '{$_SERVER['REMOTE_ADDR']}'");
$pdo->query("SELECT * FROM cart WHERE ip = '$server_ip' AND uid = '$uid'");
\Illuminate\Support\Facades\DB::select("SELECT * FROM cart WHERE user_id = '$uid'");
\Illuminate\Support\Facades\DB::table('visits')->whereRaw("ip = '$server_ip'")->get();

// Even if another $_SESSION key was assigned from $_POST earlier in the script, reading $_SESSION['uid'] alone is server-side
$_SESSION['last_note'] = $_POST['note'] ?? '';
$uid2 = $_SESSION['uid'];
mysqli_query($con, "SELECT * FROM cart WHERE user_id = '$uid2'");
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['PHP_DYNAMIC_DB_QUERY']));

        // Mixed queries and spoofable headers MUST STILL BE FLAGGED as Critical SQL injection!
        $vuln = new ScanTarget(
            'legacy/cart_vuln.php',
            'legacy/cart_vuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
session_start();
$uid = $_SESSION['uid'];
$ip = $_SERVER['REMOTE_ADDR'];
$pid = $_POST['proId'];
$fwd = $_SERVER['HTTP_X_FORWARDED_FOR'];
$envFwd = getenv('HTTP_X_FORWARDED_FOR');

// 1. Mixed $_SESSION + $_POST
mysqli_query($con, "DELETE FROM cart WHERE user_id = '$uid' AND p_id = '$pid'");

// 2. Mixed $_SESSION + $_GET
$pdo->query("SELECT * FROM cart WHERE user_id = '{$_SESSION['uid']}' AND id = '{$_GET['id']}'");

// 3. Mixed REMOTE_ADDR + $_COOKIE
mysqli_query($con, "SELECT * FROM cart WHERE ip = '$ip' AND cid = '{$_COOKIE['cart_id']}'");

// 4. Spoofable $_SERVER['HTTP_X_FORWARDED_FOR']
mysqli_query($con, "SELECT * FROM cart WHERE ip_add = '$fwd'");

// 5. Spoofable getenv('HTTP_X_FORWARDED_FOR')
mysqli_query($con, "SELECT * FROM cart WHERE ip_add = '$envFwd'");

// 6. Mixed $_SESSION + $_POST in DB::select
\Illuminate\Support\Facades\DB::select("SELECT * FROM cart WHERE user_id = '$uid' AND p_id = '$pid'");

// 7. Mixed REMOTE_ADDR + $_GET in whereRaw
\Illuminate\Support\Facades\DB::table('cart')->whereRaw("ip = '$ip' AND id = '{$_GET['id']}'")->get();
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_DYNAMIC_DB_QUERY']);
        $this->assertCount(7, $vulnFindings, 'Queries mixing $_SESSION/REMOTE_ADDR with untrusted input or using spoofable HTTP headers MUST still be flagged.');
        foreach ($vulnFindings as $f) {
            $this->assertSame(Severity::CRITICAL, $f->severity->value);
        }
    }

    public function testDynamicDbQueryRound2SqliRegressionFixes(): void
    {
        $vuln = new ScanTarget(
            'legacy/sqli_regressions.php',
            'legacy/sqli_regressions.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
session_start();

// 1. Poisoned $_SESSION['search'] written from $_GET in same scope
$_SESSION['search'] = $_GET['q'];
mysqli_query($con, "SELECT * FROM products WHERE name = '{$_SESSION['search']}'");

// 2. Poisoned $_SESSION['filter'] written from $_POST via variable
$f = $_POST['filter'];
$_SESSION['filter'] = $f;
$filter = $_SESSION['filter'];
$pdo->query("SELECT * FROM products WHERE category = '$filter'");

// 3. Poisoned $_SESSION['pref'] written from $_COOKIE used in Laravel DB::select
$_SESSION['pref'] = $_COOKIE['pref'];
\Illuminate\Support\Facades\DB::select("SELECT * FROM prefs WHERE code = '{$_SESSION['pref']}'");

// 4. Dynamic $_SESSION[$key] lookup is NOT safe
$key = $_GET['k'];
mysqli_query($con, "SELECT * FROM items WHERE val = '{$_SESSION[$key]}'");

// 4b. Dynamic $_SESSION[$k] = $_POST['x'] poisons subsequent $_SESSION['uid'] read
$_SESSION[$key] = $_POST['x'];
mysqli_query($con, "SELECT * FROM items WHERE uid = '{$_SESSION['uid']}'");

// 5. max() / min() with tainted string returns raw attacker SQLi payload
$m1 = max($_GET['a'], '0');
mysqli_query($con, "SELECT * FROM items WHERE name = '$m1'");
$m2 = min($_GET['b'], 'z');
mysqli_query($con, "SELECT * FROM items WHERE name = '$m2'");

// 6. date() / gmdate() with attacker-controlled format string
$d1 = date($_GET['fmt']);
mysqli_query($con, "SELECT * FROM logs WHERE created = '$d1'");
$d2 = gmdate($_GET['fmt2']);
mysqli_query($con, "SELECT * FROM logs WHERE created = '$d2'");

// 7. Overwritten `for` loop counter (direct & conditional)
for ($i = 0; $i < 10; $i++) {
    $i = $_GET['id'];
    mysqli_query($con, "SELECT * FROM items WHERE id = '$i'");
}
for ($j = 0; $j < 10; $j++) {
    if (!empty($_GET['override'])) {
        $j = $_GET['id2'];
    }
    mysqli_query($con, "SELECT * FROM items WHERE id = '$j'");
}

// 8. String ++ (`PreInc`/`PostInc`) preserves attacker SQLi payloads in PHP
$s1 = $_GET['s1'];
mysqli_query($con, "SELECT * FROM users WHERE name = '" . (++$s1) . "'");
$s2 = $_GET['s2'];
$t2 = $s2++;
mysqli_query($con, "SELECT * FROM users WHERE name = '$t2'");
PHP
        );

        $vulnFindings = $this->scanTargets([$vuln], ['PHP_DYNAMIC_DB_QUERY']);
        $this->assertCount(13, $vulnFindings, 'All 13 Round-2 regressed SQLi cases (poisoned $_SESSION, dynamic $_SESSION[$k] read/write, max/min, dynamic date/gmdate, overwritten for-loop vars, string ++) MUST be flagged.');
        foreach ($vulnFindings as $f) {
            $this->assertSame(Severity::CRITICAL, $f->severity->value);
        }

        // Safe counterparts must still emit 0 findings
        $safe = new ScanTarget(
            'legacy/sqli_regressions_safe.php',
            'legacy/sqli_regressions_safe.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
session_start();
$_SESSION['search'] = $_GET['q'];
$uid = $_SESSION['uid'];
$today = date('Y-m-d');
$utc = gmdate('Y-m-d H:i:s', time());
$ts = microtime(true);
$cnt = intval($_GET['c']);
$n = 0;
$limit1 = max(1, (int) $_GET['limit']);
$limit2 = min(100, max(1, (int) $_GET['limit']));
$limit3 = max(1, intval($_GET['limit']));
$limit4 = max(1, count($items));
$clamped = max(1, (int) $_GET['limit']);
$clamped = min(50, $clamped);

mysqli_query($con, "SELECT * FROM cart WHERE user_id = '$uid'");
mysqli_query($con, "SELECT * FROM logs WHERE day = '$today' AND utc = '$utc' AND ts = '$ts' AND cnt = $cnt");
mysqli_query($con, "SELECT * FROM items WHERE seq = " . (++$n));
mysqli_query($con, "SELECT * FROM posts LIMIT " . $limit1);
mysqli_query($con, "SELECT * FROM posts LIMIT " . $limit2);
\Illuminate\Support\Facades\DB::select("SELECT * FROM posts LIMIT " . $limit3);
mysqli_query($con, "SELECT * FROM posts LIMIT " . $limit4);
mysqli_query($con, "SELECT * FROM posts LIMIT " . $clamped);

for ($i = 0; $i < 5; $i++) {
    mysqli_query($con, "SELECT * FROM items WHERE id = $i");
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safe], ['PHP_DYNAMIC_DB_QUERY']));

        // Numeric-looking max/min with ANY non-numeric tainted arg or single-array arg MUST still be flagged
        $vulnMaxMin = new ScanTarget(
            'legacy/sqli_max_min_vuln.php',
            'legacy/sqli_max_min_vuln.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
$v1 = max($_GET['a'], 0);
mysqli_query($con, "SELECT * FROM posts LIMIT " . $v1);
$v2 = max($_GET['arr']);
mysqli_query($con, "SELECT * FROM posts LIMIT " . $v2);
$v3 = min(100, ...$_GET['limits']);
mysqli_query($con, "SELECT * FROM posts LIMIT " . $v3);
PHP
        );

        $this->assertCount(3, $this->scanTargets([$vulnMaxMin], ['PHP_DYNAMIC_DB_QUERY']));
    }

    public function testAuthSessionScopeVerifiesCredentialsNoRedosOnLargeFile(): void
    {
        // 55KB+ PHP file containing SELECT and hundreds of repeated WHERE clauses (previously triggered ReDoS / PREG_BACKTRACK_LIMIT_ERROR)
        $chunks = ["<?php\nsession_start();\n\$q = 'SELECT id FROM items';\n"];
        for ($i = 0; $i < 700; $i++) {
            $chunks[] = sprintf("\$w%d = ' WHERE col_%d = %d AND status = 1 AND tenant = 7 AND category = 9 ';\n", $i, $i, $i);
        }
        $chunks[] = "\$_SESSION['uid'] = 1;\n";
        $largeContent = implode('', $chunks);
        $this->assertGreaterThan(50000, strlen($largeContent));

        $largeTarget = new ScanTarget(
            'legacy/large_no_redos.php',
            'legacy/large_no_redos.php',
            TargetType::sourceFile(),
            'php',
            $largeContent
        );

        // Also test a single 55KB SQL string with SELECT + repeated WHERE clauses and no password column
        $singleStrContent = "<?php\nsession_start();\n\$sql = 'SELECT id FROM items"
            . str_repeat(' WHERE col = 1 AND status = 2 AND tenant = 3 ', 1300)
            . "';\n\$_SESSION['uid'] = 1;\n";
        $this->assertGreaterThan(50000, strlen($singleStrContent));
        $singleStrTarget = new ScanTarget(
            'legacy/single_string_no_redos.php',
            'legacy/single_string_no_redos.php',
            TargetType::sourceFile(),
            'php',
            $singleStrContent
        );

        $start = microtime(true);
        $findings = $this->scanTargets([$largeTarget, $singleStrTarget], ['PHP_AUTH_SESSION_FLAW']);
        $elapsedMs = (microtime(true) - $start) * 1000.0;

        $this->assertSame([], $findings);
        $this->assertSame(PREG_NO_ERROR, preg_last_error(), 'Regex must not trigger PREG_BACKTRACK_LIMIT_ERROR.');
        $this->assertLessThan(2000.0, $elapsedMs, '50KB+ file scans should complete rapidly without ReDoS backtracking.');

        // Genuine multi-step SELECT ... WHERE ... password login without session_regenerate_id MUST still be flagged
        $multiStepLogin = new ScanTarget(
            'legacy/multistep_login.php',
            'legacy/multistep_login.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
session_start();
$sql = "SELECT * FROM users ";
$sql .= "WHERE email = ? AND password = ?";
$stmt = $pdo->prepare($sql);
$stmt->execute([$_POST['email'], $_POST['pass']]);
if ($row = $stmt->fetch()) {
    $_SESSION['uid'] = $row['id'];
}
PHP
        );

        $loginFindings = $this->byCwe($this->scanTargets([$multiStepLogin], ['PHP_AUTH_SESSION_FLAW']), 'CWE-384');
        $this->assertCount(1, $loginFindings);
    }

    public function testLaravelBreezeFormRequestSessionFixationFpFix(): void
    {
        $breezeFormRequest = new ScanTarget(
            'app/Http/Requests/Auth/LoginRequest.php',
            'app/Http/Requests/Auth/LoginRequest.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Requests\Auth;

use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Support\Facades\Auth;

class LoginRequest extends FormRequest
{
    public function authenticate(): void
    {
        if (!Auth::attempt($this->only('email', 'password'), $this->boolean('remember'))) {
            throw new \RuntimeException('Failed');
        }
    }
}

class FqcnLoginRequest extends \Illuminate\Foundation\Http\FormRequest
{
    public function authenticate(): void
    {
        if (!Auth::guard('web')->attempt($this->only('email', 'password'))) {
            throw new \RuntimeException('Failed');
        }
    }
}
PHP
        );

        $this->assertSame([], $this->byCwe($this->scanTargets([$breezeFormRequest], ['PHP_AUTH_SESSION_FLAW']), 'CWE-384'));

        // Breeze-style controller calling $request->authenticate() WITH $request->session()->regenerate() -> SAFE (0 findings)
        $safeBreezeController = new ScanTarget(
            'app/Http/Controllers/Auth/AuthenticatedSessionController.php',
            'app/Http/Controllers/Auth/AuthenticatedSessionController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers\Auth;

use App\Http\Controllers\Controller;
use App\Http\Requests\Auth\LoginRequest;

class AuthenticatedSessionController extends Controller
{
    public function store(LoginRequest $request)
    {
        $request->authenticate();
        $request->session()->regenerate();
        return redirect()->intended('/dashboard');
    }
}
PHP
        );
        $this->assertSame([], $this->byCwe($this->scanTargets([$breezeFormRequest, $safeBreezeController], ['PHP_AUTH_SESSION_FLAW']), 'CWE-384'));

        // Breeze-style controller calling $request->authenticate() WITHOUT session regeneration -> MUST FLAG CWE-384
        $vulnBreezeController = new ScanTarget(
            'app/Http/Controllers/Auth/UnsafeAuthenticatedSessionController.php',
            'app/Http/Controllers/Auth/UnsafeAuthenticatedSessionController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers\Auth;

use App\Http\Controllers\Controller;
use App\Http\Requests\Auth\LoginRequest;

class UnsafeAuthenticatedSessionController extends Controller
{
    public function store(LoginRequest $request)
    {
        $request->authenticate();
        return redirect('/dashboard');
    }
}
PHP
        );
        $breezeMissingRegen = $this->byCwe($this->scanTargets([$breezeFormRequest, $vulnBreezeController], ['PHP_AUTH_SESSION_FLAW']), 'CWE-384');
        $this->assertCount(1, $breezeMissingRegen, 'Controller calling authenticating FormRequest without ->regenerate() must be flagged for CWE-384.');
        $this->assertSame('app/Http/Controllers/Auth/UnsafeAuthenticatedSessionController.php', $breezeMissingRegen[0]->target);

        // Consecutive scans reusing the same rule/engine instance must not hit stale FormRequest cache entries on spl_object_id reuse
        $safeSelfRegenRequest = new ScanTarget(
            'app/Http/Requests/Auth/LoginRequest.php',
            'app/Http/Requests/Auth/LoginRequest.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Requests\Auth;

use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Support\Facades\Auth;

class LoginRequest extends FormRequest
{
    public function authenticate(): void
    {
        if (Auth::attempt($this->only('email', 'password'))) {
            $this->session()->regenerate();
        }
    }
}
PHP
        );
        $sharedEngine = new ScannerEngine(DefaultRuleSet::createRegistry());
        $sharedCfg = Config::fromArray(['only_rules' => ['PHP_AUTH_SESSION_FLAW']]);
        $firstRun = $this->byCwe($sharedEngine->scan([$safeSelfRegenRequest, $vulnBreezeController], $sharedCfg)->findings, 'CWE-384');
        $this->assertSame([], $firstRun);
        $secondRun = $this->byCwe($sharedEngine->scan([$breezeFormRequest, $vulnBreezeController], $sharedCfg)->findings, 'CWE-384');
        $this->assertCount(1, $secondRun, 'Reusing ScannerEngine across consecutive scans must not serve stale FormRequest auth cache.');

        // Controllers extending Controller calling Auth::attempt() without ->regenerate() MUST STILL BE FLAGGED
        $controller = new ScanTarget(
            'app/Http/Controllers/LoginController.php',
            'app/Http/Controllers/LoginController.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class LoginController extends Controller
{
    public function login(Request $request)
    {
        if (Auth::attempt($request->only('email', 'password'))) {
            return redirect('/dashboard');
        }
        return back();
    }
}
PHP
        );

        $ctrlFindings = $this->byCwe($this->scanTargets([$controller], ['PHP_AUTH_SESSION_FLAW']), 'CWE-384');
        $this->assertCount(1, $ctrlFindings);
    }

    public function testLegacyAdminPrgAndAuthGuardMethodFpFix(): void
    {
        $safeMethodGuard = new ScanTarget(
            'admin/settings.php',
            'admin/settings.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
$auth->requireAdmin();
if (isset($_POST['save'])) {
    $pdo->prepare("UPDATE settings SET val = ?")->execute([$_POST['val']]);
    header("Location: settings.php?saved=1");
    exit;
}
include "auth.php";
PHP
        );

        $safeStaticGuard = new ScanTarget(
            'admin/users.php',
            'admin/users.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
AdminAuth::check();
if (isset($_POST['delete'])) {
    $pdo->prepare("DELETE FROM users WHERE id = ?")->execute([(int) $_POST['id']]);
}
include "sidenav.php";
PHP
        );

        $safePrgLayoutInclude = new ScanTarget(
            'admin/edit_item.php',
            'admin/edit_item.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
require_once "../bootstrap.php";
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $pdo->prepare("UPDATE items SET title = ? WHERE id = ?")->execute([$_POST['title'], (int) $_POST['id']]);
    header("Location: edit_item.php?ok=1");
    exit;
}
include "header.php";
include "navbar.php";
include "layout.php";
include "footer.php";
PHP
        );

        $safePrgUnseenSidenav = new ScanTarget(
            'admin/edit_post.php',
            'admin/edit_post.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
if (isset($_POST['save'])) {
    $pdo->prepare("UPDATE posts SET body = ? WHERE id = ?")->execute([$_POST['body'], 1]);
    header("Location: posts.php");
    exit;
}
include "sidenav.php";
PHP
        );

        $this->assertSame(
            [],
            $this->byCwe(
                $this->scanTargets([$safeMethodGuard, $safeStaticGuard, $safePrgLayoutInclude, $safePrgUnseenSidenav], ['PHP_AUTH_SESSION_FLAW']),
                'CWE-862'
            )
        );

        // When sibling `header.php` EXISTS in context and actually performs a $_SESSION redirect/exit check, mutating before it MUST be flagged
        $guardHeader = new ScanTarget(
            'admin/header.php',
            'admin/header.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
session_start();
if (!isset($_SESSION['admin_id'])) {
    header('Location: login.php');
    exit;
}
PHP
        );
        $vulnBeforeGuardHeader = new ScanTarget(
            'admin/delete_item.php',
            'admin/delete_item.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
if (isset($_POST['delete'])) {
    $pdo->prepare("DELETE FROM items WHERE id = ?")->execute([(int) $_POST['id']]);
}
include "header.php";
PHP
        );

        $ctxFindings = $this->byCwe(
            $this->scanTargets([$guardHeader, $vulnBeforeGuardHeader], ['PHP_AUTH_SESSION_FLAW']),
            'CWE-862'
        );
        $this->assertCount(1, $ctxFindings, 'Mutating before a context-verified auth-guard header.php MUST still be flagged.');

        // Conversely, when sibling `sidenav.php` EXISTS in context and is pure HTML (only echoes username, no redirect/exit), emit 0 findings
        $pureHtmlSidenav = new ScanTarget(
            'admin/sidenav.php',
            'admin/sidenav.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<aside>Welcome <?= htmlspecialchars($_SESSION['admin_name'] ?? 'Admin') ?></aside>
PHP
        );
        $pageWithHtmlSidenav = new ScanTarget(
            'admin/create_item.php',
            'admin/create_item.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
if (isset($_POST['save'])) {
    $pdo->prepare("INSERT INTO items (name) VALUES (?)")->execute([$_POST['name']]);
}
include "sidenav.php";
PHP
        );

        $this->assertSame(
            [],
            $this->byCwe(
                $this->scanTargets([$pureHtmlSidenav, $pageWithHtmlSidenav], ['PHP_AUTH_SESSION_FLAW']),
                'CWE-862'
            )
        );
    }

    public function testRatchetOnMessageUserIdSpoofingFnFix(): void
    {
        // Unrelated `$from->user->touch()` + `if ($from !== $client)` MUST NOT suppress client `$data['userId']` spoofing!
        $vulnSpoof = new ScanTarget(
            'src/TouchAndSpoofChat.php',
            'src/TouchAndSpoofChat.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace MyApp;

use Ratchet\ConnectionInterface;
use Ratchet\MessageComponentInterface;

class TouchAndSpoofChat implements MessageComponentInterface
{
    protected $clients;

    public function onOpen(ConnectionInterface $conn)
    {
        if (!$this->verifyToken($conn->httpRequest->getHeader('Authorization'))) {
            $conn->close();
            return;
        }
        $this->clients->attach($conn);
    }

    public function onMessage(ConnectionInterface $from, $msg)
    {
        $from->user->touch();
        $data = json_decode($msg, true);
        $chat = new ChatModel();
        $chat->setUserId($data['userId']);
        $chat->saveChatMessage($data['msg']);

        foreach ($this->clients as $client) {
            if ($client->roomId === $from->roomId && $from !== $client) {
                $client->send($msg);
            }
        }
    }

    public function onClose(ConnectionInterface $conn) {}
    public function onError(ConnectionInterface $conn, \Exception $e) {}
}
PHP
        );

        $spoofFindings = $this->byCwe($this->scanTargets([$vulnSpoof], ['PHP_AUTH_SESSION_FLAW']), 'CWE-862');
        $this->assertCount(1, $spoofFindings, 'Unverified $data["userId"] must still be flagged even when $from->user->touch() and $from !== $client coexist.');

        // Safe: actually verifies `$data['userId']` against `$from->user->id`, or overwrites `$data['userId']` from `$from->userId`
        $safeVerified = new ScanTarget(
            'src/VerifiedIdentityChat.php',
            'src/VerifiedIdentityChat.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
namespace MyApp;

use Ratchet\ConnectionInterface;
use Ratchet\MessageComponentInterface;

class VerifiedIdentityChat implements MessageComponentInterface
{
    protected $clients;

    public function onOpen(ConnectionInterface $conn)
    {
        if (!$this->verifyToken($conn->httpRequest->getHeader('Authorization'))) {
            $conn->close();
            return;
        }
        $this->clients->attach($conn);
    }

    public function onMessage(ConnectionInterface $from, $msg)
    {
        $data = json_decode($msg, true);
        if ((int) ($data['userId'] ?? 0) !== (int) $from->user->id) {
            return;
        }
        $chat = new ChatModel();
        $chat->setUserId($data['userId']);
        $chat->saveChatMessage($data['msg']);
    }

    public function onClose(ConnectionInterface $conn) {}
    public function onError(ConnectionInterface $conn, \Exception $e) {}
}

class OverwrittenIdentityChat implements MessageComponentInterface
{
    protected $clients;

    public function onOpen(ConnectionInterface $conn)
    {
        if (!$this->verifyToken($conn->httpRequest->getHeader('Authorization'))) {
            $conn->close();
            return;
        }
        $this->clients->attach($conn);
    }

    public function onMessage(ConnectionInterface $from, $msg)
    {
        $data = json_decode($msg, true);
        $data['userId'] = $from->userId;
        $chat = new ChatModel();
        $chat->setUserId($data['userId']);
        $chat->saveChatMessage($data['msg']);
    }

    public function onClose(ConnectionInterface $conn) {}
    public function onError(ConnectionInterface $conn, \Exception $e) {}
}
PHP
        );

        $this->assertSame([], $this->scanTargets([$safeVerified], ['PHP_AUTH_SESSION_FLAW']));
    }

    public function testDestructiveGetCsrfOrBranchFnAndEarlyExitPostGuardFpFixes(): void
    {
        $vuln = new ScanTarget(
            'legacy/get_csrf_or.php',
            'legacy/get_csrf_or.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
// 1. Disjunction `||` still allows entry via GET!
if (isset($_GET['delete']) || isset($_POST['delete'])) {
    $id = (int) ($_GET['delete'] ?? $_POST['delete']);
    mysqli_query($con, "DELETE FROM items WHERE id = $id");
}

// 2. REQUEST_METHOD === POST weakened by `|| isset($_GET[...])`
if ($_SERVER['REQUEST_METHOD'] === 'POST' || isset($_GET['remove'])) {
    unlink('/tmp/uploads/' . basename($_GET['remove'] ?? 'x'));
}

// 3. Non-terminating POST check inside GET branch does NOT block the DELETE
if (isset($_GET['purge'])) {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        echo 'Please use POST';
    }
    $pdo->prepare("DELETE FROM cache_entries WHERE id = ?")->execute([(int) $_GET['purge']]);
}
PHP
        );

        $vulnFindings = $this->byCwe($this->scanTargets([$vuln], ['PHP_AUTH_SESSION_FLAW']), 'CWE-352');
        $this->assertCount(3, $vulnFindings, 'Disjunctive GET||POST handlers and non-terminating POST checks must still be flagged as CWE-352.');

        $safe = new ScanTarget(
            'legacy/get_csrf_guarded.php',
            'legacy/get_csrf_guarded.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
// 1. Early-exit POST guard inside $_GET branch (exit)
if (isset($_GET['action']) && $_GET['action'] === 'delete') {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        exit;
    }
    $pdo->prepare("DELETE FROM items WHERE id = ?")->execute([(int) $_GET['id']]);
}

// 2. Early-exit POST guard inside $_GET branch (die / return)
if (isset($_GET['remove_id'])) {
    if ($_SERVER['REQUEST_METHOD'] != 'POST') {
        die('Method Not Allowed');
    }
    unlink('/tmp/uploads/' . basename($_GET['remove_id']));
}

function handleDelete($pdo)
{
    if (isset($_GET['id'])) {
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
            return;
        }
        $pdo->prepare("DELETE FROM items WHERE id = ?")->execute([(int) $_GET['id']]);
    }
}
PHP
        );

        $this->assertSame([], $this->byCwe($this->scanTargets([$safe], ['PHP_AUTH_SESSION_FLAW']), 'CWE-352'));
    }

    public function testFormSensitiveGetMethodConditionalOnsubmitStillFlagged(): void
    {
        $vuln = new ScanTarget(
            'views/conditional_onsubmit.html',
            'views/conditional_onsubmit.html',
            TargetType::sourceFile(),
            'html',
            <<<'HTML'
<form method="GET" onsubmit="if (!valid()) { event.preventDefault(); }">
    <input type="password" name="password">
</form>

<form method="GET" onsubmit="if (!valid()) { showError(); return false; }">
    <input type="password" name="password">
</form>

<form method="GET" onsubmit="if (!valid()) event.preventDefault();">
    <input type="password" name="password">
</form>

<form method="GET" onsubmit="valid() ? true : event.preventDefault()">
    <input type="password" name="password">
</form>

<form method="GET" onsubmit="if (legacy) { return true; } return false;">
    <input type="password" name="password">
</form>
HTML
        );

        $findings = $this->scanTargets([$vuln], ['FORM_SENSITIVE_GET_METHOD']);
        $this->assertCount(5, $findings, 'Conditional onsubmit validators gating preventDefault()/return false MUST still be flagged.');

        $safe = new ScanTarget(
            'views/unconditional_onsubmit.html',
            'views/unconditional_onsubmit.html',
            TargetType::sourceFile(),
            'html',
            <<<'HTML'
<form onsubmit="e.preventDefault(); if (valid()) { sendAjax(); }">
    <input type="password" name="password">
</form>

<form onsubmit="if (!valid()) { showError(); } return false;">
    <input type="password" name="password">
</form>
HTML
        );

        $this->assertSame([], $this->scanTargets([$safe], ['FORM_SENSITIVE_GET_METHOD']));
    }

    public function testPciSecurityCodeContextAndAccumulatedSqlDeduplication(): void
    {
        // 1. Non-payment tables storing `security_code` (2FA / email verification) must emit 0 PCI findings
        $nonPaymentSecurityCode = new ScanTarget(
            'legacy/two_factor.php',
            'legacy/two_factor.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
$pdo->prepare("INSERT INTO two_factor_tokens (user_id, security_code) VALUES (?, ?)")->execute([$uid, $otp]);
$pdo->prepare("UPDATE email_verifications SET security_code = ? WHERE user_id = ?")->execute([$code, $uid]);
PHP
        );

        $this->assertSame([], $this->scanTargets([$nonPaymentSecurityCode], ['PHP_SENSITIVE_DATA_EXPOSURE']));

        // 2. Payment/card tables storing `security_code` MUST still be flagged, and accumulated `.=` SQL must emit ONCE per query variable
        $pciAccumulated = new ScanTarget(
            'legacy/checkout_accumulated.php',
            'legacy/checkout_accumulated.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
// Query A: payment table with security_code -> 1 finding
$pdo->prepare("INSERT INTO payment_cards (user_id, security_code) VALUES (?, ?)")->execute([$uid, $cvv]);

// Query B: accumulated `.=` starting with cvv -> must emit EXACTLY 1 finding (not 4)
$sql = "UPDATE orders SET cvv = '$cvv'";
$sql .= " WHERE id = '$id'";
$sql .= " AND active = 1";
$sql .= " LIMIT 1";

// Query C: accumulated `.=` where VALUES appears on line 2, followed by ON DUPLICATE KEY -> must emit EXACTLY 1 finding (not 2)
$sql2 = "INSERT INTO cards (credit_card_number, card_cvv) ";
$sql2 .= "VALUES ('$pan', '$cvv')";
$sql2 .= " ON DUPLICATE KEY UPDATE updated_at = NOW()";
PHP
        );

        $pciFindings = $this->byCwe($this->scanTargets([$pciAccumulated], ['PHP_SENSITIVE_DATA_EXPOSURE']), 'CWE-312');
        $this->assertCount(3, $pciFindings, 'Expected exactly 3 PCI findings (1 per vulnerable query, deduplicated across subsequent `.=` lines).');

        // 3. Accumulated `.=` plaintext password SQL in PhpWeakCryptoHashRule must emit ONCE per query variable
        $pwdAccumulated = new ScanTarget(
            'legacy/pwd_accumulated.php',
            'legacy/pwd_accumulated.php',
            TargetType::sourceFile(),
            'php',
            <<<'PHP'
<?php
$email = $_POST['email'];
$pass = $_POST['password'];

// Query 1: password introduced on `.=` line 2, followed by 2 unrelated `.=` lines -> EXACTLY 1 finding
$sql = "SELECT * FROM users WHERE email = '$email'";
$sql .= " AND password = '$pass'";
$sql .= " AND active = 1";
$sql .= " LIMIT 1";

// Query 2: password introduced on initial Assign, followed by 2 unrelated `.=` lines -> EXACTLY 1 finding
$sql2 = "SELECT * FROM users WHERE password = '$pass'";
$sql2 .= " AND active = 1";
$sql2 .= " LIMIT 1";

// Query 3: reusing `$sql` with a fresh Assign for a second distinct vulnerable query -> EXACTLY 1 finding
$sql = "UPDATE users SET password = '$pass'";
$sql .= " WHERE id = 1";
PHP
        );

        $pwdFindings = $this->byCwe($this->scanTargets([$pwdAccumulated], ['PHP_WEAK_CRYPTO_HASH']), 'CWE-256');
        $this->assertCount(3, $pwdFindings, 'Expected exactly 3 CWE-256 findings (1 per distinct vulnerable query, deduplicated across subsequent `.=` lines).');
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
     * @param list<Finding> $findings
     * @return list<Finding>
     */
    private function byCwe(array $findings, string $cwe): array
    {
        return array_values(array_filter(
            $findings,
            static function (Finding $f) use ($cwe): bool {
                return $f->cwe === $cwe;
            }
        ));
    }
}
