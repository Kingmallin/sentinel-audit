<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BinaryOp\BooleanOr;
use PhpParser\Node\Expr\BinaryOp\Equal;
use PhpParser\Node\Expr\BinaryOp\Identical;
use PhpParser\Node\Expr\BinaryOp\NotIdentical;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\Return_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects critical authentication, authorization, and session-handling flaws in PHP & Laravel:
 *  - Plaintext password comparison (CWE-256)
 *  - Session fixation: session_id($_GET/...) or login without session regeneration (CWE-384)
 *  - Trusting client cookies ($_COOKIE['is_admin']) or headers ($request->header('X-Tenant-Role')) for admin checks (CWE-565 / CWE-290)
 *  - Missing exit/return after auth redirect header('Location: ...') (CWE-698)
 *  - Unverified JWT payload decoding via explode('.', ...) + base64_decode() (CWE-347)
 *  - Signature bypass flags (|| $request->has('test')) (CWE-347)
 *  - Storing password hashes in setcookie() (CWE-522)
 *  - Password changes accepted via $_GET (CWE-352)
 *  - Destructive actions exposed via Route::get('/.../delete', ...) (CWE-352)
 */
final class PhpAuthAndSessionFlawsRule extends AbstractRule
{
    public function id(): string
    {
        return 'PHP_AUTH_SESSION_FLAW';
    }

    public function title(): string
    {
        return 'Authentication, session fixation, JWT verification, or client-trust flaw';
    }

    public function description(): string
    {
        return 'Detects plaintext password comparisons, session fixation, client cookie/header admin bypasses, missing exit after redirect, unverified JWT decoding, webhook bypass flags, insecure remember-me cookies, and GET deletion routes.';
    }

    public function category(): Category
    {
        return Category::AuthAccess;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-287';
    }

    public function owasp(): ?string
    {
        return 'A07:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->language === 'php';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];

        // Check Route::get('/.../delete' | '/.../remove' | '/.../destroy') — GET CSRF (CWE-352)
        if (str_contains($target->content, 'Route::')) {
            foreach ($finder->findInstanceOf($ast, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (strtolower($call->class->getLast()) === 'route' && strtolower($call->name->toString()) === 'get') {
                    $args = $call->getArgs();
                    if (isset($args[0]) && $args[0]->value instanceof String_) {
                        $uri = strtolower($args[0]->value->value);
                        if (preg_match('#/(?:delete|destroy|remove|revoke|ban|disable|approve)(?:/|$)#', $uri) === 1) {
                            $line = $call->getStartLine();
                            $findings[] = $this->finding(
                                target: $target,
                                description: sprintf('Destructive or state-changing action "%s" is registered on HTTP GET, making it trivially exploitable via CSRF image/link tags (CWE-352).', $args[0]->value->value),
                                remediation: 'Use Route::delete() or Route::post() with CSRF middleware protection for all state-changing actions.',
                                line: $line,
                                snippet: $target->lineAt($line),
                                severity: Severity::Medium,
                            );
                        }
                    }
                }
            }
        }

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $tainted = $scope['taintedVars'];
            $scopeText = $this->scopeSlice($target, $scope['node']);

            // 1. Plaintext password comparison: $user->password === $request->input('password')
            foreach ($finder->find($stmts, static fn (Node $n): bool => $n instanceof Identical || $n instanceof Equal) as $cmp) {
                if ($this->isPasswordProperty($cmp->left) && $context->taintAnalyzer->taintSource($cmp->right, $tainted) !== null
                    || $this->isPasswordProperty($cmp->right) && $context->taintAnalyzer->taintSource($cmp->left, $tainted) !== null) {
                    $line = $cmp->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'Plaintext password comparison detected against stored user password instead of a salted password hash verification (CWE-256).',
                        remediation: 'Store passwords with Hash::make() / password_hash() and verify them with Hash::check() / password_verify().',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::Critical,
                    );
                }
            }

            // 2. Session fixation on login: Auth::login(...) or $_SESSION['user_id'] = ... without session regeneration
            $hasSessionRegen = preg_match('/session_regenerate_id|->regenerate\s*\(/i', $scopeText) === 1;
            if (!$hasSessionRegen && $scope['name'] !== null && preg_match('/login|signin|authenticate/i', $scope['name']) === 1) {
                $loginLine = null;
                foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $sc) {
                    if ($sc->class instanceof Name && strtolower($sc->class->getLast()) === 'auth'
                        && $sc->name instanceof Identifier && in_array(strtolower($sc->name->toString()), ['login', 'loginusingid'], true)) {
                        $loginLine = $sc->getStartLine();
                        break;
                    }
                }
                if ($loginLine === null) {
                    foreach ($finder->findInstanceOf($stmts, Assign::class) as $assign) {
                        if ($assign->var instanceof ArrayDimFetch
                            && $assign->var->var instanceof Variable && $assign->var->var->name === '_SESSION') {
                            $loginLine = $assign->getStartLine();
                            break;
                        }
                    }
                }
                if ($loginLine !== null) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Login handler "%s()" establishes an authenticated session without regenerating the session ID (session fixation, CWE-384).', $scope['name']),
                        remediation: 'Call $request->session()->regenerate() (Laravel) or session_regenerate_id(true) (vanilla PHP) immediately after authentication.',
                        line: $loginLine,
                        snippet: $target->lineAt($loginLine),
                        severity: Severity::Medium,
                    );
                }
            }

            // 3. session_id($_GET[...]) / setcookie() containing password hash / password_hash($_GET[...])
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                $line = $call->getStartLine();

                if ($fn === 'session_id' && $args !== [] && $context->taintAnalyzer->taintSource($args[0]->value, $tainted) !== null) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'session_id() accepts a session identifier from user input, allowing trivial session fixation attacks (CWE-384).',
                        remediation: 'Never pass user-supplied parameters to session_id(). Let PHP generate cryptographically random session IDs with session.use_only_cookies = 1.',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::High,
                    );
                } elseif ($fn === 'setcookie' && count($args) >= 2) {
                    $lineText = (string) $target->lineAt($line);
                    if (preg_match('/password_hash|password|secret/i', $lineText) === 1) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'setcookie() stores a password hash or secret in an unsigned client cookie (CWE-522).',
                            remediation: 'Use an opaque, server-stored cryptographically random remember-me token (hashed in the DB) with HttpOnly, Secure, and SameSite flags.',
                            line: $line,
                            snippet: $lineText,
                            severity: Severity::High,
                        );
                    }
                } elseif ($fn === 'password_hash' && $args !== []) {
                    $src = $context->taintAnalyzer->taintSource($args[0]->value, $tainted);
                    if ($src === '$_GET') {
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'Password change reads the new password from $_GET, exposing credentials in URLs/logs and allowing GET CSRF password resets (CWE-352).',
                            remediation: 'Require POST over HTTPS with a valid CSRF token and current-password re-authentication.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::High,
                        );
                    }
                }
            }

            // 4. Client cookie or HTTP header trusted for admin/role authorization (CWE-565 / CWE-290)
            foreach ($finder->findInstanceOf($stmts, If_::class) as $ifStmt) {
                $condLine = $ifStmt->getStartLine();
                $condText = (string) $target->lineAt($condLine);

                // $_COOKIE['is_admin'] / $_COOKIE['role']
                if (preg_match('/\$_COOKIE\s*\[\s*[\'"](?:is_?admin|admin|role|privilege|auth)[\'"]\s*\]/i', $condText) === 1) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'Authorization check trusts a client-modifiable $_COOKIE value (CWE-565). Attackers can forge cookies in DevTools to gain admin privileges.',
                        remediation: 'Verify roles and privileges from server-side session state or the database using the authenticated user ID.',
                        line: $condLine,
                        snippet: $condText,
                        severity: Severity::Critical,
                    );
                }

                // $request->header('X-Tenant-Role') === 'admin' / X-Admin / X-Role
                if (preg_match('/->header\s*\(\s*[\'"](?:X-[A-Za-z-]*Role|X-[A-Za-z-]*Admin|X-User-Role|X-Privilege|X-Auth-Role)[\'"]\s*\)/i', $condText) === 1) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'Authorization middleware trusts a client-spoofable HTTP request header for admin/role privileges (CWE-290).',
                        remediation: 'Remove header-based privilege bypasses and authorize strictly via the authenticated server-side user/policy.',
                        line: $condLine,
                        snippet: $condText,
                        severity: Severity::Critical,
                    );
                }

                // Signature bypass via || $request->has('test') / bypass / debug
                if (
                    $ifStmt->cond instanceof BooleanOr
                    && preg_match('/signature|hmac|expected|verify|token/i', $condText) === 1
                    && preg_match('/->(?:has|boolean|filled|input|query)\s*\(\s*[\'"](?:test|debug|bypass|skip|dev)[\'"]\s*\)/i', $condText) === 1
                ) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'Cryptographic signature verification can be bypassed via a client-controlled query/body flag (e.g. "test"/"debug"/"bypass") (CWE-347).',
                        remediation: 'Remove all test/debug bypass conditions from production signature and authentication verification logic.',
                        line: $condLine,
                        snippet: $condText,
                        severity: Severity::Critical,
                    );
                }

                // Missing exit/die/return after header('Location: ...') in a guard branch (CWE-698)
                $bodyStmts = $ifStmt->stmts;
                if ($bodyStmts !== []) {
                    $hasLocationRedirect = false;
                    $redirectLine = $condLine;
                    $hasTerminator = false;
                    foreach ($bodyStmts as $stmt) {
                        if ($stmt instanceof Return_ || $stmt instanceof Node\Stmt\Throw_) {
                            $hasTerminator = true;
                        }
                        if ($stmt instanceof Node\Stmt\Expression) {
                            if ($stmt->expr instanceof Node\Expr\Exit_) {
                                $hasTerminator = true;
                            }
                            if ($stmt->expr instanceof FuncCall && $stmt->expr->name instanceof Name && strtolower($stmt->expr->name->toString()) === 'header') {
                                $stmtText = (string) $target->lineAt($stmt->getStartLine());
                                if (stripos($stmtText, 'location:') !== false) {
                                    $hasLocationRedirect = true;
                                    $redirectLine = $stmt->getStartLine();
                                }
                            }
                        }
                    }
                    if ($hasLocationRedirect && !$hasTerminator) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'Redirect via header("Location: ...") is not followed by exit/die/return, allowing subsequent protected code to execute anyway (CWE-698).',
                            remediation: 'Call exit; (or return;) immediately after sending a Location redirect header.',
                            line: $redirectLine,
                            snippet: $target->lineAt($redirectLine),
                            severity: Severity::High,
                        );
                    }
                }
            }

            // 5. Unverified JWT decoding OR JWT algorithm chosen from untrusted token header (CWE-347)
            if (preg_match('/explode\s*\(\s*[\'"]\.[\'"]/', $scopeText) === 1 && preg_match('/json_decode\s*\(\s*base64_decode\s*\(/i', $scopeText) === 1) {
                if (preg_match('/hash_hmac|openssl_verify|JWT::decode|verify/i', $scopeText) !== 1) {
                    foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                        if ($call->name instanceof Name && strtolower($call->name->toString()) === 'json_decode') {
                            $line = $call->getStartLine();
                            $findings[] = $this->finding(
                                target: $target,
                                description: 'JWT payload is base64-decoded and trusted without verifying the cryptographic signature (CWE-347). Attackers can forge arbitrary JWT claims.',
                                remediation: 'Verify JWT signatures and algorithms (exp, iss, aud) using a vetted library (e.g. firebase/php-jwt or lcobucci/jwt) with an explicit pinned algorithm.',
                                line: $line,
                                snippet: $target->lineAt($line),
                                severity: Severity::Critical,
                            );
                            break;
                        }
                    }
                } elseif (preg_match('/\$[a-zA-Z_]\w*(?:\[\s*[\'"]alg[\'"]\s*\]|->alg\b)|\balg\b.*(?:JWT::decode|new\s+Key|hash_hmac)/is', $scopeText) === 1) {
                    // JWT algorithm is read from the untrusted decoded header (e.g. $header['alg'] -> alg:none / HS256-RS256 confusion!)
                    foreach ($finder->find($stmts, static fn (Node $n): bool => $n instanceof StaticCall || $n instanceof FuncCall || $n instanceof Node\Expr\New_) as $node) {
                        $line = $node->getStartLine();
                        $lineText = (string) $target->lineAt($line);
                        if (preg_match('/(?:JWT::decode|new\s+Key|hash_hmac)\s*\([^)]*(?:\$header\s*\[\s*[\'"]alg[\'"]\s*\]|\$header->alg|\$alg\b)/i', $lineText) === 1) {
                            $findings[] = $this->finding(
                                target: $target,
                                description: 'JWT verification trusts the algorithm ("alg") specified inside the untrusted JWT header, enabling alg=none or RS256-to-HS256 key confusion attacks (CWE-347).',
                                remediation: 'Hardcode the single expected algorithm server-side (e.g. `new Key($publicKey, "RS256")`) and ignore the incoming header "alg" claim.',
                                line: $line,
                                snippet: $lineText,
                                severity: Severity::Critical,
                            );
                            break;
                        }
                    }
                }
            }

            // 6. Auth::login($user) called BEFORE two-factor / 2FA / MFA / OTP verification (CWE-287)
            if (preg_match('/two_?factor|2fa|totp|mfa|otp/i', $scopeText) === 1) {
                $loginLine = null;
                foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $sc) {
                    if ($sc->class instanceof Name && strtolower($sc->class->getLast()) === 'auth'
                        && $sc->name instanceof Identifier && in_array(strtolower($sc->name->toString()), ['login', 'loginusingid'], true)) {
                        $loginLine = $sc->getStartLine();
                        break;
                    }
                }
                if ($loginLine === null) {
                    foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $mc) {
                        if ($mc->name instanceof Identifier && in_array(strtolower($mc->name->toString()), ['login', 'loginusingid'], true)
                            && stripos((string) $target->lineAt($mc->getStartLine()), 'auth(') !== false) {
                            $loginLine = $mc->getStartLine();
                            break;
                        }
                    }
                }

                if ($loginLine !== null) {
                    // Check if a 2FA redirect/challenge occurs AFTER the Auth::login() line!
                    $lines = $target->lines();
                    $endLine = $scope['node'] !== null ? $scope['node']->getEndLine() : count($lines);
                    $afterLogin = implode("\n", array_slice($lines, $loginLine, max(0, $endLine - $loginLine)));
                    if (preg_match('/two_?factor|2fa|totp|mfa|otp/i', $afterLogin) === 1
                        && preg_match('/redirect|challenge|verify|enabled|confirmed/i', $afterLogin) === 1) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'Auth::login() establishes a full authenticated session BEFORE completing two-factor authentication (2FA), allowing attackers who know the password to skip the 2FA screen and access protected routes directly (CWE-287).',
                            remediation: 'Store only a pending user ID in session (e.g. `session(["2fa:user_id" => $user->id])`) and call Auth::login() only AFTER the second factor is verified.',
                            line: $loginLine,
                            snippet: $target->lineAt($loginLine),
                            severity: Severity::High,
                        );
                    }
                }
            }
        }

        return $findings;
    }

    private function isPasswordProperty(Node\Expr $expr): bool
    {
        return $expr instanceof PropertyFetch
            && $expr->name instanceof Identifier
            && in_array(strtolower($expr->name->toString()), ['password', 'passwd', 'password_hash'], true);
    }

    private function scopeSlice(ScanTarget $target, ?Node $node): string
    {
        if ($node === null) {
            return $target->content;
        }
        $lines = $target->lines();
        $start = max(0, $node->getStartLine() - 1);
        $end = max($start, $node->getEndLine() - 1);

        return implode("\n", array_slice($lines, $start, $end - $start + 1));
    }
}
