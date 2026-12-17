<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BinaryOp\BooleanAnd;
use PhpParser\Node\Expr\BinaryOp\BooleanOr;
use PhpParser\Node\Expr\BinaryOp\Equal;
use PhpParser\Node\Expr\BinaryOp\Identical;
use PhpParser\Node\Expr\BinaryOp\LogicalAnd;
use PhpParser\Node\Expr\BinaryOp\LogicalOr;
use PhpParser\Node\Expr\BinaryOp\NotEqual;
use PhpParser\Node\Expr\BinaryOp\NotIdentical;
use PhpParser\Node\Expr\BooleanNot;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\Empty_;
use PhpParser\Node\Expr\ErrorSuppress;
use PhpParser\Node\Expr\Exit_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Isset_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Throw_;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\Int_;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Declare_;
use PhpParser\Node\Stmt\Do_;
use PhpParser\Node\Stmt\ElseIf_;
use PhpParser\Node\Stmt\For_;
use PhpParser\Node\Stmt\Foreach_;
use PhpParser\Node\Stmt\GroupUse;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\InlineHTML;
use PhpParser\Node\Stmt\Nop;
use PhpParser\Node\Stmt\Return_;
use PhpParser\Node\Stmt\Switch_;
use PhpParser\Node\Stmt\TryCatch;
use PhpParser\Node\Stmt\Use_;
use PhpParser\Node\Stmt\While_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpSymbolIndex;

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
        return Category::authAccess();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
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
        $seenKeys = [];

        // 0. config/jwt.php (or JWT config array) with 'algo' => 'none' (CWE-347)
        $relLower = strtolower(str_replace('\\', '/', $target->relativePath));
        $looksLikeJwtConfig = str_contains($relLower, 'jwt')
            || preg_match('/\b(?:jwt|JWT_ALGO|tymon|firebase\\\\jwt|lcobucci)\b/i', $target->content) === 1;
        if ($looksLikeJwtConfig && stripos($target->content, 'none') !== false) {
            foreach ($finder->findInstanceOf($ast, Array_::class) as $arr) {
                foreach ($arr->items as $item) {
                    if (
                        $item !== null
                        && $item->key instanceof String_
                        && in_array(strtolower($item->key->value), ['algo', 'alg', 'algorithm'], true)
                        && $item->value instanceof String_
                        && strtolower(trim($item->value->value)) === 'none'
                    ) {
                        $line = $item->getStartLine();
                        $key = 'jwt_none_cfg:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'JWT configuration sets the signing algorithm to "none", allowing attackers to forge unsigned JWTs with arbitrary claims (CWE-347).',
                                'Configure a strong pinned signing algorithm such as "RS256", "ES256", or "HS256" with a high-entropy secret/keypair.',
                                $line,
                                $target->lineAt($line),
                                Severity::critical(),
                            );
                        }
                    }
                }
            }
        }

        // Check Route::get('/.../delete' | '/.../remove' | '/.../destroy') — GET CSRF (CWE-352)
        if (str_contains($target->content, 'Route::')) {
            foreach ($finder->findInstanceOf($ast, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                if (strtolower($call->class->getLast()) === 'route' && strtolower($call->name->toString()) === 'get') {
                    $args = $call->getArgs();
                    if (isset($args[0]) && $args[0]->value instanceof String_) {
                        $uri = strtolower($args[0]->value->value);
                        if (preg_match('#/(?:delete|destroy|remove|revoke|ban|disable|approve)(?:/|$)#', $uri) === 1) {
                            $line = $call->getStartLine();
                            $findings[] = $this->finding(
                                $target,
                                sprintf('Destructive or state-changing action "%s" is registered on HTTP GET, making it trivially exploitable via CSRF image/link tags (CWE-352).', $args[0]->value->value),
                                'Use Route::delete() or Route::post() with CSRF middleware protection for all state-changing actions.',
                                $line,
                                $target->lineAt($line),
                                Severity::medium(),
                            );
                        }
                    }
                }
            }
        }

        // Precompute classes whose public callback method verifies OAuth2 `state` so private/protected helpers (e.g. exchangeCode()) do not FP
        $classesWithStateVerifiedCallback = [];
        foreach ($finder->findInstanceOf($ast, ClassLike::class) as $classLike) {
            if ($classLike->name === null) {
                continue;
            }
            $fqcn = PhpSymbolIndex::resolvedNodeName($classLike, $classLike->name->toString());
            foreach ($classLike->getMethods() as $mNode) {
                if (!$mNode->isPublic()) {
                    continue;
                }
                $mText = $target->sliceLines($mNode->getStartLine(), $mNode->getEndLine());
                if ($this->textVerifiesOauthState($mText)) {
                    $classesWithStateVerifiedCallback[$fqcn] = true;
                    break;
                }
            }
        }

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            $scopeText = $this->scopeSlice($target, $scope['node']);

            // 1. Plaintext password comparison: $user->password === $request->input('password')
            foreach ($finder->find($stmts, static fn (Node $n): bool => $n instanceof Identical || $n instanceof Equal) as $cmp) {
                if ($this->isPasswordProperty($cmp->left) && $context->taintAnalyzer->taintSourceForScope($cmp->right, $scope) !== null
                    || $this->isPasswordProperty($cmp->right) && $context->taintAnalyzer->taintSourceForScope($cmp->left, $scope) !== null) {
                    $line = $cmp->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        'Plaintext password comparison detected against stored user password instead of a salted password hash verification (CWE-256).',
                        'Store passwords with Hash::make() / password_hash() and verify them with Hash::check() / password_verify().',
                        $line,
                        $target->lineAt($line),
                        Severity::critical(),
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
                        $target,
                        sprintf('Login handler "%s()" establishes an authenticated session without regenerating the session ID (session fixation, CWE-384).', $scope['name']),
                        'Call $request->session()->regenerate() (Laravel) or session_regenerate_id(true) (vanilla PHP) immediately after authentication.',
                        $loginLine,
                        $target->lineAt($loginLine),
                        Severity::medium(),
                    );
                }
            }

            // 3. session_id($_GET[...]) / setcookie() containing password hash / password_hash($_GET[...])
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                $line = $call->getStartLine();

                if ($fn === 'session_id' && $args !== [] && $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope) !== null) {
                    $findings[] = $this->finding(
                        $target,
                        'session_id() accepts a session identifier from user input, allowing trivial session fixation attacks (CWE-384).',
                        'Never pass user-supplied parameters to session_id(). Let PHP generate cryptographically random session IDs with session.use_only_cookies = 1.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                } elseif ($fn === 'setcookie' && count($args) >= 2) {
                    $lineText = (string) $target->lineAt($line);
                    if (preg_match('/password_hash|password|secret/i', $lineText) === 1) {
                        $findings[] = $this->finding(
                            $target,
                            'setcookie() stores a password hash or secret in an unsigned client cookie (CWE-522).',
                            'Use an opaque, server-stored cryptographically random remember-me token (hashed in the DB) with HttpOnly, Secure, and SameSite flags.',
                            $line,
                            $lineText,
                            Severity::high(),
                        );
                    }
                } elseif ($fn === 'password_hash' && $args !== []) {
                    $src = $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope);
                    if ($src === '$_GET') {
                        $findings[] = $this->finding(
                            $target,
                            'Password change reads the new password from $_GET, exposing credentials in URLs/logs and allowing GET CSRF password resets (CWE-352).',
                            'Require POST over HTTPS with a valid CSRF token and current-password re-authentication.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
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
                        $target,
                        'Authorization check trusts a client-modifiable $_COOKIE value (CWE-565). Attackers can forge cookies in DevTools to gain admin privileges.',
                        'Verify roles and privileges from server-side session state or the database using the authenticated user ID.',
                        $condLine,
                        $condText,
                        Severity::critical(),
                    );
                }

                // $request->header('X-Tenant-Role') === 'admin' / X-Admin / X-Role
                if (preg_match('/->header\s*\(\s*[\'"](?:X-[A-Za-z-]*Role|X-[A-Za-z-]*Admin|X-User-Role|X-Privilege|X-Auth-Role)[\'"]\s*\)/i', $condText) === 1) {
                    $findings[] = $this->finding(
                        $target,
                        'Authorization middleware trusts a client-spoofable HTTP request header for admin/role privileges (CWE-290).',
                        'Remove header-based privilege bypasses and authorize strictly via the authenticated server-side user/policy.',
                        $condLine,
                        $condText,
                        Severity::critical(),
                    );
                }

                // Signature bypass via || $request->has('test') / bypass / debug
                if (
                    $ifStmt->cond instanceof BooleanOr
                    && preg_match('/signature|hmac|expected|verify|token/i', $condText) === 1
                    && preg_match('/->(?:has|boolean|filled|input|query)\s*\(\s*[\'"](?:test|debug|bypass|skip|dev)[\'"]\s*\)/i', $condText) === 1
                ) {
                    $findings[] = $this->finding(
                        $target,
                        'Cryptographic signature verification can be bypassed via a client-controlled query/body flag (e.g. "test"/"debug"/"bypass") (CWE-347).',
                        'Remove all test/debug bypass conditions from production signature and authentication verification logic.',
                        $condLine,
                        $condText,
                        Severity::critical(),
                    );
                }
            }

            // 4b. Missing exit/die/return after header('Location: ...') in a negative auth/session/permission guard
            //     when meaningful code follows the enclosing if block (CWE-698)
            $this->checkAuthRedirectGuards($stmts, false, $target, $findings, $seenKeys);

            // 5. Unverified JWT decoding, alg:none, key confusion, & lcobucci/jwt unverified claims (CWE-347)
            if (preg_match('/explode\s*\(\s*[\'"]\.[\'"]/', $scopeText) === 1 && preg_match('/json_decode\s*\(\s*base64_decode\s*\(/i', $scopeText) === 1) {
                if (preg_match('/hash_hmac|openssl_verify|JWT::decode|verify/i', $scopeText) !== 1) {
                    foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                        if ($call->name instanceof Name && strtolower($call->name->toString()) === 'json_decode') {
                            $line = $call->getStartLine();
                            $key = 'jwt_unverified:' . $line;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    'JWT payload is base64-decoded and trusted without verifying the cryptographic signature (CWE-347). Attackers can forge arbitrary JWT claims.',
                                    'Verify JWT signatures and algorithms (exp, iss, aud) using a vetted library (e.g. firebase/php-jwt or lcobucci/jwt) with an explicit pinned algorithm.',
                                    $line,
                                    $target->lineAt($line),
                                    Severity::critical(),
                                );
                            }
                            break;
                        }
                    }
                } elseif (preg_match('/\$[a-zA-Z_]\w*(?:\[\s*[\'"]alg[\'"]\s*\]|->alg\b)|\balg\b.*(?:JWT::decode|new\s+Key|hash_hmac)/is', $scopeText) === 1) {
                    // JWT algorithm is read from the untrusted decoded header (e.g. $header['alg'] -> alg:none / HS256-RS256 confusion!)
                    foreach ($finder->find($stmts, static fn (Node $n): bool => $n instanceof StaticCall || $n instanceof FuncCall || $n instanceof New_) as $node) {
                        $line = $node->getStartLine();
                        $lineText = (string) $target->lineAt($line);
                        if (preg_match('/(?:JWT::decode|new\s+Key|hash_hmac)\s*\([^)]*(?:\$header\s*\[\s*[\'"]alg[\'"]\s*\]|\$header->alg|\$alg\b)/i', $lineText) === 1) {
                            $key = 'jwt_header_alg:' . $line;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    'JWT verification trusts the algorithm ("alg") specified inside the untrusted JWT header, enabling alg=none or RS256-to-HS256 key confusion attacks (CWE-347).',
                                    'Hardcode the single expected algorithm server-side (e.g. `new Key($publicKey, "RS256")`) and ignore the incoming header "alg" claim.',
                                    $line,
                                    $lineText,
                                    Severity::critical(),
                                );
                            }
                            break;
                        }
                    }
                }
            }

            // 5b. JWT::decode($jwt, $key, ['HS256', 'RS256']) key confusion OR 'none' algorithm
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $sc) {
                if (!$sc->class instanceof Name || !$sc->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($sc, 'isFirstClassCallable') && $sc->isFirstClassCallable()) {
                    continue;
                }
                if (strtolower($sc->class->getLast()) !== 'jwt' || strtolower($sc->name->toString()) !== 'decode') {
                    continue;
                }
                foreach ($sc->getArgs() as $arg) {
                    $algs = $this->extractJwtAlgorithms($arg->value, $varExprs);
                    if ($algs === []) {
                        continue;
                    }
                    $line = $sc->getStartLine();
                    if (in_array('none', $algs, true)) {
                        $key = 'jwt_none_decode:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'JWT::decode() permits the unsigned "none" algorithm, allowing attackers to forge arbitrary JWTs without a signature (CWE-347).',
                                'Remove "none" and pin a single cryptographic algorithm (e.g. `new Key($publicKey, "RS256")`).',
                                $line,
                                $target->lineAt($line),
                                Severity::critical(),
                            );
                        }
                    } elseif ($this->hasMixedSymmetricAndAsymmetricAlgs($algs)) {
                        $key = 'jwt_key_confusion:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'JWT::decode() allows both symmetric (HS*) and asymmetric (RS*/ES*/PS*) algorithms with the same key, enabling RS256-to-HS256 key confusion attacks (CWE-347).',
                                'Pin a single algorithm family matching your key type (never mix HMAC HS* with RSA/ECDSA RS*/ES*/PS* algorithms).',
                                $line,
                                $target->lineAt($line),
                                Severity::critical(),
                            );
                        }
                    }
                }
            }

            // 5c. new Key($key, 'none')
            foreach ($finder->findInstanceOf($stmts, New_::class) as $newExpr) {
                if (!$newExpr->class instanceof Name || strtolower($newExpr->class->getLast()) !== 'key') {
                    continue;
                }
                if (method_exists($newExpr, 'isFirstClassCallable') && $newExpr->isFirstClassCallable()) {
                    continue;
                }
                $args = $newExpr->getArgs();
                if (isset($args[1]) && $args[1]->value instanceof String_ && strtolower(trim($args[1]->value->value)) === 'none') {
                    $line = $newExpr->getStartLine();
                    $key = 'jwt_key_none:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'JWT Key is instantiated with algorithm "none", allowing unsigned forged tokens to pass verification (CWE-347).',
                            'Specify a strong pinned algorithm such as "RS256", "ES256", or "HS256" in `new Key(...)`.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                }
            }

            // 5d. Custom $header['alg'] === 'none' bypass branch (skip branches that reject/throw/abort/return false|null)
            foreach ($finder->findInstanceOf($stmts, If_::class) as $ifStmt) {
                $algNoneKind = $this->classifyAlgNoneCondition($ifStmt->cond);
                if ($algNoneKind === null) {
                    continue;
                }
                $line = $ifStmt->getStartLine();
                $bodyText = $target->sliceLines($ifStmt->getStartLine(), $ifStmt->getEndLine());

                if ($algNoneKind === 'equals_none' && !$this->branchRejectsToken($ifStmt->stmts)) {
                    $key = 'jwt_alg_none_branch:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'Custom JWT verification contains an `alg === "none"` branch that accepts or bypasses signature verification for unsigned tokens (CWE-347).',
                            'Always reject `alg === "none"` tokens immediately (throw an exception or return false/null) and verify signatures against a hardcoded server-side algorithm.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                } elseif (
                    $algNoneKind === 'not_equals_none'
                    && preg_match('/hash_equals|hash_hmac|openssl_verify|verify|signature/i', $bodyText) === 1
                ) {
                    $key = 'jwt_alg_none_branch:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'Custom JWT verification skips signature checks when `alg === "none"` (conditional verification guarded by `alg !== "none"`) (CWE-347).',
                            'Unconditionally verify JWT signatures using a server-pinned algorithm and reject any unsigned ("none") tokens.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                }
            }

            // 5d-switch. Custom switch ($header['alg']) with `case 'none':` accepting unsigned tokens
            foreach ($finder->findInstanceOf($stmts, Switch_::class) as $switchStmt) {
                if (!$this->looksLikeJwtAlgExpr($switchStmt->cond)) {
                    continue;
                }
                $caseCount = count($switchStmt->cases);
                for ($ci = 0; $ci < $caseCount; $ci++) {
                    $case = $switchStmt->cases[$ci];
                    if ($case->cond instanceof String_ && strtolower(trim($case->cond->value)) === 'none') {
                        $effectiveStmts = $case->stmts;
                        $nextCi = $ci + 1;
                        while ($effectiveStmts === [] && $nextCi < $caseCount) {
                            $effectiveStmts = $switchStmt->cases[$nextCi]->stmts;
                            $nextCi++;
                        }
                        if (!$this->branchRejectsToken($effectiveStmts)) {
                            $line = $case->getStartLine();
                            $key = 'jwt_alg_none_branch:' . $line;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    'Custom JWT verification switch statement contains a `case "none":` branch that accepts or bypasses signature verification for unsigned tokens (CWE-347).',
                                    'Reject `alg === "none"` tokens immediately (throw an exception or return false/null) and verify signatures against a hardcoded server-side algorithm.',
                                    $line,
                                    $target->lineAt($line),
                                    Severity::critical(),
                                );
                            }
                        }
                    }
                }
            }

            // 5e. lcobucci/jwt: $parser->parse($token) reading claims() without SignedWith / validator()->validate/assert / validationConstraints
            if (
                preg_match('/->parse\s*\(/i', $scopeText) === 1
                && preg_match('/->claims\s*\(\s*\)/i', $scopeText) === 1
                && preg_match('/Lcobucci|JwtFacade|UnencryptedToken|Parser|jwt|token/i', $target->content) === 1
                && preg_match('/\bSignedWith\b|->validator\s*\(\s*\)\s*->\s*(?:validate|assert)\s*\(|validationConstraints/i', $scopeText) !== 1
            ) {
                foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $mc) {
                    if ($mc->name instanceof Identifier && strtolower($mc->name->toString()) === 'parse') {
                        $line = $mc->name->getStartLine();
                        $key = 'jwt_lcobucci:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'lcobucci/jwt parses a JWT and reads ->claims() without validating its signature via SignedWith and validator()->validate()/assert() (CWE-347).',
                                'Validate every parsed token with `$config->validator()->assert($token, new SignedWith($signer, $key), ...)` before reading any claims.',
                                $line,
                                $target->lineAt($line),
                                Severity::critical(),
                            );
                        }
                        break;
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
                    $totalLines = count($target->lines());
                    $endLine = $scope['node'] !== null ? $scope['node']->getEndLine() : $totalLines;
                    $afterLogin = $loginLine < $endLine ? $target->sliceLines($loginLine + 1, $endLine) : '';
                    if (preg_match('/two_?factor|2fa|totp|mfa|otp/i', $afterLogin) === 1
                        && preg_match('/redirect|challenge|verify|enabled|confirmed/i', $afterLogin) === 1) {
                        $key = '2fa_prelogin:' . $loginLine;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'Auth::login() establishes a full authenticated session BEFORE completing two-factor authentication (2FA), allowing attackers who know the password to skip the 2FA screen and access protected routes directly (CWE-287).',
                                'Store only a pending user ID in session (e.g. `session(["2fa:user_id" => $user->id])`) and call Auth::login() only AFTER the second factor is verified.',
                                $loginLine,
                                $target->lineAt($loginLine),
                                Severity::high(),
                            );
                        }
                    }
                }
            }

            // 7. OAuth2 missing state / PKCE protections (CWE-352 / CWE-287)
            // 7a. Socialite::driver(...)->stateless()->user() paired with browser session login (Auth::login / Auth::guard(...)->login / auth(...)->login / session())
            if (
                preg_match('/Socialite::driver\b/i', $scopeText) === 1
                && preg_match('/->stateless\s*\(\s*\)/i', $scopeText) === 1
                && preg_match('/->user\s*\(\s*\)/i', $scopeText) === 1
                && preg_match('/Auth::(?:guard\s*\([^)]*\)\s*->\s*)?(?:login|loginUsingId)\s*\(|auth\s*\([^)]*\)\s*->\s*(?:login|loginUsingId)\s*\(|\bsession\s*\(\s*\[|\bsession\s*\(\s*\)\s*->put\s*\(|\$_SESSION\s*\[/i', $scopeText) === 1
            ) {
                foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $mc) {
                    if ($mc->name instanceof Identifier && strtolower($mc->name->toString()) === 'stateless') {
                        $line = $mc->name->getStartLine();
                        $key = 'oauth_socialite_stateless:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'Socialite::driver()->stateless()->user() disables OAuth2 `state` CSRF verification while establishing an authenticated browser session, enabling OAuth login CSRF / account-linking attacks (CWE-352).',
                                'Remove `->stateless()` for session-based web login so Socialite generates and verifies the OAuth2 `state` parameter automatically.',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
                        break;
                    }
                }
            }

            // 7b. Custom OAuth2 callback exchanging authorization_code without checking `state` against session
            if (
                preg_match('/[\'"]grant_type[\'"]\s*=>\s*[\'"]authorization_code[\'"]|grant_type=authorization_code|->getAccessToken\s*\(\s*[\'"]authorization_code[\'"]/i', $scopeText) === 1
            ) {
                $verifiesState = $this->textVerifiesOauthState($scopeText);
                if (
                    !$verifiesState
                    && $scope['node'] instanceof ClassMethod
                    && ($scope['node']->isPrivate() || $scope['node']->isProtected())
                    && $scope['className'] !== null
                    && isset($classesWithStateVerifiedCallback[$scope['className']])
                ) {
                    $verifiesState = true;
                }
                // Skip decoupled non-controller service classes (e.g. OAuthTokenService::exchangeCode(string $code))
                // that have no HTTP request intake signals (Request, $_GET, $_POST, $_REQUEST, request()).
                if (!$verifiesState && $this->isDecoupledNonControllerServiceScope($scope, $scopeText)) {
                    $verifiesState = true;
                }
                if (!$verifiesState) {
                    $line = $this->findFirstMatchingLineInScope(
                        $target,
                        $scope['node'],
                        '/grant_type|getAccessToken/i'
                    );
                    $key = 'oauth_callback_state:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'OAuth2 callback exchanges an `authorization_code` for tokens without verifying the `state` parameter against the user session, exposing login CSRF and account takeover (CWE-352).',
                            'Generate a cryptographically random `state` token stored in session before redirect, and verify it on callback with `hash_equals($expectedState, $receivedState)` before exchanging the code.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                        );
                    }
                }
            }

            // 7c. Manual OAuth2 authorization URL construction with response_type=code omitting `state` or PKCE `code_challenge`
            $buildsOauthAuthUrl = (
                preg_match('/[?&]response_type=code\b/i', $scopeText) === 1
                || (
                    preg_match('/[\'"]response_type[\'"]\s*=>\s*[\'"]code[\'"]/i', $scopeText) === 1
                    && preg_match('/http_build_query|authorize|oauth|client_id|redirect_uri/i', $scopeText) === 1
                )
            );
            if ($buildsOauthAuthUrl) {
                $hasState = preg_match('/[\'"]state[\'"]\s*=>|\[\s*[\'"]state[\'"]\s*\]\s*=|[?&]state=/i', $scopeText) === 1;
                $hasCodeChallenge = preg_match('/[\'"]code_challenge[\'"]\s*=>|\[\s*[\'"]code_challenge[\'"]\s*\]\s*=|[?&]code_challenge=/i', $scopeText) === 1;
                if (!$hasState || !$hasCodeChallenge) {
                    $line = $this->findFirstMatchingLineInScope(
                        $target,
                        $scope['node'],
                        '/response_type/i'
                    );
                    $key = 'oauth_auth_url:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $missingParts = [];
                        if (!$hasState) {
                            $missingParts[] = '`state` (CSRF protection)';
                        }
                        if (!$hasCodeChallenge) {
                            $missingParts[] = 'PKCE `code_challenge`';
                        }
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Manual OAuth2 authorization URL (`response_type=code`) omits %s, exposing OAuth login CSRF or authorization-code interception attacks (CWE-352 / CWE-287).', implode(' and ', $missingParts)),
                            'Include both a per-session random `state` parameter and PKCE (`code_challenge` with `code_challenge_method=S256`) on all OAuth2 authorization code requests.',
                            $line,
                            $target->lineAt($line),
                            !$hasState ? Severity::high() : Severity::medium(),
                        );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * Walks statement lists sequentially to flag CWE-698 only when `header("Location: ...")`
     * lacks a subsequent `exit`/`die`/`return` inside a negative auth/session/permission guard
     * AND meaningful executable statements or HTML output follow after the `if` block.
     *
     * @param list<Node> $stmts
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function checkAuthRedirectGuards(
        array $stmts,
        bool $hasMeaningfulContinuationAfterList,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys
    ): void {
        $count = count($stmts);
        for ($i = 0; $i < $count; $i++) {
            $stmt = $stmts[$i];
            $hasFollowing = $hasMeaningfulContinuationAfterList
                || $this->hasMeaningfulStatements(array_slice($stmts, $i + 1));

            if ($stmt instanceof If_) {
                if ($hasFollowing && $this->isNegativeAuthGuard($stmt->cond)) {
                    $this->reportUnterminatedRedirectInBranch($stmt->stmts, $target, $findings, $seenKeys);
                }
                $this->checkAuthRedirectGuards($stmt->stmts, $hasFollowing, $target, $findings, $seenKeys);

                foreach ($stmt->elseifs as $elseif) {
                    if ($elseif instanceof ElseIf_) {
                        if ($hasFollowing && $this->isNegativeAuthGuard($elseif->cond)) {
                            $this->reportUnterminatedRedirectInBranch($elseif->stmts, $target, $findings, $seenKeys);
                        }
                        $this->checkAuthRedirectGuards($elseif->stmts, $hasFollowing, $target, $findings, $seenKeys);
                    }
                }

                if ($stmt->else !== null) {
                    $this->checkAuthRedirectGuards($stmt->else->stmts, $hasFollowing, $target, $findings, $seenKeys);
                }
                continue;
            }

            if ($stmt instanceof TryCatch) {
                $tryCont = $hasFollowing || ($stmt->finally !== null && $this->hasMeaningfulStatements($stmt->finally->stmts));
                $this->checkAuthRedirectGuards($stmt->stmts, $tryCont, $target, $findings, $seenKeys);
                foreach ($stmt->catches as $catch) {
                    $this->checkAuthRedirectGuards($catch->stmts, $tryCont, $target, $findings, $seenKeys);
                }
                if ($stmt->finally !== null) {
                    $this->checkAuthRedirectGuards($stmt->finally->stmts, $hasFollowing, $target, $findings, $seenKeys);
                }
                continue;
            }

            if ($stmt instanceof Foreach_ || $stmt instanceof While_ || $stmt instanceof For_ || $stmt instanceof Do_) {
                $this->checkAuthRedirectGuards($stmt->stmts, $hasFollowing, $target, $findings, $seenKeys);
                continue;
            }

            if ($stmt instanceof Switch_) {
                foreach ($stmt->cases as $case) {
                    $this->checkAuthRedirectGuards($case->stmts, $hasFollowing, $target, $findings, $seenKeys);
                }
                continue;
            }

            if ($stmt instanceof Declare_ && $stmt->stmts !== null) {
                $this->checkAuthRedirectGuards($stmt->stmts, $hasFollowing, $target, $findings, $seenKeys);
            }
        }
    }

    /**
     * @param list<Node\Stmt> $bodyStmts
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function reportUnterminatedRedirectInBranch(
        array $bodyStmts,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys
    ): void {
        if ($bodyStmts === []) {
            return;
        }

        $redirectLine = null;
        $hasTerminatorAfterRedirect = false;

        foreach ($bodyStmts as $stmt) {
            if ($this->isLocationHeaderStmt($stmt, $target)) {
                $redirectLine = $stmt->getStartLine();
                $hasTerminatorAfterRedirect = false;
                continue;
            }

            if ($redirectLine !== null && $this->stmtTerminatesExecution($stmt)) {
                $hasTerminatorAfterRedirect = true;
            }
        }

        if ($redirectLine === null || $hasTerminatorAfterRedirect) {
            return;
        }

        $key = 'redirect_no_exit:' . $redirectLine;
        if (isset($seenKeys[$key])) {
            return;
        }
        $seenKeys[$key] = true;

        $findings[] = $this->finding(
            $target,
            'Redirect via header("Location: ...") in an authentication/permission guard is not followed by exit/die/return, allowing subsequent protected code to execute anyway (CWE-698).',
            'Call exit; (or return;) immediately after sending a Location redirect header.',
            $redirectLine,
            $target->lineAt($redirectLine),
            Severity::high(),
        );
    }

    private function isLocationHeaderStmt(Node $stmt, ScanTarget $target): bool
    {
        if (!$stmt instanceof Node\Stmt\Expression) {
            return false;
        }
        $expr = $stmt->expr;
        while ($expr instanceof ErrorSuppress) {
            $expr = $expr->expr;
        }
        if (!$expr instanceof FuncCall || !$expr->name instanceof Name || strtolower($expr->name->toString()) !== 'header') {
            return false;
        }

        $stmtText = $target->sliceLines($stmt->getStartLine(), $stmt->getEndLine());

        return stripos($stmtText, 'location:') !== false;
    }

    private function stmtTerminatesExecution(Node $stmt): bool
    {
        if ($stmt instanceof Return_) {
            return true;
        }
        if ($stmt instanceof Node\Stmt\Expression) {
            $expr = $stmt->expr;
            while ($expr instanceof ErrorSuppress) {
                $expr = $expr->expr;
            }
            if ($expr instanceof Exit_ || $expr instanceof Throw_) {
                return true;
            }
            if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'abort') {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns true when $stmts contains at least one executable statement or non-whitespace HTML block.
     *
     * @param list<Node> $stmts
     */
    private function hasMeaningfulStatements(array $stmts): bool
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Nop || $stmt instanceof Use_ || $stmt instanceof GroupUse) {
                continue;
            }
            if ($stmt instanceof Declare_) {
                if ($stmt->stmts !== null && $this->hasMeaningfulStatements($stmt->stmts)) {
                    return true;
                }
                continue;
            }
            if ($stmt instanceof InlineHTML) {
                if (trim($stmt->value) !== '') {
                    return true;
                }
                continue;
            }

            return true;
        }

        return false;
    }

    /**
     * Matches negative authentication/session/permission guards such as:
     *  - `!isset($_SESSION[...])`, `empty($_SESSION[...])`, `!$_SESSION[...]`
     *  - `$_SESSION['role'] != 'admin'`, `$_SESSION['logged_in'] === false`
     *  - `!$isAdmin`, `!$loggedIn`, `!$user`, `!auth()->check()`, `!Auth::check()`, `!$request->user()`, `!is_logged_in()`
     * Explicitly rejects positive checks (`isset($_SESSION[...])`, `!empty($_SESSION[...])`, `$_SESSION['uid'] != ''`)
     * and non-auth form/action conditions (`isset($_POST['submit'])`, `session_destroy()`).
     */
    private function isNegativeAuthGuard(Expr $cond): bool
    {
        while ($cond instanceof ErrorSuppress) {
            $cond = $cond->expr;
        }

        if ($cond instanceof BooleanOr || $cond instanceof LogicalOr || $cond instanceof BooleanAnd || $cond instanceof LogicalAnd) {
            return $this->isNegativeAuthGuard($cond->left) || $this->isNegativeAuthGuard($cond->right);
        }

        if ($cond instanceof BooleanNot) {
            $inner = $cond->expr;
            while ($inner instanceof ErrorSuppress) {
                $inner = $inner->expr;
            }
            // `!empty(...)` is a positive check (e.g. guest redirect), NOT a negative guard
            if ($inner instanceof Empty_) {
                return false;
            }
            if ($inner instanceof Isset_) {
                foreach ($inner->vars as $v) {
                    if ($this->isSessionExpr($v) || $this->isAuthIdentityExpr($v)) {
                        return true;
                    }
                }

                return false;
            }

            return $this->isSessionExpr($inner) || $this->isAuthIdentityExpr($inner);
        }

        if ($cond instanceof Empty_) {
            return $this->isSessionExpr($cond->expr) || $this->isAuthIdentityExpr($cond->expr);
        }

        if ($cond instanceof NotIdentical || $cond instanceof NotEqual) {
            // `$session != ''` / `!== null` / `!== false` / `!= 0` is a POSITIVE logged-in check!
            if (($this->isSessionExpr($cond->left) || $this->isAuthIdentityExpr($cond->left)) && !$this->isFalsyLiteral($cond->right)) {
                return true;
            }
            if (($this->isSessionExpr($cond->right) || $this->isAuthIdentityExpr($cond->right)) && !$this->isFalsyLiteral($cond->left)) {
                return true;
            }

            return false;
        }

        if ($cond instanceof Identical || $cond instanceof Equal) {
            if (($this->isSessionExpr($cond->left) || $this->isAuthIdentityExpr($cond->left)) && $this->isFalsyOrGuestLiteral($cond->right)) {
                return true;
            }
            if (($this->isSessionExpr($cond->right) || $this->isAuthIdentityExpr($cond->right)) && $this->isFalsyOrGuestLiteral($cond->left)) {
                return true;
            }

            return false;
        }

        if ($cond instanceof StaticCall && $cond->class instanceof Name && $cond->name instanceof Identifier) {
            $cls = strtolower($cond->class->getLast());
            $m = strtolower($cond->name->toString());
            if (($cls === 'auth' && $m === 'guest') || ($cls === 'gate' && $m === 'denies')) {
                return true;
            }
        }

        if (($cond instanceof MethodCall || $cond instanceof NullsafeMethodCall) && $cond->name instanceof Identifier) {
            $m = strtolower($cond->name->toString());
            if (in_array($m, ['guest', 'cannot', 'denies'], true)) {
                return true;
            }
        }

        return false;
    }

    private function isSessionExpr(Expr $expr): bool
    {
        while ($expr instanceof ArrayDimFetch) {
            $expr = $expr->var;
        }

        return $expr instanceof Variable && $expr->name === '_SESSION';
    }

    private function isAuthIdentityExpr(Expr $expr): bool
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            return preg_match(
                '/^(?:is_?)?(?:admin|super_?admin|logged_?in|auth(?:enticated|orized)?|user|current_?user|user_?id|user_?role|user_?type|role|permission|session|member|staff|moderator|owner|allowed|valid_?user|has_?(?:access|permission|role)|can_?\w+)$/i',
                $expr->name
            ) === 1;
        }

        if ($expr instanceof PropertyFetch && $expr->name instanceof Identifier) {
            return preg_match(
                '/^(?:is_?)?(?:admin|super_?admin|logged_?in|auth(?:enticated|orized)?|role|user_?role|user_?type|permission|permissions|verified|staff|moderator)$/i',
                $expr->name->toString()
            ) === 1;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return preg_match(
                '/^(?:is_?logged_?in|is_?admin|is_?authenticated|is_?authorized|check_?auth|verify_?session|has_?permission|has_?role|auth|current_?user)$/i',
                $expr->name->toString()
            ) === 1;
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            $cls = strtolower($expr->class->getLast());
            $m = strtolower($expr->name->toString());
            if ($cls === 'auth' && in_array($m, ['check', 'user', 'id'], true)) {
                return true;
            }
            if ($cls === 'gate' && in_array($m, ['allows', 'check'], true)) {
                return true;
            }
        }

        if (($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) && $expr->name instanceof Identifier) {
            $m = strtolower($expr->name->toString());
            if (in_array($m, ['check', 'user', 'isadmin', 'ismoderator', 'hasrole', 'haspermission', 'can', 'allows', 'isauthenticated', 'islogged', 'isloggedin'], true)) {
                return true;
            }
        }

        return false;
    }

    private function isFalsyLiteral(Expr $expr): bool
    {
        if ($expr instanceof String_) {
            return $expr->value === '' || $expr->value === '0';
        }
        if ($expr instanceof Int_) {
            return $expr->value === 0;
        }
        if ($expr instanceof ConstFetch) {
            return in_array(strtolower($expr->name->toString()), ['false', 'null'], true);
        }

        return false;
    }

    private function isFalsyOrGuestLiteral(Expr $expr): bool
    {
        if ($this->isFalsyLiteral($expr)) {
            return true;
        }

        return $expr instanceof String_ && in_array(strtolower(trim($expr->value)), ['guest', 'anonymous', 'none'], true);
    }

    /**
     * @param array<string, Expr> $varExprs
     * @return list<string>
     */
    private function extractJwtAlgorithms(Expr $expr, array $varExprs, int $depth = 0): array
    {
        if ($depth > 4) {
            return [];
        }
        if ($expr instanceof String_) {
            $v = strtolower(trim($expr->value));

            return $v !== '' ? [$v] : [];
        }
        if ($expr instanceof Array_) {
            $algs = [];
            foreach ($expr->items as $item) {
                if ($item !== null && $item->value instanceof String_) {
                    $v = strtolower(trim($item->value->value));
                    if ($v !== '') {
                        $algs[] = $v;
                    }
                }
            }

            return $algs;
        }
        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name])) {
            return $this->extractJwtAlgorithms($varExprs[$expr->name], $varExprs, $depth + 1);
        }

        return [];
    }

    /**
     * @param list<string> $algs
     */
    private function hasMixedSymmetricAndAsymmetricAlgs(array $algs): bool
    {
        $hasHmac = false;
        $hasAsymmetric = false;

        foreach ($algs as $alg) {
            if (preg_match('/^hs(?:256|384|512)$/', $alg) === 1) {
                $hasHmac = true;
            } elseif (preg_match('/^(?:rs|es|ps)(?:256|384|512)$|^eddsa$/', $alg) === 1) {
                $hasAsymmetric = true;
            }
        }

        return $hasHmac && $hasAsymmetric;
    }

    /**
     * Returns 'equals_none' for `$header['alg'] === 'none'` (or similar),
     * 'not_equals_none' for `$header['alg'] !== 'none'`, or null otherwise.
     */
    private function classifyAlgNoneCondition(Expr $cond): ?string
    {
        $isEq = $cond instanceof Identical || $cond instanceof Equal;
        $isNeq = $cond instanceof NotIdentical || $cond instanceof NotEqual;
        if (!$isEq && !$isNeq) {
            return null;
        }

        $leftIsNone = $cond->left instanceof String_ && strtolower(trim($cond->left->value)) === 'none';
        $rightIsNone = $cond->right instanceof String_ && strtolower(trim($cond->right->value)) === 'none';

        if ($leftIsNone && $this->looksLikeJwtAlgExpr($cond->right)) {
            return $isEq ? 'equals_none' : 'not_equals_none';
        }
        if ($rightIsNone && $this->looksLikeJwtAlgExpr($cond->left)) {
            return $isEq ? 'equals_none' : 'not_equals_none';
        }

        return null;
    }

    private function looksLikeJwtAlgExpr(Expr $expr): bool
    {
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($expr->name->toString());
            if (in_array($fn, ['strtolower', 'strtoupper', 'trim'], true)) {
                $args = $expr->getArgs();

                return isset($args[0]) && $this->looksLikeJwtAlgExpr($args[0]->value);
            }
        }
        if ($expr instanceof Expr\BinaryOp\Coalesce) {
            return $this->looksLikeJwtAlgExpr($expr->left);
        }
        if ($expr instanceof ArrayDimFetch && $expr->dim instanceof String_) {
            return in_array(strtolower($expr->dim->value), ['alg', 'algo', 'algorithm'], true);
        }
        if ($expr instanceof PropertyFetch && $expr->name instanceof Identifier) {
            return in_array(strtolower($expr->name->toString()), ['alg', 'algo', 'algorithm'], true);
        }
        if ($expr instanceof Variable && is_string($expr->name)) {
            return in_array(strtolower($expr->name), ['alg', 'algo', 'algorithm', 'jwtalg', 'jwt_alg', 'headeralg', 'header_alg'], true);
        }

        return false;
    }

    /**
     * Returns true when a branch clearly rejects the token (throw, abort, exit, die,
     * return false/null, or returning an HTTP 4xx error response).
     *
     * @param list<Node\Stmt> $stmts
     */
    private function branchRejectsToken(array $stmts): bool
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Return_) {
                if ($stmt->expr === null) {
                    return true;
                }
                if ($stmt->expr instanceof ConstFetch && in_array(strtolower($stmt->expr->name->toString()), ['false', 'null'], true)) {
                    return true;
                }
                if ($this->isHttp4xxErrorResponseExpr($stmt->expr)) {
                    return true;
                }
            }
            if ($stmt instanceof Node\Stmt\Expression) {
                if ($stmt->expr instanceof Exit_ || $stmt->expr instanceof Throw_) {
                    return true;
                }
                if ($stmt->expr instanceof FuncCall && $stmt->expr->name instanceof Name) {
                    $fn = strtolower($stmt->expr->name->toString());
                    if (in_array($fn, ['abort', 'http_response_code'], true)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Recognizes returning an HTTP 4xx error response such as:
     *  - `response()->json(..., 401)` / `response()->make(..., 403)` / `response()->noContent(401)`
     *  - `response('Unauthorized', 401)`
     *  - `Response::json(..., 401)` / `Response::make(..., 403)`
     *  - `new JsonResponse(..., 401)` / `new Response(..., 403)`
     *  - chained `->setStatusCode(401)`
     */
    private function isHttp4xxErrorResponseExpr(Expr $expr, int $depth = 0): bool
    {
        if ($depth > 6) {
            return false;
        }

        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            $m = strtolower($expr->name->toString());
            $args = $expr->getArgs();
            if ($m === 'setstatuscode' && isset($args[0]) && $this->isHttp4xxStatusExpr($args[0]->value)) {
                return true;
            }
            if (in_array($m, ['json', 'make', 'view', 'plain', 'stream'], true)) {
                if (isset($args[1]) && $this->isHttp4xxStatusExpr($args[1]->value)) {
                    return true;
                }
                foreach ($args as $arg) {
                    if ($arg->name !== null && strtolower($arg->name->toString()) === 'status' && $this->isHttp4xxStatusExpr($arg->value)) {
                        return true;
                    }
                }
            }
            if ($m === 'nocontent' && isset($args[0]) && $this->isHttp4xxStatusExpr($args[0]->value)) {
                return true;
            }

            return $this->isHttp4xxErrorResponseExpr($expr->var, $depth + 1);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            if (strtolower($expr->name->toString()) === 'response') {
                $args = $expr->getArgs();
                if (isset($args[1]) && $this->isHttp4xxStatusExpr($args[1]->value)) {
                    return true;
                }
                foreach ($args as $arg) {
                    if ($arg->name !== null && strtolower($arg->name->toString()) === 'status' && $this->isHttp4xxStatusExpr($arg->value)) {
                        return true;
                    }
                }
            }

            return false;
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            $cls = strtolower($expr->class->getLast());
            $m = strtolower($expr->name->toString());
            if (str_ends_with($cls, 'response') && in_array($m, ['json', 'make', 'create', 'nocontent'], true)) {
                $args = $expr->getArgs();
                $statusIdx = $m === 'nocontent' ? 0 : 1;
                if (isset($args[$statusIdx]) && $this->isHttp4xxStatusExpr($args[$statusIdx]->value)) {
                    return true;
                }
                foreach ($args as $arg) {
                    if ($arg->name !== null && strtolower($arg->name->toString()) === 'status' && $this->isHttp4xxStatusExpr($arg->value)) {
                        return true;
                    }
                }
            }

            return false;
        }

        if ($expr instanceof New_ && $expr->class instanceof Name) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            $cls = strtolower($expr->class->getLast());
            if (str_ends_with($cls, 'response')) {
                $args = $expr->getArgs();
                if (isset($args[1]) && $this->isHttp4xxStatusExpr($args[1]->value)) {
                    return true;
                }
                foreach ($args as $arg) {
                    if ($arg->name !== null && strtolower($arg->name->toString()) === 'status' && $this->isHttp4xxStatusExpr($arg->value)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private function isHttp4xxStatusExpr(Expr $expr): bool
    {
        if ($expr instanceof Node\Scalar\Int_) {
            return $expr->value >= 400 && $expr->value < 500;
        }
        if ($expr instanceof Expr\ClassConstFetch && $expr->name instanceof Identifier) {
            $const = strtoupper($expr->name->toString());

            return in_array($const, [
                'HTTP_BAD_REQUEST',
                'HTTP_UNAUTHORIZED',
                'HTTP_FORBIDDEN',
                'HTTP_NOT_ACCEPTABLE',
                'HTTP_UNPROCESSABLE_ENTITY',
                'HTTP_UNPROCESSABLE_CONTENT',
            ], true);
        }

        return false;
    }

    /**
     * Returns true when a scope belongs to a non-controller class (e.g. OAuthTokenService::exchangeCode(string $code))
     * and has no HTTP request intake signals (`Request`, `$_GET`, `$_POST`, `$_REQUEST`, `request()`).
     *
     * @param array<string, mixed> $scope
     */
    private function isDecoupledNonControllerServiceScope(array $scope, string $scopeText): bool
    {
        if (!$scope['node'] instanceof ClassMethod || $scope['className'] === null) {
            return false;
        }

        $classShort = $scope['className'];
        $slashPos = strrpos($classShort, '\\');
        if ($slashPos !== false) {
            $classShort = substr($classShort, $slashPos + 1);
        }

        if (preg_match('/controller$/i', $classShort) === 1) {
            return false;
        }

        if (($scope['requestVars'] ?? []) !== []) {
            return false;
        }

        return preg_match('/\bRequest\b|\$_(?:GET|POST|REQUEST)\b|\brequest\s*\(|\bRequest::|\$this->request\b/i', $scopeText) !== 1;
    }

    private function findFirstMatchingLineInScope(ScanTarget $target, ?Node $scopeNode, string $regex): int
    {
        $lines = $target->lines();
        $start = $scopeNode !== null ? max(1, $scopeNode->getStartLine()) : 1;
        $end = $scopeNode !== null ? min(count($lines), $scopeNode->getEndLine()) : count($lines);
        for ($ln = $start; $ln <= $end; $ln++) {
            if (preg_match($regex, $lines[$ln - 1] ?? '') === 1) {
                return $ln;
            }
        }

        return $start;
    }

    private function isPasswordProperty(Node\Expr $expr): bool
    {
        return $expr instanceof PropertyFetch
            && $expr->name instanceof Identifier
            && in_array(strtolower($expr->name->toString()), ['password', 'passwd', 'password_hash'], true);
    }

    private function textVerifiesOauthState(string $text): bool
    {
        return preg_match('/\bstate\b/i', $text) === 1
            && preg_match('/(?:hash_equals\s*\([^;\n]*state|session[^;\n]*state|state[^;\n]*session|\$_SESSION\s*\[\s*[\'"][^\'"]*state|cache[^;\n]*state|cookie[^;\n]*state|oauth_state|saved_?state|expected_?state|stored_?state)/i', $text) === 1;
    }

    private function scopeSlice(ScanTarget $target, ?Node $node): string
    {
        if ($node === null) {
            return $target->content;
        }

        return $target->sliceLines($node->getStartLine(), $node->getEndLine());
    }
}
