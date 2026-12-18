<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\AssignOp\Concat as AssignConcat;
use PhpParser\Node\Expr\BinaryOp\BooleanAnd;
use PhpParser\Node\Expr\BinaryOp\BooleanOr;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\BinaryOp\Equal;
use PhpParser\Node\Expr\BinaryOp\Greater;
use PhpParser\Node\Expr\BinaryOp\GreaterOrEqual;
use PhpParser\Node\Expr\BinaryOp\Identical;
use PhpParser\Node\Expr\BinaryOp\LogicalAnd;
use PhpParser\Node\Expr\BinaryOp\LogicalOr;
use PhpParser\Node\Expr\BinaryOp\NotEqual;
use PhpParser\Node\Expr\BinaryOp\NotIdentical;
use PhpParser\Node\Expr\BooleanNot;
use PhpParser\Node\Expr\Cast;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\Empty_;
use PhpParser\Node\Expr\ErrorSuppress;
use PhpParser\Node\Expr\Exit_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Include_;
use PhpParser\Node\Expr\Isset_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\NullsafePropertyFetch;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Throw_;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\InterpolatedStringPart;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\Int_;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Declare_;
use PhpParser\Node\Stmt\Do_;
use PhpParser\Node\Stmt\ElseIf_;
use PhpParser\Node\Stmt\For_;
use PhpParser\Node\Stmt\Foreach_;
use PhpParser\Node\Stmt\Function_;
use PhpParser\Node\Stmt\GroupUse;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\InlineHTML;
use PhpParser\Node\Stmt\Namespace_;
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
use SentinelAudit\Parsers\PhpTaintAnalyzer;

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
    private ?ScanContext $lastFormRequestAuthContext = null;

    /**
     * Single-slot identity-keyed cache of FormRequest classes whose methods call Auth::attempt()/login()
     * without regenerating the session (immune to spl_object_id() reuse across consecutive scans).
     *
     * @var array{byFqcn: array<string, array<string, string>>, byShort: array<string, array<string, string>>}|null
     */
    private ?array $lastFormRequestAuthCatalog = null;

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
        $formRequestClasses = [];
        foreach ($finder->findInstanceOf($ast, ClassLike::class) as $classLike) {
            if ($classLike->name === null) {
                continue;
            }
            $fqcn = PhpSymbolIndex::resolvedNodeName($classLike, $classLike->name->toString());
            if ($classLike instanceof Class_ && $classLike->extends instanceof Name) {
                $extLast = strtolower($classLike->extends->getLast());
                $extFull = strtolower(ltrim($classLike->extends->toString(), '\\'));
                if ($extLast === 'formrequest' || $extFull === 'illuminate\\foundation\\http\\formrequest') {
                    $formRequestClasses[strtolower($fqcn)] = true;
                }
            }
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
            $isFormRequestScope = $scope['className'] !== null && isset($formRequestClasses[strtolower($scope['className'])]);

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

            // 2. Session fixation on login/privilege elevation:
            //    - Named login methods calling Auth::login/loginUsingId or writing $_SESSION[...]
            //    - Raw PHP scopes verifying credentials (password_verify/md5/sha1/SQL SELECT ... WHERE ... password) and writing identity into $_SESSION[...]
            //    - Laravel methods/closures calling Auth::attempt(...) or Auth::guard(...)->attempt(...)
            //    without calling session_regenerate_id() / ->regenerate() (CWE-384)
            $hasSessionRegen = preg_match('/\bsession_regenerate_id\s*\(|->regenerate\s*\(/i', $scopeText) === 1;
            if (!$hasSessionRegen) {
                $sessionFixationLine = null;
                $sessionFixationDesc = null;

                // 2a. Laravel Auth::attempt(...) / Auth::guard(...)->attempt(...) / auth(...)->attempt(...)
                // Skip classes extending FormRequest (e.g. Laravel Breeze LoginRequest::authenticate() delegates
                // $request->session()->regenerate() to AuthenticatedSessionController::store()).
                if (!$isFormRequestScope) {
                    $attemptLine = $this->findLaravelAuthAttemptLine($stmts);
                    if ($attemptLine !== null) {
                        $sessionFixationLine = $attemptLine;
                        $scopeLabel = $scope['name'] !== null ? sprintf('"%s()"', $scope['name']) : 'login handler';
                        $sessionFixationDesc = sprintf(
                            'Laravel %s authenticates a user via attempt() without regenerating the session ID (session fixation, CWE-384).',
                            $scopeLabel
                        );
                    }
                }

                // 2a-ii. Controller calling an authenticating FormRequest method (e.g. LoginRequest::authenticate())
                // without regenerating the session ID in either the FormRequest or the controller.
                if ($sessionFixationLine === null && !$isFormRequestScope && $scope['node'] !== null) {
                    $delegated = $this->findDelegatedFormRequestAuthCall($scope['node'], $stmts, $context);
                    if ($delegated !== null) {
                        $sessionFixationLine = $delegated['line'];
                        $scopeLabel = $scope['name'] !== null ? sprintf('"%s()"', $scope['name']) : 'login handler';
                        $sessionFixationDesc = sprintf(
                            'Laravel %s authenticates via FormRequest "%s::%s()" without regenerating the session ID (session fixation, CWE-384).',
                            $scopeLabel,
                            $delegated['requestClass'],
                            $delegated['method']
                        );
                    }
                }

                // 2b. Existing named login/signin/authenticate scope with Auth::login / Auth::loginUsingId / $_SESSION[...]
                if ($sessionFixationLine === null && !$isFormRequestScope && $scope['name'] !== null && preg_match('/login|signin|authenticate/i', $scope['name']) === 1) {
                    foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $sc) {
                        if ($sc->class instanceof Name && strtolower($sc->class->getLast()) === 'auth'
                            && $sc->name instanceof Identifier && in_array(strtolower($sc->name->toString()), ['login', 'loginusingid'], true)) {
                            $sessionFixationLine = $sc->getStartLine();
                            break;
                        }
                    }
                    if ($sessionFixationLine === null) {
                        foreach ($finder->findInstanceOf($stmts, Assign::class) as $assign) {
                            if ($assign->var instanceof ArrayDimFetch
                                && $assign->var->var instanceof Variable && $assign->var->var->name === '_SESSION') {
                                $sessionFixationLine = $assign->getStartLine();
                                break;
                            }
                        }
                    }
                    if ($sessionFixationLine !== null) {
                        $sessionFixationDesc = sprintf(
                            'Login handler "%s()" establishes an authenticated session without regenerating the session ID (session fixation, CWE-384).',
                            $scope['name']
                        );
                    }
                }

                // 2c. Raw PHP (procedural or named) verifying credentials and assigning identity into $_SESSION[...]
                if ($sessionFixationLine === null && $this->scopeVerifiesCredentials($stmts, $scopeText)) {
                    $sessionIdentityLine = $this->findSessionIdentityAssignmentLine($stmts);
                    if ($sessionIdentityLine !== null) {
                        $sessionFixationLine = $sessionIdentityLine;
                        $sessionFixationDesc = 'Authentication logic verifies credentials and writes user/admin identity into $_SESSION without calling session_regenerate_id(true) (session fixation, CWE-384).';
                    }
                }

                if ($sessionFixationLine !== null && $sessionFixationDesc !== null) {
                    $key = 'session_fixation:' . $sessionFixationLine;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            $sessionFixationDesc,
                            'Call $request->session()->regenerate() (Laravel) or session_regenerate_id(true) (vanilla PHP) immediately after authentication.',
                            $sessionFixationLine,
                            $target->lineAt($sessionFixationLine),
                            Severity::medium(),
                            null,
                            [],
                            'CWE-384'
                        );
                    }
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
            // 8. Destructive $_GET handlers / GET-based CSRF (CWE-352)
            $this->checkDestructiveGetHandlers($stmts, $varExprs, $target, $findings, $seenKeys);
        }

        // 9. Legacy admin PHP scripts executing mutations before auth/layout guard include (CWE-862)
        $this->checkPreAuthAdminMutations($ast, $target, $context, $findings, $seenKeys);

        // 10. Unauthenticated Ratchet MessageComponentInterface (onOpen / onMessage) (CWE-306 / CWE-862)
        $this->checkRatchetMessageComponents($ast, $target, $findings, $seenKeys);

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

    /**
     * Finds Laravel `Auth::attempt(...)`, `Auth::guard(...)->attempt(...)`, or `auth(...)->attempt(...)`
     * inside the current scope (skipping nested closures/classes/functions and stateless API/JWT guards).
     *
     * @param list<Node> $stmts
     */
    private function findLaravelAuthAttemptLine(array $stmts): ?int
    {
        $nodes = [];
        $this->collectScopeNodes($stmts, $nodes);

        foreach ($nodes as $node) {
            if ($node instanceof StaticCall && $node->class instanceof Name && $node->name instanceof Identifier) {
                if (strtolower($node->class->getLast()) === 'auth' && strtolower($node->name->toString()) === 'attempt') {
                    return $node->getStartLine();
                }
            } elseif (($node instanceof MethodCall || $node instanceof NullsafeMethodCall) && $node->name instanceof Identifier) {
                if (strtolower($node->name->toString()) !== 'attempt') {
                    continue;
                }
                if ($this->isStatefulLaravelAuthGuardExpr($node->var)) {
                    return $node->getStartLine();
                }
            }
        }

        return null;
    }

    private function isStatefulLaravelAuthGuardExpr(Expr $expr): bool
    {
        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            if (strtolower($expr->class->getLast()) === 'auth' && strtolower($expr->name->toString()) === 'guard') {
                $args = PhpTaintAnalyzer::safeArgs($expr);
                if (isset($args[0]) && $args[0]->value instanceof String_) {
                    $guard = strtolower(trim($args[0]->value->value));
                    if (in_array($guard, ['api', 'jwt', 'sanctum', 'passport', 'token'], true)) {
                        return false;
                    }
                }

                return true;
            }
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'auth') {
            $args = PhpTaintAnalyzer::safeArgs($expr);
            if (isset($args[0]) && $args[0]->value instanceof String_) {
                $guard = strtolower(trim($args[0]->value->value));
                if (in_array($guard, ['api', 'jwt', 'sanctum', 'passport', 'token'], true)) {
                    return false;
                }
            }

            return true;
        }

        if (($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) && $expr->name instanceof Identifier) {
            if (strtolower($expr->name->toString()) === 'guard') {
                $args = PhpTaintAnalyzer::safeArgs($expr);
                if (isset($args[0]) && $args[0]->value instanceof String_) {
                    $guard = strtolower(trim($args[0]->value->value));
                    if (in_array($guard, ['api', 'jwt', 'sanctum', 'passport', 'token'], true)) {
                        return false;
                    }
                }

                return true;
            }
        }

        return false;
    }

    /**
     * Returns true when a scope verifies login credentials (password_verify, Hash::check,
     * md5/sha1/hash/crypt on a password, SQL SELECT ... WHERE ... password, or password comparison).
     *
     * @param list<Node> $stmts
     */
    private function scopeVerifiesCredentials(array $stmts, string $scopeText): bool
    {
        if (preg_match('/\b(?:password_verify|Hash::check)\s*\(/i', $scopeText) === 1) {
            return true;
        }

        if ($this->stmtsHavePasswordSelectSql($stmts)) {
            return true;
        }

        $nodes = [];
        $this->collectScopeNodes($stmts, $nodes);
        foreach ($nodes as $node) {
            if ($node instanceof FuncCall && $node->name instanceof Name) {
                $fn = strtolower($node->name->toString());
                if (in_array($fn, ['md5', 'sha1', 'hash', 'crypt'], true)) {
                    foreach (PhpTaintAnalyzer::safeArgs($node) as $arg) {
                        if ($this->exprReferencesPasswordName($arg->value)) {
                            return true;
                        }
                    }
                }
            } elseif ($node instanceof Equal || $node instanceof Identical) {
                if ($this->exprReferencesPasswordField($node->left) || $this->exprReferencesPasswordField($node->right)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Checks AST string expressions (and accumulated `$sql .= ...` string builders) in the current
     * scope for SQL `SELECT ... WHERE ... password` queries without cross-statement dotall regex backtracking.
     *
     * @param list<Node> $stmts
     */
    private function stmtsHavePasswordSelectSql(array $stmts): bool
    {
        /** @var array<string, string> $sqlVarStrings */
        $sqlVarStrings = [];

        return $this->walkNodesForPasswordSelectSql($stmts, $sqlVarStrings);
    }

    /**
     * @param list<Node> $nodes
     * @param array<string, string> $sqlVarStrings
     */
    private function walkNodesForPasswordSelectSql(array $nodes, array &$sqlVarStrings): bool
    {
        foreach ($nodes as $node) {
            if ($node instanceof ClassLike || $node instanceof Function_ || $node instanceof Closure || $node instanceof ArrowFunction) {
                continue;
            }

            if ($node instanceof Assign && $node->var instanceof Variable && is_string($node->var->name)) {
                if ($node->expr instanceof String_ || $node->expr instanceof InterpolatedString || $node->expr instanceof Concat) {
                    $skel = $this->sqlStringSkeleton($node->expr);
                    $sqlVarStrings[$node->var->name] = strlen($skel) > 8192 ? substr($skel, 0, 8192) : $skel;
                    if ($this->sqlStringSelectsPasswordInWhere($sqlVarStrings[$node->var->name])) {
                        return true;
                    }
                    continue;
                }
                unset($sqlVarStrings[$node->var->name]);
            } elseif ($node instanceof AssignConcat && $node->var instanceof Variable && is_string($node->var->name)) {
                $varName = $node->var->name;
                $part = $this->sqlStringSkeleton($node->expr);
                $combined = ($sqlVarStrings[$varName] ?? '') . $part;
                $sqlVarStrings[$varName] = strlen($combined) > 8192 ? substr($combined, 0, 8192) : $combined;
                if ($this->sqlStringSelectsPasswordInWhere($sqlVarStrings[$varName])) {
                    return true;
                }
                continue;
            } elseif ($node instanceof String_ || $node instanceof InterpolatedString || $node instanceof Concat) {
                if ($this->sqlStringSelectsPasswordInWhere($this->sqlStringSkeleton($node))) {
                    return true;
                }
                continue;
            }

            foreach ($node->getSubNodeNames() as $subName) {
                $sub = $node->$subName;
                if ($sub instanceof Node) {
                    if ($this->walkNodesForPasswordSelectSql([$sub], $sqlVarStrings)) {
                        return true;
                    }
                } elseif (is_array($sub)) {
                    $children = [];
                    foreach ($sub as $item) {
                        if ($item instanceof Node) {
                            $children[] = $item;
                        }
                    }
                    if ($children !== [] && $this->walkNodesForPasswordSelectSql($children, $sqlVarStrings)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Linear-time, non-backtracking check for `SELECT ... WHERE ... <password_col>` within a single SQL string.
     */
    private function sqlStringSelectsPasswordInWhere(string $sql): bool
    {
        if (preg_match('/\bSELECT\b/i', $sql, $mSelect, PREG_OFFSET_CAPTURE) !== 1) {
            return false;
        }
        $afterSelect = $mSelect[0][1] + strlen($mSelect[0][0]);
        if (preg_match('/\bWHERE\b/i', $sql, $mWhere, PREG_OFFSET_CAPTURE, $afterSelect) !== 1) {
            return false;
        }
        $afterWhere = $mWhere[0][1] + strlen($mWhere[0][0]);

        return preg_match('/\b[a-z0-9_]*(?:password|passwd|pass|pwd)\b/i', $sql, $mPwd, 0, $afterWhere) === 1;
    }

    private function exprReferencesPasswordName(Expr $expr): bool
    {
        $finder = new NodeFinder();

        return $finder->findFirst([$expr], static function (Node $n): bool {
            if ($n instanceof Variable && is_string($n->name)) {
                return preg_match('/password|passwd|(?<![a-z])(?:pass|pwd)(?![a-z])|user_?pass|admin_?pass/i', $n->name) === 1;
            }
            if ($n instanceof String_) {
                return preg_match('/^(?:(?:user|admin|login|account)_?)?(?:password|passwd|pass|pwd)$/i', $n->value) === 1;
            }
            if ($n instanceof PropertyFetch && $n->name instanceof Identifier) {
                return preg_match('/password|passwd|(?<![a-z])(?:pass|pwd)(?![a-z])/i', $n->name->toString()) === 1;
            }

            return false;
        }) !== null;
    }

    private function exprReferencesPasswordField(Expr $expr): bool
    {
        if ($this->isPasswordProperty($expr)) {
            return true;
        }
        if ($expr instanceof ArrayDimFetch && $expr->dim instanceof String_) {
            return preg_match('/^(?:(?:user|admin)_?)?(?:password|passwd|password_hash|pass|pwd)$/i', $expr->dim->value) === 1;
        }

        return false;
    }

    /**
     * Finds the first assignment of a user/admin identity key into `$_SESSION[...]` in the current scope.
     *
     * @param list<Node> $stmts
     */
    private function findSessionIdentityAssignmentLine(array $stmts): ?int
    {
        $nodes = [];
        $this->collectScopeNodes($stmts, $nodes);

        foreach ($nodes as $node) {
            if (!$node instanceof Assign) {
                continue;
            }
            if (
                $node->var instanceof ArrayDimFetch
                && $node->var->var instanceof Variable
                && $node->var->var->name === '_SESSION'
                && $node->var->dim instanceof String_
                && preg_match(
                    '/^(?:uid|user_?id|admin_?id|admin_?name|admin_?email|user_?name|username|user_?email|email|name|logged_?in|is_?logged_?in|authenticated|is_?auth|auth|role|user_?role|admin|is_?admin|member_?id|account_?id|customer_?id)$/i',
                    $node->var->dim->value
                ) === 1
            ) {
                return $node->getStartLine();
            }
        }

        return null;
    }

    /**
     * Collects AST nodes inside the current scope without descending into nested classes, functions, or closures.
     *
     * @param list<Node> $nodes
     * @param list<Node> $out
     */
    private function collectScopeNodes(array $nodes, array &$out): void
    {
        foreach ($nodes as $node) {
            if ($node instanceof ClassLike || $node instanceof Function_ || $node instanceof Closure || $node instanceof ArrowFunction) {
                continue;
            }
            $out[] = $node;
            foreach ($node->getSubNodeNames() as $subName) {
                $sub = $node->$subName;
                if ($sub instanceof Node) {
                    $this->collectScopeNodes([$sub], $out);
                } elseif (is_array($sub)) {
                    $childNodes = [];
                    foreach ($sub as $item) {
                        if ($item instanceof Node) {
                            $childNodes[] = $item;
                        }
                    }
                    if ($childNodes !== []) {
                        $this->collectScopeNodes($childNodes, $out);
                    }
                }
            }
        }
    }

    /**
     * Detects procedural `if (...)` handlers keyed on `$_GET[...]` executing destructive SQL/filesystem
     * mutations (DELETE FROM, UPDATE ... SET, DROP TABLE, unlink(), rmdir()) without CSRF token verification (CWE-352).
     *
     * @param list<Node> $stmts
     * @param array<string, Expr> $varExprs
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function checkDestructiveGetHandlers(
        array $stmts,
        array $varExprs,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys,
        bool $hasPriorCsrfGuard = false
    ): void {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof ClassLike || $stmt instanceof Function_) {
                continue;
            }

            if ($stmt instanceof If_) {
                $stmtText = $target->sliceLines($stmt->getStartLine(), $stmt->getEndLine());
                if ($this->isEarlyTerminatingCsrfGuard($stmt, $stmtText) || $this->isEarlyTerminatingPostGuard($stmt)) {
                    $hasPriorCsrfGuard = true;
                    continue;
                }

                $this->inspectGetHandlerBranch($stmt->cond, $stmt->stmts, $stmt->getStartLine(), $varExprs, $target, $findings, $seenKeys, $hasPriorCsrfGuard);

                if (!$this->conditionRequiresPostMethod($stmt->cond)) {
                    $branchCsrf = $hasPriorCsrfGuard || $this->textHasCsrfVerification($target->sliceLines($stmt->cond->getStartLine(), $stmt->cond->getEndLine()));
                    $this->checkDestructiveGetHandlers($stmt->stmts, $varExprs, $target, $findings, $seenKeys, $branchCsrf);
                }

                foreach ($stmt->elseifs as $elseif) {
                    if ($elseif instanceof ElseIf_) {
                        $this->inspectGetHandlerBranch($elseif->cond, $elseif->stmts, $elseif->getStartLine(), $varExprs, $target, $findings, $seenKeys, $hasPriorCsrfGuard);
                        if (!$this->conditionRequiresPostMethod($elseif->cond)) {
                            $eiCsrf = $hasPriorCsrfGuard || $this->textHasCsrfVerification($target->sliceLines($elseif->cond->getStartLine(), $elseif->cond->getEndLine()));
                            $this->checkDestructiveGetHandlers($elseif->stmts, $varExprs, $target, $findings, $seenKeys, $eiCsrf);
                        }
                    }
                }

                if ($stmt->else !== null) {
                    $this->checkDestructiveGetHandlers($stmt->else->stmts, $varExprs, $target, $findings, $seenKeys, $hasPriorCsrfGuard);
                }
                continue;
            }

            if ($stmt instanceof TryCatch) {
                $this->checkDestructiveGetHandlers($stmt->stmts, $varExprs, $target, $findings, $seenKeys, $hasPriorCsrfGuard);
                foreach ($stmt->catches as $catch) {
                    $this->checkDestructiveGetHandlers($catch->stmts, $varExprs, $target, $findings, $seenKeys, $hasPriorCsrfGuard);
                }
                if ($stmt->finally !== null) {
                    $this->checkDestructiveGetHandlers($stmt->finally->stmts, $varExprs, $target, $findings, $seenKeys, $hasPriorCsrfGuard);
                }
                continue;
            }

            if ($stmt instanceof Foreach_ || $stmt instanceof While_ || $stmt instanceof For_ || $stmt instanceof Do_) {
                $this->checkDestructiveGetHandlers($stmt->stmts, $varExprs, $target, $findings, $seenKeys, $hasPriorCsrfGuard);
                continue;
            }

            if ($stmt instanceof Switch_) {
                foreach ($stmt->cases as $case) {
                    $this->checkDestructiveGetHandlers($case->stmts, $varExprs, $target, $findings, $seenKeys, $hasPriorCsrfGuard);
                }
                continue;
            }

            if ($stmt instanceof Declare_ && $stmt->stmts !== null) {
                $this->checkDestructiveGetHandlers($stmt->stmts, $varExprs, $target, $findings, $seenKeys, $hasPriorCsrfGuard);
            }
        }
    }

    /**
     * @param list<Node\Stmt> $branchStmts
     * @param array<string, Expr> $varExprs
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function inspectGetHandlerBranch(
        Expr $cond,
        array $branchStmts,
        int $condLine,
        array $varExprs,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys,
        bool $hasPriorCsrfGuard
    ): void {
        if ($this->conditionRequiresPostMethod($cond)) {
            return;
        }
        if (!$this->conditionChecksGetInput($cond, $varExprs)) {
            return;
        }

        $condText = $target->sliceLines($cond->getStartLine(), $cond->getEndLine());
        if ($hasPriorCsrfGuard || $this->textHasCsrfVerification($condText)) {
            return;
        }

        $destructive = $this->findDestructiveOpInGetBranch($branchStmts, $varExprs, $target);
        if ($destructive === null) {
            return;
        }

        $key = 'get_csrf:' . $destructive['line'];
        if (isset($seenKeys[$key])) {
            return;
        }
        $seenKeys[$key] = true;

        $findings[] = $this->finding(
            $target,
            sprintf(
                'Destructive operation (%s) is triggered by a $_GET handler without CSRF token verification, allowing trivial one-click GET-based CSRF attacks (CWE-352).',
                $destructive['kind']
            ),
            'Perform state-changing and destructive actions exclusively over HTTP POST/DELETE and validate a server-stored CSRF token with hash_equals().',
            $condLine,
            $target->lineAt($condLine),
            Severity::high(),
            null,
            [],
            'CWE-352'
        );
    }

    /**
     * @param list<Node\Stmt> $stmts
     * @param array<string, Expr> $varExprs
     * @return array{line: int, kind: string}|null
     */
    private function findDestructiveOpInGetBranch(array $stmts, array $varExprs, ScanTarget $target): ?array
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof ClassLike || $stmt instanceof Function_) {
                continue;
            }

            $stmtText = $target->sliceLines($stmt->getStartLine(), $stmt->getEndLine());
            if ($this->textHasCsrfVerification($stmtText)) {
                return null;
            }

            if ($stmt instanceof If_) {
                if ($this->isEarlyTerminatingPostGuard($stmt)) {
                    return null;
                }
                // Skip nested POST handlers or nested $_GET sub-handlers (handled by recursion on the inner If_)
                if ($this->conditionRequiresPostMethod($stmt->cond) || $this->conditionChecksGetInput($stmt->cond, $varExprs)) {
                    continue;
                }
                $found = $this->findDestructiveOpInGetBranch($stmt->stmts, $varExprs, $target);
                if ($found !== null) {
                    return $found;
                }
                foreach ($stmt->elseifs as $elseif) {
                    if ($elseif instanceof ElseIf_ && !$this->conditionRequiresPostMethod($elseif->cond) && !$this->conditionChecksGetInput($elseif->cond, $varExprs)) {
                        $found = $this->findDestructiveOpInGetBranch($elseif->stmts, $varExprs, $target);
                        if ($found !== null) {
                            return $found;
                        }
                    }
                }
                if ($stmt->else !== null) {
                    $found = $this->findDestructiveOpInGetBranch($stmt->else->stmts, $varExprs, $target);
                    if ($found !== null) {
                        return $found;
                    }
                }
                continue;
            }

            if ($stmt instanceof Foreach_ || $stmt instanceof While_ || $stmt instanceof For_ || $stmt instanceof Do_) {
                $found = $this->findDestructiveOpInGetBranch($stmt->stmts, $varExprs, $target);
                if ($found !== null) {
                    return $found;
                }
                continue;
            }

            if ($stmt instanceof TryCatch) {
                $found = $this->findDestructiveOpInGetBranch($stmt->stmts, $varExprs, $target);
                if ($found !== null) {
                    return $found;
                }
                continue;
            }

            $op = $this->findDestructiveOpInNode($stmt, false);
            if ($op !== null) {
                return $op;
            }
        }

        return null;
    }

    /**
     * @param array<string, Expr> $varExprs
     */
    private function conditionChecksGetInput(Expr $cond, array $varExprs): bool
    {
        $finder = new NodeFinder();
        $directGet = $finder->findFirst([$cond], static function (Node $n): bool {
            return $n instanceof Variable && $n->name === '_GET';
        });
        if ($directGet !== null) {
            return true;
        }

        // Also match `$action = $_GET['action']; if ($action == 'delete')`
        foreach ($finder->find([$cond], static fn (Node $n): bool => $n instanceof Equal || $n instanceof Identical) as $cmp) {
            $pairs = [
                [$cmp->left, $cmp->right],
                [$cmp->right, $cmp->left],
            ];
            foreach ($pairs as [$varSide, $litSide]) {
                if (
                    $varSide instanceof Variable
                    && is_string($varSide->name)
                    && isset($varExprs[$varSide->name])
                    && $litSide instanceof String_
                    && preg_match('/^(?:delete|del|remove|destroy|drop|ban|revoke|disable|clear|purge|deactivate|approve|reject|erase|unlink)$/i', trim($litSide->value)) === 1
                ) {
                    $fromGet = $finder->findFirst([$varExprs[$varSide->name]], static function (Node $n): bool {
                        return $n instanceof Variable && $n->name === '_GET';
                    });
                    if ($fromGet !== null) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Returns true ONLY when the boolean condition mathematically REQUIRES a non-GET/POST request
     * (i.e. top-level or `&&`-conjuncted `$_POST` / `REQUEST_METHOD === 'POST'`, never weakened by `||`).
     */
    private function conditionRequiresPostMethod(Expr $cond): bool
    {
        while ($cond instanceof ErrorSuppress) {
            $cond = $cond->expr;
        }

        if ($cond instanceof BooleanAnd || $cond instanceof LogicalAnd) {
            return $this->conditionRequiresPostMethod($cond->left) || $this->conditionRequiresPostMethod($cond->right);
        }

        if ($cond instanceof BooleanOr || $cond instanceof LogicalOr) {
            return $this->conditionRequiresPostMethod($cond->left) && $this->conditionRequiresPostMethod($cond->right);
        }

        if ($cond instanceof BooleanNot) {
            $inner = $cond->expr;
            while ($inner instanceof ErrorSuppress) {
                $inner = $inner->expr;
            }
            if ($inner instanceof Empty_) {
                return $this->isPostVarExpr($inner->expr);
            }
            if ($inner instanceof NotEqual || $inner instanceof NotIdentical) {
                return $this->isRequestMethodComparison($inner->left, $inner->right, ['POST', 'PUT', 'PATCH', 'DELETE']);
            }

            return false;
        }

        if ($cond instanceof Isset_) {
            foreach ($cond->vars as $v) {
                if ($this->isPostVarExpr($v)) {
                    return true;
                }
            }

            return false;
        }

        if ($cond instanceof Equal || $cond instanceof Identical) {
            if ($this->isRequestMethodComparison($cond->left, $cond->right, ['POST', 'PUT', 'PATCH', 'DELETE'])) {
                return true;
            }
            if ($this->isPostVarExpr($cond->left) && !$this->isFalsyLiteral($cond->right)) {
                return true;
            }
            if ($this->isPostVarExpr($cond->right) && !$this->isFalsyLiteral($cond->left)) {
                return true;
            }

            return false;
        }

        if ($cond instanceof NotEqual || $cond instanceof NotIdentical) {
            if ($this->isPostVarExpr($cond->left) && $this->isFalsyLiteral($cond->right)) {
                return true;
            }
            if ($this->isPostVarExpr($cond->right) && $this->isFalsyLiteral($cond->left)) {
                return true;
            }

            return false;
        }

        if ($cond instanceof Greater || $cond instanceof GreaterOrEqual) {
            if (
                $cond->left instanceof FuncCall
                && $cond->left->name instanceof Name
                && in_array(strtolower($cond->left->name->toString()), ['count', 'sizeof'], true)
            ) {
                $args = PhpTaintAnalyzer::safeArgs($cond->left);
                if (isset($args[0]) && $this->isPostVarExpr($args[0]->value)) {
                    return true;
                }
            }

            return false;
        }

        if ($cond instanceof FuncCall && $cond->name instanceof Name) {
            $fn = strtolower($cond->name->toString());
            $args = PhpTaintAnalyzer::safeArgs($cond);
            if ($fn === 'array_key_exists' && isset($args[1]) && $this->isPostVarExpr($args[1]->value)) {
                return true;
            }
            if ($fn === 'in_array' && isset($args[0], $args[1]) && $this->isRequestMethodExpr($args[0]->value) && $args[1]->value instanceof Array_) {
                $hasAny = false;
                foreach ($args[1]->value->items as $item) {
                    if ($item === null || !$item->value instanceof String_) {
                        return false;
                    }
                    $hasAny = true;
                    if (!in_array(strtoupper(trim($item->value->value)), ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
                        return false;
                    }
                }

                return $hasAny;
            }

            return false;
        }

        if ($this->isPostVarExpr($cond)) {
            return true;
        }

        return false;
    }

    /**
     * Returns true for an early-exit POST guard such as
     * `if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); exit; }`.
     */
    private function isEarlyTerminatingPostGuard(If_ $ifStmt): bool
    {
        if (!$this->conditionRejectsNonPostMethod($ifStmt->cond)) {
            return false;
        }

        foreach ($ifStmt->stmts as $inner) {
            if ($this->stmtTerminatesExecution($inner)) {
                return true;
            }
        }

        return false;
    }

    private function conditionRejectsNonPostMethod(Expr $cond): bool
    {
        while ($cond instanceof ErrorSuppress) {
            $cond = $cond->expr;
        }

        if ($cond instanceof BooleanOr || $cond instanceof LogicalOr) {
            return $this->conditionRejectsNonPostMethod($cond->left) || $this->conditionRejectsNonPostMethod($cond->right);
        }

        if ($cond instanceof BooleanAnd || $cond instanceof LogicalAnd) {
            return $this->conditionRejectsNonPostMethod($cond->left) && $this->conditionRejectsNonPostMethod($cond->right);
        }

        if ($cond instanceof BooleanNot) {
            return $this->conditionRequiresPostMethod($cond->expr);
        }

        if ($cond instanceof Empty_) {
            return $this->isPostVarExpr($cond->expr);
        }

        if ($cond instanceof NotEqual || $cond instanceof NotIdentical) {
            return $this->isRequestMethodComparison($cond->left, $cond->right, ['POST', 'PUT', 'PATCH', 'DELETE']);
        }

        if ($cond instanceof Equal || $cond instanceof Identical) {
            return $this->isRequestMethodComparison($cond->left, $cond->right, ['GET', 'HEAD']);
        }

        return false;
    }

    private function isPostVarExpr(Expr $expr): bool
    {
        while ($expr instanceof ErrorSuppress || $expr instanceof Cast) {
            $expr = $expr->expr;
        }
        while ($expr instanceof ArrayDimFetch) {
            $expr = $expr->var;
        }

        return $expr instanceof Variable && $expr->name === '_POST';
    }

    private function isRequestMethodExpr(Expr $expr): bool
    {
        while ($expr instanceof ErrorSuppress || $expr instanceof Cast) {
            $expr = $expr->expr;
        }
        if ($expr instanceof Expr\BinaryOp\Coalesce) {
            return $this->isRequestMethodExpr($expr->left);
        }
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            if (in_array($fn, ['strtoupper', 'strtolower', 'trim'], true)) {
                $args = PhpTaintAnalyzer::safeArgs($expr);
                if (isset($args[0])) {
                    return $this->isRequestMethodExpr($args[0]->value);
                }
            }
        }

        return $expr instanceof ArrayDimFetch
            && $expr->var instanceof Variable
            && $expr->var->name === '_SERVER'
            && $expr->dim instanceof String_
            && strtoupper($expr->dim->value) === 'REQUEST_METHOD';
    }

    /**
     * @param list<string> $allowedMethods
     */
    private function isRequestMethodComparison(Expr $left, Expr $right, array $allowedMethods): bool
    {
        $pairs = [
            [$left, $right],
            [$right, $left],
        ];
        foreach ($pairs as [$a, $b]) {
            if (
                $this->isRequestMethodExpr($a)
                && $b instanceof String_
                && in_array(strtoupper(trim($b->value)), $allowedMethods, true)
            ) {
                return true;
            }
        }

        return false;
    }

    private function isEarlyTerminatingCsrfGuard(If_ $ifStmt, string $stmtText): bool
    {
        if (!$this->textHasCsrfVerification($stmtText)) {
            return false;
        }

        foreach ($ifStmt->stmts as $inner) {
            if ($this->stmtTerminatesExecution($inner)) {
                return true;
            }
        }

        return false;
    }

    private function textHasCsrfVerification(string $text): bool
    {
        return preg_match('/\bcsrf\b|csrf_?token|verify_?csrf|check_?csrf|hash_equals\s*\(/i', $text) === 1;
    }

    /**
     * Checks a node (without descending into nested classes/functions/closures) for destructive
     * SQL/filesystem operations. When `$includeInsertAndUpload` is true, also detects
     * `INSERT INTO` and `move_uploaded_file()` (used for pre-auth admin mutations).
     *
     * @return array{line: int, kind: string}|null
     */
    private function findDestructiveOpInNode(Node $root, bool $includeInsertAndUpload): ?array
    {
        $nodes = [];
        $this->collectScopeNodes([$root], $nodes);

        $fileFns = $includeInsertAndUpload
            ? ['move_uploaded_file', 'unlink', 'rmdir']
            : ['unlink', 'rmdir'];

        foreach ($nodes as $node) {
            if ($node instanceof FuncCall && $node->name instanceof Name) {
                $fn = strtolower($node->name->toString());
                if (in_array($fn, $fileFns, true)) {
                    return ['line' => $node->getStartLine(), 'kind' => $fn . '()'];
                }
            }

            if ($node instanceof String_ || $node instanceof InterpolatedString || $node instanceof Concat) {
                $skeleton = $this->sqlStringSkeleton($node);
                if (preg_match('/\bDELETE\s+FROM\b/i', $skeleton) === 1) {
                    return ['line' => $node->getStartLine(), 'kind' => 'SQL DELETE'];
                }
                if (preg_match('/\bUPDATE\s+[`\w."]+\s+SET\b/i', $skeleton) === 1) {
                    return ['line' => $node->getStartLine(), 'kind' => 'SQL UPDATE'];
                }
                if (preg_match('/\bDROP\s+(?:TABLE|DATABASE|INDEX|VIEW)\b/i', $skeleton) === 1) {
                    return ['line' => $node->getStartLine(), 'kind' => 'SQL DROP'];
                }
                if (preg_match('/\bTRUNCATE\s+(?:TABLE\s+)?[`\w."]+\b/i', $skeleton) === 1) {
                    return ['line' => $node->getStartLine(), 'kind' => 'SQL TRUNCATE'];
                }
                if ($includeInsertAndUpload && preg_match('/\bINSERT\s+(?:IGNORE\s+)?INTO\b/i', $skeleton) === 1) {
                    return ['line' => $node->getStartLine(), 'kind' => 'SQL INSERT'];
                }
            }
        }

        return null;
    }

    private function sqlStringSkeleton(Expr $expr): string
    {
        $parts = PhpTaintAnalyzer::flattenConcatParts($expr);
        $out = '';
        foreach ($parts as $part) {
            if ($part instanceof String_) {
                $out .= $part->value;
            } elseif ($part instanceof InterpolatedStringPart) {
                $out .= $part->value;
            } else {
                $out .= '__DYN__';
            }
        }

        return $out;
    }

    /**
     * Detects legacy procedural admin PHP endpoints (`/(?:^|\/)admin(?:\/|_)/i`, excluding
     * login/register/logout/sidenav/header/footer/config/server files) that execute write/destructive
     * operations (move_uploaded_file, unlink, SQL INSERT/UPDATE/DELETE) BEFORE an auth/layout guard
     * include/require (e.g. `include "sidenav.php"`, `include "auth.php"`, `require "session.php"`)
     * without any earlier `$_SESSION` / `auth()` / `Auth::check()` guard (CWE-862).
     *
     * @param list<Node> $ast
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function checkPreAuthAdminMutations(
        array $ast,
        ScanTarget $target,
        ScanContext $context,
        array &$findings,
        array &$seenKeys
    ): void {
        $normPath = ltrim(str_replace('\\', '/', $target->relativePath), './');
        if (preg_match('#(?:^|/)admin(?:/|_)#i', $normPath) !== 1) {
            return;
        }

        $baseName = strtolower(pathinfo($normPath, PATHINFO_FILENAME));
        if (preg_match('/(?:login|register|logout|sidenav|header|footer|config|server)/i', $baseName) === 1) {
            return;
        }

        $topStmts = [];
        foreach ($ast as $node) {
            if ($node instanceof Namespace_) {
                foreach ($node->stmts as $nsStmt) {
                    if ($this->isProceduralTopLevelStmt($nsStmt)) {
                        $topStmts[] = $nsStmt;
                    }
                }
            } elseif ($this->isProceduralTopLevelStmt($node)) {
                $topStmts[] = $node;
            }
        }

        if ($topStmts === []) {
            return;
        }

        $hasPriorAuthGuard = false;
        $firstMutation = null;
        $firstMutationIsPrg = false;
        $laterGuardInclude = null;

        foreach ($topStmts as $stmt) {
            $guardInfo = $this->classifyAuthGuardIncludeStmt($stmt, $target, $context);
            if ($guardInfo !== null) {
                if ($firstMutation !== null) {
                    if ($guardInfo['kind'] === 'sidenav_unseen' && $firstMutationIsPrg) {
                        continue;
                    }
                    $laterGuardInclude = $guardInfo['base'];
                    break;
                }
                $hasPriorAuthGuard = true;
                continue;
            }

            if ($this->isPriorAuthGuardStmt($stmt)) {
                $hasPriorAuthGuard = true;
                continue;
            }

            if (!$hasPriorAuthGuard && $firstMutation === null) {
                $firstMutation = $this->findUnguardedAdminMutationInStmt($stmt, $target, $context);
                if ($firstMutation !== null) {
                    $firstMutationIsPrg = $this->stmtHasPrgRedirect($stmt, $target);
                }
            }
        }

        if ($firstMutation === null || $laterGuardInclude === null) {
            return;
        }

        $line = $firstMutation['line'];
        $key = 'pre_auth_admin:' . $line;
        if (isset($seenKeys[$key])) {
            return;
        }
        $seenKeys[$key] = true;

        $findings[] = $this->finding(
            $target,
            sprintf(
                'Admin endpoint executes a write/destructive operation (%s) BEFORE auth/layout guard include "%s" with no prior $_SESSION or auth() check, allowing unauthenticated admin mutations (CWE-862).',
                $firstMutation['kind'],
                $laterGuardInclude
            ),
            'Enforce authentication and admin role checks (or include your auth guard script) at the very top of the file before processing any request inputs or mutations, and exit immediately if unauthorized.',
            $line,
            $target->lineAt($line),
            Severity::critical(),
            null,
            [],
            'CWE-862'
        );
    }

    private function isProceduralTopLevelStmt(Node $node): bool
    {
        if (
            $node instanceof ClassLike
            || $node instanceof Function_
            || $node instanceof Use_
            || $node instanceof GroupUse
            || $node instanceof Nop
            || $node instanceof InlineHTML
        ) {
            return false;
        }
        if ($node instanceof Declare_ && $node->stmts === null) {
            return false;
        }

        return true;
    }

    /**
     * Classifies an include/require statement as an auth guard include:
     *  - `'context_verified'`: sibling file exists in `$context->targetsByPath` and performs an auth/session redirect/exit guard
     *  - `'explicit'`: explicit auth/session/guard filename (`auth*.php`, `session*.php`, `login_check*.php`, `check_login*.php`, `guard*.php`, etc.)
     *  - `'sidenav_unseen'`: `sidenav.php` / `sidebar.php` not present in `$context` (matched only when not PRG)
     * Pure HTML layout includes (`header.php`, `navbar.php`, `layout.php`, `menu.php`, `footer.php`, `topheader.php`)
     * return `null` unless the file exists in `$context` and performs an auth/session redirect/exit check.
     *
     * @return array{base: string, kind: string}|null
     */
    private function classifyAuthGuardIncludeStmt(Node $stmt, ScanTarget $target, ScanContext $context): ?array
    {
        if (!$stmt instanceof Node\Stmt\Expression) {
            return null;
        }
        $expr = $stmt->expr;
        while ($expr instanceof ErrorSuppress) {
            $expr = $expr->expr;
        }
        if (!$expr instanceof Include_) {
            return null;
        }

        $raw = trim($this->sqlStringSkeleton($expr->expr));
        if ($raw === '') {
            return null;
        }

        $clean = str_replace('\\', '/', $raw);
        $base = basename($clean);
        if ($base === '' || $base === '__DYN__') {
            return null;
        }

        $resolvedTarget = $this->resolveIncludedTarget($clean, $target, $context);
        if ($resolvedTarget !== null) {
            if ($this->includedFileHasAuthGuard($resolvedTarget)) {
                return ['base' => $base, 'kind' => 'context_verified'];
            }

            // If the included file exists in context and has NO auth/session guard (e.g. pure HTML header/sidenav),
            // do not falsely classify it as an auth-guard include (unless it is an explicit auth/session guard filename).
            if ($this->isExplicitAuthGuardFilename($base)) {
                return ['base' => $base, 'kind' => 'explicit'];
            }

            return null;
        }

        if ($this->isExplicitAuthGuardFilename($base)) {
            return ['base' => $base, 'kind' => 'explicit'];
        }

        if (preg_match('/^(?:[a-z0-9_-]*[_-])?(?:sidenav|sidebar)(?:\.php)?$/i', $base) === 1) {
            return ['base' => $base, 'kind' => 'sidenav_unseen'];
        }

        return null;
    }

    private function isExplicitAuthGuardFilename(string $base): bool
    {
        return preg_match(
            '/^(?:[a-z0-9_-]*[_-])?(?:auth(?:enticate|orize|_?check|_?guard)?|session(?:_?check)?|login_?check|check_?(?:auth|login|admin|session)|guard|protect|verify_?(?:admin|auth)|security|access)(?:[_-][a-z0-9_-]*)?(?:\.php)?$/i',
            $base
        ) === 1;
    }

    private function resolveIncludedTarget(string $rawIncludePath, ScanTarget $target, ScanContext $context): ?ScanTarget
    {
        if ($context->targetsByPath === []) {
            return null;
        }

        $cleaned = str_replace('\\', '/', $rawIncludePath);
        // Handle `__DIR__ . '/header.php'` where `__DIR__` flattened to `__DYN__`
        if (str_starts_with($cleaned, '__DYN__/')) {
            $cleaned = substr($cleaned, strlen('__DYN__/'));
        }
        if (str_contains($cleaned, '__DYN__')) {
            return null;
        }

        $targetNorm = ltrim(str_replace('\\', '/', $target->relativePath), './');
        $targetDir = dirname($targetNorm);
        $candidate = ($targetDir === '.' || $targetDir === '')
            ? ltrim($cleaned, '/')
            : ($targetDir . '/' . ltrim($cleaned, '/'));

        $resolved = $this->normalizeRelativeIncludePath($candidate);
        if ($resolved === '') {
            return null;
        }

        if (isset($context->targetsByPath[$resolved])) {
            return $context->targetsByPath[$resolved];
        }

        foreach ($context->targetsByPath as $pathKey => $candidateTarget) {
            $normKey = ltrim(str_replace('\\', '/', $pathKey), './');
            if ($normKey === $resolved) {
                return $candidateTarget;
            }
        }

        return null;
    }

    private function normalizeRelativeIncludePath(string $path): string
    {
        $parts = explode('/', str_replace('\\', '/', $path));
        $stack = [];
        foreach ($parts as $part) {
            if ($part === '' || $part === '.') {
                continue;
            }
            if ($part === '..') {
                if ($stack !== []) {
                    array_pop($stack);
                }
                continue;
            }
            $stack[] = $part;
        }

        return implode('/', $stack);
    }

    private function includedFileHasAuthGuard(ScanTarget $includedTarget): bool
    {
        $content = $includedTarget->content;
        $hasAuthCheck = preg_match(
            '/\$_SESSION\b|Auth::|auth\s*\(|require_?(?:admin|auth|login)|check_?(?:admin|auth|login)|is_?(?:admin|logged_?in)|verify_?(?:admin|auth)|->(?:requireAdmin|requireAuth|requireLogin|checkAuth|checkAdmin|verifyAdmin|ensureAdmin|assertAdmin|authenticate|authorize|isAdmin)\s*\(/i',
            $content
        ) === 1;
        if (!$hasAuthCheck) {
            return false;
        }

        return preg_match(
            '/header\s*\([^)]*location\s*:|\b(?:exit|die|return|throw|abort)\b|http_response_code\s*\(\s*40[13]\s*\)|->(?:requireAdmin|requireAuth|requireLogin|checkAuth|checkAdmin|verifyAdmin|ensureAdmin|assertAdmin|authenticate|authorize)\s*\(/i',
            $content
        ) === 1;
    }

    private function stmtHasPrgRedirect(Node $stmt, ScanTarget $target): bool
    {
        $nodes = [];
        $this->collectScopeNodes([$stmt], $nodes);
        $hasLocationHeader = false;
        $hasTerminator = false;

        foreach ($nodes as $n) {
            if ($this->isLocationHeaderStmt($n, $target)) {
                $hasLocationHeader = true;
            } elseif ($this->stmtTerminatesExecution($n)) {
                $hasTerminator = true;
            }
            if ($hasLocationHeader && $hasTerminator) {
                return true;
            }
        }

        return false;
    }

    private function isPriorAuthGuardStmt(Node $stmt): bool
    {
        if ($stmt instanceof If_) {
            if ($this->condChecksAuthOrSession($stmt->cond)) {
                foreach ($stmt->stmts as $inner) {
                    if ($this->stmtTerminatesExecution($inner)) {
                        return true;
                    }
                }
            }

            return false;
        }

        if ($stmt instanceof Node\Stmt\Expression) {
            $expr = $stmt->expr;
            while ($expr instanceof ErrorSuppress) {
                $expr = $expr->expr;
            }
            if ($expr instanceof Assign) {
                $expr = $expr->expr;
                while ($expr instanceof ErrorSuppress) {
                    $expr = $expr->expr;
                }
            }

            return $this->isAuthGuardCallExpr($expr);
        }

        return false;
    }

    private function isAuthGuardCallExpr(Expr $expr): bool
    {
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return preg_match(
                '/^(?:require_?(?:auth|login|admin|session|role|permission)|check_?(?:auth|login|admin|session|role|permission)|verify_?(?:auth|admin|login|session)|ensure_?(?:auth|admin|login)|assert_?(?:auth|admin|login)|enforce_?(?:auth|admin)|authenticate|authorize|is_?admin|guard)$/i',
                $expr->name->toString()
            ) === 1;
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            $cls = strtolower($expr->class->getLast());
            $m = $expr->name->toString();
            $mLower = strtolower($m);

            if ($this->isStrongAuthGuardMethodName($m)) {
                return true;
            }
            if (in_array($mLower, ['check', 'guard'], true) && preg_match('/auth|admin|guard|gate|acl|session|security|access|login|perm|role/i', $cls) === 1) {
                return true;
            }

            return ($cls === 'auth' && in_array($mLower, ['check', 'user', 'id', 'authenticate'], true))
                || ($cls === 'gate' && in_array($mLower, ['authorize', 'allows', 'denies', 'check'], true));
        }

        if (($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) && $expr->name instanceof Identifier) {
            $m = $expr->name->toString();
            $mLower = strtolower($m);

            if ($this->isStrongAuthGuardMethodName($m)) {
                return true;
            }
            if (in_array($mLower, ['check', 'guard'], true) && $this->receiverLooksLikeAuthObject($expr->var)) {
                return true;
            }
        }

        return false;
    }

    private function isStrongAuthGuardMethodName(string $methodName): bool
    {
        return preg_match(
            '/^(?:require_?(?:admin|auth|login|session|role|permission)|check_?(?:auth|admin|login|session|role|permission)|verify_?(?:admin|auth|login|session)|ensure_?(?:admin|auth|login|authenticated|authorized)|assert_?(?:admin|auth|login|authenticated|authorized)|enforce_?(?:auth|admin)|authenticate|authorize|is_?admin)$/i',
            $methodName
        ) === 1;
    }

    private function receiverLooksLikeAuthObject(Expr $expr): bool
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            return preg_match('/auth|admin|guard|gate|acl|session|security|access|login|perm|role/i', $expr->name) === 1;
        }
        if (($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) && $expr->name instanceof Identifier) {
            return preg_match('/auth|admin|guard|gate|acl|session|security|access|login|perm|role/i', $expr->name->toString()) === 1;
        }
        if (($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) && $expr->name instanceof Identifier) {
            return preg_match('/auth|admin|guard|gate|acl|session|security|access|login|perm|role/i', $expr->name->toString()) === 1;
        }
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return preg_match('/auth|admin|guard|gate|session/i', $expr->name->toString()) === 1;
        }
        if ($expr instanceof StaticCall && $expr->class instanceof Name) {
            return preg_match('/auth|admin|guard|gate|acl|session|security/i', $expr->class->getLast()) === 1;
        }

        return false;
    }

    private function condChecksAuthOrSession(Expr $cond): bool
    {
        if ($this->isNegativeAuthGuard($cond)) {
            return true;
        }

        $finder = new NodeFinder();

        return $finder->findFirst([$cond], function (Node $n): bool {
            if ($n instanceof Variable && $n->name === '_SESSION') {
                return true;
            }
            if ($n instanceof Expr && $this->isAuthGuardCallExpr($n)) {
                return true;
            }
            if ($n instanceof FuncCall && $n->name instanceof Name) {
                return preg_match('/^(?:auth|is_?logged_?in|is_?admin|is_?authenticated|is_?authorized|check_?auth|verify_?session)$/i', $n->name->toString()) === 1;
            }
            if ($n instanceof StaticCall && $n->class instanceof Name && $n->name instanceof Identifier) {
                $cls = strtolower($n->class->getLast());
                $m = strtolower($n->name->toString());

                return ($cls === 'auth' && in_array($m, ['check', 'guest', 'user', 'id'], true))
                    || ($cls === 'gate' && in_array($m, ['allows', 'denies', 'check'], true));
            }

            return false;
        }) !== null;
    }

    /**
     * @return array{line: int, kind: string}|null
     */
    private function findUnguardedAdminMutationInStmt(Node $stmt, ScanTarget $target, ScanContext $context): ?array
    {
        if ($stmt instanceof If_) {
            if ($this->condChecksAuthOrSession($stmt->cond)) {
                return null;
            }
            $found = $this->findUnguardedAdminMutationInStmtList($stmt->stmts, $target, $context);
            if ($found !== null) {
                return $found;
            }
            foreach ($stmt->elseifs as $elseif) {
                if ($elseif instanceof ElseIf_ && !$this->condChecksAuthOrSession($elseif->cond)) {
                    $found = $this->findUnguardedAdminMutationInStmtList($elseif->stmts, $target, $context);
                    if ($found !== null) {
                        return $found;
                    }
                }
            }
            if ($stmt->else !== null) {
                return $this->findUnguardedAdminMutationInStmtList($stmt->else->stmts, $target, $context);
            }

            return null;
        }

        if ($stmt instanceof Foreach_ || $stmt instanceof While_ || $stmt instanceof For_ || $stmt instanceof Do_) {
            return $this->findUnguardedAdminMutationInStmtList($stmt->stmts, $target, $context);
        }

        if ($stmt instanceof TryCatch) {
            return $this->findUnguardedAdminMutationInStmtList($stmt->stmts, $target, $context);
        }

        return $this->findDestructiveOpInNode($stmt, true);
    }

    /**
     * @param list<Node\Stmt> $stmts
     * @return array{line: int, kind: string}|null
     */
    private function findUnguardedAdminMutationInStmtList(array $stmts, ScanTarget $target, ScanContext $context): ?array
    {
        foreach ($stmts as $stmt) {
            if ($this->classifyAuthGuardIncludeStmt($stmt, $target, $context) !== null || $this->isPriorAuthGuardStmt($stmt)) {
                return null;
            }
            $found = $this->findUnguardedAdminMutationInStmt($stmt, $target, $context);
            if ($found !== null) {
                return $found;
            }
        }

        return null;
    }

    /**
     * Detects unauthenticated Ratchet `MessageComponentInterface` handlers:
     *  - `onOpen()` attaching `$conn` without verifying cookies/query/JWT/session/token and closing unauthorized clients (CWE-306)
     *  - `onMessage()` broadcasting unconditionally to all `$this->clients` without channel/room/conversation/recipient filtering (CWE-862)
     *  - `onMessage()` passing client-decoded `userId`/`user_id`/`sender_id` straight into DB queries/methods without server-side connection identity binding (CWE-862 / CWE-306)
     *
     * @param list<Node> $ast
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function checkRatchetMessageComponents(
        array $ast,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys
    ): void {
        $finder = new NodeFinder();

        foreach ($finder->findInstanceOf($ast, Class_::class) as $classNode) {
            if (!$this->classImplementsMessageComponentInterface($classNode)) {
                continue;
            }

            $onOpenMethod = null;
            $onMessageMethod = null;

            foreach ($classNode->getMethods() as $method) {
                $mLower = strtolower($method->name->toString());
                if ($mLower === 'onopen') {
                    $onOpenMethod = $method;
                } elseif ($mLower === 'onmessage') {
                    $onMessageMethod = $method;
                }
            }

            if ($onOpenMethod !== null) {
                $this->auditRatchetOnOpen($onOpenMethod, $target, $findings, $seenKeys);
            }

            if ($onMessageMethod !== null) {
                $this->auditRatchetOnMessage($onMessageMethod, $target, $findings, $seenKeys);
            }
        }
    }

    private function classImplementsMessageComponentInterface(Class_ $classNode): bool
    {
        foreach ($classNode->implements as $iface) {
            if (strtolower($iface->getLast()) === 'messagecomponentinterface') {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function auditRatchetOnOpen(
        ClassMethod $method,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys
    ): void {
        $stmts = $method->getStmts() ?? [];
        if ($stmts === []) {
            return;
        }

        $connParam = null;
        $params = $method->getParams();
        if (isset($params[0]) && $params[0]->var instanceof Variable && is_string($params[0]->var->name)) {
            $connParam = $params[0]->var->name;
        }

        $attachLine = $this->findRatchetClientAttachLine($stmts, $connParam);
        if ($attachLine === null) {
            return;
        }

        $openText = $target->sliceLines($method->getStartLine(), $method->getEndLine());
        $inspectsAuth = preg_match(
            '/httpRequest|getHeader|Cookie|Authorization|Bearer|getQuery|parse_str|\btoken\b|\bjwt\b|JWT::|\$_SESSION|\bsession\b|authenticate|verifyToken|validateToken|\bauth\b/i',
            $openText
        ) === 1;
        $canReject = preg_match('/->close\s*\(|\bthrow\b|\breturn\b/i', $openText) === 1;

        if ($inspectsAuth && $canReject) {
            return;
        }

        $key = 'ratchet_onopen_auth:' . $attachLine;
        if (isset($seenKeys[$key])) {
            return;
        }
        $seenKeys[$key] = true;

        $findings[] = $this->finding(
            $target,
            'Ratchet WebSocket onOpen() attaches incoming connections to the client collection without verifying authentication (cookies, session, JWT, or signed query token) and closing unauthorized connections (CWE-306).',
            'Authenticate every connection in onOpen() using $conn->httpRequest (session cookie or signed JWT/token), call $conn->close() and return immediately if unauthorized, and bind the verified user ID onto $conn.',
            $attachLine,
            $target->lineAt($attachLine),
            Severity::high(),
            null,
            [],
            'CWE-306'
        );
    }

    /**
     * @param list<Node\Stmt> $stmts
     */
    private function findRatchetClientAttachLine(array $stmts, ?string $connParam): ?int
    {
        $nodes = [];
        $this->collectScopeNodes($stmts, $nodes);

        foreach ($nodes as $node) {
            if (($node instanceof MethodCall || $node instanceof NullsafeMethodCall) && $node->name instanceof Identifier) {
                if (strtolower($node->name->toString()) === 'attach') {
                    return $node->getStartLine();
                }
            }
            if ($node instanceof Assign && $node->var instanceof ArrayDimFetch) {
                $root = $node->var->var;
                while ($root instanceof ArrayDimFetch) {
                    $root = $root->var;
                }
                if (
                    $root instanceof PropertyFetch
                    && $root->var instanceof Variable
                    && $root->var->name === 'this'
                    && $root->name instanceof Identifier
                    && preg_match('/^(?:clients|connections|conns|users|sockets)$/i', $root->name->toString()) === 1
                ) {
                    if ($connParam === null || ($node->expr instanceof Variable && $node->expr->name === $connParam)) {
                        return $node->getStartLine();
                    }
                }
            }
        }

        return null;
    }

    /**
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function auditRatchetOnMessage(
        ClassMethod $method,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys
    ): void {
        $stmts = $method->getStmts() ?? [];
        if ($stmts === []) {
            return;
        }

        $params = $method->getParams();
        $fromParam = (isset($params[0]) && $params[0]->var instanceof Variable && is_string($params[0]->var->name))
            ? $params[0]->var->name
            : 'from';
        $msgParam = (isset($params[1]) && $params[1]->var instanceof Variable && is_string($params[1]->var->name))
            ? $params[1]->var->name
            : 'msg';

        $nodes = [];
        $this->collectScopeNodes($stmts, $nodes);
        $finder = new NodeFinder();

        // 1. Unconditional broadcast to all `$this->clients` / `$this->connections` without room/channel/recipient scoping
        foreach ($nodes as $node) {
            if (!$node instanceof Foreach_) {
                continue;
            }
            if (
                !$node->expr instanceof PropertyFetch
                || !$node->expr->var instanceof Variable
                || $node->expr->var->name !== 'this'
                || !$node->expr->name instanceof Identifier
                || !in_array(strtolower($node->expr->name->toString()), ['clients', 'connections', 'sockets'], true)
            ) {
                continue;
            }

            $loopClientVar = ($node->valueVar instanceof Variable && is_string($node->valueVar->name))
                ? $node->valueVar->name
                : null;

            $hasSend = $finder->findFirst($node->stmts, static function (Node $n): bool {
                return ($n instanceof MethodCall || $n instanceof NullsafeMethodCall)
                    && $n->name instanceof Identifier
                    && strtolower($n->name->toString()) === 'send';
            }) !== null;

            if (!$hasSend) {
                continue;
            }

            if (!$this->ratchetBroadcastHasScopingFilter($node->stmts, $fromParam, $loopClientVar, $target)) {
                $line = $node->getStartLine();
                $key = 'ratchet_broadcast:' . $line;
                if (!isset($seenKeys[$key])) {
                    $seenKeys[$key] = true;
                    $findings[] = $this->finding(
                        $target,
                        'Ratchet WebSocket onMessage() broadcasts unconditionally to all $this->clients without room, channel, conversation, or recipient authorization filtering (CWE-862).',
                        'Maintain authorized per-room/per-channel or per-user connection maps and deliver messages only to authorized recipients in the target room/conversation.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                        null,
                        [],
                        'CWE-862'
                    );
                }
            }
        }

        // 2. Client-decoded userId/user_id/sender_id passed into DB queries/methods without server-side connection identity binding
        /** @var array<string, bool> $decodedVars */
        $decodedVars = [];
        /** @var array<string, bool> $connIdentityVars */
        $connIdentityVars = [];
        /** @var array<string, bool> $clientIdentityVars */
        $clientIdentityVars = [];
        /** @var array<string, string> $clientVarOrigins */
        $clientVarOrigins = [];
        /** @var array<string, bool> $overwrittenDecodedKeys */
        $overwrittenDecodedKeys = [];
        /** @var list<array{varName: string, expr: Expr}> $sqlAssignments */
        $sqlAssignments = [];

        foreach ($nodes as $node) {
            if (!$node instanceof Assign) {
                continue;
            }

            // Overwriting `$data['userId'] = $from->userId` / `$data->userId = $from->userId`
            $decodedKeyRef = $this->extractDecodedIdentityKeyRef($node->var, $decodedVars);
            if ($decodedKeyRef !== null && $this->isConnIdentityExpr($node->expr, $fromParam, $connIdentityVars)) {
                $overwrittenDecodedKeys[$decodedKeyRef] = true;
                continue;
            }

            if ($node->var instanceof Variable && is_string($node->var->name)) {
                $varName = $node->var->name;
                if ($this->isConnIdentityExpr($node->expr, $fromParam, $connIdentityVars)) {
                    $connIdentityVars[$varName] = true;
                    unset($clientIdentityVars[$varName], $clientVarOrigins[$varName]);
                } elseif ($this->isJsonDecodeOfVar($node->expr, $msgParam)) {
                    $decodedVars[$varName] = true;
                    unset($clientIdentityVars[$varName], $clientVarOrigins[$varName]);
                } elseif ($this->isClientDecodedIdentityExpr($node->expr, $decodedVars, $clientIdentityVars, $overwrittenDecodedKeys)) {
                    $clientIdentityVars[$varName] = true;
                    unset($connIdentityVars[$varName]);
                    $origin = $this->extractClientIdentityKeyRef($node->expr, $decodedVars, $clientVarOrigins);
                    if ($origin !== null) {
                        $clientVarOrigins[$varName] = $origin;
                    }
                } elseif ($node->expr instanceof InterpolatedString || $node->expr instanceof Concat) {
                    $sqlSkel = $this->sqlStringSkeleton($node->expr);
                    if (preg_match('/\b(?:INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|SELECT\b.+\bFROM)\b/is', $sqlSkel) === 1) {
                        $sqlAssignments[] = ['varName' => $varName, 'expr' => $node->expr];
                    }
                }
            }
        }

        if ($decodedVars === [] && $clientIdentityVars === []) {
            return;
        }

        // Collect ONLY the specific client-identity variables/keys actually verified against
        // `$from->user*` / `$from->resourceId` / `$from->httpRequest` (never unrelated `!==` like `$from !== $client`).
        /** @var array<string, bool> $verifiedVars */
        $verifiedVars = [];
        /** @var array<string, bool> $verifiedKeys */
        $verifiedKeys = $overwrittenDecodedKeys;

        foreach ($nodes as $node) {
            $pairs = [];
            if ($node instanceof Identical || $node instanceof NotIdentical || $node instanceof Equal || $node instanceof NotEqual) {
                $pairs[] = [$node->left, $node->right];
                $pairs[] = [$node->right, $node->left];
            } elseif ($node instanceof FuncCall && $node->name instanceof Name && strtolower($node->name->toString()) === 'hash_equals') {
                $hArgs = PhpTaintAnalyzer::safeArgs($node);
                if (isset($hArgs[0], $hArgs[1])) {
                    $pairs[] = [$hArgs[0]->value, $hArgs[1]->value];
                    $pairs[] = [$hArgs[1]->value, $hArgs[0]->value];
                }
            }

            foreach ($pairs as [$clientSide, $connSide]) {
                if (
                    $this->isClientDecodedIdentityExpr($clientSide, $decodedVars, $clientIdentityVars, [])
                    && $this->isConnIdentityExpr($connSide, $fromParam, $connIdentityVars)
                ) {
                    $this->markVerifiedClientIdentityExpr($clientSide, $decodedVars, $clientVarOrigins, $verifiedVars, $verifiedKeys);
                }
            }
        }

        // Propagate verification between `$data['userId']` and variables derived from `$data['userId']`
        foreach ($clientVarOrigins as $vName => $keyRef) {
            if (isset($verifiedKeys[$keyRef])) {
                $verifiedVars[$vName] = true;
            } elseif (isset($verifiedVars[$vName])) {
                $verifiedKeys[$keyRef] = true;
            }
        }

        $unverifiedClientVars = [];
        foreach ($clientIdentityVars as $vName => $flag) {
            if ($flag && !isset($verifiedVars[$vName])) {
                $unverifiedClientVars[$vName] = true;
            }
        }

        foreach ($sqlAssignments as $sqlAssign) {
            $hasUnverifiedId = $finder->findFirst([$sqlAssign['expr']], function (Node $n) use ($decodedVars, $unverifiedClientVars, $verifiedKeys): bool {
                return $n instanceof Expr && $this->isClientDecodedIdentityExpr($n, $decodedVars, $unverifiedClientVars, $verifiedKeys);
            });
            if ($hasUnverifiedId !== null) {
                $unverifiedClientVars[$sqlAssign['varName']] = true;
            }
        }

        foreach ($nodes as $node) {
            $sinkLine = $this->findRatchetClientIdentitySinkLine($node, $decodedVars, $unverifiedClientVars, $verifiedKeys);
            if ($sinkLine !== null) {
                $key = 'ratchet_identity_spoof:' . $sinkLine;
                if (!isset($seenKeys[$key])) {
                    $seenKeys[$key] = true;
                    $findings[] = $this->finding(
                        $target,
                        'Ratchet WebSocket onMessage() trusts a client-decoded sender identity (userId/user_id/sender_id) directly in a persistence/database operation without server-side connection identity binding, enabling user impersonation (CWE-862 / CWE-306).',
                        'Bind the authenticated user ID server-side onto the connection object ($conn->userId) during onOpen() and always read the sender identity from $from->userId instead of trusting client JSON payloads.',
                        $sinkLine,
                        $target->lineAt($sinkLine),
                        Severity::high(),
                        null,
                        [],
                        'CWE-862'
                    );
                }
                break;
            }
        }
    }

    /**
     * @param list<Node\Stmt> $loopStmts
     */
    private function ratchetBroadcastHasScopingFilter(
        array $loopStmts,
        string $fromParam,
        ?string $clientVar,
        ScanTarget $target
    ): bool {
        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf($loopStmts, If_::class) as $ifStmt) {
            if ($this->isOnlySenderSelfComparison($ifStmt->cond, $fromParam, $clientVar)) {
                continue;
            }
            $condText = $target->sliceLines($ifStmt->cond->getStartLine(), $ifStmt->cond->getEndLine());
            if (preg_match('/room|channel|conversation|thread|group|tenant|recipient|target|to_?user|user_?id|userId|member|subscrib|in_array|isset|canAccess|canReceive|allowed|authorize/i', $condText) === 1) {
                return true;
            }
        }

        return false;
    }

    private function isOnlySenderSelfComparison(Expr $cond, string $fromParam, ?string $clientVar): bool
    {
        if (!$cond instanceof Identical && !$cond instanceof NotIdentical && !$cond instanceof Equal && !$cond instanceof NotEqual) {
            return false;
        }

        $leftIsSenderOrClient = $this->isConnOrResourceIdExpr($cond->left, $fromParam, $clientVar);
        $rightIsSenderOrClient = $this->isConnOrResourceIdExpr($cond->right, $fromParam, $clientVar);

        return $leftIsSenderOrClient && $rightIsSenderOrClient;
    }

    private function isConnOrResourceIdExpr(Expr $expr, string $fromParam, ?string $clientVar): bool
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            return $expr->name === $fromParam || ($clientVar !== null && $expr->name === $clientVar);
        }
        if (
            ($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch)
            && $expr->var instanceof Variable
            && is_string($expr->var->name)
            && $expr->name instanceof Identifier
            && strtolower($expr->name->toString()) === 'resourceid'
        ) {
            return $expr->var->name === $fromParam || ($clientVar !== null && $expr->var->name === $clientVar);
        }

        return false;
    }

    private function isJsonDecodeOfVar(Expr $expr, string $msgParam): bool
    {
        while ($expr instanceof ErrorSuppress || $expr instanceof Cast) {
            $expr = $expr->expr;
        }
        if (!$expr instanceof FuncCall || !$expr->name instanceof Name || strtolower($expr->name->toString()) !== 'json_decode') {
            return false;
        }
        $args = PhpTaintAnalyzer::safeArgs($expr);
        if (!isset($args[0])) {
            return false;
        }
        $finder = new NodeFinder();

        return $finder->findFirst([$args[0]->value], static function (Node $n) use ($msgParam): bool {
            return $n instanceof Variable && $n->name === $msgParam;
        }) !== null;
    }

    /**
     * @param array<string, bool> $decodedVars
     * @param array<string, bool> $clientIdentityVars
     * @param array<string, bool> $excludedKeys
     */
    private function isClientDecodedIdentityExpr(
        Expr $expr,
        array $decodedVars,
        array $clientIdentityVars,
        array $excludedKeys = [],
        int $depth = 0
    ): bool {
        if ($depth > 5) {
            return false;
        }

        while ($expr instanceof ErrorSuppress || $expr instanceof Cast) {
            $expr = $expr->expr;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            return isset($clientIdentityVars[$expr->name]);
        }

        $keyRef = $this->extractDecodedIdentityKeyRef($expr, $decodedVars);
        if ($keyRef !== null) {
            return !isset($excludedKeys[$keyRef]);
        }

        if ($expr instanceof Expr\BinaryOp\Coalesce) {
            return $this->isClientDecodedIdentityExpr($expr->left, $decodedVars, $clientIdentityVars, $excludedKeys, $depth + 1);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name && in_array(strtolower($expr->name->toString()), ['intval', 'strval', 'trim'], true)) {
            $args = PhpTaintAnalyzer::safeArgs($expr);
            if (isset($args[0])) {
                return $this->isClientDecodedIdentityExpr($args[0]->value, $decodedVars, $clientIdentityVars, $excludedKeys, $depth + 1);
            }
        }

        return false;
    }

    /**
     * @param array<string, bool> $decodedVars
     */
    private function extractDecodedIdentityKeyRef(Expr $expr, array $decodedVars): ?string
    {
        if ($expr instanceof ArrayDimFetch && $expr->var instanceof Variable && is_string($expr->var->name) && isset($decodedVars[$expr->var->name])) {
            if (
                $expr->dim instanceof String_
                && preg_match('/^(?:user_?id|userId|sender_?id|senderId|from_?user_?id|fromUserId|author_?id|authorId|uid)$/i', $expr->dim->value) === 1
            ) {
                return $expr->var->name . ':' . strtolower($expr->dim->value);
            }
        }

        if (($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) && $expr->var instanceof Variable && is_string($expr->var->name) && isset($decodedVars[$expr->var->name])) {
            if (
                $expr->name instanceof Identifier
                && preg_match('/^(?:user_?id|userId|sender_?id|senderId|from_?user_?id|fromUserId|author_?id|authorId|uid)$/i', $expr->name->toString()) === 1
            ) {
                return $expr->var->name . ':' . strtolower($expr->name->toString());
            }
        }

        return null;
    }

    /**
     * @param array<string, bool> $decodedVars
     * @param array<string, string> $clientVarOrigins
     */
    private function extractClientIdentityKeyRef(Expr $expr, array $decodedVars, array $clientVarOrigins, int $depth = 0): ?string
    {
        if ($depth > 5) {
            return null;
        }

        while ($expr instanceof ErrorSuppress || $expr instanceof Cast) {
            $expr = $expr->expr;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            return $clientVarOrigins[$expr->name] ?? null;
        }

        $keyRef = $this->extractDecodedIdentityKeyRef($expr, $decodedVars);
        if ($keyRef !== null) {
            return $keyRef;
        }

        if ($expr instanceof Expr\BinaryOp\Coalesce) {
            return $this->extractClientIdentityKeyRef($expr->left, $decodedVars, $clientVarOrigins, $depth + 1);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name && in_array(strtolower($expr->name->toString()), ['intval', 'strval', 'trim'], true)) {
            $args = PhpTaintAnalyzer::safeArgs($expr);
            if (isset($args[0])) {
                return $this->extractClientIdentityKeyRef($args[0]->value, $decodedVars, $clientVarOrigins, $depth + 1);
            }
        }

        return null;
    }

    /**
     * @param array<string, bool> $decodedVars
     * @param array<string, string> $clientVarOrigins
     * @param array<string, bool> $verifiedVars
     * @param array<string, bool> $verifiedKeys
     */
    private function markVerifiedClientIdentityExpr(
        Expr $expr,
        array $decodedVars,
        array $clientVarOrigins,
        array &$verifiedVars,
        array &$verifiedKeys,
        int $depth = 0
    ): void {
        if ($depth > 5) {
            return;
        }

        while ($expr instanceof ErrorSuppress || $expr instanceof Cast) {
            $expr = $expr->expr;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            $verifiedVars[$expr->name] = true;
            if (isset($clientVarOrigins[$expr->name])) {
                $verifiedKeys[$clientVarOrigins[$expr->name]] = true;
            }

            return;
        }

        $keyRef = $this->extractDecodedIdentityKeyRef($expr, $decodedVars);
        if ($keyRef !== null) {
            $verifiedKeys[$keyRef] = true;

            return;
        }

        if ($expr instanceof Expr\BinaryOp\Coalesce) {
            $this->markVerifiedClientIdentityExpr($expr->left, $decodedVars, $clientVarOrigins, $verifiedVars, $verifiedKeys, $depth + 1);

            return;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name && in_array(strtolower($expr->name->toString()), ['intval', 'strval', 'trim'], true)) {
            $args = PhpTaintAnalyzer::safeArgs($expr);
            if (isset($args[0])) {
                $this->markVerifiedClientIdentityExpr($args[0]->value, $decodedVars, $clientVarOrigins, $verifiedVars, $verifiedKeys, $depth + 1);
            }
        }
    }

    /**
     * Returns true when `$expr` reads server-side connection identity from `$from->user*`,
     * `$from->resourceId`, `$from->httpRequest`, `$this->connMap[$from->resourceId]`, or a local variable
     * previously assigned from one of those.
     *
     * @param array<string, bool> $connIdentityVars
     */
    private function isConnIdentityExpr(Expr $expr, string $fromParam, array $connIdentityVars, int $depth = 0): bool
    {
        if ($depth > 6) {
            return false;
        }

        while ($expr instanceof ErrorSuppress || $expr instanceof Cast) {
            $expr = $expr->expr;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            return isset($connIdentityVars[$expr->name]);
        }

        if ($expr instanceof Expr\BinaryOp\Coalesce) {
            return $this->isConnIdentityExpr($expr->left, $fromParam, $connIdentityVars, $depth + 1);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name && in_array(strtolower($expr->name->toString()), ['intval', 'strval', 'trim'], true)) {
            $args = PhpTaintAnalyzer::safeArgs($expr);
            if (isset($args[0])) {
                return $this->isConnIdentityExpr($args[0]->value, $fromParam, $connIdentityVars, $depth + 1);
            }
        }

        if ($expr instanceof ArrayDimFetch && $expr->dim !== null) {
            if ($this->isConnOrResourceIdExpr($expr->dim, $fromParam, null)) {
                return true;
            }
        }

        // Walk property/method/dim chain to find the first property directly on `$from`
        $curr = $expr;
        $firstPropOnFrom = null;
        while (
            $curr instanceof PropertyFetch
            || $curr instanceof NullsafePropertyFetch
            || $curr instanceof MethodCall
            || $curr instanceof NullsafeMethodCall
            || $curr instanceof ArrayDimFetch
        ) {
            $parent = $curr->var;
            if (
                $parent instanceof Variable
                && is_string($parent->name)
                && $parent->name === $fromParam
                && ($curr instanceof PropertyFetch || $curr instanceof NullsafePropertyFetch)
                && $curr->name instanceof Identifier
            ) {
                $firstPropOnFrom = $curr->name->toString();
                break;
            }
            $curr = $parent;
        }

        if ($firstPropOnFrom !== null) {
            return preg_match('/^(?:user(?:_?id)?|uid|auth(?:enticated)?(?:_?user)?(?:_?id)?|resourceid|httprequest|session)$/i', $firstPropOnFrom) === 1;
        }

        return false;
    }

    /**
     * @param array<string, bool> $decodedVars
     * @param array<string, bool> $clientIdentityVars
     * @param array<string, bool> $verifiedKeys
     */
    private function findRatchetClientIdentitySinkLine(
        Node $node,
        array $decodedVars,
        array $clientIdentityVars,
        array $verifiedKeys = []
    ): ?int {
        $args = null;
        $isDbOrIdentitySink = false;

        if (($node instanceof MethodCall || $node instanceof NullsafeMethodCall) && $node->name instanceof Identifier) {
            $m = strtolower($node->name->toString());
            if (
                in_array($m, ['query', 'exec', 'execute', 'prepare', 'insert', 'update', 'delete', 'create', 'save', 'store', 'persist', 'bindparam', 'bindvalue', 'where', 'find'], true)
                || preg_match('/^(?:set|save|store|record|log|insert|create|update|get|find|load).*(?:user|sender|author|from|chat|message|msg)/i', $m) === 1
            ) {
                $isDbOrIdentitySink = true;
                $args = PhpTaintAnalyzer::safeArgs($node);
            }
        } elseif ($node instanceof StaticCall && $node->name instanceof Identifier) {
            $m = strtolower($node->name->toString());
            if (in_array($m, ['select', 'insert', 'update', 'delete', 'statement', 'unprepared', 'create', 'where', 'find'], true)) {
                $isDbOrIdentitySink = true;
                $args = PhpTaintAnalyzer::safeArgs($node);
            }
        } elseif ($node instanceof FuncCall && $node->name instanceof Name) {
            $fn = strtolower($node->name->toString());
            if (in_array($fn, ['mysqli_query', 'mysql_query', 'pg_query', 'sqlite_query', 'mysqli_stmt_bind_param'], true)) {
                $isDbOrIdentitySink = true;
                $args = PhpTaintAnalyzer::safeArgs($node);
            }
        }

        if (!$isDbOrIdentitySink || $args === null || $args === []) {
            return null;
        }

        $finder = new NodeFinder();
        foreach ($args as $arg) {
            $hasIdentity = $finder->findFirst([$arg->value], function (Node $n) use ($decodedVars, $clientIdentityVars, $verifiedKeys): bool {
                return $n instanceof Expr && $this->isClientDecodedIdentityExpr($n, $decodedVars, $clientIdentityVars, $verifiedKeys);
            });
            if ($hasIdentity !== null) {
                return $node->getStartLine();
            }
        }

        return null;
    }

    /**
     * Builds (and caches per ScanContext) a catalog of FormRequest subclasses whose methods
     * authenticate users via Auth::attempt()/login()/loginUsingId() without regenerating the session.
     *
     * @return array{byFqcn: array<string, array<string, string>>, byShort: array<string, array<string, string>>}
     */
    private function formRequestAuthMethods(ScanContext $context): array
    {
        if ($this->lastFormRequestAuthContext === $context && $this->lastFormRequestAuthCatalog !== null) {
            return $this->lastFormRequestAuthCatalog;
        }

        $byFqcn = [];
        $byShort = [];
        $finder = new NodeFinder();

        foreach ($context->targetsByPath as $candidate) {
            if ($candidate->language !== 'php' || $candidate->type->value === 'compiled-asset') {
                continue;
            }
            if (stripos($candidate->content, 'FormRequest') === false) {
                continue;
            }
            if (preg_match('/\b(?:attempt|login|loginUsingId)\s*\(/i', $candidate->content) !== 1) {
                continue;
            }
            $cAst = $context->phpParser->parse($candidate->content, $candidate->identifier);
            if ($cAst === null) {
                continue;
            }

            foreach ($finder->findInstanceOf($cAst, Class_::class) as $cls) {
                if ($cls->name === null || !$cls->extends instanceof Name) {
                    continue;
                }
                $extLast = strtolower($cls->extends->getLast());
                $extFull = strtolower(ltrim($cls->extends->toString(), '\\'));
                if ($extLast !== 'formrequest' && $extFull !== 'illuminate\\foundation\\http\\formrequest') {
                    continue;
                }

                $shortName = $cls->name->toString();
                $fqcn = ltrim(PhpSymbolIndex::resolvedNodeName($cls, $shortName), '\\');
                $lowerShort = strtolower($shortName);
                $lowerFqcn = strtolower($fqcn);

                foreach ($cls->getMethods() as $method) {
                    if (!$method->isPublic() || $method->stmts === null) {
                        continue;
                    }
                    $mText = $candidate->sliceLines($method->getStartLine(), $method->getEndLine());
                    if (preg_match('/\bsession_regenerate_id\s*\(|->regenerate\s*\(/i', $mText) === 1) {
                        continue;
                    }

                    $authenticates = $this->findLaravelAuthAttemptLine($method->stmts) !== null;
                    if (!$authenticates) {
                        foreach ($finder->findInstanceOf($method->stmts, StaticCall::class) as $sc) {
                            if (
                                $sc->class instanceof Name
                                && strtolower($sc->class->getLast()) === 'auth'
                                && $sc->name instanceof Identifier
                                && in_array(strtolower($sc->name->toString()), ['login', 'loginusingid'], true)
                            ) {
                                $authenticates = true;
                                break;
                            }
                        }
                    }

                    if ($authenticates) {
                        $mKey = strtolower($method->name->toString());
                        $byFqcn[$lowerFqcn][$mKey] = $method->name->toString();
                        $byShort[$lowerShort][$mKey] = $method->name->toString();
                    }
                }
            }
        }

        $result = ['byFqcn' => $byFqcn, 'byShort' => $byShort];
        $this->lastFormRequestAuthContext = $context;
        $this->lastFormRequestAuthCatalog = $result;

        return $result;
    }

    /**
     * Detects controller/handler scopes that accept a tracked authenticating FormRequest parameter
     * (e.g. `LoginRequest $request`) and call its auth method (e.g. `$request->authenticate()`).
     *
     * @param list<Node> $stmts
     * @return array{line: int, requestClass: string, method: string}|null
     */
    private function findDelegatedFormRequestAuthCall(Node $scopeNode, array $stmts, ScanContext $context): ?array
    {
        if (!$scopeNode instanceof ClassMethod && !$scopeNode instanceof Function_ && !$scopeNode instanceof Closure) {
            return null;
        }

        $catalog = $this->formRequestAuthMethods($context);
        if ($catalog['byShort'] === []) {
            return null;
        }

        /** @var array<string, array{display: string, methods: array<string, string>}> $paramMap */
        $paramMap = [];
        foreach ($scopeNode->params as $param) {
            if (!$param->var instanceof Variable || !is_string($param->var->name)) {
                continue;
            }
            $type = $param->type;
            if ($type instanceof Node\NullableType) {
                $type = $type->type;
            }
            if (!$type instanceof Name) {
                continue;
            }
            $fqcn = strtolower(ltrim(PhpSymbolIndex::resolvedName($type), '\\'));
            $short = strtolower($type->getLast());
            $methods = $catalog['byFqcn'][$fqcn] ?? $catalog['byShort'][$short] ?? null;
            if ($methods !== null) {
                $paramMap[$param->var->name] = [
                    'display' => $type->getLast(),
                    'methods' => $methods,
                ];
            }
        }

        if ($paramMap === []) {
            return null;
        }

        $finder = new NodeFinder();
        foreach ($finder->find($stmts, static fn (Node $n): bool => $n instanceof MethodCall || $n instanceof NullsafeMethodCall) as $call) {
            if (!$call instanceof MethodCall && !$call instanceof NullsafeMethodCall) {
                continue;
            }
            if (!$call->var instanceof Variable || !is_string($call->var->name) || !$call->name instanceof Identifier) {
                continue;
            }
            $entry = $paramMap[$call->var->name] ?? null;
            if ($entry === null) {
                continue;
            }
            $mKey = strtolower($call->name->toString());
            if (isset($entry['methods'][$mKey])) {
                return [
                    'line' => $call->getStartLine(),
                    'requestClass' => $entry['display'],
                    'method' => $entry['methods'][$mKey],
                ];
            }
        }

        return null;
    }

    private function scopeSlice(ScanTarget $target, ?Node $node): string
    {
        if ($node === null) {
            return $target->content;
        }

        return $target->sliceLines($node->getStartLine(), $node->getEndLine());
    }
}
