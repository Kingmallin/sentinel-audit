<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\BinaryOp\NotIdentical;
use PhpParser\Node\Expr\Cast\Bool_;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\InterpolatedStringPart;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Return_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects high-impact Laravel framework security logic bugs:
 *  - Stripping security middleware via ->withoutMiddleware('auth...' | Authenticate::class | VerifyCsrfToken::class | 'throttle...') (CWE-306)
 *  - Broadcast::channel('...{param}...', ...) callbacks that only verify the user is logged in instead of resource ownership (CWE-639)
 *  - Password reset / invite / verification links built from request Host header ($request->getSchemeAndHttpHost(), getHost(), root(), HTTP_HOST) (CWE-640)
 *  - Cache::remember('fixed_literal', ...) / rememberForever('fixed_literal', ...) wrapping per-user or per-tenant data (CWE-524)
 */
final class LaravelSecurityLogicRule extends AbstractRule
{
    private const SECURITY_MIDDLEWARE_REGEX = '/^(?:auth(?::.*)?|authenticate|verified|signed|can(?::.*)?|role(?::.*)?|permission(?::.*)?|throttle(?::.*)?|csrf|verifycsrftoken|validatecsrftokens)$/i';

    public function id(): string
    {
        return 'LARAVEL_SECURITY_LOGIC';
    }

    public function title(): string
    {
        return 'Laravel security logic flaw (withoutMiddleware, Broadcast channel auth, Host-header link, or shared user cache)';
    }

    public function description(): string
    {
        return 'Flags withoutMiddleware() removing auth/CSRF/throttle, Broadcast channels granting access to any logged-in user, reset/magic links built from request Host headers, and fixed-key Cache::remember() wrapping per-user data.';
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
        return 'CWE-306';
    }

    public function owasp(): ?string
    {
        return 'A01:2021';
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

        // 1. ->withoutMiddleware('auth...') / ->withoutMiddleware([Authenticate::class, ...])
        foreach ($finder->findInstanceOf($ast, MethodCall::class) as $call) {
            if (!$call->name instanceof Identifier || strtolower($call->name->toString()) !== 'withoutmiddleware') {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            $args = $call->getArgs();
            if ($args === []) {
                continue;
            }

            $stripped = $this->extractMiddlewareNames($args[0]->value);
            $strippedSecurity = array_values(array_filter(
                $stripped,
                static fn (string $mw): bool => preg_match(self::SECURITY_MIDDLEWARE_REGEX, $mw) === 1
            ));

            if ($strippedSecurity !== []) {
                $line = $call->name->getStartLine();
                $findings[] = $this->finding(
                    $target,
                    sprintf(
                        '->withoutMiddleware() disables security middleware (%s), potentially exposing this route without authentication, CSRF protection, or rate limiting (CWE-306).',
                        implode(', ', $strippedSecurity)
                    ),
                    'Keep authentication, CSRF, and throttle middleware active; move intentionally public routes into a separate explicitly audited group.',
                    $line,
                    $target->lineAt($line),
                    Severity::critical(),
                );
            }
        }

        // 2. Broadcast::channel('orders.{orderId}', fn ($user) => $user !== null) — weak channel auth (CWE-639)
        foreach ($finder->findInstanceOf($ast, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            $cls = strtolower($call->class->getLast());
            $method = strtolower($call->name->toString());

            if ($cls === 'broadcast' && $method === 'channel') {
                $args = $call->getArgs();
                if (count($args) >= 2 && $args[0]->value instanceof String_) {
                    $channelName = $args[0]->value->value;
                    $callback = $args[1]->value;

                    // Only applies to parameterized private/presence channels (e.g. orders.{id}, tenant.{tenantId})
                    if (preg_match('/\{[^}]+\}/', $channelName) === 1 && ($callback instanceof Closure || $callback instanceof ArrowFunction)) {
                        if ($this->broadcastCallbackOnlyChecksLoggedIn($callback, $target)) {
                            $line = $call->getStartLine();
                            $findings[] = $this->finding(
                                $target,
                                sprintf('Broadcast channel "%s" authorizes any logged-in user without verifying ownership of the channel parameter (CWE-639 / CWE-862).', $channelName),
                                'Verify the authenticated $user owns or belongs to the channel parameter (e.g. `return (int) $user->id === (int) $id;` or check tenant membership).',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
                    }
                }
                continue;
            }

            // 3. Cache::remember('fixed_key', $ttl, fn () => ... per-user/per-tenant data ...) (CWE-524)
            if ($cls === 'cache' && in_array($method, ['remember', 'rememberforever', 'flexible'], true)) {
                $args = $call->getArgs();
                if (count($args) >= 2 && $args[0]->value instanceof String_) {
                    $closureArg = null;
                    foreach ($args as $arg) {
                        if ($arg->value instanceof Closure || $arg->value instanceof ArrowFunction) {
                            $closureArg = $arg->value;
                            break;
                        }
                    }

                    if ($closureArg !== null) {
                        $closureText = $this->nodeSlice($target, $closureArg);
                        if (preg_match('/\$request->user\s*\(|auth\s*\(\s*\)|Auth::(?:user|id)\s*\(|\$user\b|\$tenant\b|\$_SESSION\b/i', $closureText) === 1) {
                            $line = $call->getStartLine();
                            $findings[] = $this->finding(
                                $target,
                                sprintf('Cache::%s("%s", ...) caches user- or tenant-specific data under a fixed global key, leaking one user\'s private data to all other users (CWE-524).', $call->name->toString(), $args[0]->value->value),
                                'Include the authenticated user or tenant ID in the cache key (e.g. `sprintf("dashboard:%d", $request->user()->id)`).',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
                    }
                }
            }
        }

        // 4. Password reset / verification / invite links constructed from untrusted request Host header (CWE-640)
        // Require actual dataflow from $request->getHost() / $_SERVER['HTTP_HOST'] into a URL/link/mail/notification expression
        $seenHostLines = [];
        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $scopeText = $this->nodeSlice($target, $scope['node']);
            if (preg_match('/reset|password|verify|confirm|invite|magic|activate|token/i', $scopeText) !== 1) {
                continue;
            }
            $hasUrlOrMailContext = preg_match(
                '/https?:\/\/|\/(?:reset|password|verify|confirm|invite|magic|activate)\b|[?&]token=|Mail::|->notify\s*\(|Notification::|\bmail\s*\(|Mailable|ResetPassword|VerifyEmail|\$(?:reset|verify|confirm|invite|magic|activate|password|auth)?_?(?:url|link)\b/i',
                $scopeText
            ) === 1;
            if (!$hasUrlOrMailContext) {
                continue;
            }

            $stmts = $scope['stmts'];
            $hostFlows = $this->findHostHeaderUrlOrMailFlows($stmts, $finder, $target);
            foreach ($hostFlows as $flow) {
                $ln = $flow['line'];
                $srcKey = 'src:' . $flow['sourceLine'];
                $lineText = (string) $target->lineAt($ln);
                if ($this->isPureLoggingLine($lineText)) {
                    continue;
                }
                if (!isset($seenHostLines[$ln]) && !isset($seenHostLines[$srcKey])) {
                    $seenHostLines[$ln] = true;
                    $seenHostLines[$srcKey] = true;
                    $findings[] = $this->finding(
                        $target,
                        $flow['isServerSuperglobal']
                            ? 'Security-sensitive link (password reset/invite/verification) is built using $_SERVER["HTTP_HOST"] (Host Header Poisoning, CWE-640).'
                            : 'Security-sensitive link (password reset/invite/verification) is built using the client-influenced HTTP Host header (Host Header Poisoning, CWE-640).',
                        'Build reset and verification URLs from trusted server configuration (`config("app.url")` or `URL::signedRoute(...)` with trusted hosts configured).',
                        $ln,
                        $lineText,
                        Severity::high(),
                    );
                }
            }
        }

        // 5. Gate::before(...) granting super-admin via email substring (str_contains / str_ends_with without @) (CWE-863)
        foreach ($finder->findInstanceOf($ast, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            if (strtolower($call->class->getLast()) === 'gate' && in_array(strtolower($call->name->toString()), ['before', 'define'], true)) {
                $args = $call->getArgs();
                foreach ($args as $arg) {
                    if ($arg->value instanceof Closure || $arg->value instanceof ArrowFunction) {
                        $cbText = $this->nodeSlice($target, $arg->value);
                        if (
                            preg_match('/str_contains\s*\(\s*\$[a-zA-Z_]\w*->email\b/i', $cbText) === 1
                            || preg_match('/str_ends_with\s*\(\s*\$[a-zA-Z_]\w*->email\b\s*,\s*[\'"][^@]/i', $cbText) === 1
                            || preg_match('/strpos\s*\(\s*\$[a-zA-Z_]\w*->email\b/i', $cbText) === 1
                        ) {
                            $line = $call->getStartLine();
                            // Try to point directly to the str_contains/str_ends_with line inside the callback
                            $lines = $target->lines();
                            for ($ln = $arg->value->getStartLine(); $ln <= $arg->value->getEndLine(); $ln++) {
                                if (preg_match('/str_contains|str_ends_with|strpos/i', $lines[$ln - 1] ?? '') === 1) {
                                    $line = $ln;
                                    break;
                                }
                            }
                            $findings[] = $this->finding(
                                $target,
                                'Gate authorization grants privileges based on an email substring match (e.g. str_contains($user->email, ...) or str_ends_with without "@"), allowing attackers to register matching addresses to gain full access (CWE-863).',
                                'Grant super-admin privileges using a verified server-managed role/flag in the database (e.g. $user->is_super_admin === true) rather than email substring matching.',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
                    }
                }
            }
        }

        // 6. Rate limiter keyed on spoofable client header (Limit::...->by($request->header('X-Forwarded-For'))) (CWE-307)
        foreach ($finder->findInstanceOf($ast, MethodCall::class) as $call) {
            if (!$call->name instanceof Identifier || strtolower($call->name->toString()) !== 'by') {
                continue;
            }
            $line = $call->name->getStartLine();
            $lineText = (string) $target->lineAt($line);
            $prevLine = $line > 1 ? (string) $target->lineAt($line - 1) : '';
            if (stripos($lineText . ' ' . $prevLine, 'Limit::') === false) {
                continue;
            }
            if (preg_match('/->header\s*\(\s*[\'"](?:X-Forwarded-For|X-Real-IP|Client-IP|X-Client-IP|Forwarded|X-Originating-IP|True-Client-IP)[\'"]\s*\)|\$_SERVER\s*\[\s*[\'"]HTTP_X_FORWARDED_FOR[\'"]\s*\]/i', $lineText) === 1) {
                $findings[] = $this->finding(
                    $target,
                    'Rate limiter keys buckets on a raw client-spoofable IP header (e.g. X-Forwarded-For), allowing attackers to rotate headers on every request to bypass rate limiting completely (CWE-307).',
                    'Key rate limits on `$request->user()?->id ?: $request->ip()` with Laravel TrustProxies configured properly.',
                    $line,
                    $lineText,
                    Severity::high(),
                );
            }
        }

        // 7. Per-user response marked Cache-Control: public (CWE-524) & mismatched authorize('view', ...) in write/publish/delete actions (CWE-863)
        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $scopeText = $this->nodeSlice($target, $scope['node']);

            // 7a. Cache-Control: public on per-user data
            $referencesUserData = preg_match('/\$request->user\s*\(|auth\s*\(\s*\)|Auth::user\s*\(/i', $scopeText) === 1;
            if ($referencesUserData) {
                foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                    if (!$call->name instanceof Identifier) {
                        continue;
                    }
                    $m = strtolower($call->name->toString());
                    $line = $call->name->getStartLine();
                    $lineText = (string) $target->lineAt($line);

                    $marksPublic = ($m === 'setpublic')
                        || ($m === 'header' && preg_match('/[\'"]Cache-Control[\'"]\s*,\s*[\'"][^\'"]*\bpublic\b/i', $lineText) === 1);

                    if ($marksPublic) {
                        $findings[] = $this->finding(
                            $target,
                            'Response returning authenticated per-user data sets Cache-Control: public, allowing shared proxies or CDNs to cache and serve one user\'s private data to others (CWE-524).',
                            'Use `Cache-Control: private, no-store` for authenticated user-specific responses.',
                            $line,
                            $lineText,
                            Severity::medium(),
                        );
                    }
                }
            }

            // 7b. Mismatched permission verb: state-changing action (publish/delete/destroy/update/approve/archive/revoke) calling authorize('view' | 'viewAny', ...)
            $methodName = strtolower((string) ($scope['name'] ?? ''));
            $mutatingActionVerbs = ['publish', 'unpublish', 'delete', 'destroy', 'remove', 'update', 'approve', 'reject', 'archive', 'revoke', 'ban', 'transfer', 'refund'];
            if ($methodName !== '' && in_array($methodName, $mutatingActionVerbs, true)) {
                $authzCalls = $finder->find($stmts, static fn (Node $n): bool => $n instanceof MethodCall || $n instanceof StaticCall);
                $mutatingAbilities = array_merge($mutatingActionVerbs, ['edit', 'manage', 'admin', 'write', 'create', 'store', 'modify', 'forcedelete', 'restore']);

                // Skip if the method ALSO explicitly authorizes a mutating ability via authorize()/can()/cannot()/allows()/denies() (including prefix/suffix matches like update-post / posts.update)
                $hasMutatingAuthorize = false;
                foreach ($authzCalls as $call) {
                    if (!$call->name instanceof Identifier) {
                        continue;
                    }
                    if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                        continue;
                    }
                    $callName = strtolower($call->name->toString());
                    if (!in_array($callName, ['authorize', 'can', 'cannot', 'allows', 'denies'], true)) {
                        continue;
                    }
                    $args = $call->getArgs();
                    if (isset($args[0]) && $args[0]->value instanceof String_) {
                        if ($this->isMutatingAbility($args[0]->value->value, $mutatingAbilities)) {
                            $hasMutatingAuthorize = true;
                            break;
                        }
                    }
                }

                if (!$hasMutatingAuthorize) {
                    foreach ($authzCalls as $call) {
                        if (!$call->name instanceof Identifier) {
                            continue;
                        }
                        if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                            continue;
                        }
                        $callName = strtolower($call->name->toString());
                        if (!in_array($callName, ['authorize', 'can', 'cannot', 'allows', 'denies'], true)) {
                            continue;
                        }
                        $args = $call->getArgs();
                        if (isset($args[0]) && $args[0]->value instanceof String_) {
                            $checkedAbility = strtolower($args[0]->value->value);
                            if (in_array($checkedAbility, ['view', 'viewany', 'read', 'show', 'index'], true)) {
                                $line = $call->getStartLine();
                                $findings[] = $this->finding(
                                    $target,
                                    sprintf('State-changing action "%s()" checks read-only permission "%s" instead of a matching mutation ability (CWE-863).', $scope['name'], $args[0]->value->value),
                                    sprintf('Check the specific ability matching this action (e.g. `$this->authorize("%s", $model)`).', $methodName),
                                    $line,
                                    $target->lineAt($line),
                                    Severity::high(),
                                );
                            }
                        }
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * @return list<string>
     */
    private function extractMiddlewareNames(Node\Expr $expr): array
    {
        if ($expr instanceof String_) {
            return [strtolower(trim($expr->value))];
        }
        if ($expr instanceof ClassConstFetch && $expr->class instanceof Name) {
            return [strtolower($expr->class->getLast())];
        }
        if ($expr instanceof Array_) {
            $names = [];
            foreach ($expr->items as $item) {
                $names = array_merge($names, $this->extractMiddlewareNames($item->value));
            }

            return $names;
        }

        return [];
    }

    /**
     * @param Closure|ArrowFunction $cb
     */
    private function broadcastCallbackOnlyChecksLoggedIn($cb, ScanTarget $target): bool
    {
        $params = $cb->getParams();
        // If callback only accepts ($user) and doesn't even accept the channel parameter(s), it cannot verify ownership!
        if (count($params) <= 1) {
            return true;
        }

        $bodyText = $this->nodeSlice($target, $cb);

        // Extract channel parameter variable names (2nd param onwards)
        $channelParamNames = [];
        for ($i = 1; $i < count($params); $i++) {
            if ($params[$i]->var instanceof Variable && is_string($params[$i]->var->name)) {
                $channelParamNames[] = $params[$i]->var->name;
            }
        }

        // Check trivial return expressions: `return true;`, `fn ($u, $id) => true`, `$u !== null`, `(bool) $u`, `Auth::check()`
        $returnedExpr = null;
        if ($cb instanceof ArrowFunction) {
            $returnedExpr = $cb->expr;
        } elseif (count($cb->stmts) === 1 && $cb->stmts[0] instanceof Return_) {
            $returnedExpr = $cb->stmts[0]->expr;
        }

        if ($returnedExpr !== null) {
            if ($returnedExpr instanceof ConstFetch && strtolower($returnedExpr->name->toString()) === 'true') {
                return true;
            }
            if ($returnedExpr instanceof Bool_ && $returnedExpr->expr instanceof Variable) {
                return true;
            }
            if ($returnedExpr instanceof NotIdentical) {
                $leftIsNull = $returnedExpr->left instanceof ConstFetch && strtolower($returnedExpr->left->name->toString()) === 'null';
                $rightIsNull = $returnedExpr->right instanceof ConstFetch && strtolower($returnedExpr->right->name->toString()) === 'null';
                if (($leftIsNull && $returnedExpr->right instanceof Variable) || ($rightIsNull && $returnedExpr->left instanceof Variable)) {
                    return true;
                }
            }
        }

        // If NONE of the channel parameters are referenced anywhere in the callback body, ownership cannot be verified!
        $bodyWithoutHeader = preg_replace('/^[^\{=>]*(?:\{|=>)/', '', $bodyText) ?? $bodyText;
        foreach ($channelParamNames as $pName) {
            if (preg_match('/\$' . preg_quote($pName, '/') . '\b/', $bodyWithoutHeader) === 1) {
                return false;
            }
        }

        return true;
    }

    /**
     * Tracks actual dataflow from Host header expressions (`$request->getHost()`, `getSchemeAndHttpHost()`,
     * `getHttpHost()`, `root()`, `header('Host')`, `$_SERVER['HTTP_HOST']`) into URL/link construction,
     * Mail/Notification calls, or reset/invite link returns — avoiding FPs when `$request->getHost()` is
     * only used for DB tenant lookup (`Tenant::where('domain', $r->getHost())`) while links use `config('app.url')`.
     *
     * @param list<Node> $stmts
     * @return list<array{line: int, sourceLine: int, isServerSuperglobal: bool}>
     */
    private function findHostHeaderUrlOrMailFlows(array $stmts, NodeFinder $finder, ScanTarget $target): array
    {
        // Map of host-derived variable name => ['line' => int, 'isServerSuperglobal' => bool]
        $hostVars = [];
        $flows = [];

        // 1. Track variables assigned directly from host-header expressions (or string expressions built from them)
        foreach ($finder->findInstanceOf($stmts, Assign::class) as $assign) {
            if (!$assign->var instanceof Variable || !is_string($assign->var->name)) {
                continue;
            }
            $hostInfo = $this->extractDirectHostHeaderExpr($assign->expr, $hostVars);
            if ($hostInfo !== null) {
                $hostVars[$assign->var->name] = $hostInfo;
                // If this assignment builds a URL/link (e.g. $resetUrl = "https://{$host}/reset?token=..." or $url = $r->root() . '/reset')
                if (
                    $this->exprBuildsUrlOrLink($assign->expr, $target)
                    || preg_match('/url|link|endpoint|href|redirect|callback/i', $assign->var->name) === 1
                ) {
                    $flows[] = [
                        'line' => $assign->getStartLine(),
                        'sourceLine' => $hostInfo['line'],
                        'isServerSuperglobal' => $hostInfo['isServerSuperglobal'],
                    ];
                }
            }
        }

        // 2. Check standalone Concat / InterpolatedString / sprintf expressions that build URLs directly from host headers
        foreach ($finder->find($stmts, static fn (Node $n): bool => $n instanceof Concat || $n instanceof InterpolatedString) as $strExpr) {
            $hostInfo = $this->extractDirectHostHeaderExpr($strExpr, $hostVars);
            if ($hostInfo !== null && $this->exprBuildsUrlOrLink($strExpr, $target)) {
                $flows[] = [
                    'line' => $strExpr->getStartLine(),
                    'sourceLine' => $hostInfo['line'],
                    'isServerSuperglobal' => $hostInfo['isServerSuperglobal'],
                ];
            }
        }

        foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $fc) {
            if (!$fc->name instanceof Name) {
                continue;
            }
            if (method_exists($fc, 'isFirstClassCallable') && $fc->isFirstClassCallable()) {
                continue;
            }
            $fn = strtolower($fc->name->toString());
            $args = $fc->getArgs();
            if ($fn === 'sprintf' && isset($args[0]) && $args[0]->value instanceof String_) {
                if (preg_match('/https?:\/\/|\/(?:reset|password|verify|confirm|invite|magic|activate)\b|[?&]token=/i', $args[0]->value->value) === 1) {
                    foreach ($args as $idx => $arg) {
                        if ($idx === 0) {
                            continue;
                        }
                        $hostInfo = $this->extractDirectHostHeaderExpr($arg->value, $hostVars);
                        if ($hostInfo !== null) {
                            $flows[] = [
                                'line' => $fc->getStartLine(),
                                'sourceLine' => $hostInfo['line'],
                                'isServerSuperglobal' => $hostInfo['isServerSuperglobal'],
                            ];
                            break;
                        }
                    }
                }
            } elseif ($fn === 'mail') {
                foreach ($args as $arg) {
                    $hostInfo = $this->extractDirectHostHeaderExpr($arg->value, $hostVars);
                    if ($hostInfo !== null) {
                        $flows[] = [
                            'line' => $fc->getStartLine(),
                            'sourceLine' => $hostInfo['line'],
                            'isServerSuperglobal' => $hostInfo['isServerSuperglobal'],
                        ];
                        break;
                    }
                }
            }
        }

        // 3. Check Mail::* / Notification::* / ->send() / ->notify() / new *Mail*/*Reset*/*Invite*/*Verify*() args carrying host header
        foreach ($finder->find($stmts, static fn (Node $n): bool => $n instanceof MethodCall || $n instanceof StaticCall || $n instanceof New_) as $callNode) {
            if (method_exists($callNode, 'isFirstClassCallable') && $callNode->isFirstClassCallable()) {
                continue;
            }
            $isMailOrNotifySink = false;
            if ($callNode instanceof MethodCall && $callNode->name instanceof Identifier) {
                $m = strtolower($callNode->name->toString());
                $isMailOrNotifySink = in_array($m, ['notify', 'notifynow', 'send', 'queue', 'later'], true);
            } elseif ($callNode instanceof StaticCall && $callNode->class instanceof Name) {
                $cls = strtolower($callNode->class->getLast());
                $isMailOrNotifySink = in_array($cls, ['mail', 'notification'], true);
            } elseif ($callNode instanceof New_ && $callNode->class instanceof Name) {
                $cls = strtolower($callNode->class->getLast());
                $isMailOrNotifySink = preg_match('/mail|notif|reset|verify|invite|magic|activate|password/i', $cls) === 1;
            }
            if (!$isMailOrNotifySink) {
                continue;
            }
            foreach ($callNode->getArgs() as $arg) {
                $hostInfo = $this->extractDirectHostHeaderExpr($arg->value, $hostVars);
                if ($hostInfo !== null) {
                    $flows[] = [
                        'line' => $callNode->getStartLine(),
                        'sourceLine' => $hostInfo['line'],
                        'isServerSuperglobal' => $hostInfo['isServerSuperglobal'],
                    ];
                    break;
                }
            }
        }

        // 4. Check array items with URL/link keys (e.g. ['reset_url' => $host . '/reset'])
        foreach ($finder->findInstanceOf($stmts, Array_::class) as $arr) {
            foreach ($arr->items as $item) {
                if ($item === null || !$item->key instanceof String_) {
                    continue;
                }
                if (preg_match('/url|link|href|action|redirect/i', $item->key->value) !== 1) {
                    continue;
                }
                $hostInfo = $this->extractDirectHostHeaderExpr($item->value, $hostVars);
                if ($hostInfo !== null) {
                    $flows[] = [
                        'line' => $item->getStartLine(),
                        'sourceLine' => $hostInfo['line'],
                        'isServerSuperglobal' => $hostInfo['isServerSuperglobal'],
                    ];
                }
            }
        }

        return $flows;
    }

    /**
     * Checks whether $expr IS a Host-header expression or a string expression directly derived from one
     * (does NOT taint unrelated DB query chains like `Tenant::where('domain', $request->getHost())->first()`).
     *
     * @param array<string, array{line: int, isServerSuperglobal: bool}> $hostVars
     * @return array{line: int, isServerSuperglobal: bool}|null
     */
    private function extractDirectHostHeaderExpr(Expr $expr, array $hostVars, int $depth = 0): ?array
    {
        if ($depth > 6) {
            return null;
        }

        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            $m = strtolower($expr->name->toString());
            if (in_array($m, ['getschemeandhttphost', 'gethttphost', 'gethost', 'root'], true)) {
                return ['line' => $expr->name->getStartLine(), 'isServerSuperglobal' => false];
            }
            if ($m === 'header' && (!method_exists($expr, 'isFirstClassCallable') || !$expr->isFirstClassCallable())) {
                $args = $expr->getArgs();
                if (isset($args[0]) && $args[0]->value instanceof String_
                    && in_array(strtolower($args[0]->value->value), ['host', 'x-forwarded-host'], true)) {
                    return ['line' => $expr->name->getStartLine(), 'isServerSuperglobal' => false];
                }
            }

            return null;
        }

        if (
            $expr instanceof ArrayDimFetch
            && $expr->var instanceof Variable && $expr->var->name === '_SERVER'
            && $expr->dim instanceof String_
            && in_array(strtoupper($expr->dim->value), ['HTTP_HOST', 'HTTP_X_FORWARDED_HOST'], true)
        ) {
            return ['line' => $expr->getStartLine(), 'isServerSuperglobal' => true];
        }

        if ($expr instanceof Variable && is_string($expr->name) && isset($hostVars[$expr->name])) {
            return $hostVars[$expr->name];
        }

        if ($expr instanceof Concat) {
            return $this->extractDirectHostHeaderExpr($expr->left, $hostVars, $depth + 1)
                ?? $this->extractDirectHostHeaderExpr($expr->right, $hostVars, $depth + 1);
        }

        if ($expr instanceof InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Expr) {
                    $found = $this->extractDirectHostHeaderExpr($part, $hostVars, $depth + 1);
                    if ($found !== null) {
                        return $found;
                    }
                }
            }

            return null;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return null;
            }
            $fn = strtolower($expr->name->toString());
            if (in_array($fn, ['trim', 'rtrim', 'ltrim', 'strtolower', 'sprintf', 'str_replace', 'url'], true)) {
                foreach ($expr->getArgs() as $arg) {
                    $found = $this->extractDirectHostHeaderExpr($arg->value, $hostVars, $depth + 1);
                    if ($found !== null) {
                        return $found;
                    }
                }
            }
        }

        return null;
    }

    private function exprBuildsUrlOrLink(Expr $expr, ScanTarget $target): bool
    {
        $text = $this->nodeSlice($target, $expr);

        return preg_match('/https?:\/\/|\/(?:reset|password|verify|confirm|invite|magic|activate|auth|login)\b|[?&]token=|[\'"`]\s*\/[a-z0-9_\/-]/i', $text) === 1;
    }

    /**
     * @param list<string> $mutatingAbilities
     */
    private function isMutatingAbility(string $ability, array $mutatingAbilities): bool
    {
        $lower = strtolower(trim($ability));
        if (in_array($lower, $mutatingAbilities, true)) {
            return true;
        }
        $parts = preg_split('/[-_.:\/\s]+/', $lower) ?: [];
        foreach ($parts as $part) {
            if (in_array($part, $mutatingAbilities, true)) {
                return true;
            }
        }
        foreach ($mutatingAbilities as $verb) {
            if (
                preg_match('/^' . preg_quote($verb, '/') . '[A-Z]/', $ability) === 1
                || preg_match('/[a-z]' . ucfirst($verb) . '$/', $ability) === 1
            ) {
                return true;
            }
        }

        return false;
    }

    private function isPureLoggingLine(string $lineText): bool
    {
        return preg_match('/\b(?:Log::|logger\s*\(|error_log\s*\(|syslog\s*\(|Metrics::|->(?:info|debug|warning|error|notice|alert|critical|log|audit)\s*\()/i', $lineText) === 1
            && preg_match('/https?:\/\/|\/(?:reset|password|verify|confirm|invite|magic|activate)\b|[?&]token=/i', $lineText) !== 1;
    }

    private function nodeSlice(ScanTarget $target, ?Node $node): string
    {
        if ($node === null) {
            return $target->content;
        }

        return $target->sliceLines($node->getStartLine(), $node->getEndLine());
    }
}
