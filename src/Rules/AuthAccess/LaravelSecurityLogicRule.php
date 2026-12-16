<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\BinaryOp\NotIdentical;
use PhpParser\Node\Expr\Cast\Bool_;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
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
        return Category::AuthAccess;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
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
                    target: $target,
                    description: sprintf(
                        '->withoutMiddleware() disables security middleware (%s), potentially exposing this route without authentication, CSRF protection, or rate limiting (CWE-306).',
                        implode(', ', $strippedSecurity)
                    ),
                    remediation: 'Keep authentication, CSRF, and throttle middleware active; move intentionally public routes into a separate explicitly audited group.',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: Severity::Critical,
                );
            }
        }

        // 2. Broadcast::channel('orders.{orderId}', fn ($user) => $user !== null) — weak channel auth (CWE-639)
        foreach ($finder->findInstanceOf($ast, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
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
                                target: $target,
                                description: sprintf('Broadcast channel "%s" authorizes any logged-in user without verifying ownership of the channel parameter (CWE-639 / CWE-862).', $channelName),
                                remediation: 'Verify the authenticated $user owns or belongs to the channel parameter (e.g. `return (int) $user->id === (int) $id;` or check tenant membership).',
                                line: $line,
                                snippet: $target->lineAt($line),
                                severity: Severity::High,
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
                                target: $target,
                                description: sprintf('Cache::%s("%s", ...) caches user- or tenant-specific data under a fixed global key, leaking one user\'s private data to all other users (CWE-524).', $call->name->toString(), $args[0]->value->value),
                                remediation: 'Include the authenticated user or tenant ID in the cache key (e.g. `sprintf("dashboard:%d", $request->user()->id)`).',
                                line: $line,
                                snippet: $target->lineAt($line),
                                severity: Severity::High,
                            );
                        }
                    }
                }
            }
        }

        // 4. Password reset / verification / invite links constructed from untrusted request Host header (CWE-640)
        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $scopeText = $this->nodeSlice($target, $scope['node']);
            if (preg_match('/reset|password|verify|confirm|invite|magic|activate|token/i', $scopeText) !== 1) {
                continue;
            }

            $stmts = $scope['stmts'];
            $flaggedHostLines = [];

            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                $m = strtolower($call->name->toString());
                $isHostCall = in_array($m, ['getschemeandhttphost', 'gethttphost', 'gethost', 'root'], true);
                if (!$isHostCall && $m === 'header') {
                    $args = $call->getArgs();
                    if (isset($args[0]) && $args[0]->value instanceof String_
                        && in_array(strtolower($args[0]->value->value), ['host', 'x-forwarded-host'], true)) {
                        $isHostCall = true;
                    }
                }
                if ($isHostCall) {
                    $ln = $call->name->getStartLine();
                    if (!isset($flaggedHostLines[$ln])) {
                        $flaggedHostLines[$ln] = true;
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'Security-sensitive link (password reset/invite/verification) is built using the client-influenced HTTP Host header (Host Header Poisoning, CWE-640).',
                            remediation: 'Build reset and verification URLs from trusted server configuration (`config("app.url")` or `URL::signedRoute(...)` with trusted hosts configured).',
                            line: $ln,
                            snippet: $target->lineAt($ln),
                            severity: Severity::High,
                        );
                    }
                }
            }

            foreach ($finder->findInstanceOf($stmts, Node\Expr\ArrayDimFetch::class) as $dim) {
                if ($dim->var instanceof Variable && $dim->var->name === '_SERVER'
                    && $dim->dim instanceof String_
                    && in_array(strtoupper($dim->dim->value), ['HTTP_HOST', 'HTTP_X_FORWARDED_HOST'], true)) {
                    $ln = $dim->getStartLine();
                    if (!isset($flaggedHostLines[$ln])) {
                        $flaggedHostLines[$ln] = true;
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'Security-sensitive link (password reset/invite/verification) is built using $_SERVER["HTTP_HOST"] (Host Header Poisoning, CWE-640).',
                            remediation: 'Build reset and verification URLs from trusted server configuration (`config("app.url")`).',
                            line: $ln,
                            snippet: $target->lineAt($ln),
                            severity: Severity::High,
                        );
                    }
                }
            }
        }

        // 5. Gate::before(...) granting super-admin via email substring (str_contains / str_ends_with without @) (CWE-863)
        foreach ($finder->findInstanceOf($ast, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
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
                                target: $target,
                                description: 'Gate authorization grants privileges based on an email substring match (e.g. str_contains($user->email, ...) or str_ends_with without "@"), allowing attackers to register matching addresses to gain full access (CWE-863).',
                                remediation: 'Grant super-admin privileges using a verified server-managed role/flag in the database (e.g. $user->is_super_admin === true) rather than email substring matching.',
                                line: $line,
                                snippet: $target->lineAt($line),
                                severity: Severity::High,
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
                    target: $target,
                    description: 'Rate limiter keys buckets on a raw client-spoofable IP header (e.g. X-Forwarded-For), allowing attackers to rotate headers on every request to bypass rate limiting completely (CWE-307).',
                    remediation: 'Key rate limits on `$request->user()?->id ?: $request->ip()` with Laravel TrustProxies configured properly.',
                    line: $line,
                    snippet: $lineText,
                    severity: Severity::High,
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
                            target: $target,
                            description: 'Response returning authenticated per-user data sets Cache-Control: public, allowing shared proxies or CDNs to cache and serve one user\'s private data to others (CWE-524).',
                            remediation: 'Use `Cache-Control: private, no-store` for authenticated user-specific responses.',
                            line: $line,
                            snippet: $lineText,
                            severity: Severity::Medium,
                        );
                    }
                }
            }

            // 7b. Mismatched permission verb: state-changing action (publish/delete/destroy/update/approve/archive/revoke) calling authorize('view' | 'viewAny', ...)
            $methodName = strtolower((string) ($scope['name'] ?? ''));
            $mutatingActionVerbs = ['publish', 'unpublish', 'delete', 'destroy', 'remove', 'update', 'edit', 'approve', 'reject', 'archive', 'revoke', 'ban', 'transfer', 'refund'];
            if ($methodName !== '' && in_array($methodName, $mutatingActionVerbs, true)) {
                foreach ($finder->find($stmts, static fn (Node $n): bool => $n instanceof MethodCall || $n instanceof StaticCall) as $call) {
                    if (!$call->name instanceof Identifier) {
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
                                target: $target,
                                description: sprintf('State-changing action "%s()" checks read-only permission "%s" instead of a matching mutation ability (CWE-863).', $scope['name'], $args[0]->value->value),
                                remediation: sprintf('Check the specific ability matching this action (e.g. `$this->authorize("%s", $model)`).', $methodName),
                                line: $line,
                                snippet: $target->lineAt($line),
                                severity: Severity::High,
                            );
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

    private function broadcastCallbackOnlyChecksLoggedIn(Closure|ArrowFunction $cb, ScanTarget $target): bool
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

    private function nodeSlice(ScanTarget $target, ?Node $node): string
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
