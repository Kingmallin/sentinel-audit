<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\NodeFinder;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Audits Laravel route files (static AST) and Laravel runtime route tables
 * for state-changing or sensitive endpoints lacking authentication/authorization middleware.
 *
 * Automatically recognizes:
 *  - Public auth entry endpoints regardless of prefix (e.g. /workspace/login, /tenant/forgot)
 *  - Public webhook/callback handlers that cryptographically verify signatures (HMAC/hash_equals/openssl_verify)
 */
final class AuthUnprotectedRouteRule extends AbstractRule
{
    private const DEFAULT_ALLOWED_PUBLIC = [
        '/', '/health', '/up', '/status', '/sanctum/csrf-cookie',
        '/webhooks/*', '/webhook/*', '/api/webhooks/*',
        '/email/verify*',
    ];

    /** Trailing path segments that represent inherently public authentication entry points under any prefix. */
    private const PUBLIC_AUTH_TAIL_SEGMENTS = [
        'login', 'logout', 'signin', 'signout', 'register', 'signup',
        'forgot', 'forgot-password', 'reset-password',
    ];

    /** Trailing 2-segment pairs that represent inherently public auth flows under any prefix. */
    private const PUBLIC_AUTH_TAIL_PAIRS = [
        'password/email', 'password/reset', 'password/forgot',
    ];

    private const SENSITIVE_PATH_KEYWORDS = [
        'admin', 'user', 'users', 'account', 'accounts', 'billing', 'payment', 'payments',
        'invoice', 'order', 'orders', 'setting', 'settings', 'role', 'roles', 'permission',
        'delete', 'destroy', 'remove', 'export', 'import', 'backup', 'audit', 'secret',
        'token', 'key', 'keys', 'dashboard', 'internal', 'manage', 'config', 'database', 'sql',
    ];

    private const AUTH_MIDDLEWARE_PREFIXES = [
        'auth', 'can', 'role', 'permission', 'signed', 'verified', 'sanctum', 'passport', 'jwt', 'basic',
    ];

    public function id(): string
    {
        return 'AUTH_UNPROTECTED_ROUTE';
    }

    public function title(): string
    {
        return 'Sensitive or state-changing route missing authentication middleware';
    }

    public function description(): string
    {
        return 'Flags Laravel routes (static routes/*.php or runtime router) that perform mutations or expose sensitive paths without auth/authorization middleware or handler signature verification.';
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
        if ($target->isLaravelRuntime()) {
            return true;
        }

        if ($target->language !== 'php') {
            return false;
        }

        $path = str_replace('\\', '/', strtolower($target->relativePath));

        return str_contains($path, 'routes/') || str_contains($target->content, 'Route::');
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $allowedPublic = array_map(
            'strval',
            (array) $this->option($context, 'allowed_public_routes', self::DEFAULT_ALLOWED_PUBLIC)
        );

        if ($target->isLaravelRuntime()) {
            return $this->analyzeRuntime($target, $allowedPublic);
        }

        return $this->analyzeStaticRouteFile($target, $context, $allowedPublic);
    }

    /**
     * @param list<string> $allowedPublic
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeRuntime(ScanTarget $target, array $allowedPublic): array
    {
        $routes = $target->metadata['routes'] ?? [];
        if (!is_array($routes)) {
            return [];
        }

        $findings = [];
        foreach ($routes as $route) {
            if (!is_array($route)) {
                continue;
            }

            $uri = '/' . ltrim((string) ($route['uri'] ?? ''), '/');
            $methods = array_map('strtoupper', (array) ($route['methods'] ?? []));
            $middlewares = array_map('strtolower', (array) ($route['middleware'] ?? []));

            if ($this->isPublicAllowed($uri, $allowedPublic) || $this->hasAuthMiddleware($middlewares)) {
                continue;
            }

            $isMutating = array_intersect($methods, ['POST', 'PUT', 'PATCH', 'DELETE']) !== [];
            $isSensitive = $this->isSensitivePath($uri);

            if (!$isMutating && !$isSensitive) {
                continue;
            }

            $findings[] = $this->finding(
                target: $target,
                description: sprintf(
                    'Laravel runtime route [%s] "%s" has no authentication or authorization middleware (current middleware: %s).',
                    implode('|', array_diff($methods, ['HEAD'])),
                    $uri,
                    $middlewares !== [] ? implode(', ', $middlewares) : 'none'
                ),
                remediation: 'Attach authentication and authorization middleware (e.g. ->middleware(["auth", "can:..."])) or wrap the route inside an authenticated Route::middleware("auth")->group(...).',
                snippet: sprintf('%s %s', implode('|', $methods), $uri),
                severity: ($isMutating && $isSensitive) ? Severity::Critical : Severity::High,
                metadata: [
                    'uri' => $uri,
                    'methods' => $methods,
                    'middleware' => $middlewares,
                ],
            );
        }

        return $findings;
    }

    /**
     * @param list<string> $allowedPublic
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeStaticRouteFile(ScanTarget $target, ScanContext $context, array $allowedPublic): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $findings = [];
        $this->walkStatements($ast, [], $target, $context, $allowedPublic, $findings);

        return $findings;
    }

    /**
     * @param list<Node> $nodes
     * @param list<string> $inheritedMiddleware
     * @param list<string> $allowedPublic
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function walkStatements(
        array $nodes,
        array $inheritedMiddleware,
        ScanTarget $target,
        ScanContext $context,
        array $allowedPublic,
        array &$findings,
    ): void {
        foreach ($nodes as $node) {
            if ($node instanceof Node\Stmt\Expression) {
                $this->inspectExpr($node->expr, $inheritedMiddleware, $target, $context, $allowedPublic, $findings);
                continue;
            }

            if ($node instanceof Node\Stmt\Namespace_ && $node->stmts !== null) {
                $this->walkStatements($node->stmts, $inheritedMiddleware, $target, $context, $allowedPublic, $findings);
            }
        }
    }

    /**
     * @param list<string> $inheritedMiddleware
     * @param list<string> $allowedPublic
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function inspectExpr(
        Node\Expr $expr,
        array $inheritedMiddleware,
        ScanTarget $target,
        ScanContext $context,
        array $allowedPublic,
        array &$findings,
    ): void {
        $chain = $this->flattenRouteChain($expr);
        if ($chain === null) {
            return;
        }

        $chainMiddleware = $inheritedMiddleware;
        $groupClosures = [];
        $routeDef = null;

        foreach ($chain as $call) {
            $methodName = strtolower($call['name']);
            $args = $call['args'];

            if ($methodName === 'middleware' && isset($args[0])) {
                $chainMiddleware = array_merge($chainMiddleware, $this->extractStringValues($args[0]->value));
            }

            if ($methodName === 'group') {
                foreach ($args as $arg) {
                    if ($arg->value instanceof Node\Expr\Closure) {
                        $groupClosures[] = $arg->value;
                    } elseif ($arg->value instanceof Array_) {
                        foreach ($arg->value->items as $item) {
                            if ($item->key instanceof String_ && strtolower($item->key->value) === 'middleware') {
                                $chainMiddleware = array_merge($chainMiddleware, $this->extractStringValues($item->value));
                            }
                        }
                    }
                }
            }

            if (in_array($methodName, ['get', 'post', 'put', 'patch', 'delete', 'any', 'match', 'resource', 'apiresource'], true)) {
                $uriArgIndex = $methodName === 'match' ? 1 : 0;
                $actionArgIndex = $uriArgIndex + 1;
                $uri = isset($args[$uriArgIndex]) && $args[$uriArgIndex]->value instanceof String_
                    ? '/' . ltrim($args[$uriArgIndex]->value->value, '/')
                    : null;

                $handler = isset($args[$actionArgIndex])
                    ? $this->extractHandlerTarget($args[$actionArgIndex]->value)
                    : null;

                $routeDef = [
                    'method' => strtoupper($methodName),
                    'uri' => $uri,
                    'line' => $call['line'],
                    'handler' => $handler,
                ];
            }
        }

        foreach ($groupClosures as $closure) {
            $this->walkStatements($closure->stmts, $chainMiddleware, $target, $context, $allowedPublic, $findings);
        }

        if ($routeDef === null || $routeDef['uri'] === null) {
            return;
        }

        $uri = $routeDef['uri'];
        if ($this->isPublicAllowed($uri, $allowedPublic) || $this->hasAuthMiddleware($chainMiddleware)) {
            return;
        }

        // Skip warning when the referenced controller handler verifies a cryptographic signature
        if ($routeDef['handler'] !== null && $this->handlerVerifiesSignature($routeDef['handler'], $context)) {
            return;
        }

        $method = $routeDef['method'];
        $isMutating = in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE', 'ANY', 'MATCH', 'RESOURCE', 'APIRESOURCE'], true);
        $isSensitive = $this->isSensitivePath($uri);

        if (!$isMutating && !$isSensitive) {
            return;
        }

        $line = $routeDef['line'];
        $findings[] = $this->finding(
            target: $target,
            description: sprintf(
                'Route::%s("%s") appears to lack authentication/authorization middleware%s.',
                strtolower($method),
                $uri,
                $chainMiddleware !== [] ? ' (found: ' . implode(', ', array_unique($chainMiddleware)) . ')' : ''
            ),
            remediation: 'Protect this route with ->middleware("auth") (or auth:sanctum / policy middleware via ->can(...)), verify a cryptographic signature inside the handler for webhooks, or configure allowed_public_routes if intentionally public.',
            line: $line,
            snippet: $target->lineAt($line),
            severity: ($isMutating && $isSensitive) ? Severity::Critical : Severity::High,
            metadata: [
                'http_method' => $method,
                'uri' => $uri,
                'middleware' => array_values(array_unique($chainMiddleware)),
            ],
        );
    }

    /**
     * @return array{class: string, method: string}|null
     */
    private function extractHandlerTarget(Node\Expr $expr): ?array
    {
        if ($expr instanceof Array_ && count($expr->items) >= 2) {
            $first = $expr->items[0]->value;
            $second = $expr->items[1]->value;
            if ($first instanceof ClassConstFetch && $first->class instanceof Name && $second instanceof String_) {
                return ['class' => $first->class->getLast(), 'method' => $second->value];
            }
        }

        if ($expr instanceof String_ && str_contains($expr->value, '@')) {
            [$cls, $method] = explode('@', $expr->value, 2);
            $shortClass = str_contains($cls, '\\') ? substr($cls, strrpos($cls, '\\') + 1) : $cls;

            return ['class' => $shortClass, 'method' => $method];
        }

        return null;
    }

    /**
     * Resolves a controller handler method across scanned PHP targets and checks whether it
     * cryptographically verifies a signature (HMAC + hash_equals, openssl_verify, sodium_crypto_sign_verify_detached).
     *
     * @param array{class: string, method: string} $handler
     */
    private function handlerVerifiesSignature(array $handler, ScanContext $context): bool
    {
        $classFileSuffix = '/' . strtolower($handler['class']) . '.php';
        $methodLower = strtolower($handler['method']);

        foreach ($context->targetsByPath as $relPath => $candidate) {
            if ($candidate->language !== 'php') {
                continue;
            }
            $norm = '/' . ltrim(str_replace('\\', '/', strtolower($relPath)), '/');
            if (!str_ends_with($norm, $classFileSuffix)) {
                continue;
            }

            $ast = $context->phpParser->parse($candidate->content, $candidate->identifier);
            if ($ast === null) {
                continue;
            }

            $finder = new NodeFinder();
            foreach ($finder->findInstanceOf($ast, ClassMethod::class) as $methodNode) {
                if (strtolower($methodNode->name->toString()) !== $methodLower) {
                    continue;
                }
                $lines = $candidate->lines();
                $start = max(0, $methodNode->getStartLine() - 1);
                $end = max($start, $methodNode->getEndLine() - 1);
                $body = implode("\n", array_slice($lines, $start, $end - $start + 1));

                $hasCryptoVerify = (
                    preg_match('/\bhash_hmac\s*\(/i', $body) === 1
                    && preg_match('/\bhash_equals\s*\(/i', $body) === 1
                )
                    || preg_match('/\b(?:openssl_verify|sodium_crypto_sign_verify_detached)\s*\(/i', $body) === 1;

                if ($hasCryptoVerify) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @return list<array{name: string, args: array<Node\Arg>, line: int}>|null
     */
    private function flattenRouteChain(Node\Expr $expr): ?array
    {
        $calls = [];
        $current = $expr;

        while ($current instanceof MethodCall) {
            if (!$current->name instanceof Identifier) {
                return null;
            }
            $calls[] = [
                'name' => $current->name->toString(),
                'args' => $current->getArgs(),
                'line' => $current->getStartLine(),
            ];
            $current = $current->var;
        }

        if ($current instanceof StaticCall && $current->class instanceof Name && $current->name instanceof Identifier) {
            $className = strtolower($current->class->getLast());
            if ($className !== 'route') {
                return null;
            }

            $calls[] = [
                'name' => $current->name->toString(),
                'args' => $current->getArgs(),
                'line' => $current->getStartLine(),
            ];

            return array_reverse($calls);
        }

        return null;
    }

    /**
     * @return list<string>
     */
    private function extractStringValues(Node\Expr $expr): array
    {
        if ($expr instanceof String_) {
            return [strtolower($expr->value)];
        }

        if ($expr instanceof Array_) {
            $values = [];
            foreach ($expr->items as $item) {
                if ($item->value instanceof String_) {
                    $values[] = strtolower($item->value->value);
                }
            }

            return $values;
        }

        $finder = new NodeFinder();
        $found = [];
        foreach ($finder->findInstanceOf($expr, ClassConstFetch::class) as $constFetch) {
            if ($constFetch->class instanceof Name) {
                $found[] = strtolower($constFetch->class->getLast());
            }
        }

        return $found;
    }

    /**
     * @param list<string> $middlewares
     */
    private function hasAuthMiddleware(array $middlewares): bool
    {
        foreach ($middlewares as $mw) {
            $mw = strtolower(trim($mw));
            if (
                preg_match('/(?:^|[._-])(?:auth|can|role|permission|access|signed|verified|sanctum|passport|jwt|basic)(?:$|:|[._-])/', $mw) === 1
                || str_contains($mw, 'authenticate')
                || str_contains($mw, 'authorize')
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<string> $allowedPublic
     */
    private function isPublicAllowed(string $uri, array $allowedPublic): bool
    {
        $normalized = '/' . ltrim(strtolower(trim($uri)), '/');

        // Match public auth entry endpoints on the trailing segment(s) regardless of prefix (e.g. /workspace/login, /v1/forgot)
        $segments = array_values(array_filter(explode('/', $normalized), static fn (string $s): bool => $s !== ''));
        $count = count($segments);
        if ($count >= 1) {
            $last = $segments[$count - 1];
            if (in_array($last, self::PUBLIC_AUTH_TAIL_SEGMENTS, true)) {
                return true;
            }
        }
        if ($count >= 2) {
            $lastTwo = $segments[$count - 2] . '/' . $segments[$count - 1];
            if (in_array($lastTwo, self::PUBLIC_AUTH_TAIL_PAIRS, true)) {
                return true;
            }
        }

        foreach ($allowedPublic as $pattern) {
            $normPattern = '/' . ltrim(strtolower($pattern), '/');
            if ($normalized === $normPattern || Config::matchesGlob(ltrim($normalized, '/'), ltrim($normPattern, '/'))) {
                return true;
            }
        }

        return false;
    }

    private function isSensitivePath(string $uri): bool
    {
        $segments = array_filter(explode('/', strtolower($uri)));
        foreach ($segments as $segment) {
            $clean = trim($segment, '{}?');
            if (in_array($clean, self::SENSITIVE_PATH_KEYWORDS, true)) {
                return true;
            }
        }

        return false;
    }
}
