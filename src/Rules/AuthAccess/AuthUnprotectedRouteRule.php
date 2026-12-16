<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Property;
use PhpParser\NodeFinder;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Audits Laravel route files (static AST), PHP 8 attribute routes (Symfony / custom routers),
 * and Laravel runtime route tables for state-changing or sensitive endpoints lacking
 * authentication/authorization middleware.
 *
 * Automatically recognizes:
 *  - Public auth entry endpoints regardless of prefix (e.g. /workspace/login, /tenant/forgot)
 *  - Public webhook/callback handlers that cryptographically verify signatures (HMAC/hash_equals/openssl_verify)
 *  - Custom middleware aliases, groups (bootstrap/app.php & Kernel.php), class references (::class),
 *    controller-level middleware ($this->middleware() / HasMiddleware), and custom middleware classes
 *    whose handle() method enforces authentication/authorization
 */
final class AuthUnprotectedRouteRule extends AbstractRule
{
    /** @var array<int, array<string, list<string>>> Per-ScanContext middleware alias/group catalog */
    private array $middlewareCatalogCache = [];

    /** @var array<int, array<string, bool>> Per-ScanContext cache of middleware class => enforcesAuth */
    private array $middlewareGuardCache = [];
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

        return str_contains($path, 'routes/')
            || str_contains($target->content, 'Route::')
            || preg_match('/#\[\s*(?:[\w\\\\]+\\\\)?(?:Route|Get|Post|Put|Patch|Delete)\s*\(/i', $target->content) === 1;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $allowedPublic = array_map(
            'strval',
            (array) $this->option($context, 'allowed_public_routes', self::DEFAULT_ALLOWED_PUBLIC)
        );
        $extraAuthMiddleware = array_map(
            static fn (mixed $v): string => strtolower(trim((string) $v)),
            (array) $this->option($context, 'auth_middleware', [])
        );

        if ($target->isLaravelRuntime()) {
            return $this->analyzeRuntime($target, $context, $allowedPublic, $extraAuthMiddleware);
        }

        return $this->analyzeStaticRouteFile($target, $context, $allowedPublic, $extraAuthMiddleware);
    }

    /**
     * @param list<string> $allowedPublic
     * @param list<string> $extraAuthMiddleware
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeRuntime(ScanTarget $target, ScanContext $context, array $allowedPublic, array $extraAuthMiddleware): array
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

            if ($this->isPublicAllowed($uri, $allowedPublic) || $this->hasAuthMiddleware($middlewares, $context, $extraAuthMiddleware)) {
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
     * @param list<string> $extraAuthMiddleware
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeStaticRouteFile(ScanTarget $target, ScanContext $context, array $allowedPublic, array $extraAuthMiddleware): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $findings = [];
        $this->walkStatements($ast, [], null, $target, $context, $allowedPublic, $extraAuthMiddleware, $findings);
        $this->analyzeAttributeRoutes($ast, $target, $context, $allowedPublic, $extraAuthMiddleware, $findings);

        return $findings;
    }

    /**
     * @param list<Node> $nodes
     * @param list<string> $inheritedMiddleware
     * @param list<string> $allowedPublic
     * @param list<string> $extraAuthMiddleware
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function walkStatements(
        array $nodes,
        array $inheritedMiddleware,
        ?string $inheritedController,
        ScanTarget $target,
        ScanContext $context,
        array $allowedPublic,
        array $extraAuthMiddleware,
        array &$findings,
    ): void {
        foreach ($nodes as $node) {
            if ($node instanceof Node\Stmt\Expression) {
                $this->inspectExpr($node->expr, $inheritedMiddleware, $inheritedController, $target, $context, $allowedPublic, $extraAuthMiddleware, $findings);
                continue;
            }

            if ($node instanceof Node\Stmt\Namespace_ && $node->stmts !== null) {
                $this->walkStatements($node->stmts, $inheritedMiddleware, $inheritedController, $target, $context, $allowedPublic, $extraAuthMiddleware, $findings);
            }
        }
    }

    /**
     * @param list<string> $inheritedMiddleware
     * @param list<string> $allowedPublic
     * @param list<string> $extraAuthMiddleware
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function inspectExpr(
        Node\Expr $expr,
        array $inheritedMiddleware,
        ?string $inheritedController,
        ScanTarget $target,
        ScanContext $context,
        array $allowedPublic,
        array $extraAuthMiddleware,
        array &$findings,
    ): void {
        $chain = $this->flattenRouteChain($expr);
        if ($chain === null) {
            return;
        }

        $chainMiddleware = $inheritedMiddleware;
        $chainController = $inheritedController;
        $groupClosures = [];
        $routeDef = null;

        foreach ($chain as $call) {
            $methodName = strtolower($call['name']);
            $args = $call['args'];

            if ($methodName === 'middleware' && isset($args[0])) {
                $chainMiddleware = array_merge($chainMiddleware, $this->extractStringValues($args[0]->value));
            }

            if ($methodName === 'controller' && isset($args[0])) {
                $ctrl = $this->extractClassShortName($args[0]->value);
                if ($ctrl !== null) {
                    $chainController = $ctrl;
                }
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
                    ? $this->extractHandlerTarget($args[$actionArgIndex]->value, $chainController)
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
            $this->walkStatements($closure->stmts, $chainMiddleware, $chainController, $target, $context, $allowedPublic, $extraAuthMiddleware, $findings);
        }

        if ($routeDef === null || $routeDef['uri'] === null) {
            return;
        }

        $uri = $routeDef['uri'];
        $effectiveMiddleware = $chainMiddleware;
        if ($routeDef['handler'] !== null) {
            $effectiveMiddleware = array_merge(
                $effectiveMiddleware,
                $this->extractControllerMiddleware($routeDef['handler'], $context)
            );
        }

        if ($this->isPublicAllowed($uri, $allowedPublic) || $this->hasAuthMiddleware($effectiveMiddleware, $context, $extraAuthMiddleware)) {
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
    private function extractHandlerTarget(Node\Expr $expr, ?string $inheritedController = null): ?array
    {
        if ($expr instanceof Array_ && count($expr->items) >= 2) {
            $first = $expr->items[0]->value;
            $second = $expr->items[1]->value;
            $shortClass = $this->extractClassShortName($first);
            if ($shortClass !== null && $second instanceof String_) {
                return ['class' => $shortClass, 'method' => $second->value];
            }
        }

        if ($expr instanceof ClassConstFetch && $expr->class instanceof Name) {
            return ['class' => $expr->class->getLast(), 'method' => '__invoke'];
        }

        if ($expr instanceof String_) {
            if (str_contains($expr->value, '@')) {
                [$cls, $method] = explode('@', $expr->value, 2);
                $shortClass = str_contains($cls, '\\') ? substr($cls, strrpos($cls, '\\') + 1) : $cls;

                return ['class' => $shortClass, 'method' => $method];
            }
            if ($inheritedController !== null && $expr->value !== '') {
                return ['class' => $inheritedController, 'method' => $expr->value];
            }
        }

        return null;
    }

    private function extractClassShortName(Node\Expr $expr): ?string
    {
        if ($expr instanceof ClassConstFetch && $expr->class instanceof Name) {
            return $expr->class->getLast();
        }
        if ($expr instanceof String_ && $expr->value !== '') {
            return str_contains($expr->value, '\\')
                ? substr($expr->value, strrpos($expr->value, '\\') + 1)
                : $expr->value;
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

        if ($expr instanceof ClassConstFetch && $expr->class instanceof Name) {
            return [strtolower($expr->class->getLast())];
        }

        if ($expr instanceof Array_) {
            $values = [];
            foreach ($expr->items as $item) {
                if ($item->value instanceof String_) {
                    $values[] = strtolower($item->value->value);
                } elseif ($item->value instanceof ClassConstFetch && $item->value->class instanceof Name) {
                    $values[] = strtolower($item->value->class->getLast());
                } elseif ($item->value instanceof New_ && $item->value->class instanceof Name && strtolower($item->value->class->getLast()) === 'middleware') {
                    $args = $item->value->getArgs();
                    if (isset($args[0])) {
                        $values = array_merge($values, $this->extractStringValues($args[0]->value));
                    }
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
     * @param list<string> $extraAuthMiddleware
     */
    private function hasAuthMiddleware(array $middlewares, ScanContext $context, array $extraAuthMiddleware = []): bool
    {
        if ($middlewares === []) {
            return false;
        }

        $expanded = $this->expandMiddlewareCatalog($middlewares, $context);
        $extraSet = array_filter($extraAuthMiddleware, static fn (string $v): bool => $v !== '');

        foreach ($expanded as $mw) {
            $mw = strtolower(trim($mw));
            if ($mw === '') {
                continue;
            }
            $base = str_contains($mw, ':') ? substr($mw, 0, (int) strpos($mw, ':')) : $mw;
            $short = str_contains($base, '\\') ? substr($base, (int) strrpos($base, '\\') + 1) : $base;

            if (in_array($mw, $extraSet, true) || in_array($base, $extraSet, true) || in_array($short, $extraSet, true)) {
                return true;
            }

            if (
                preg_match('/(?:^|[._-])(?:auth|can|role|permission|access|signed|verified|sanctum|passport|jwt|basic)(?:$|:|[._-])/', $mw) === 1
                || str_contains($mw, 'authenticate')
                || str_contains($mw, 'authorize')
            ) {
                return true;
            }

            // Inspect custom middleware PHP class body (e.g. TenantGuard::class or alias resolved via bootstrap/app.php)
            if ($this->middlewareClassEnforcesAuth($short, $context)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Expands middleware aliases and middleware groups defined in bootstrap/app.php or app/Http/Kernel.php.
     *
     * @param list<string> $middlewares
     * @return list<string>
     */
    private function expandMiddlewareCatalog(array $middlewares, ScanContext $context): array
    {
        $catalog = $this->getMiddlewareCatalog($context);
        $queue = $middlewares;
        $seen = [];
        $result = [];

        while ($queue !== []) {
            $item = strtolower(trim((string) array_shift($queue)));
            if ($item === '' || isset($seen[$item])) {
                continue;
            }
            $seen[$item] = true;
            $result[] = $item;

            $base = str_contains($item, ':') ? substr($item, 0, (int) strpos($item, ':')) : $item;
            if (isset($catalog[$base])) {
                foreach ($catalog[$base] as $mapped) {
                    if (!isset($seen[$mapped])) {
                        $queue[] = $mapped;
                    }
                }
            }
        }

        return $result;
    }

    /**
     * @return array<string, list<string>> Map of lowercase alias/group => list of lowercase class short names or middleware tokens
     */
    private function getMiddlewareCatalog(ScanContext $context): array
    {
        $ctxId = spl_object_id($context);
        if (isset($this->middlewareCatalogCache[$ctxId])) {
            return $this->middlewareCatalogCache[$ctxId];
        }

        $catalog = [];
        $finder = new NodeFinder();

        foreach ($context->targetsByPath as $relPath => $candidate) {
            if ($candidate->language !== 'php') {
                continue;
            }
            $norm = '/' . ltrim(str_replace('\\', '/', strtolower($relPath)), '/');
            $isBootstrapOrKernel = str_ends_with($norm, '/bootstrap/app.php')
                || str_ends_with($norm, '/kernel.php')
                || str_contains($candidate->content, '->alias(')
                || str_contains($candidate->content, '$middlewareAliases')
                || str_contains($candidate->content, '$routeMiddleware');

            if (!$isBootstrapOrKernel) {
                continue;
            }

            $ast = $context->phpParser->parse($candidate->content, $candidate->identifier);
            if ($ast === null) {
                continue;
            }

            // Laravel 11/12/13: $middleware->alias(['name' => Class::class]), ->group('g', [...]), ->appendToGroup('g', [...])
            foreach ($finder->findInstanceOf($ast, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                $m = strtolower($call->name->toString());
                $args = $call->getArgs();

                if ($m === 'alias' && isset($args[0]) && $args[0]->value instanceof Array_) {
                    foreach ($args[0]->value->items as $item) {
                        if ($item->key instanceof String_) {
                            $alias = strtolower($item->key->value);
                            $catalog[$alias] = array_merge($catalog[$alias] ?? [], $this->extractStringValues($item->value));
                        }
                    }
                } elseif (in_array($m, ['group', 'appendtogroup', 'prependtogroup'], true) && isset($args[0], $args[1]) && $args[0]->value instanceof String_) {
                    $group = strtolower($args[0]->value->value);
                    $catalog[$group] = array_merge($catalog[$group] ?? [], $this->extractStringValues($args[1]->value));
                }
            }

            // Laravel 9/10 Kernel.php: protected $middlewareAliases / $routeMiddleware / $middlewareGroups
            foreach ($finder->findInstanceOf($ast, Property::class) as $prop) {
                foreach ($prop->props as $p) {
                    $pName = strtolower($p->name->toString());
                    if (!in_array($pName, ['middlewarealiases', 'routemiddleware', 'middlewaregroups'], true)) {
                        continue;
                    }
                    if (!$p->default instanceof Array_) {
                        continue;
                    }
                    foreach ($p->default->items as $item) {
                        if ($item->key instanceof String_) {
                            $key = strtolower($item->key->value);
                            $catalog[$key] = array_merge($catalog[$key] ?? [], $this->extractStringValues($item->value));
                        }
                    }
                }
            }
        }

        return $this->middlewareCatalogCache[$ctxId] = $catalog;
    }

    /**
     * Resolves a custom middleware class by short name across scanned targets and verifies
     * whether its handle() / __invoke() method enforces auth/session/token/permission checks
     * with an explicit rejection (401/403/abort/redirect/exception).
     */
    private function middlewareClassEnforcesAuth(string $shortClassLower, ScanContext $context): bool
    {
        if ($shortClassLower === '' || in_array($shortClassLower, ['web', 'api', 'guest', 'throttle', 'bindings', 'substitutebindings'], true)) {
            return false;
        }

        $ctxId = spl_object_id($context);
        if (isset($this->middlewareGuardCache[$ctxId][$shortClassLower])) {
            return $this->middlewareGuardCache[$ctxId][$shortClassLower];
        }

        $enforces = false;
        $suffix = '/' . $shortClassLower . '.php';
        $finder = new NodeFinder();

        foreach ($context->targetsByPath as $relPath => $candidate) {
            if ($candidate->language !== 'php') {
                continue;
            }
            $norm = '/' . ltrim(str_replace('\\', '/', strtolower($relPath)), '/');
            if (!str_ends_with($norm, $suffix)) {
                continue;
            }

            $ast = $context->phpParser->parse($candidate->content, $candidate->identifier);
            if ($ast === null) {
                continue;
            }

            foreach ($finder->findInstanceOf($ast, ClassMethod::class) as $methodNode) {
                $mName = strtolower($methodNode->name->toString());
                if (!in_array($mName, ['handle', '__invoke'], true)) {
                    continue;
                }
                $lines = $candidate->lines();
                $start = max(0, $methodNode->getStartLine() - 1);
                $end = max($start, $methodNode->getEndLine() - 1);
                $body = implode("\n", array_slice($lines, $start, $end - $start + 1));

                $hasIdentityCheck = preg_match(
                    '/\b(?:auth\s*\(|Auth::|->user\s*\(|->session\s*\(|\$_SESSION\b|->bearerToken\s*\(|->can\s*\(|Gate::|hash_equals\s*\(|openssl_verify\s*\(|resolveFromSession|api[_-]?key|token|permission|role|check\s*\()/i',
                    $body
                ) === 1;

                $hasRejection = preg_match(
                    '/\b(?:abort\s*\(\s*(?:401|403)\b|abort_if\s*\(|abort_unless\s*\(|response\s*\([^)]*\)\s*(?:->\w+\([^)]*\)\s*)*,\s*(?:401|403)\b|->json\s*\([^;]+,\s*(?:401|403)\b|redirect\s*\(|throw\s+new\s+[\\\\\w]*(?:Unauthor|Unauthenticat|AccessDenied|Authentication|Authorization|Forbidden))/i',
                    $body
                ) === 1
                    || preg_match('/\bnew\s+(?:JsonResponse|Response)\s*\([^;]+,\s*(?:401|403)\b/i', $body) === 1;

                if ($hasIdentityCheck && $hasRejection) {
                    $enforces = true;
                    break 2;
                }
            }
        }

        return $this->middlewareGuardCache[$ctxId][$shortClassLower] = $enforces;
    }

    /**
     * Inspects a controller's __construct() ($this->middleware(...)) and Laravel 11 HasMiddleware::middleware()
     * for middleware attached to the target handler method.
     *
     * @param array{class: string, method: string} $handler
     * @return list<string>
     */
    private function extractControllerMiddleware(array $handler, ScanContext $context): array
    {
        $suffix = '/' . strtolower($handler['class']) . '.php';
        $targetMethod = strtolower($handler['method']);
        $found = [];
        $finder = new NodeFinder();

        foreach ($context->targetsByPath as $relPath => $candidate) {
            if ($candidate->language !== 'php') {
                continue;
            }
            $norm = '/' . ltrim(str_replace('\\', '/', strtolower($relPath)), '/');
            if (!str_ends_with($norm, $suffix)) {
                continue;
            }

            $ast = $context->phpParser->parse($candidate->content, $candidate->identifier);
            if ($ast === null) {
                continue;
            }

            foreach ($finder->findInstanceOf($ast, ClassMethod::class) as $methodNode) {
                $mName = strtolower($methodNode->name->toString());

                // 1. Controller __construct(): $this->middleware('auth')->only([...])->except([...])
                if ($mName === '__construct') {
                    foreach ($finder->findInstanceOf($methodNode->getStmts() ?? [], Node\Stmt\Expression::class) as $stmt) {
                        $mw = $this->extractConstructMiddlewareCall($stmt->expr, $targetMethod);
                        $found = array_merge($found, $mw);
                    }
                }

                // 2. Laravel 11 HasMiddleware::middleware(): array
                if ($mName === 'middleware' && $methodNode->isStatic()) {
                    foreach ($finder->findInstanceOf($methodNode->getStmts() ?? [], Node\Stmt\Return_::class) as $ret) {
                        if (!$ret->expr instanceof Array_) {
                            continue;
                        }
                        foreach ($ret->expr->items as $item) {
                            if ($item->value instanceof String_ || $item->value instanceof ClassConstFetch) {
                                $found = array_merge($found, $this->extractStringValues($item->value));
                            } elseif ($item->value instanceof New_ && $item->value->class instanceof Name && strtolower($item->value->class->getLast()) === 'middleware') {
                                $args = $item->value->getArgs();
                                if (!isset($args[0])) {
                                    continue;
                                }
                                $only = null;
                                $except = null;
                                foreach ($args as $idx => $arg) {
                                    $argName = $arg->name?->toString();
                                    if ($argName === 'only' || ($argName === null && $idx === 1)) {
                                        $only = $this->extractStringValues($arg->value);
                                    } elseif ($argName === 'except' || ($argName === null && $idx === 2)) {
                                        $except = $this->extractStringValues($arg->value);
                                    }
                                }
                                if ($only !== null && $only !== [] && !in_array($targetMethod, $only, true)) {
                                    continue;
                                }
                                if ($except !== null && in_array($targetMethod, $except, true)) {
                                    continue;
                                }
                                $found = array_merge($found, $this->extractStringValues($args[0]->value));
                            }
                        }
                    }
                }
            }
        }

        return $found;
    }

    /**
     * @return list<string>
     */
    private function extractConstructMiddlewareCall(Node\Expr $expr, string $targetMethod): array
    {
        $only = null;
        $except = null;
        $current = $expr;

        while ($current instanceof MethodCall) {
            if (!$current->name instanceof Identifier) {
                return [];
            }
            $name = strtolower($current->name->toString());
            $args = $current->getArgs();

            if ($name === 'only' && isset($args[0])) {
                $only = $this->extractStringValues($args[0]->value);
            } elseif ($name === 'except' && isset($args[0])) {
                $except = $this->extractStringValues($args[0]->value);
            } elseif ($name === 'middleware' && $current->var instanceof Node\Expr\Variable && $current->var->name === 'this' && isset($args[0])) {
                if ($only !== null && $only !== [] && !in_array($targetMethod, $only, true)) {
                    return [];
                }
                if ($except !== null && in_array($targetMethod, $except, true)) {
                    return [];
                }

                return $this->extractStringValues($args[0]->value);
            }

            $current = $current->var;
        }

        return [];
    }

    /**
     * Audits PHP 8 attribute routes (Symfony #[Route], custom #[Get]/#[Post]/#[Put]/#[Patch]/#[Delete])
     * with #[IsGranted], #[Security], and #[Middleware] guards.
     *
     * @param list<Node> $ast
     * @param list<string> $allowedPublic
     * @param list<string> $extraAuthMiddleware
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function analyzeAttributeRoutes(
        array $ast,
        ScanTarget $target,
        ScanContext $context,
        array $allowedPublic,
        array $extraAuthMiddleware,
        array &$findings,
    ): void {
        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf($ast, Class_::class) as $class) {
            $classPrefix = '';
            $classGuards = [];

            foreach ($class->attrGroups as $group) {
                foreach ($group->attrs as $attr) {
                    $attrName = strtolower($attr->name->getLast());
                    if ($attrName === 'route') {
                        $args = $attr->args;
                        if (isset($args[0]) && $args[0]->value instanceof String_) {
                            $classPrefix = rtrim($args[0]->value->value, '/');
                        }
                    } elseif (in_array($attrName, ['isgranted', 'security', 'auth', 'requiresauth'], true)) {
                        $classGuards[] = 'auth';
                    } elseif ($attrName === 'middleware') {
                        foreach ($attr->args as $arg) {
                            $classGuards = array_merge($classGuards, $this->extractStringValues($arg->value));
                        }
                    }
                }
            }

            foreach ($class->getMethods() as $method) {
                $methodGuards = $classGuards;
                $routes = [];

                foreach ($method->attrGroups as $group) {
                    foreach ($group->attrs as $attr) {
                        $attrName = strtolower($attr->name->getLast());
                        if (in_array($attrName, ['isgranted', 'security', 'auth', 'requiresauth'], true)) {
                            $methodGuards[] = 'auth';
                        } elseif ($attrName === 'middleware') {
                            foreach ($attr->args as $arg) {
                                $methodGuards = array_merge($methodGuards, $this->extractStringValues($arg->value));
                            }
                        } elseif (in_array($attrName, ['route', 'get', 'post', 'put', 'patch', 'delete'], true)) {
                            $path = null;
                            $httpMethods = $attrName === 'route' ? ['GET'] : [strtoupper($attrName)];

                            foreach ($attr->args as $idx => $arg) {
                                $argName = $arg->name?->toString();
                                if (($argName === 'path' || $argName === 'uri' || ($argName === null && $idx === 0)) && $arg->value instanceof String_) {
                                    $path = $arg->value->value;
                                } elseif ($argName === 'methods') {
                                    $httpMethods = array_map('strtoupper', $this->extractStringValues($arg->value));
                                } elseif ($argName === 'middleware') {
                                    $methodGuards = array_merge($methodGuards, $this->extractStringValues($arg->value));
                                }
                            }

                            if ($path !== null) {
                                $fullUri = '/' . ltrim($classPrefix . '/' . ltrim($path, '/'), '/');
                                $routes[] = [
                                    'uri' => $fullUri,
                                    'methods' => $httpMethods !== [] ? $httpMethods : ['GET'],
                                    'line' => $attr->getStartLine(),
                                ];
                            }
                        }
                    }
                }

                if ($routes === []) {
                    continue;
                }

                if ($class->name !== null) {
                    $methodGuards = array_merge(
                        $methodGuards,
                        $this->extractControllerMiddleware(
                            ['class' => $class->name->toString(), 'method' => $method->name->toString()],
                            $context
                        )
                    );
                }

                if ($this->hasAuthMiddleware($methodGuards, $context, $extraAuthMiddleware)) {
                    continue;
                }

                foreach ($routes as $r) {
                    if ($this->isPublicAllowed($r['uri'], $allowedPublic)) {
                        continue;
                    }
                    $isMutating = array_intersect($r['methods'], ['POST', 'PUT', 'PATCH', 'DELETE']) !== [];
                    $isSensitive = $this->isSensitivePath($r['uri']);
                    if (!$isMutating && !$isSensitive) {
                        continue;
                    }

                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf(
                            'Attribute route [%s] "%s" appears to lack authentication/authorization guard or middleware.',
                            implode('|', $r['methods']),
                            $r['uri']
                        ),
                        remediation: 'Add #[IsGranted(...)], #[Middleware("auth")], or attach authentication middleware to this route/controller.',
                        line: $r['line'],
                        snippet: $target->lineAt($r['line']),
                        severity: ($isMutating && $isSensitive) ? Severity::Critical : Severity::High,
                        metadata: [
                            'uri' => $r['uri'],
                            'methods' => $r['methods'],
                            'middleware' => array_values(array_unique($methodGuards)),
                        ],
                    );
                }
            }
        }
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
