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
use PhpParser\Node\Stmt\GroupUse;
use PhpParser\Node\Stmt\Namespace_;
use PhpParser\Node\Stmt\Property;
use PhpParser\Node\Stmt\Use_;
use PhpParser\NodeFinder;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpSymbolIndex;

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

    /** Public guest storefront preference endpoints (locale/currency switches). */
    private const PUBLIC_STOREFRONT_TAIL_SEGMENTS = [
        'change-currency', 'change-store-language', 'change-language', 'set-locale', 'locale',
    ];

    /** Public guest shopping-cart mutation endpoints. */
    private const PUBLIC_STOREFRONT_TAIL_PAIRS = [
        'cart/add', 'cart/update', 'cart/remove', 'cart/apply-coupon', 'cart/remove-coupon',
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
            static fn ($v): string => strtolower(trim((string) $v)),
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
                $target,
                sprintf(
                    'Laravel runtime route [%s] "%s" has no authentication or authorization middleware (current middleware: %s).',
                    implode('|', array_diff($methods, ['HEAD'])),
                    $uri,
                    $middlewares !== [] ? implode(', ', $middlewares) : 'none'
                ),
                'Attach authentication and authorization middleware (e.g. ->middleware(["auth", "can:..."])) or wrap the route inside an authenticated Route::middleware("auth")->group(...).',
                null,
                sprintf('%s %s', implode('|', $methods), $uri),
                ($isMutating && $isSensitive) ? Severity::critical() : Severity::high(),
                null,
                [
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

        $useMap = $this->extractUseAliases($ast);
        $findings = [];
        $this->walkStatements($ast, [], null, $useMap, $target, $context, $allowedPublic, $extraAuthMiddleware, $findings);
        $this->analyzeAttributeRoutes($ast, $target, $context, $allowedPublic, $extraAuthMiddleware, $findings);

        return $findings;
    }

    /**
     * @param list<Node> $nodes
     * @param list<string> $inheritedMiddleware
     * @param array{fqcn: string, class: string}|null $inheritedController
     * @param array<string, string> $useMap
     * @param list<string> $allowedPublic
     * @param list<string> $extraAuthMiddleware
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function walkStatements(
        array $nodes,
        array $inheritedMiddleware,
        ?array $inheritedController,
        array $useMap,
        ScanTarget $target,
        ScanContext $context,
        array $allowedPublic,
        array $extraAuthMiddleware,
        array &$findings
    ): void {
        foreach ($nodes as $node) {
            if ($node instanceof Node\Stmt\Expression) {
                $this->inspectExpr($node->expr, $inheritedMiddleware, $inheritedController, $useMap, $target, $context, $allowedPublic, $extraAuthMiddleware, $findings);
                continue;
            }

            if ($node instanceof Namespace_ && $node->stmts !== null) {
                $nsUseMap = array_merge($useMap, $this->extractUseAliases($node->stmts));
                $this->walkStatements($node->stmts, $inheritedMiddleware, $inheritedController, $nsUseMap, $target, $context, $allowedPublic, $extraAuthMiddleware, $findings);
            }
        }
    }

    /**
     * @param list<string> $inheritedMiddleware
     * @param array{fqcn: string, class: string}|null $inheritedController
     * @param array<string, string> $useMap
     * @param list<string> $allowedPublic
     * @param list<string> $extraAuthMiddleware
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function inspectExpr(
        Node\Expr $expr,
        array $inheritedMiddleware,
        ?array $inheritedController,
        array $useMap,
        ScanTarget $target,
        ScanContext $context,
        array $allowedPublic,
        array $extraAuthMiddleware,
        array &$findings
    ): void {
        $chain = $this->flattenRouteChain($expr);
        if ($chain === null) {
            return;
        }

        $chainMiddleware = $inheritedMiddleware;
        $chainController = $inheritedController;
        $groupClosures = [];
        $routeDef = null;
        $routeOnly = null;
        $routeExcept = null;

        foreach ($chain as $call) {
            $methodName = strtolower($call['name']);
            $args = $call['args'];

            if ($methodName === 'middleware') {
                foreach ($args as $arg) {
                    $chainMiddleware = array_merge($chainMiddleware, $this->extractStringValues($arg->value));
                }
            }

            if ($methodName === 'can') {
                $chainMiddleware[] = 'can';
            }

            if ($methodName === 'only') {
                $routeOnly = $this->extractValuesFromArgs($args);
            }

            if ($methodName === 'except') {
                $routeExcept = $this->extractValuesFromArgs($args);
            }

            if ($methodName === 'controller' && isset($args[0])) {
                $ctrl = $this->extractClassRef($args[0]->value, $useMap);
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
                            if ($item !== null && $item->key instanceof String_ && strtolower($item->key->value) === 'middleware') {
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
                    ? $this->extractHandlerTarget($args[$actionArgIndex]->value, $chainController, $useMap, $methodName)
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
            $this->walkStatements($closure->stmts, $chainMiddleware, $chainController, $useMap, $target, $context, $allowedPublic, $extraAuthMiddleware, $findings);
        }

        if ($routeDef === null || $routeDef['uri'] === null) {
            return;
        }

        $uri = $routeDef['uri'];
        $method = $routeDef['method'];

        if ($this->isPublicAllowed($uri, $allowedPublic)) {
            return;
        }

        $isMutating = in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE', 'ANY', 'MATCH', 'RESOURCE', 'APIRESOURCE'], true);
        $resourceMutatingMethods = null;

        if (in_array($method, ['RESOURCE', 'APIRESOURCE'], true)) {
            $activeResourceMethods = $this->resolveActiveResourceMethods($method, $routeDef['handler'], $routeOnly, $routeExcept, $context);
            if ($activeResourceMethods !== null) {
                $resourceMutatingMethods = array_values(array_intersect($activeResourceMethods, ['store', 'update', 'destroy']));
                if ($resourceMutatingMethods === []) {
                    $isMutating = false;
                }
            }
        }

        $effectiveMiddleware = $chainMiddleware;
        if ($routeDef['handler'] !== null) {
            if ($routeDef['handler']['method'] === '*') {
                $methodsToCheck = ($resourceMutatingMethods !== null && $resourceMutatingMethods !== [])
                    ? $resourceMutatingMethods
                    : ['store', 'update', 'destroy'];
                if ($this->allHandlerMethodsHaveAuthMiddleware($routeDef['handler'], $methodsToCheck, $chainMiddleware, $context, $extraAuthMiddleware)) {
                    return;
                }
            } else {
                $effectiveMiddleware = array_merge(
                    $effectiveMiddleware,
                    $this->extractControllerMiddleware($routeDef['handler'], $context)
                );
            }
        }

        if ($this->hasAuthMiddleware($effectiveMiddleware, $context, $extraAuthMiddleware)) {
            return;
        }

        // Skip warning when the referenced controller handler verifies a cryptographic signature
        if ($routeDef['handler'] !== null && $this->handlerVerifiesSignature($routeDef['handler'], $context)) {
            return;
        }

        $isSensitive = $this->isSensitivePath($uri);

        if (!$isMutating && !$isSensitive) {
            return;
        }

        $line = $routeDef['line'];
        $findings[] = $this->finding(
            $target,
            sprintf(
                'Route::%s("%s") appears to lack authentication/authorization middleware%s.',
                strtolower($method),
                $uri,
                $chainMiddleware !== [] ? ' (found: ' . implode(', ', array_unique($chainMiddleware)) . ')' : ''
            ),
            'Protect this route with ->middleware("auth") (or auth:sanctum / policy middleware via ->can(...)), verify a cryptographic signature inside the handler for webhooks, or configure allowed_public_routes if intentionally public.',
            $line,
            $target->lineAt($line),
            ($isMutating && $isSensitive) ? Severity::critical() : Severity::high(),
            null,
            [
                'http_method' => $method,
                'uri' => $uri,
                'middleware' => array_values(array_unique($chainMiddleware)),
            ],
        );
    }

    /**
     * @param list<Node> $stmts
     * @return array<string, string>
     */
    private function extractUseAliases(array $stmts): array
    {
        $map = [];
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Use_ && ($stmt->type === Use_::TYPE_NORMAL || $stmt->type === Use_::TYPE_UNKNOWN)) {
                foreach ($stmt->uses as $useItem) {
                    $alias = strtolower($useItem->getAlias()->toString());
                    $map[$alias] = ltrim($useItem->name->toString(), '\\');
                }
            } elseif ($stmt instanceof GroupUse && ($stmt->type === Use_::TYPE_NORMAL || $stmt->type === Use_::TYPE_UNKNOWN)) {
                $prefix = ltrim($stmt->prefix->toString(), '\\');
                foreach ($stmt->uses as $useItem) {
                    if ($useItem->type === Use_::TYPE_NORMAL || $useItem->type === Use_::TYPE_UNKNOWN) {
                        $alias = strtolower($useItem->getAlias()->toString());
                        $map[$alias] = $prefix . '\\' . ltrim($useItem->name->toString(), '\\');
                    }
                }
            }
        }

        return $map;
    }

    /**
     * @param array{fqcn: string, class: string}|null $inheritedController
     * @param array<string, string> $useMap
     * @return array{fqcn: string, class: string, method: string}|null
     */
    private function extractHandlerTarget(
        Node\Expr $expr,
        ?array $inheritedController = null,
        array $useMap = [],
        string $routeMethod = ''
    ): ?array {
        $isResource = in_array($routeMethod, ['resource', 'apiresource'], true);

        if ($expr instanceof Array_ && count($expr->items) >= 2 && $expr->items[0] !== null && $expr->items[1] !== null) {
            $first = $expr->items[0]->value;
            $second = $expr->items[1]->value;
            $ref = $this->extractClassRef($first, $useMap);
            if ($ref !== null && $second instanceof String_) {
                return ['fqcn' => $ref['fqcn'], 'class' => $ref['class'], 'method' => $second->value];
            }
        }

        if ($expr instanceof ClassConstFetch && $expr->class instanceof Name) {
            $ref = $this->extractClassRef($expr, $useMap);
            if ($ref !== null) {
                return ['fqcn' => $ref['fqcn'], 'class' => $ref['class'], 'method' => $isResource ? '*' : '__invoke'];
            }
        }

        if ($expr instanceof String_) {
            if (str_contains($expr->value, '@')) {
                [$cls, $method] = explode('@', $expr->value, 2);
                $fqcn = $this->resolveClassString($cls, $useMap);
                $shortClass = str_contains($fqcn, '\\') ? substr($fqcn, (int) strrpos($fqcn, '\\') + 1) : $fqcn;

                return ['fqcn' => $fqcn, 'class' => $shortClass, 'method' => $method];
            }
            if ($isResource && $expr->value !== '') {
                $ref = $this->extractClassRef($expr, $useMap);
                if ($ref !== null) {
                    return ['fqcn' => $ref['fqcn'], 'class' => $ref['class'], 'method' => '*'];
                }
            }
            if ($inheritedController !== null && $expr->value !== '') {
                return ['fqcn' => $inheritedController['fqcn'], 'class' => $inheritedController['class'], 'method' => $expr->value];
            }
        }

        return null;
    }

    /**
     * @param array<string, string> $useMap
     * @return array{fqcn: string, class: string}|null
     */
    private function extractClassRef(Node\Expr $expr, array $useMap = []): ?array
    {
        if ($expr instanceof ClassConstFetch && $expr->class instanceof Name) {
            $resolved = ltrim(PhpSymbolIndex::resolvedName($expr->class), '\\');
            $raw = ltrim($expr->class->toString(), '\\');
            if ($resolved === $raw) {
                $resolved = $this->resolveClassString($raw, $useMap);
            }
            $short = str_contains($resolved, '\\')
                ? substr($resolved, (int) strrpos($resolved, '\\') + 1)
                : $resolved;

            return ['fqcn' => $resolved, 'class' => $short];
        }

        if ($expr instanceof String_ && $expr->value !== '') {
            $fqcn = $this->resolveClassString($expr->value, $useMap);
            $short = str_contains($fqcn, '\\')
                ? substr($fqcn, (int) strrpos($fqcn, '\\') + 1)
                : $fqcn;

            return ['fqcn' => $fqcn, 'class' => $short];
        }

        return null;
    }

    /**
     * @param array<string, string> $useMap
     */
    private function resolveClassString(string $raw, array $useMap): string
    {
        $clean = ltrim(trim($raw), '\\');
        if ($clean === '') {
            return '';
        }

        $parts = explode('\\', $clean, 2);
        $firstLower = strtolower($parts[0]);
        if (isset($useMap[$firstLower])) {
            return isset($parts[1]) ? $useMap[$firstLower] . '\\' . $parts[1] : $useMap[$firstLower];
        }

        return $clean;
    }

    /**
     * Resolves a controller handler to the exact matching ScanTarget(s), preferring FQCN lookup
     * via PhpSymbolIndex and namespace-relative path suffix matching before falling back to short name.
     *
     * @param array{fqcn?: string, class: string, method: string} $handler
     * @return list<array{target: ScanTarget, fqcn: ?string, short: string}>
     */
    private function resolveControllerTargets(array $handler, ScanContext $context): array
    {
        $fqcn = trim((string) ($handler['fqcn'] ?? ''));
        $short = trim($handler['class']);
        if ($short === '' && $fqcn !== '') {
            $short = str_contains($fqcn, '\\') ? substr($fqcn, (int) strrpos($fqcn, '\\') + 1) : $fqcn;
        }

        if ($fqcn !== '') {
            $meta = $context->symbolIndex()->findClass($fqcn);
            if ($meta !== null) {
                return [[
                    'target' => $meta['target'],
                    'fqcn' => $meta['fqcn'],
                    'short' => $meta['shortName'],
                ]];
            }
        }

        // Namespace-relative path suffix matching (e.g. App\Http\Controllers\Admin\UsersController -> /admin/userscontroller.php)
        if ($fqcn !== '' && str_contains($fqcn, '\\')) {
            $parts = array_values(array_filter(explode('\\', strtolower($fqcn)), static fn (string $p): bool => $p !== ''));
            $partCount = count($parts);
            for ($take = $partCount; $take >= 2; $take--) {
                $suffix = '/' . implode('/', array_slice($parts, $partCount - $take)) . '.php';
                $matches = [];
                foreach ($context->targetsByPath as $relPath => $candidate) {
                    if ($candidate->language !== 'php') {
                        continue;
                    }
                    $norm = '/' . ltrim(str_replace('\\', '/', strtolower($relPath)), '/');
                    if (str_ends_with($norm, $suffix)) {
                        $matches[] = [
                            'target' => $candidate,
                            'fqcn' => $fqcn,
                            'short' => $short,
                        ];
                    }
                }
                if ($matches !== []) {
                    return $matches;
                }
            }
        }

        if ($short === '') {
            return [];
        }

        $shortSuffix = '/' . strtolower($short) . '.php';
        $fallback = [];
        foreach ($context->targetsByPath as $relPath => $candidate) {
            if ($candidate->language !== 'php') {
                continue;
            }
            $norm = '/' . ltrim(str_replace('\\', '/', strtolower($relPath)), '/');
            if (str_ends_with($norm, $shortSuffix)) {
                $fallback[] = [
                    'target' => $candidate,
                    'fqcn' => $fqcn !== '' ? $fqcn : null,
                    'short' => $short,
                ];
            }
        }

        return $fallback;
    }

    /**
     * Resolves active methods for Route::resource() / Route::apiResource(), respecting chained
     * ->only() / ->except() and checking whether the target controller only defines read-only actions.
     *
     * @param array{fqcn?: string, class: string, method: string}|null $handler
     * @param list<string>|null $routeOnly
     * @param list<string>|null $routeExcept
     * @return list<string>|null
     */
    private function resolveActiveResourceMethods(
        string $routeMethod,
        ?array $handler,
        ?array $routeOnly,
        ?array $routeExcept,
        ScanContext $context
    ): ?array {
        $active = $routeMethod === 'APIRESOURCE'
            ? ['index', 'show', 'store', 'update', 'destroy']
            : ['index', 'create', 'show', 'store', 'edit', 'update', 'destroy'];

        if ($routeOnly !== null && $routeOnly !== []) {
            $active = array_values(array_intersect($active, $routeOnly));
        }
        if ($routeExcept !== null && $routeExcept !== []) {
            $active = array_values(array_diff($active, $routeExcept));
        }

        if ($handler === null) {
            return $active;
        }

        $declared = $this->collectControllerActionMethods($handler, $context);
        if ($declared !== []) {
            $active = array_values(array_intersect($active, $declared));
        }

        return $active;
    }

    /**
     * Collects lowercase public resource action method names declared on a controller (and its traits/parents).
     *
     * @param array{fqcn?: string, class: string, method: string} $handler
     * @return list<string>
     */
    private function collectControllerActionMethods(array $handler, ScanContext $context): array
    {
        $resolved = $this->resolveControllerTargets($handler, $context);
        if ($resolved === []) {
            return [];
        }

        $resourceActions = ['index', 'create', 'store', 'show', 'edit', 'update', 'destroy'];
        $found = [];
        $symbolIndex = $context->symbolIndex();
        $finder = new NodeFinder();

        foreach ($resolved as $entry) {
            $candidate = $entry['target'];
            $shortLower = strtolower($entry['short']);
            $ast = $context->phpParser->parse($candidate->content, $candidate->identifier);
            if ($ast === null) {
                continue;
            }

            foreach ($finder->findInstanceOf($ast, Class_::class) as $classNode) {
                if ($classNode->name !== null && strtolower($classNode->name->toString()) !== $shortLower) {
                    continue;
                }
                foreach ($classNode->getMethods() as $m) {
                    if ($m->isPublic()) {
                        $mLower = strtolower($m->name->toString());
                        if (in_array($mLower, $resourceActions, true)) {
                            $found[$mLower] = true;
                        }
                    }
                }

                // Also check traits and parent classes indexed in PhpSymbolIndex
                $classFqcn = $classNode->name !== null
                    ? PhpSymbolIndex::resolvedNodeName($classNode, $classNode->name->toString())
                    : ($entry['fqcn'] ?? null);
                if ($classFqcn !== null) {
                    $visited = [];
                    $queue = [$classFqcn];
                    $depth = 0;
                    while ($queue !== [] && $depth < 6) {
                        $curr = array_shift($queue);
                        $depth++;
                        $meta = $symbolIndex->findClass($curr);
                        if ($meta === null) {
                            continue;
                        }
                        $key = strtolower($meta['fqcn']);
                        if (isset($visited[$key])) {
                            continue;
                        }
                        $visited[$key] = true;

                        foreach ($resourceActions as $act) {
                            if ($symbolIndex->hasDeclaredOrTraitMethod($meta['fqcn'], $act)) {
                                $found[$act] = true;
                            }
                        }
                        foreach ($meta['extends'] as $parent) {
                            $queue[] = $parent;
                        }
                    }
                }
            }
        }

        return array_keys($found);
    }

    /**
     * @param array{fqcn?: string, class: string, method: string} $handler
     * @param list<string> $methodsToCheck
     * @param list<string> $chainMiddleware
     * @param list<string> $extraAuthMiddleware
     */
    private function allHandlerMethodsHaveAuthMiddleware(
        array $handler,
        array $methodsToCheck,
        array $chainMiddleware,
        ScanContext $context,
        array $extraAuthMiddleware
    ): bool {
        if ($methodsToCheck === []) {
            return false;
        }
        if ($this->hasAuthMiddleware($chainMiddleware, $context, $extraAuthMiddleware)) {
            return true;
        }

        foreach ($methodsToCheck as $m) {
            $perMethodHandler = [
                'fqcn' => $handler['fqcn'] ?? '',
                'class' => $handler['class'],
                'method' => $m,
            ];
            $mw = array_merge($chainMiddleware, $this->extractControllerMiddleware($perMethodHandler, $context));
            if (!$this->hasAuthMiddleware($mw, $context, $extraAuthMiddleware)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Resolves a controller handler method across scanned PHP targets and checks whether it
     * (or private/protected helper methods it calls on the same class) cryptographically verifies
     * a signature (HMAC + hash_equals, openssl_verify, sodium_crypto_sign_verify_detached,
     * sodium_crypto_auth_verify, Webhook::constructEvent, WebhookSignature::verifyHeader).
     *
     * @param array{fqcn?: string, class: string, method: string} $handler
     */
    private function handlerVerifiesSignature(array $handler, ScanContext $context): bool
    {
        $methodLower = strtolower($handler['method']);
        $finder = new NodeFinder();

        foreach ($this->resolveControllerTargets($handler, $context) as $entry) {
            $candidate = $entry['target'];
            $classLower = strtolower($entry['short']);

            $ast = $context->phpParser->parse($candidate->content, $candidate->identifier);
            if ($ast === null) {
                continue;
            }

            foreach ($finder->findInstanceOf($ast, Class_::class) as $classNode) {
                if ($classNode->name !== null && strtolower($classNode->name->toString()) !== $classLower) {
                    continue;
                }
                foreach ($classNode->getMethods() as $methodNode) {
                    if ($methodLower !== '*' && strtolower($methodNode->name->toString()) !== $methodLower) {
                        continue;
                    }
                    if ($this->methodNodeVerifiesSignature($methodNode, $classNode, $candidate)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Checks whether a ClassMethod (or any private/protected helper method in the same Class_
     * invoked by it via `$this->helper()` / `self::helper()` / `static::helper()`) verifies
     * a cryptographic signature, after stripping PHP comments.
     */
    private function methodNodeVerifiesSignature(ClassMethod $methodNode, ?Class_ $enclosingClass, ScanTarget $sourceTarget): bool
    {
        $cleanBody = $this->stripPhpComments($this->sliceMethodBody($methodNode, $sourceTarget));
        if ($this->codeVerifiesSignature($cleanBody)) {
            return true;
        }

        if ($enclosingClass === null) {
            return false;
        }

        /** @var array<string, ClassMethod> $helperMethods */
        $helperMethods = [];
        foreach ($enclosingClass->getMethods() as $m) {
            if ($m->isPrivate() || $m->isProtected()) {
                $helperMethods[strtolower($m->name->toString())] = $m;
            }
        }
        if ($helperMethods === []) {
            return false;
        }

        $combinedBody = $cleanBody;
        $visited = [strtolower($methodNode->name->toString()) => true];
        $queue = [$methodNode];
        $finder = new NodeFinder();
        $steps = 0;

        while ($queue !== [] && $steps < 12) {
            $current = array_shift($queue);
            $steps++;
            $stmts = $current->getStmts() ?? [];
            if ($stmts === []) {
                continue;
            }

            $calledNames = [];
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $mc) {
                if ($mc->var instanceof Node\Expr\Variable && $mc->var->name === 'this' && $mc->name instanceof Identifier) {
                    $calledNames[] = strtolower($mc->name->toString());
                }
            }
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $sc) {
                if (
                    $sc->class instanceof Name
                    && in_array(strtolower($sc->class->toString()), ['self', 'static'], true)
                    && $sc->name instanceof Identifier
                ) {
                    $calledNames[] = strtolower($sc->name->toString());
                }
            }

            foreach ($calledNames as $helperName) {
                if (isset($visited[$helperName]) || !isset($helperMethods[$helperName])) {
                    continue;
                }
                $visited[$helperName] = true;
                $helperNode = $helperMethods[$helperName];
                $helperClean = $this->stripPhpComments($this->sliceMethodBody($helperNode, $sourceTarget));
                if ($this->codeVerifiesSignature($helperClean)) {
                    return true;
                }
                $combinedBody .= "\n" . $helperClean;
                if ($this->codeVerifiesSignature($combinedBody)) {
                    return true;
                }
                $queue[] = $helperNode;
            }
        }

        return false;
    }

    private function codeVerifiesSignature(string $code): bool
    {
        return (
            preg_match('/\bhash_hmac\s*\(/i', $code) === 1
            && preg_match('/\bhash_equals\s*\(/i', $code) === 1
        )
            || preg_match('/\b(?:openssl_verify|sodium_crypto_sign_verify_detached|sodium_crypto_auth_verify)\s*\(/i', $code) === 1
            || preg_match('/\b(?:Webhook::constructEvent|WebhookSignature::verifyHeader)\s*\(/i', $code) === 1;
    }

    private function sliceMethodBody(ClassMethod $methodNode, ScanTarget $sourceTarget): string
    {
        $lines = $sourceTarget->lines();
        $start = max(0, $methodNode->getStartLine() - 1);
        $end = max($start, $methodNode->getEndLine() - 1);

        return implode("\n", array_slice($lines, $start, $end - $start + 1));
    }

    /**
     * Strips PHP comments (`//`, `#`, `/* ... *\/`, `/** ... *\/`) while preserving string literals
     * and PHP 8 attributes (`#[...]`) so commented-out signature verification never suppresses findings.
     */
    private function stripPhpComments(string $code): string
    {
        $tokens = @token_get_all("<?php\n" . $code);
        if ($tokens === []) {
            return $code;
        }

        $out = '';
        $skippedOpenTag = false;
        foreach ($tokens as $tok) {
            if (is_array($tok)) {
                if (!$skippedOpenTag && $tok[0] === T_OPEN_TAG) {
                    $skippedOpenTag = true;
                    continue;
                }
                if (($tok[0] === T_COMMENT || $tok[0] === T_DOC_COMMENT) && !str_starts_with($tok[1], '#[')) {
                    $out .= str_repeat("\n", substr_count($tok[1], "\n")) . ' ';
                    continue;
                }
                $out .= $tok[1];
            } else {
                $out .= $tok;
            }
        }

        return $out;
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
            if (method_exists($current, 'isFirstClassCallable') && $current->isFirstClassCallable()) {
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
            if (method_exists($current, 'isFirstClassCallable') && $current->isFirstClassCallable()) {
                return null;
            }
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
     * @param list<Node\Arg> $args
     * @return list<string>
     */
    private function extractValuesFromArgs(array $args): array
    {
        $values = [];
        foreach ($args as $arg) {
            $values = array_merge($values, $this->extractStringValues($arg->value));
        }

        return $values;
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
            $resolved = strtolower(PhpSymbolIndex::resolvedName($expr->class));
            $short = str_contains($resolved, '\\') ? substr($resolved, (int) strrpos($resolved, '\\') + 1) : $resolved;

            return [$short];
        }

        if ($expr instanceof Array_) {
            $values = [];
            foreach ($expr->items as $item) {
                if ($item === null) {
                    continue;
                }
                if ($item->value instanceof String_) {
                    $values[] = strtolower($item->value->value);
                } elseif ($item->value instanceof ClassConstFetch && $item->value->class instanceof Name) {
                    $resolved = strtolower(PhpSymbolIndex::resolvedName($item->value->class));
                    $values[] = str_contains($resolved, '\\') ? substr($resolved, (int) strrpos($resolved, '\\') + 1) : $resolved;
                } elseif ($item->value instanceof New_ && $item->value->class instanceof Name && strtolower($item->value->class->getLast()) === 'middleware') {
                    if (method_exists($item->value, 'isFirstClassCallable') && $item->value->isFirstClassCallable()) {
                        continue;
                    }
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
                $resolved = strtolower(PhpSymbolIndex::resolvedName($constFetch->class));
                $found[] = str_contains($resolved, '\\') ? substr($resolved, (int) strrpos($resolved, '\\') + 1) : $resolved;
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
                || preg_match('/^(?:verify|ensure|require|check)(?:admin|admins|moderator|moderators|auth|verified|emailisverified)/', $short) === 1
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
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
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
                    '/\b(?:auth\s*\(|Auth::|->user\s*\(|->session\s*\(|\$_SESSION\b|->bearerToken\s*\(|->can\s*\(|->isAdmin\s*\(|->isModerator\s*\(|->hasRole\s*\(|->hasPermission|Gate::|hash_equals\s*\(|openssl_verify\s*\(|resolveFromSession|api[_-]?key|token|permission|role|check\s*\()/i',
                    $body
                ) === 1;

                $hasRejection = preg_match(
                    '/\b(?:abort\s*\(\s*(?:401|403|Response::HTTP_(?:UNAUTHORIZED|FORBIDDEN))\b|abort_if\s*\(|abort_unless\s*\(|response\s*\([^)]*\)\s*(?:->\w+\([^)]*\)\s*)*,\s*(?:401|403)\b|->json\s*\([^;]+,\s*(?:401|403)\b|redirect\s*\(|Redirect::|to_route\s*\(|throw\s+new\s+[\\\\\w]*(?:Unauthor|Unauthenticat|AccessDenied|Authentication|Authorization|Forbidden|HttpException\s*\(\s*(?:401|403)\b))/i',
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
     * (including inherited parent controller classes) for middleware attached to the target handler method.
     *
     * @param array{fqcn?: string, class: string, method: string} $handler
     * @return list<string>
     */
    private function extractControllerMiddleware(array $handler, ScanContext $context): array
    {
        $targetMethod = strtolower($handler['method']);
        $found = [];
        $finder = new NodeFinder();
        $symbolIndex = $context->symbolIndex();
        $visitedClasses = [];

        $queue = $this->resolveControllerTargets($handler, $context);
        $steps = 0;

        while ($queue !== [] && $steps < 12) {
            $entry = array_shift($queue);
            $steps++;
            $candidate = $entry['target'];
            $shortLower = strtolower($entry['short']);
            $visitKey = $candidate->identifier . '#' . $shortLower;
            if (isset($visitedClasses[$visitKey])) {
                continue;
            }
            $visitedClasses[$visitKey] = true;

            $ast = $context->phpParser->parse($candidate->content, $candidate->identifier);
            if ($ast === null) {
                continue;
            }

            foreach ($finder->findInstanceOf($ast, Class_::class) as $classNode) {
                if ($classNode->name !== null && strtolower($classNode->name->toString()) !== $shortLower) {
                    continue;
                }

                // Queue parent class for inherited constructor/HasMiddleware middleware
                if ($classNode->extends !== null) {
                    $parentFqcn = PhpSymbolIndex::resolvedName($classNode->extends);
                    $parentMeta = $symbolIndex->findClass($parentFqcn);
                    if ($parentMeta !== null) {
                        $queue[] = [
                            'target' => $parentMeta['target'],
                            'fqcn' => $parentMeta['fqcn'],
                            'short' => $parentMeta['shortName'],
                        ];
                    }
                }

                foreach ($classNode->getMethods() as $methodNode) {
                    $mName = strtolower($methodNode->name->toString());

                    // 1. Controller __construct(): $this->middleware('auth')->only([...])->except([...])
                    if ($mName === '__construct') {
                        foreach ($finder->findInstanceOf($methodNode->getStmts() ?? [], Node\Stmt\Expression::class) as $stmt) {
                            $mw = $this->extractConstructMiddlewareCall($stmt->expr, $targetMethod);
                            $found = array_merge($found, $mw);
                        }
                    }

                    // 2. Laravel 11+ HasMiddleware::middleware(): array
                    if ($mName === 'middleware' && $methodNode->isStatic()) {
                        foreach ($finder->findInstanceOf($methodNode->getStmts() ?? [], Node\Stmt\Return_::class) as $ret) {
                            if (!$ret->expr instanceof Array_) {
                                continue;
                            }
                            foreach ($ret->expr->items as $item) {
                                if ($item === null) {
                                    continue;
                                }
                                if ($item->value instanceof String_ || $item->value instanceof ClassConstFetch) {
                                    $found = array_merge($found, $this->extractStringValues($item->value));
                                } elseif ($item->value instanceof New_ && $item->value->class instanceof Name && strtolower($item->value->class->getLast()) === 'middleware') {
                                    if (method_exists($item->value, 'isFirstClassCallable') && $item->value->isFirstClassCallable()) {
                                        continue;
                                    }
                                    $args = $item->value->getArgs();
                                    if (!isset($args[0])) {
                                        continue;
                                    }
                                    $only = null;
                                    $except = null;
                                    foreach ($args as $idx => $arg) {
                                        $argName = $arg->name !== null ? $arg->name->toString() : null;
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
            if (method_exists($current, 'isFirstClassCallable') && $current->isFirstClassCallable()) {
                return [];
            }
            $name = strtolower($current->name->toString());
            $args = $current->getArgs();

            if ($name === 'only' && $args !== []) {
                $only = $this->extractValuesFromArgs($args);
            } elseif ($name === 'except' && $args !== []) {
                $except = $this->extractValuesFromArgs($args);
            } elseif ($name === 'middleware' && $current->var instanceof Node\Expr\Variable && $current->var->name === 'this' && isset($args[0])) {
                // Support Laravel's 2nd-argument options array: $this->middleware('auth', ['only' => [...], 'except' => [...]])
                if (isset($args[1]) && $args[1]->value instanceof Array_) {
                    foreach ($args[1]->value->items as $optItem) {
                        if ($optItem === null || !$optItem->key instanceof String_) {
                            continue;
                        }
                        $optKey = strtolower($optItem->key->value);
                        if ($optKey === 'only') {
                            $only = $this->extractStringValues($optItem->value);
                        } elseif ($optKey === 'except') {
                            $except = $this->extractStringValues($optItem->value);
                        }
                    }
                }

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
        array &$findings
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
                                $argName = $arg->name !== null ? $arg->name->toString() : null;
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
                    $classFqcn = PhpSymbolIndex::resolvedNodeName($class, $class->name->toString());
                    $methodGuards = array_merge(
                        $methodGuards,
                        $this->extractControllerMiddleware(
                            ['fqcn' => $classFqcn, 'class' => $class->name->toString(), 'method' => $method->name->toString()],
                            $context
                        )
                    );
                }

                if ($this->hasAuthMiddleware($methodGuards, $context, $extraAuthMiddleware)) {
                    continue;
                }

                if ($this->methodNodeVerifiesSignature($method, $class, $target)) {
                    continue;
                }
                if (
                    $class->name !== null
                    && $this->handlerVerifiesSignature(
                        [
                            'fqcn' => PhpSymbolIndex::resolvedNodeName($class, $class->name->toString()),
                            'class' => $class->name->toString(),
                            'method' => $method->name->toString(),
                        ],
                        $context
                    )
                ) {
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
                        $target,
                        sprintf(
                            'Attribute route [%s] "%s" appears to lack authentication/authorization guard or middleware.',
                            implode('|', $r['methods']),
                            $r['uri']
                        ),
                        'Add #[IsGranted(...)], #[Middleware("auth")], or attach authentication middleware to this route/controller.',
                        $r['line'],
                        $target->lineAt($r['line']),
                        ($isMutating && $isSensitive) ? Severity::critical() : Severity::high(),
                        null,
                        [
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

        // Strip route parameter placeholders ({token}, {id?}, etc.) so /reset-password/{token} matches reset-password
        $segments = $this->staticUriSegments($normalized);
        $count = count($segments);
        if ($count >= 1) {
            $last = $segments[$count - 1];
            if (
                in_array($last, self::PUBLIC_AUTH_TAIL_SEGMENTS, true)
                || in_array($last, self::PUBLIC_STOREFRONT_TAIL_SEGMENTS, true)
            ) {
                return true;
            }
        }
        if ($count >= 2) {
            $lastTwo = $segments[$count - 2] . '/' . $segments[$count - 1];
            if (
                in_array($lastTwo, self::PUBLIC_AUTH_TAIL_PAIRS, true)
                || in_array($lastTwo, self::PUBLIC_STOREFRONT_TAIL_PAIRS, true)
            ) {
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
        // Ignore route parameter placeholders like {token} / {user?} so /reset-password/{token} does not trigger 'token'
        foreach ($this->staticUriSegments(strtolower($uri)) as $segment) {
            if (in_array($segment, self::SENSITIVE_PATH_KEYWORDS, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns non-empty lowercase URI path segments with `{param}` / `{param?}` placeholders stripped.
     *
     * @return list<string>
     */
    private function staticUriSegments(string $uri): array
    {
        $out = [];
        foreach (explode('/', $uri) as $seg) {
            $seg = trim($seg);
            if ($seg === '' || preg_match('/^\{[^}]+\}$/', $seg) === 1) {
                continue;
            }
            $out[] = $seg;
        }

        return $out;
    }
}
