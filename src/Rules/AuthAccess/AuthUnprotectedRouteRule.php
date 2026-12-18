<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\Int_;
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

    /** @var array<int, array<string, bool>> Per-ScanContext cache of middleware class => enforcesAdminAuthz */
    private array $middlewareAdminAuthzCache = [];

    /** @var array<int, array{hasOpenRegistration: bool, authRoutesFiles: array<string, bool>, sourceLabel: string}> Per-ScanContext cache of public registration detection */
    private array $openRegistrationCache = [];

    private const IN_CONTROLLER_AUTHZ_REGEX = '/->authorize(?:Resource)?\s*\(|\bGate::(?:authorize|allows|denies|check|forUser|any|none)\s*\(|->(?:can|cannot|cant)\s*\(|->is(?:Admin|SuperAdmin|Staff|Moderator|Owner)\s*\(|->is_admin\b|->has(?:Role|AnyRole|AllRoles|ExactRoles|Permission|AnyPermission|DirectPermission)\s*\(|\babort_if\s*\(|\babort_unless\s*\(|\babort\s*\(\s*403\b|AuthorizationException|AccessDeniedHttpException|->role\s*(?:===|!==|==|!=)/i';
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
        $this->analyzeBareAuthAdminRoutes($ast, $useMap, $target, $context, $allowedPublic, $extraAuthMiddleware, $findings);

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

    /**
     * Detects `/admin` route groups (`prefix('admin')`) or `/admin/...` routes whose effective
     * middleware stack has ONLY bare default-guard `'auth'` / `'web'` / `'verified'` (no role,
     * permission, gate, admin guard, or admin middleware) when the scanned repository ALSO
     * enables open public registration on the default guard (`Auth::routes()` without
     * `'register' => false`, or a public `POST /register` route) and the routes/controllers do
     * not enforce authorization in-handler.
     *
     * @param list<Node> $ast
     * @param array<string, string> $useMap
     * @param list<string> $allowedPublic
     * @param list<string> $extraAuthMiddleware
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function analyzeBareAuthAdminRoutes(
        array $ast,
        array $useMap,
        ScanTarget $target,
        ScanContext $context,
        array $allowedPublic,
        array $extraAuthMiddleware,
        array &$findings
    ): void {
        $regInfo = $this->detectOpenPublicRegistration($target, $context);
        if (!$regInfo['hasOpenRegistration']) {
            return;
        }

        $flaggedLines = [];
        $this->walkAdminBareAuthStmts(
            $ast,
            [],
            '',
            null,
            $useMap,
            $target,
            $context,
            $allowedPublic,
            $extraAuthMiddleware,
            $regInfo,
            $findings,
            $flaggedLines
        );
    }

    /**
     * @param list<Node> $nodes
     * @param list<string> $inheritedMiddleware
     * @param array{fqcn: string, class: string}|null $inheritedController
     * @param array<string, string> $useMap
     * @param list<string> $allowedPublic
     * @param list<string> $extraAuthMiddleware
     * @param array{hasOpenRegistration: bool, authRoutesFiles: array<string, bool>, sourceLabel: string} $regInfo
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<int, bool> $flaggedLines
     */
    private function walkAdminBareAuthStmts(
        array $nodes,
        array $inheritedMiddleware,
        string $inheritedPrefix,
        ?array $inheritedController,
        array $useMap,
        ScanTarget $target,
        ScanContext $context,
        array $allowedPublic,
        array $extraAuthMiddleware,
        array $regInfo,
        array &$findings,
        array &$flaggedLines
    ): void {
        $sameFileAuthRoutes = !empty($regInfo['authRoutesFiles'][$target->identifier]);

        foreach ($nodes as $node) {
            if ($node instanceof Namespace_ && $node->stmts !== null) {
                $nsUseMap = array_merge($useMap, $this->extractUseAliases($node->stmts));
                $this->walkAdminBareAuthStmts(
                    $node->stmts,
                    $inheritedMiddleware,
                    $inheritedPrefix,
                    $inheritedController,
                    $nsUseMap,
                    $target,
                    $context,
                    $allowedPublic,
                    $extraAuthMiddleware,
                    $regInfo,
                    $findings,
                    $flaggedLines
                );
                continue;
            }

            if (!$node instanceof Node\Stmt\Expression) {
                continue;
            }

            $chain = $this->flattenRouteChain($node->expr);
            if ($chain === null) {
                continue;
            }

            $parsed = $this->parseAdminRouteChain($chain, $inheritedMiddleware, $inheritedPrefix, $inheritedController, $useMap);
            $chainMiddleware = $parsed['middleware'];
            $chainPrefix = $parsed['prefix'];
            $chainController = $parsed['controller'];
            $groupClosures = $parsed['groupClosures'];
            $routeDef = $parsed['route'];
            $groupLine = $parsed['groupLine'];

            if ($groupClosures !== []) {
                if (!$this->isAdminPath($inheritedPrefix) && $this->isAdminPath($chainPrefix)) {
                    // This group introduces an `/admin` prefix: evaluate all child routes together
                    // and emit at most ONE consolidated finding on the group line.
                    $groupRoutes = [];
                    foreach ($groupClosures as $closure) {
                        $this->collectRoutesInGroup($closure->stmts, $chainMiddleware, $chainPrefix, $chainController, $useMap, $groupRoutes);
                    }

                    $vulnRoutes = [];
                    $sampleMiddleware = [];
                    foreach ($groupRoutes as $gRoute) {
                        if ($this->isPublicAllowed($gRoute['fullUri'], $allowedPublic)) {
                            continue;
                        }
                        $routeSampleMw = [];
                        if (!$this->adminRouteIsBareAuthVulnerable($gRoute, $target, $context, $extraAuthMiddleware, $routeSampleMw)) {
                            continue;
                        }
                        $vulnRoutes[] = $gRoute['method'] . ' ' . $gRoute['fullUri'];
                        if ($sampleMiddleware === []) {
                            $sampleMiddleware = $routeSampleMw;
                        }
                    }

                    if ($vulnRoutes !== [] && !isset($flaggedLines[$groupLine])) {
                        $flaggedLines[$groupLine] = true;
                        $this->emitBareAuthAdminFinding(
                            $target,
                            $groupLine,
                            '/' . ltrim($chainPrefix, '/'),
                            $sampleMiddleware,
                            $vulnRoutes,
                            $regInfo,
                            $sameFileAuthRoutes,
                            $findings
                        );
                    }
                } else {
                    foreach ($groupClosures as $closure) {
                        $this->walkAdminBareAuthStmts(
                            $closure->stmts,
                            $chainMiddleware,
                            $chainPrefix,
                            $chainController,
                            $useMap,
                            $target,
                            $context,
                            $allowedPublic,
                            $extraAuthMiddleware,
                            $regInfo,
                            $findings,
                            $flaggedLines
                        );
                    }
                }
            }

            if ($routeDef !== null && $this->isAdminPath($routeDef['fullUri']) && !$this->isPublicAllowed($routeDef['fullUri'], $allowedPublic)) {
                $routeSampleMw = [];
                if ($this->adminRouteIsBareAuthVulnerable($routeDef, $target, $context, $extraAuthMiddleware, $routeSampleMw)) {
                    $line = $routeDef['line'];
                    if (!isset($flaggedLines[$line])) {
                        $flaggedLines[$line] = true;
                        $this->emitBareAuthAdminFinding(
                            $target,
                            $line,
                            $routeDef['fullUri'],
                            $routeSampleMw,
                            [$routeDef['method'] . ' ' . $routeDef['fullUri']],
                            $regInfo,
                            $sameFileAuthRoutes,
                            $findings
                        );
                    }
                }
            }
        }
    }

    /**
     * @param list<string> $effectiveMiddleware
     * @param list<string> $sampleRoutes
     * @param array{hasOpenRegistration: bool, authRoutesFiles: array<string, bool>, sourceLabel: string} $regInfo
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function emitBareAuthAdminFinding(
        ScanTarget $target,
        int $line,
        string $adminScopeLabel,
        array $effectiveMiddleware,
        array $sampleRoutes,
        array $regInfo,
        bool $sameFileAuthRoutes,
        array &$findings
    ): void {
        $mwDesc = $effectiveMiddleware !== [] ? implode(', ', $effectiveMiddleware) : 'auth';
        $regSource = $regInfo['sourceLabel'] !== '' ? $regInfo['sourceLabel'] : 'open public registration';
        $severity = $sameFileAuthRoutes ? Severity::critical() : Severity::high();

        $findings[] = $this->finding(
            $target,
            sprintf(
                'Admin route scope "%s" is protected only by bare middleware [%s] while open public registration is enabled (%s). Any newly registered user satisfies bare middleware("auth") and gains /admin access without role, gate, or admin guard enforcement (CWE-862).',
                $adminScopeLabel,
                $mwDesc,
                $regSource
            ),
            'Protect /admin routes with a dedicated guard (e.g. ->middleware("auth:admin")), role/permission/gate middleware (e.g. ->middleware(["auth", "can:access-admin"]) or EnsureUserIsAdmin::class), enforce authorization inside admin controllers ($this->authorize() / Gate::authorize()), or disable public registration via Auth::routes(["register" => false]).',
            $line,
            $target->lineAt($line),
            $severity,
            'Admin routes protected only by bare auth middleware with open public registration',
            [
                'uri' => $adminScopeLabel,
                'middleware' => $effectiveMiddleware,
                'registration_source' => $regSource,
                'sample_routes' => array_slice($sampleRoutes, 0, 5),
            ],
            'CWE-862'
        );
    }

    /**
     * @param list<array{name: string, args: array<Node\Arg>, line: int}> $chain
     * @param list<string> $inheritedMiddleware
     * @param array{fqcn: string, class: string}|null $inheritedController
     * @param array<string, string> $useMap
     * @return array{
     *   middleware: list<string>,
     *   prefix: string,
     *   controller: array{fqcn: string, class: string}|null,
     *   groupClosures: list<Closure>,
     *   groupLine: int,
     *   route: array{method: string, uri: string, fullUri: string, line: int, middleware: list<string>, handler: array{fqcn: string, class: string, method: string}|null, closureNode: Node|null, only: list<string>|null, except: list<string>|null}|null
     * }
     */
    private function parseAdminRouteChain(
        array $chain,
        array $inheritedMiddleware,
        string $inheritedPrefix,
        ?array $inheritedController,
        array $useMap
    ): array {
        $chainMiddleware = $inheritedMiddleware;
        $withoutMiddleware = [];
        $chainPrefix = $inheritedPrefix;
        $chainController = $inheritedController;
        $groupClosures = [];
        $groupLine = $chain[0]['line'] ?? 1;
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
            } elseif ($methodName === 'withoutmiddleware') {
                foreach ($args as $arg) {
                    $withoutMiddleware = array_merge($withoutMiddleware, $this->extractStringValues($arg->value));
                }
            } elseif ($methodName === 'can') {
                $chainMiddleware[] = 'can';
            } elseif ($methodName === 'only') {
                $routeOnly = $this->extractValuesFromArgs($args);
            } elseif ($methodName === 'except') {
                $routeExcept = $this->extractValuesFromArgs($args);
            } elseif ($methodName === 'prefix' && isset($args[0]) && $args[0]->value instanceof String_) {
                $chainPrefix = $this->joinRoutePrefix($chainPrefix, $args[0]->value->value);
            } elseif ($methodName === 'controller' && isset($args[0])) {
                $ctrl = $this->extractClassRef($args[0]->value, $useMap);
                if ($ctrl !== null) {
                    $chainController = $ctrl;
                }
            } elseif ($methodName === 'group') {
                foreach ($args as $arg) {
                    if ($arg->value instanceof Closure) {
                        $groupClosures[] = $arg->value;
                    } elseif ($arg->value instanceof Array_) {
                        foreach ($arg->value->items as $item) {
                            if ($item === null || !$item->key instanceof String_) {
                                continue;
                            }
                            $key = strtolower($item->key->value);
                            if ($key === 'middleware') {
                                $chainMiddleware = array_merge($chainMiddleware, $this->extractStringValues($item->value));
                            } elseif ($key === 'prefix' && $item->value instanceof String_) {
                                $chainPrefix = $this->joinRoutePrefix($chainPrefix, $item->value->value);
                            }
                        }
                    }
                }
            } elseif (in_array($methodName, ['get', 'post', 'put', 'patch', 'delete', 'any', 'match', 'resource', 'apiresource', 'view'], true)) {
                $uriArgIndex = $methodName === 'match' ? 1 : 0;
                $actionArgIndex = $uriArgIndex + 1;
                $uri = isset($args[$uriArgIndex]) && $args[$uriArgIndex]->value instanceof String_
                    ? '/' . ltrim($args[$uriArgIndex]->value->value, '/')
                    : null;

                if ($uri !== null) {
                    $actionNode = isset($args[$actionArgIndex]) ? $args[$actionArgIndex]->value : null;
                    $handler = $actionNode !== null
                        ? $this->extractHandlerTarget($actionNode, $chainController, $useMap, $methodName)
                        : null;
                    $closureNode = ($actionNode instanceof Closure || $actionNode instanceof ArrowFunction)
                        ? $actionNode
                        : null;

                    $routeDef = [
                        'method' => strtoupper($methodName),
                        'uri' => $uri,
                        'fullUri' => $this->joinRoutePrefix($chainPrefix, $uri),
                        'line' => $call['line'],
                        'middleware' => [],
                        'handler' => $handler,
                        'closureNode' => $closureNode,
                        'only' => null,
                        'except' => null,
                    ];
                }
            }
        }

        if ($withoutMiddleware !== []) {
            $removeSet = array_fill_keys($withoutMiddleware, true);
            $chainMiddleware = array_values(array_filter(
                $chainMiddleware,
                static function (string $mw) use ($removeSet): bool {
                    return !isset($removeSet[strtolower(trim($mw))]);
                }
            ));
        }

        if ($routeDef !== null) {
            $routeDef['middleware'] = $chainMiddleware;
            $routeDef['only'] = $routeOnly;
            $routeDef['except'] = $routeExcept;
        }

        return [
            'middleware' => $chainMiddleware,
            'prefix' => $chainPrefix,
            'controller' => $chainController,
            'groupClosures' => $groupClosures,
            'groupLine' => $groupLine,
            'route' => $routeDef,
        ];
    }

    /**
     * @param list<Node> $stmts
     * @param list<string> $inheritedMiddleware
     * @param array{fqcn: string, class: string}|null $inheritedController
     * @param array<string, string> $useMap
     * @param list<array{method: string, uri: string, fullUri: string, line: int, middleware: list<string>, handler: array{fqcn: string, class: string, method: string}|null, closureNode: Node|null}> $out
     */
    private function collectRoutesInGroup(
        array $stmts,
        array $inheritedMiddleware,
        string $inheritedPrefix,
        ?array $inheritedController,
        array $useMap,
        array &$out
    ): void {
        foreach ($stmts as $stmt) {
            if (!$stmt instanceof Node\Stmt\Expression) {
                continue;
            }
            $chain = $this->flattenRouteChain($stmt->expr);
            if ($chain === null) {
                continue;
            }

            $parsed = $this->parseAdminRouteChain($chain, $inheritedMiddleware, $inheritedPrefix, $inheritedController, $useMap);
            foreach ($parsed['groupClosures'] as $closure) {
                $this->collectRoutesInGroup(
                    $closure->stmts,
                    $parsed['middleware'],
                    $parsed['prefix'],
                    $parsed['controller'],
                    $useMap,
                    $out
                );
            }
            if ($parsed['route'] !== null) {
                $out[] = $parsed['route'];
            }
        }
    }

    /**
     * Evaluates whether an admin route (or ANY active action of a `Route::resource()` /
     * `Route::apiResource()` wildcard handler) is exposed under bare default-guard `auth` only
     * without role/gate/admin middleware or in-controller authorization.
     *
     * @param array{method: string, uri: string, fullUri: string, line: int, middleware: list<string>, handler: array{fqcn: string, class: string, method: string}|null, closureNode: Node|null, only?: list<string>|null, except?: list<string>|null} $route
     * @param list<string> $extraAuthMiddleware
     * @param list<string> $sampleMiddleware
     */
    private function adminRouteIsBareAuthVulnerable(
        array $route,
        ScanTarget $target,
        ScanContext $context,
        array $extraAuthMiddleware,
        array &$sampleMiddleware
    ): bool {
        if ($route['handler'] !== null && $route['handler']['method'] === '*') {
            $activeActions = $this->resolveActiveResourceMethods(
                $route['method'],
                $route['handler'],
                $route['only'] ?? null,
                $route['except'] ?? null,
                $context
            );
            if ($activeActions === []) {
                return false;
            }
            if ($activeActions === null) {
                $activeActions = $route['method'] === 'APIRESOURCE'
                    ? ['index', 'show', 'store', 'update', 'destroy']
                    : ['index', 'create', 'show', 'store', 'edit', 'update', 'destroy'];
            }

            foreach ($activeActions as $act) {
                $perActionRoute = $route;
                $perActionRoute['handler'] = [
                    'fqcn' => $route['handler']['fqcn'] ?? '',
                    'class' => $route['handler']['class'],
                    'method' => $act,
                ];
                $actEffMw = $this->effectiveAdminRouteMiddleware($perActionRoute, $context);
                if (
                    $this->isBareDefaultAuthOnly($actEffMw, $context, $extraAuthMiddleware)
                    && !$this->routeOrControllerEnforcesAdminAuthz($perActionRoute, $target, $context)
                ) {
                    $sampleMiddleware = array_values(array_unique($actEffMw));

                    return true;
                }
            }

            return false;
        }

        $effMw = $this->effectiveAdminRouteMiddleware($route, $context);
        if (
            $this->isBareDefaultAuthOnly($effMw, $context, $extraAuthMiddleware)
            && !$this->routeOrControllerEnforcesAdminAuthz($route, $target, $context)
        ) {
            $sampleMiddleware = array_values(array_unique($effMw));

            return true;
        }

        return false;
    }

    /**
     * @param array{method: string, uri: string, fullUri: string, line: int, middleware: list<string>, handler: array{fqcn: string, class: string, method: string}|null, closureNode: Node|null, only?: list<string>|null, except?: list<string>|null} $route
     * @return list<string>
     */
    private function effectiveAdminRouteMiddleware(array $route, ScanContext $context): array
    {
        $eff = $route['middleware'];
        if ($route['handler'] !== null) {
            if ($route['handler']['method'] === '*') {
                $activeActions = $this->resolveActiveResourceMethods(
                    $route['method'],
                    $route['handler'],
                    $route['only'] ?? null,
                    $route['except'] ?? null,
                    $context
                );
                if ($activeActions === null) {
                    $activeActions = $route['method'] === 'APIRESOURCE'
                        ? ['index', 'show', 'store', 'update', 'destroy']
                        : ['index', 'create', 'show', 'store', 'edit', 'update', 'destroy'];
                }

                if ($activeActions !== []) {
                    $commonCtrlMw = null;
                    foreach ($activeActions as $act) {
                        $perActionHandler = [
                            'fqcn' => $route['handler']['fqcn'] ?? '',
                            'class' => $route['handler']['class'],
                            'method' => $act,
                        ];
                        $actMw = array_values(array_unique($this->extractControllerMiddleware($perActionHandler, $context)));
                        if ($commonCtrlMw === null) {
                            $commonCtrlMw = $actMw;
                        } else {
                            $commonCtrlMw = array_values(array_intersect($commonCtrlMw, $actMw));
                        }
                        if ($commonCtrlMw === []) {
                            break;
                        }
                    }
                    if ($commonCtrlMw !== null && $commonCtrlMw !== []) {
                        $eff = array_merge($eff, $commonCtrlMw);
                    }
                }
            } else {
                $eff = array_merge($eff, $this->extractControllerMiddleware($route['handler'], $context));
            }
        }

        return $eff;
    }

    /**
     * Detects whether the scanned repository enables open public registration on the default guard
     * via `Auth::routes()` (without `'register' => false`) or a public `POST /register` route.
     *
     * @return array{hasOpenRegistration: bool, authRoutesFiles: array<string, bool>, sourceLabel: string}
     */
    private function detectOpenPublicRegistration(ScanTarget $currentTarget, ScanContext $context): array
    {
        $ctxId = spl_object_id($context);
        if (!isset($this->openRegistrationCache[$ctxId])) {
            $info = [
                'hasOpenRegistration' => false,
                'authRoutesFiles' => [],
                'sourceLabel' => '',
            ];

            foreach ($context->targetsByPath as $candidate) {
                if ($candidate->language !== 'php') {
                    continue;
                }
                $this->scanTargetForOpenRegistration($candidate, $context, $info);
            }

            $this->openRegistrationCache[$ctxId] = $info;
        }

        $result = $this->openRegistrationCache[$ctxId];

        // Also inspect $currentTarget directly if it was not present in $context->targetsByPath
        if (!isset($context->targetsByPath[$currentTarget->relativePath])) {
            $this->scanTargetForOpenRegistration($currentTarget, $context, $result);
        }

        return $result;
    }

    /**
     * @param array{hasOpenRegistration: bool, authRoutesFiles: array<string, bool>, sourceLabel: string} $info
     */
    private function scanTargetForOpenRegistration(ScanTarget $candidate, ScanContext $context, array &$info): void
    {
        $normPath = str_replace('\\', '/', strtolower($candidate->relativePath));
        $isRouteLike = str_contains($normPath, 'routes/')
            || str_contains($candidate->content, 'Route::')
            || stripos($candidate->content, 'Auth::routes') !== false;
        if (!$isRouteLike) {
            return;
        }

        $ast = $context->phpParser->parse($candidate->content, $candidate->identifier);
        if ($ast === null) {
            return;
        }

        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf($ast, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            $cls = strtolower($call->class->getLast());
            $method = strtolower($call->name->toString());
            $isAuthRoutes = ($cls === 'auth' && $method === 'routes')
                || ($cls === 'route' && $method === 'auth');
            if (!$isAuthRoutes) {
                continue;
            }

            if (!$this->authRoutesDisablesRegister($call->getArgs())) {
                $info['hasOpenRegistration'] = true;
                $info['authRoutesFiles'][$candidate->identifier] = true;
                $info['sourceLabel'] = $cls === 'auth' ? 'Auth::routes()' : 'Route::auth()';
            }
        }

        $useMap = $this->extractUseAliases($ast);
        if ($this->stmtsHavePublicDefaultRegisterRoute($ast, [], '', null, $useMap, $context)) {
            $info['hasOpenRegistration'] = true;
            if ($info['sourceLabel'] === '') {
                $info['sourceLabel'] = 'public POST /register route';
            }
        }
    }

    /**
     * @param array<Node\Arg> $args
     */
    private function authRoutesDisablesRegister(array $args): bool
    {
        if (!isset($args[0]) || !$args[0]->value instanceof Array_) {
            return false;
        }

        foreach ($args[0]->value->items as $item) {
            if ($item === null || !$item->key instanceof String_) {
                continue;
            }
            if (strtolower($item->key->value) !== 'register') {
                continue;
            }
            if ($item->value instanceof ConstFetch && strtolower($item->value->name->toString()) === 'false') {
                return true;
            }
            if ($item->value instanceof Int_ && $item->value->value === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<Node> $stmts
     * @param list<string> $inheritedMiddleware
     * @param array{fqcn: string, class: string}|null $inheritedController
     * @param array<string, string> $useMap
     */
    private function stmtsHavePublicDefaultRegisterRoute(
        array $stmts,
        array $inheritedMiddleware,
        string $inheritedPrefix,
        ?array $inheritedController,
        array $useMap,
        ScanContext $context
    ): bool {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Namespace_ && $stmt->stmts !== null) {
                $nsUseMap = array_merge($useMap, $this->extractUseAliases($stmt->stmts));
                if ($this->stmtsHavePublicDefaultRegisterRoute($stmt->stmts, $inheritedMiddleware, $inheritedPrefix, $inheritedController, $nsUseMap, $context)) {
                    return true;
                }
                continue;
            }

            if (!$stmt instanceof Node\Stmt\Expression) {
                continue;
            }

            $chain = $this->flattenRouteChain($stmt->expr);
            if ($chain === null) {
                continue;
            }

            $parsed = $this->parseAdminRouteChain($chain, $inheritedMiddleware, $inheritedPrefix, $inheritedController, $useMap);
            foreach ($parsed['groupClosures'] as $closure) {
                if ($this->stmtsHavePublicDefaultRegisterRoute(
                    $closure->stmts,
                    $parsed['middleware'],
                    $parsed['prefix'],
                    $parsed['controller'],
                    $useMap,
                    $context
                )) {
                    return true;
                }
            }

            $route = $parsed['route'];
            if ($route === null) {
                continue;
            }

            $fullLower = '/' . ltrim(strtolower(trim($route['fullUri'])), '/');
            if ($fullLower !== '/register') {
                continue;
            }

            $isPostCapable = $route['method'] === 'POST' || $route['method'] === 'ANY';
            if ($route['method'] === 'MATCH') {
                foreach ($chain as $c) {
                    if (strtolower($c['name']) === 'match' && isset($c['args'][0])) {
                        $verbs = $this->extractStringValues($c['args'][0]->value);
                        if (in_array('post', $verbs, true)) {
                            $isPostCapable = true;
                        }
                    }
                }
            }
            if (!$isPostCapable) {
                continue;
            }

            $effMw = $this->effectiveAdminRouteMiddleware($route, $context);
            if ($this->hasAuthMiddleware($effMw, $context, [])) {
                continue;
            }
            if ($this->hasNonDefaultGuestGuard($effMw)) {
                continue;
            }

            return true;
        }

        return false;
    }

    /**
     * @param list<string> $middlewares
     */
    private function hasNonDefaultGuestGuard(array $middlewares): bool
    {
        foreach ($middlewares as $mw) {
            $lower = strtolower(trim($mw));
            if (str_starts_with($lower, 'guest:')) {
                $guard = trim(substr($lower, 6));
                if ($guard !== '' && $guard !== 'web') {
                    return true;
                }
            }
        }

        return false;
    }

    private function joinRoutePrefix(string $prefix, string $uri): string
    {
        $p = trim($prefix, '/');
        $u = trim($uri, '/');
        if ($p === '' && $u === '') {
            return '/';
        }
        if ($p === '') {
            return '/' . $u;
        }
        if ($u === '') {
            return '/' . $p;
        }

        return '/' . $p . '/' . $u;
    }

    private function isAdminPath(string $uri): bool
    {
        $segments = $this->staticUriSegments(strtolower($uri));
        if ($segments === []) {
            return false;
        }
        if ($segments[0] === 'admin') {
            return true;
        }
        if ($segments[0] === 'api' && isset($segments[1]) && $segments[1] === 'admin') {
            return true;
        }

        return false;
    }

    /**
     * Returns true ONLY when the expanded effective middleware stack contains bare default-guard
     * authentication (`auth`, `auth:web`, `Authenticate`) and NO role, permission, gate, dedicated
     * admin/staff guard, or authorization middleware.
     *
     * @param list<string> $middlewares
     * @param list<string> $extraAuthMiddleware
     */
    private function isBareDefaultAuthOnly(array $middlewares, ScanContext $context, array $extraAuthMiddleware = []): bool
    {
        if ($middlewares === []) {
            return false;
        }

        $expanded = $this->expandMiddlewareCatalog($middlewares, $context);
        $extraSet = array_filter($extraAuthMiddleware, static function (string $v): bool {
            return $v !== '';
        });
        $hasBareDefaultAuth = false;

        foreach ($expanded as $rawMw) {
            $mw = strtolower(trim($rawMw));
            if ($mw === '') {
                continue;
            }

            $base = str_contains($mw, ':') ? substr($mw, 0, (int) strpos($mw, ':')) : $mw;
            $guard = str_contains($mw, ':') ? trim(substr($mw, (int) strpos($mw, ':') + 1)) : '';
            $short = str_contains($base, '\\') ? substr($base, (int) strrpos($base, '\\') + 1) : $base;

            if ($mw === 'auth' || $mw === 'auth:web' || $short === 'authenticate') {
                $hasBareDefaultAuth = true;
                continue;
            }

            // Dedicated non-web guard (auth:admin, auth:staff, auth:sanctum, etc.)
            if ($base === 'auth' && $guard !== '' && $guard !== 'web') {
                return false;
            }

            // Non-authorizing plumbing / verification / throttling middleware
            if (in_array($base, [
                'web', 'api', 'verified', 'ensureemailisverified',
                'throttle', 'throttlerequests', 'throttlerequestswithredis',
                'bindings', 'substitutebindings', 'signed', 'validatesignature',
                'password.confirm', 'requirepassword', 'cache.headers',
                'precognitive', 'handleprecognitiverequests',
            ], true)) {
                continue;
            }

            if (
                in_array($base, ['can', 'role', 'roles', 'permission', 'permissions', 'role_or_permission', 'admin', 'staff', 'moderator'], true)
                || in_array($mw, $extraSet, true)
                || in_array($base, $extraSet, true)
                || in_array($short, $extraSet, true)
                || preg_match('/(?:admin|role|perm|gate|policy|authoriz|staff|moderat|super|owner|manager|backoffice|internal|hq|tenant|shop\.can|shop\.auth|access|restrict|acl|rbac|guard|privilege|filament|nova|horizon|telescope|allowlist|whitelist|is_?admin)/i', $mw) === 1
            ) {
                return false;
            }

            if ($this->middlewareClassEnforcesAdminAuthz($short, $context)) {
                return false;
            }
        }

        return $hasBareDefaultAuth;
    }

    /**
     * Checks whether a custom middleware class enforces role/permission/admin/gate authorization
     * (beyond mere authentication).
     */
    private function middlewareClassEnforcesAdminAuthz(string $shortClassLower, ScanContext $context): bool
    {
        if ($shortClassLower === '' || in_array($shortClassLower, ['web', 'api', 'guest', 'throttle', 'bindings', 'substitutebindings', 'authenticate'], true)) {
            return false;
        }

        $ctxId = spl_object_id($context);
        if (isset($this->middlewareAdminAuthzCache[$ctxId][$shortClassLower])) {
            return $this->middlewareAdminAuthzCache[$ctxId][$shortClassLower];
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
                $body = $this->stripPhpComments($this->sliceMethodBody($methodNode, $candidate));
                if (preg_match(self::IN_CONTROLLER_AUTHZ_REGEX, $body) === 1) {
                    $enforces = true;
                    break 2;
                }
            }
        }

        return $this->middlewareAdminAuthzCache[$ctxId][$shortClassLower] = $enforces;
    }

    /**
     * Checks whether an inline route closure or resolved controller handler enforces
     * authorization (`$this->authorize()`, `Gate::`, `isAdmin()`, `hasRole()`, `abort_unless(..., 403)`, etc.).
     *
     * @param array{method: string, uri: string, fullUri: string, line: int, middleware: list<string>, handler: array{fqcn: string, class: string, method: string}|null, closureNode: Node|null} $route
     */
    private function routeOrControllerEnforcesAdminAuthz(array $route, ScanTarget $routeTarget, ScanContext $context): bool
    {
        if ($route['closureNode'] !== null) {
            $closureBody = $this->stripPhpComments(
                $routeTarget->sliceLines($route['closureNode']->getStartLine(), $route['closureNode']->getEndLine())
            );
            if (preg_match(self::IN_CONTROLLER_AUTHZ_REGEX, $closureBody) === 1) {
                return true;
            }
        }

        if ($route['handler'] === null) {
            return false;
        }

        $targetMethod = strtolower($route['handler']['method']);
        $finder = new NodeFinder();
        $symbolIndex = $context->symbolIndex();
        $queue = $this->resolveControllerTargets($route['handler'], $context);
        if ($queue === []) {
            return false;
        }

        $visited = [];
        $steps = 0;

        while ($queue !== [] && $steps < 10) {
            $entry = array_shift($queue);
            $steps++;
            $candidate = $entry['target'];
            $shortLower = strtolower($entry['short']);
            $visitKey = $candidate->identifier . '#' . $shortLower;
            if (isset($visited[$visitKey])) {
                continue;
            }
            $visited[$visitKey] = true;

            $ast = $context->phpParser->parse($candidate->content, $candidate->identifier);
            if ($ast === null) {
                continue;
            }

            foreach ($finder->findInstanceOf($ast, Class_::class) as $classNode) {
                if ($classNode->name !== null && strtolower($classNode->name->toString()) !== $shortLower) {
                    continue;
                }

                // Queue parent controller class for inherited authorization checks
                if ($classNode->extends !== null) {
                    $parentMeta = $symbolIndex->findClass(PhpSymbolIndex::resolvedName($classNode->extends));
                    if ($parentMeta !== null) {
                        $queue[] = [
                            'target' => $parentMeta['target'],
                            'fqcn' => $parentMeta['fqcn'],
                            'short' => $parentMeta['shortName'],
                        ];
                    }
                }

                $resourceMethodsChecked = 0;
                $resourceMethodsAuthorized = 0;
                $resourceActions = ['index', 'create', 'store', 'show', 'edit', 'update', 'destroy'];

                foreach ($classNode->getMethods() as $methodNode) {
                    $mLower = strtolower($methodNode->name->toString());

                    // Constructor-level `$this->authorizeResource(...)` or inline admin middleware check
                    if ($mLower === '__construct') {
                        $ctorBody = $this->stripPhpComments($this->sliceMethodBody($methodNode, $candidate));
                        if (preg_match(self::IN_CONTROLLER_AUTHZ_REGEX, $ctorBody) === 1) {
                            return true;
                        }
                        continue;
                    }

                    if ($targetMethod === '*') {
                        if ($methodNode->isPublic() && in_array($mLower, $resourceActions, true)) {
                            $resourceMethodsChecked++;
                            if ($this->controllerMethodEnforcesAuthz($methodNode, $classNode, $candidate, $context, $finder)) {
                                $resourceMethodsAuthorized++;
                            }
                        }
                        continue;
                    }

                    if ($mLower === $targetMethod) {
                        if ($this->controllerMethodEnforcesAuthz($methodNode, $classNode, $candidate, $context, $finder)) {
                            return true;
                        }
                    }
                }

                if ($targetMethod === '*' && $resourceMethodsChecked > 0 && $resourceMethodsChecked === $resourceMethodsAuthorized) {
                    return true;
                }
            }
        }

        return false;
    }

    private function controllerMethodEnforcesAuthz(
        ClassMethod $methodNode,
        Class_ $classNode,
        ScanTarget $sourceTarget,
        ScanContext $context,
        NodeFinder $finder
    ): bool {
        $body = $this->stripPhpComments($this->sliceMethodBody($methodNode, $sourceTarget));
        if (preg_match(self::IN_CONTROLLER_AUTHZ_REGEX, $body) === 1) {
            return true;
        }

        // Check typed FormRequest parameters whose authorize() enforces admin/role/gate authorization
        foreach ($methodNode->getParams() as $param) {
            $paramType = PhpSymbolIndex::extractTypeName($param->type);
            if ($paramType === null || PhpSymbolIndex::isScalarTypeName($paramType)) {
                continue;
            }
            $lowerType = strtolower($paramType);
            if ($lowerType === 'illuminate\\http\\request' || $lowerType === 'request') {
                continue;
            }
            $reqMeta = $context->symbolIndex()->findClass($paramType);
            if ($reqMeta !== null) {
                $reqAst = $context->phpParser->parse($reqMeta['target']->content, $reqMeta['target']->identifier);
                if ($reqAst !== null) {
                    foreach ($finder->findInstanceOf($reqAst, ClassMethod::class) as $reqMethod) {
                        if (strtolower($reqMethod->name->toString()) === 'authorize') {
                            $reqBody = $this->stripPhpComments($this->sliceMethodBody($reqMethod, $reqMeta['target']));
                            if (preg_match(self::IN_CONTROLLER_AUTHZ_REGEX, $reqBody) === 1) {
                                return true;
                            }
                        }
                    }
                }
            }
        }

        // Check private/protected helper methods invoked on $this / self / static
        $helpers = [];
        foreach ($classNode->getMethods() as $m) {
            if ($m->isPrivate() || $m->isProtected()) {
                $helpers[strtolower($m->name->toString())] = $m;
            }
        }
        if ($helpers === []) {
            return false;
        }

        $visited = [strtolower($methodNode->name->toString()) => true];
        $queue = [$methodNode];
        $steps = 0;

        while ($queue !== [] && $steps < 10) {
            $current = array_shift($queue);
            $steps++;
            $stmts = $current->getStmts() ?? [];
            if ($stmts === []) {
                continue;
            }

            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $mc) {
                if ($mc->var instanceof Node\Expr\Variable && $mc->var->name === 'this' && $mc->name instanceof Identifier) {
                    $hName = strtolower($mc->name->toString());
                    if (isset($visited[$hName]) || !isset($helpers[$hName])) {
                        continue;
                    }
                    $visited[$hName] = true;
                    $hNode = $helpers[$hName];
                    $hBody = $this->stripPhpComments($this->sliceMethodBody($hNode, $sourceTarget));
                    if (preg_match(self::IN_CONTROLLER_AUTHZ_REGEX, $hBody) === 1) {
                        return true;
                    }
                    $queue[] = $hNode;
                }
            }
        }

        return false;
    }
}
