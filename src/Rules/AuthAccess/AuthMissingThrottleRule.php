<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BinaryOp\Coalesce;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\Exit_;
use PhpParser\Node\Expr\Match_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\Throw_;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Break_;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Continue_;
use PhpParser\Node\Stmt\Do_;
use PhpParser\Node\Stmt\ElseIf_;
use PhpParser\Node\Stmt\Expression;
use PhpParser\Node\Stmt\For_;
use PhpParser\Node\Stmt\Foreach_;
use PhpParser\Node\Stmt\Function_;
use PhpParser\Node\Stmt\GroupUse;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\Namespace_;
use PhpParser\Node\Stmt\Property;
use PhpParser\Node\Stmt\Return_;
use PhpParser\Node\Stmt\Switch_;
use PhpParser\Node\Stmt\TraitUse;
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

final class AuthMissingThrottleRule extends AbstractRule
{
    private const AUTH_ROUTE_PATTERNS = [
        '/login', '/signin', '/register', '/signup', '/forgot-password',
        '/reset-password', '/confirm-password', '/password/email', '/password/reset',
        '/password/forgot', '/password/confirm',
        '/otp', '/otp/verify', '/verify-otp', '/2fa', '/verify-code', '/token', '/pin',
    ];

    private const RATE_LIMIT_TRAITS = [
        'authenticatesusers',
        'throttleslogins',
    ];

    private const RATE_LIMIT_CODE_REGEX = '/\b(?:RateLimiter::(?:tooManyAttempts|hit|attempt)\s*\(|ensureIsNotRateLimited\s*\(|hasTooManyLoginAttempts\s*\()/i';

    /** @var list<string> Laravel Limit factory methods that require ->by(...) to avoid a single global bucket */
    private const LIMIT_FACTORY_METHODS = [
        'persecond',
        'perminute',
        'perminutes',
        'perhour',
        'perday',
    ];

    /** @var array<int, bool> Per-ScanContext cache for Kernel.php/bootstrap/app.php API group throttle */
    private array $apiGroupThrottleCache = [];

    public function id(): string
    {
        return 'AUTH_MISSING_THROTTLE';
    }

    public function title(): string
    {
        return 'Authentication endpoint missing rate limiting (throttle)';
    }

    public function description(): string
    {
        return 'Flags login, registration, password reset, confirmation, and OTP routes without throttle middleware or handler rate limiting, exposing them to credential stuffing and brute-force attacks.';
    }

    public function category(): Category
    {
        return Category::authAccess();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::medium();
    }

    public function cwe(): ?string
    {
        return 'CWE-307';
    }

    public function owasp(): ?string
    {
        return 'A07:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->isLaravelRuntime()) {
            return true;
        }

        if ($target->language !== 'php') {
            return false;
        }

        return str_contains(str_replace('\\', '/', strtolower($target->relativePath)), 'routes/')
            || str_contains($target->content, 'Route::')
            || stripos($target->content, 'RateLimiter::') !== false;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->isLaravelRuntime()) {
            $findings = [];
            foreach ((array) ($target->metadata['routes'] ?? []) as $route) {
                if (!is_array($route)) {
                    continue;
                }
                $uri = '/' . ltrim(strtolower((string) ($route['uri'] ?? '')), '/');
                $methods = array_map('strtoupper', (array) ($route['methods'] ?? []));
                $mw = implode(',', array_map('strtolower', (array) ($route['middleware'] ?? [])));

                if (in_array('POST', $methods, true) && $this->isAuthEndpoint($uri) && !str_contains($mw, 'throttle')) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('POST authentication route "%s" has no throttle middleware.', $uri),
                        'Add rate limiting such as ->middleware("throttle:5,1") or a named RateLimiter.',
                        null,
                        'POST ' . $uri,
                    );
                }
            }

            return $findings;
        }

        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $inheritedMiddleware = [];
        if ($this->isApiRoutesFile($target) && $this->projectHasApiThrottle($context)) {
            $inheritedMiddleware[] = 'throttle:api';
        }

        $useMap = $this->extractUseAliases($ast);
        $findings = [];
        $this->walkStatements($ast, $inheritedMiddleware, null, $useMap, $target, $context, $findings);

        if (stripos($target->content, 'RateLimiter') !== false) {
            $this->analyzeRateLimiterForCalls($ast, $target, $findings);
        }

        return $findings;
    }

    /**
     * @param list<Node> $nodes
     * @param list<string> $inheritedMiddleware
     * @param array{fqcn: string, class: string}|null $inheritedController
     * @param array<string, string> $useMap
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function walkStatements(
        array $nodes,
        array $inheritedMiddleware,
        ?array $inheritedController,
        array $useMap,
        ScanTarget $target,
        ScanContext $context,
        array &$findings
    ): void {
        foreach ($nodes as $node) {
            if ($node instanceof Node\Stmt\Expression) {
                $this->inspectExpr($node->expr, $inheritedMiddleware, $inheritedController, $useMap, $target, $context, $findings);
            } elseif ($node instanceof Namespace_ && $node->stmts !== null) {
                $nsUseMap = array_merge($useMap, $this->extractUseAliases($node->stmts));
                $this->walkStatements($node->stmts, $inheritedMiddleware, $inheritedController, $nsUseMap, $target, $context, $findings);
            }
        }
    }

    /**
     * @param list<string> $inheritedMiddleware
     * @param array{fqcn: string, class: string}|null $inheritedController
     * @param array<string, string> $useMap
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function inspectExpr(
        Node\Expr $expr,
        array $inheritedMiddleware,
        ?array $inheritedController,
        array $useMap,
        ScanTarget $target,
        ScanContext $context,
        array &$findings
    ): void {
        $chain = $this->flattenRouteChain($expr);
        if ($chain === null) {
            return;
        }

        $chainMiddleware = $inheritedMiddleware;
        $chainController = $inheritedController;
        $groupClosures = [];
        $postUri = null;
        $postLine = null;
        $postHandler = null;

        foreach ($chain as $call) {
            $method = strtolower($call['name']);
            $args = $call['args'];

            if ($method === 'middleware') {
                foreach ($args as $arg) {
                    $chainMiddleware = array_merge($chainMiddleware, $this->extractStringValues($arg->value));
                }
            } elseif ($method === 'controller' && isset($args[0])) {
                $ctrl = $this->extractClassRef($args[0]->value, $useMap);
                if ($ctrl !== null) {
                    $chainController = $ctrl;
                }
            } elseif ($method === 'group') {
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
            } elseif ($method === 'post' && isset($args[0]) && $args[0]->value instanceof String_) {
                $postUri = '/' . ltrim(strtolower($args[0]->value->value), '/');
                $postLine = $call['line'];
                $postHandler = isset($args[1])
                    ? $this->extractHandlerTarget($args[1]->value, $chainController, $useMap)
                    : null;
            }
        }

        foreach ($groupClosures as $closure) {
            $this->walkStatements($closure->stmts, $chainMiddleware, $chainController, $useMap, $target, $context, $findings);
        }

        if ($postUri === null || $postLine === null || !$this->isAuthEndpoint($postUri)) {
            return;
        }

        if ($this->hasThrottleMiddleware($chainMiddleware)) {
            return;
        }

        if ($postHandler !== null && $this->handlerHasRateLimiting($postHandler, $context)) {
            return;
        }

        $findings[] = $this->finding(
            $target,
            sprintf('Authentication route POST "%s" does not declare throttle middleware.', $postUri),
            'Apply Laravel rate limiting (e.g. ->middleware("throttle:5,1") or RateLimiter::for("login", ...)) to mitigate brute-force attacks.',
            $postLine,
            $target->lineAt($postLine),
        );
    }

    private function isApiRoutesFile(ScanTarget $target): bool
    {
        $norm = '/' . ltrim(str_replace('\\', '/', strtolower($target->relativePath)), '/');

        return str_ends_with($norm, '/routes/api.php') || str_contains($norm, '/routes/api/');
    }

    /**
     * Checks whether the Laravel application enables API rate limiting globally in either
     * `app/Http/Kernel.php` (`$middlewareGroups['api']` containing `'throttle:api'` / ThrottleRequests)
     * or `bootstrap/app.php` (`$middleware->throttleApi()`).
     */
    private function projectHasApiThrottle(ScanContext $context): bool
    {
        $ctxId = spl_object_id($context);
        if (isset($this->apiGroupThrottleCache[$ctxId])) {
            return $this->apiGroupThrottleCache[$ctxId];
        }

        $hasThrottle = false;
        $finder = new NodeFinder();

        foreach ($context->targetsByPath as $relPath => $candidate) {
            if ($candidate->language !== 'php') {
                continue;
            }
            $norm = '/' . ltrim(str_replace('\\', '/', strtolower($relPath)), '/');
            $isKernel = str_ends_with($norm, '/app/http/kernel.php') || str_ends_with($norm, '/kernel.php');
            $isBootstrap = str_ends_with($norm, '/bootstrap/app.php');
            if (!$isKernel && !$isBootstrap) {
                continue;
            }

            $ast = $context->phpParser->parse($candidate->content, $candidate->identifier);
            if ($ast === null) {
                continue;
            }

            if ($isBootstrap) {
                foreach ($finder->findInstanceOf($ast, MethodCall::class) as $mc) {
                    if ($mc->name instanceof Identifier && strtolower($mc->name->toString()) === 'throttleapi') {
                        $hasThrottle = true;
                        break 2;
                    }
                }
            }

            if ($isKernel) {
                foreach ($finder->findInstanceOf($ast, Property::class) as $prop) {
                    foreach ($prop->props as $p) {
                        if (strtolower($p->name->toString()) !== 'middlewaregroups' || !$p->default instanceof Array_) {
                            continue;
                        }
                        foreach ($p->default->items as $item) {
                            if (
                                $item !== null
                                && $item->key instanceof String_
                                && strtolower($item->key->value) === 'api'
                                && $this->exprContainsThrottle($item->value)
                            ) {
                                $hasThrottle = true;
                                break 4;
                            }
                        }
                    }
                }
            }
        }

        return $this->apiGroupThrottleCache[$ctxId] = $hasThrottle;
    }

    private function exprContainsThrottle(Node\Expr $expr): bool
    {
        if ($expr instanceof String_) {
            return str_contains(strtolower($expr->value), 'throttle');
        }
        if ($expr instanceof ClassConstFetch && $expr->class instanceof Name) {
            return str_contains(strtolower(PhpSymbolIndex::resolvedName($expr->class)), 'throttle');
        }
        if ($expr instanceof Concat) {
            return $this->exprContainsThrottle($expr->left) || $this->exprContainsThrottle($expr->right);
        }
        if ($expr instanceof Array_) {
            foreach ($expr->items as $item) {
                if ($item !== null && $this->exprContainsThrottle($item->value)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Checks whether the resolved controller action enforces rate limiting via:
     *  - `AuthenticatesUsers` or `ThrottlesLogins` traits (on class or parent)
     *  - Controller `__construct()` / `HasMiddleware::middleware()` throttle middleware
     *  - Direct calls to `RateLimiter::tooManyAttempts()` / `RateLimiter::hit()` / `ensureIsNotRateLimited()`
     *  - A typed FormRequest parameter (e.g. Breeze `LoginRequest`) calling `RateLimiter` / `ensureIsNotRateLimited()`
     *
     * @param array{fqcn: string, class: string, method: string} $handler
     */
    private function handlerHasRateLimiting(array $handler, ScanContext $context): bool
    {
        $targetMethod = strtolower($handler['method']);
        $finder = new NodeFinder();
        $symbolIndex = $context->symbolIndex();
        $visited = [];
        $queue = $this->resolveControllerTargets($handler, $context);
        $steps = 0;

        while ($queue !== [] && $steps < 12) {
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

                // 1. Check used traits (AuthenticatesUsers / ThrottlesLogins or custom rate-limiting traits)
                foreach ($classNode->stmts as $stmt) {
                    if (!$stmt instanceof TraitUse) {
                        continue;
                    }
                    foreach ($stmt->traits as $traitName) {
                        $resolvedTrait = PhpSymbolIndex::resolvedName($traitName);
                        $traitShort = strtolower($traitName->getLast());
                        if (in_array($traitShort, self::RATE_LIMIT_TRAITS, true)) {
                            return true;
                        }
                        $traitMeta = $symbolIndex->findClass($resolvedTrait);
                        if ($traitMeta !== null && $this->targetBodyHasRateLimiter($traitMeta['target'])) {
                            return true;
                        }
                    }
                }

                // Queue parent class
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

                // 2. Check controller-level throttle middleware & action method / typed FormRequests
                $actionNode = null;
                foreach ($classNode->getMethods() as $methodNode) {
                    $mLower = strtolower($methodNode->name->toString());

                    if ($mLower === '__construct') {
                        foreach ($finder->findInstanceOf($methodNode->getStmts() ?? [], Node\Stmt\Expression::class) as $stmt) {
                            if ($this->hasThrottleMiddleware($this->extractConstructMiddlewareCall($stmt->expr, $targetMethod))) {
                                return true;
                            }
                        }
                    }

                    if ($mLower === 'middleware' && $methodNode->isStatic()) {
                        if ($this->hasThrottleMiddleware($this->extractStaticMiddlewareReturn($methodNode, $targetMethod, $finder))) {
                            return true;
                        }
                    }

                    if ($mLower === $targetMethod) {
                        $actionNode = $methodNode;
                    }
                }

                if ($actionNode !== null) {
                    if ($this->methodOrHelpersHaveRateLimiter($actionNode, $classNode, $candidate, $finder)) {
                        return true;
                    }

                    // 3. Check typed FormRequest parameters (e.g. LoginRequest $request)
                    foreach ($actionNode->getParams() as $param) {
                        $paramType = PhpSymbolIndex::extractTypeName($param->type);
                        if ($paramType === null || PhpSymbolIndex::isScalarTypeName($paramType)) {
                            continue;
                        }
                        $lowerType = strtolower($paramType);
                        if ($lowerType === 'illuminate\\http\\request' || $lowerType === 'request') {
                            continue;
                        }
                        if ($this->formRequestHasRateLimiter($paramType, $context)) {
                            return true;
                        }
                    }
                }
            }
        }

        return false;
    }

    private function formRequestHasRateLimiter(string $fqcn, ScanContext $context): bool
    {
        $symbolIndex = $context->symbolIndex();
        $visited = [];
        $queue = [$fqcn];
        $steps = 0;

        while ($queue !== [] && $steps < 8) {
            $curr = array_shift($queue);
            $steps++;
            $key = strtolower(ltrim($curr, '\\'));
            if ($key === '' || isset($visited[$key])) {
                continue;
            }
            $visited[$key] = true;

            $meta = $symbolIndex->findClass($curr);
            if ($meta !== null) {
                if ($this->targetBodyHasRateLimiter($meta['target'])) {
                    return true;
                }
                foreach ($meta['traits'] as $trait) {
                    $tShort = strtolower(str_contains($trait, '\\') ? substr($trait, (int) strrpos($trait, '\\') + 1) : $trait);
                    if (in_array($tShort, self::RATE_LIMIT_TRAITS, true)) {
                        return true;
                    }
                    $queue[] = $trait;
                }
                foreach ($meta['extends'] as $parent) {
                    $queue[] = $parent;
                }
                continue;
            }

            // Fallback suffix lookup in $context->targetsByPath if class lacked matching namespace
            $short = str_contains($key, '\\') ? substr($key, (int) strrpos($key, '\\') + 1) : $key;
            $suffix = '/' . $short . '.php';
            foreach ($context->targetsByPath as $relPath => $candidate) {
                if ($candidate->language !== 'php') {
                    continue;
                }
                $norm = '/' . ltrim(str_replace('\\', '/', strtolower($relPath)), '/');
                if (str_ends_with($norm, $suffix) && $this->targetBodyHasRateLimiter($candidate)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function methodOrHelpersHaveRateLimiter(ClassMethod $methodNode, Class_ $classNode, ScanTarget $target, NodeFinder $finder): bool
    {
        $body = $this->stripPhpComments($target->sliceLines($methodNode->getStartLine(), $methodNode->getEndLine()));
        if (preg_match(self::RATE_LIMIT_CODE_REGEX, $body) === 1) {
            return true;
        }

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
            $curr = array_shift($queue);
            $steps++;
            $stmts = $curr->getStmts() ?? [];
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
                    $hBody = $this->stripPhpComments($target->sliceLines($hNode->getStartLine(), $hNode->getEndLine()));
                    if (preg_match(self::RATE_LIMIT_CODE_REGEX, $hBody) === 1) {
                        return true;
                    }
                    $queue[] = $hNode;
                }
            }
        }

        return false;
    }

    private function targetBodyHasRateLimiter(ScanTarget $target): bool
    {
        $clean = $this->stripPhpComments($target->content);

        return preg_match(self::RATE_LIMIT_CODE_REGEX, $clean) === 1;
    }

    /**
     * @param list<string> $middlewares
     */
    private function hasThrottleMiddleware(array $middlewares): bool
    {
        foreach ($middlewares as $mw) {
            if (str_contains(strtolower($mw), 'throttle')) {
                return true;
            }
        }

        return false;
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
                $only = [];
                foreach ($args as $arg) {
                    $only = array_merge($only, $this->extractStringValues($arg->value));
                }
            } elseif ($name === 'except' && $args !== []) {
                $except = [];
                foreach ($args as $arg) {
                    $except = array_merge($except, $this->extractStringValues($arg->value));
                }
            } elseif ($name === 'middleware' && $current->var instanceof Node\Expr\Variable && $current->var->name === 'this' && isset($args[0])) {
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
     * @return list<string>
     */
    private function extractStaticMiddlewareReturn(ClassMethod $methodNode, string $targetMethod, NodeFinder $finder): array
    {
        $found = [];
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

        return $found;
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
    private function extractHandlerTarget(Node\Expr $expr, ?array $inheritedController, array $useMap): ?array
    {
        if ($expr instanceof Array_ && count($expr->items) >= 2 && $expr->items[0] !== null && $expr->items[1] !== null) {
            $ref = $this->extractClassRef($expr->items[0]->value, $useMap);
            $second = $expr->items[1]->value;
            if ($ref !== null && $second instanceof String_) {
                return ['fqcn' => $ref['fqcn'], 'class' => $ref['class'], 'method' => $second->value];
            }
        }

        if ($expr instanceof ClassConstFetch && $expr->class instanceof Name) {
            $ref = $this->extractClassRef($expr, $useMap);
            if ($ref !== null) {
                return ['fqcn' => $ref['fqcn'], 'class' => $ref['class'], 'method' => '__invoke'];
            }
        }

        if ($expr instanceof String_) {
            if (str_contains($expr->value, '@')) {
                [$cls, $method] = explode('@', $expr->value, 2);
                $fqcn = $this->resolveClassString($cls, $useMap);
                $short = str_contains($fqcn, '\\') ? substr($fqcn, (int) strrpos($fqcn, '\\') + 1) : $fqcn;

                return ['fqcn' => $fqcn, 'class' => $short, 'method' => $method];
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
    private function extractClassRef(Node\Expr $expr, array $useMap): ?array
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
     * @param array{fqcn: string, class: string, method: string} $handler
     * @return list<array{target: ScanTarget, fqcn: ?string, short: string}>
     */
    private function resolveControllerTargets(array $handler, ScanContext $context): array
    {
        $fqcn = trim($handler['fqcn']);
        $short = trim($handler['class']);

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
                        $matches[] = ['target' => $candidate, 'fqcn' => $fqcn, 'short' => $short];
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
                $fallback[] = ['target' => $candidate, 'fqcn' => $fqcn !== '' ? $fqcn : null, 'short' => $short];
            }
        }

        return $fallback;
    }

    private function stripPhpComments(string $code): string
    {
        $hasOpenTag = preg_match('/^\s*<\?(?:php\b|=)/i', $code) === 1;
        $source = $hasOpenTag ? $code : "<?php\n" . $code;
        $tokens = @token_get_all($source);
        if (!is_array($tokens)) {
            return $code;
        }

        $out = '';
        $skippedTag = $hasOpenTag;
        foreach ($tokens as $tok) {
            if (is_string($tok)) {
                $out .= $tok;
                continue;
            }
            if (!$skippedTag && $tok[0] === T_OPEN_TAG) {
                $skippedTag = true;
                continue;
            }
            if ($tok[0] === T_COMMENT || $tok[0] === T_DOC_COMMENT) {
                $out .= str_repeat("\n", substr_count($tok[1], "\n")) . ' ';
                continue;
            }
            $out .= $tok[1];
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
            if (strtolower($current->class->getLast()) !== 'route') {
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
                }
            }

            return $values;
        }

        return [];
    }

    private function isAuthEndpoint(string $uri): bool
    {
        foreach (self::AUTH_ROUTE_PATTERNS as $needle) {
            if ($uri === $needle || str_ends_with($uri, $needle)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Detects `RateLimiter::for('...', fn/function (...) { return Limit::perMinute(...); })`
     * where the returned `Limit` does not chain `->by(...)` (and is not `Limit::none()`),
     * placing all callers into one shared global rate-limit bucket (CWE-770).
     *
     * @param list<Node> $ast
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function analyzeRateLimiterForCalls(array $ast, ScanTarget $target, array &$findings): void
    {
        $finder = new NodeFinder();
        $flaggedLines = [];

        foreach ($finder->findInstanceOf($ast, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            if (strtolower($call->class->getLast()) !== 'ratelimiter' || strtolower($call->name->toString()) !== 'for') {
                continue;
            }

            $args = $call->getArgs();
            if (count($args) < 2) {
                continue;
            }

            $limiterName = $args[0]->value instanceof String_ ? $args[0]->value->value : 'unnamed';
            $callback = $args[1]->value;
            $hits = [];

            if ($callback instanceof ArrowFunction) {
                $this->collectUnkeyedLimitsInExpr($callback->expr, [], $hits);
            } elseif ($callback instanceof Closure) {
                $breakEnvs = null;
                $this->walkClosureLimitStmts($callback->stmts, [], $hits, $breakEnvs);
            }

            foreach ($hits as $hit) {
                $line = $hit['line'];
                if (isset($flaggedLines[$line])) {
                    continue;
                }
                $flaggedLines[$line] = true;

                $findings[] = $this->finding(
                    $target,
                    sprintf(
                        'RateLimiter::for("%s") returns Limit::%s() without chaining ->by(...), placing every caller into one shared global bucket and enabling site-wide API DoS (CWE-770).',
                        $limiterName,
                        $hit['method']
                    ),
                    'Key the limiter per authenticated user or client IP by chaining ->by($request->user()?->id ?: $request->ip()), or return Limit::none() if intentionally unlimited.',
                    $line,
                    $target->lineAt($line),
                    Severity::medium(),
                    'Unkeyed global RateLimiter::for() bucket allows site-wide DoS',
                    [
                        'limiter' => $limiterName,
                        'limit_method' => $hit['method'],
                    ],
                    'CWE-770'
                );
            }
        }
    }

    /**
     * Single-pass flow-sensitive walker over a `RateLimiter::for` closure body.
     * Tracks per-variable limit state (`'unkeyed' | 'keyed'`, omitted = `'unknown'`) along
     * execution paths without descending into nested closures/functions/classes.
     * Branches that always terminate (`return` / `throw` / `exit`) do not pollute fallthrough,
     * and reachable branches are merged conservatively (`'unkeyed'` if ANY reachable path is unkeyed).
     *
     * @param list<Node> $stmts
     * @param array<string, array{state: string, line: int, method: string}> $env
     * @param list<array{line: int, method: string}> $hits
     * @param list<array<string, array{state: string, line: int, method: string}>>|null $breakEnvs
     * @return array{env: array<string, array{state: string, line: int, method: string}>, terminated: bool}
     */
    private function walkClosureLimitStmts(array $stmts, array $env, array &$hits, ?array &$breakEnvs = null): array
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Closure || $stmt instanceof ArrowFunction || $stmt instanceof ClassLike || $stmt instanceof Function_) {
                continue;
            }

            if ($stmt instanceof Return_) {
                if ($stmt->expr !== null) {
                    $this->collectUnkeyedLimitsInExpr($stmt->expr, $env, $hits);
                }

                return ['env' => $env, 'terminated' => true];
            }

            if ($stmt instanceof Break_) {
                if ($breakEnvs !== null) {
                    $breakEnvs[] = $env;
                }

                return ['env' => $env, 'terminated' => true];
            }

            if ($stmt instanceof Continue_) {
                return ['env' => $env, 'terminated' => true];
            }

            if ($stmt instanceof Expression) {
                $expr = $stmt->expr;
                if ($expr instanceof Throw_ || $expr instanceof Exit_) {
                    return ['env' => $env, 'terminated' => true];
                }

                if ($expr instanceof Assign && $expr->var instanceof Variable && is_string($expr->var->name)) {
                    $varName = $expr->var->name;
                    $info = $this->classifyLimitExpr($expr->expr, $env);
                    if ($info['kind'] === 'keyed') {
                        $env[$varName] = [
                            'state' => 'keyed',
                            'line' => $info['line'],
                            'method' => $info['method'],
                        ];
                    } elseif ($info['kind'] === 'unkeyed') {
                        $env[$varName] = [
                            'state' => 'unkeyed',
                            'line' => $info['line'],
                            'method' => $info['method'],
                        ];
                    } else {
                        unset($env[$varName]);
                    }
                } elseif ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
                    $chain = $this->flattenLimitChain($expr);
                    if ($chain['root'] instanceof Variable && is_string($chain['root']->name) && $chain['hasBy']) {
                        $env[$chain['root']->name] = [
                            'state' => 'keyed',
                            'line' => $expr->getStartLine(),
                            'method' => '',
                        ];
                    }
                }
                continue;
            }

            if ($stmt instanceof If_) {
                $baseEnv = $env;
                $liveEnvs = [];

                $ifRes = $this->walkClosureLimitStmts($stmt->stmts, $baseEnv, $hits, $breakEnvs);
                if (!$ifRes['terminated']) {
                    $liveEnvs[] = $ifRes['env'];
                }

                foreach ($stmt->elseifs as $elseif) {
                    if ($elseif instanceof ElseIf_) {
                        $eiRes = $this->walkClosureLimitStmts($elseif->stmts, $baseEnv, $hits, $breakEnvs);
                        if (!$eiRes['terminated']) {
                            $liveEnvs[] = $eiRes['env'];
                        }
                    }
                }

                if ($stmt->else !== null) {
                    $elseRes = $this->walkClosureLimitStmts($stmt->else->stmts, $baseEnv, $hits, $breakEnvs);
                    if (!$elseRes['terminated']) {
                        $liveEnvs[] = $elseRes['env'];
                    }
                } else {
                    $liveEnvs[] = $baseEnv;
                }

                if ($liveEnvs === []) {
                    return ['env' => $baseEnv, 'terminated' => true];
                }

                $env = $this->mergeLimitEnvs($liveEnvs);
                continue;
            }

            if ($stmt instanceof TryCatch) {
                $baseEnv = $env;
                $tryRes = $this->walkClosureLimitStmts($stmt->stmts, $baseEnv, $hits, $breakEnvs);
                $liveEnvs = [];
                $allEnvs = [$baseEnv, $tryRes['env']];

                if (!$tryRes['terminated']) {
                    $liveEnvs[] = $tryRes['env'];
                }

                $catchStartEnv = $this->mergeLimitEnvs([$baseEnv, $tryRes['env']]);
                foreach ($stmt->catches as $catch) {
                    $catchRes = $this->walkClosureLimitStmts($catch->stmts, $catchStartEnv, $hits, $breakEnvs);
                    $allEnvs[] = $catchRes['env'];
                    if (!$catchRes['terminated']) {
                        $liveEnvs[] = $catchRes['env'];
                    }
                }

                if ($stmt->finally !== null) {
                    if ($liveEnvs === []) {
                        $this->walkClosureLimitStmts($stmt->finally->stmts, $this->mergeLimitEnvs($allEnvs), $hits, $breakEnvs);

                        return ['env' => $baseEnv, 'terminated' => true];
                    }
                    $finallyRes = $this->walkClosureLimitStmts($stmt->finally->stmts, $this->mergeLimitEnvs($liveEnvs), $hits, $breakEnvs);
                    if ($finallyRes['terminated']) {
                        return ['env' => $finallyRes['env'], 'terminated' => true];
                    }
                    $env = $finallyRes['env'];
                } else {
                    if ($liveEnvs === []) {
                        return ['env' => $baseEnv, 'terminated' => true];
                    }
                    $env = $this->mergeLimitEnvs($liveEnvs);
                }
                continue;
            }

            if ($stmt instanceof Switch_) {
                $baseEnv = $env;
                $hasDefault = false;
                $liveEnvs = [];
                $switchBreakEnvs = [];
                $fallthroughEnv = null;

                foreach ($stmt->cases as $case) {
                    if ($case->cond === null) {
                        $hasDefault = true;
                    }
                    $caseStartEnv = $fallthroughEnv !== null
                        ? $this->mergeLimitEnvs([$baseEnv, $fallthroughEnv])
                        : $baseEnv;
                    $caseRes = $this->walkClosureLimitStmts($case->stmts, $caseStartEnv, $hits, $switchBreakEnvs);
                    if (!$caseRes['terminated']) {
                        $fallthroughEnv = $caseRes['env'];
                    } else {
                        $fallthroughEnv = null;
                    }
                }

                if ($fallthroughEnv !== null) {
                    $liveEnvs[] = $fallthroughEnv;
                }
                foreach ($switchBreakEnvs as $bEnv) {
                    $liveEnvs[] = $bEnv;
                }
                if (!$hasDefault) {
                    $liveEnvs[] = $baseEnv;
                }

                if ($liveEnvs === []) {
                    return ['env' => $baseEnv, 'terminated' => true];
                }

                $env = $this->mergeLimitEnvs($liveEnvs);
                continue;
            }

            if ($stmt instanceof Foreach_ || $stmt instanceof For_ || $stmt instanceof While_) {
                $baseEnv = $env;
                $loopBreakEnvs = [];
                $loopRes = $this->walkClosureLimitStmts($stmt->stmts, $baseEnv, $hits, $loopBreakEnvs);
                $liveEnvs = [$baseEnv];
                if (!$loopRes['terminated']) {
                    $liveEnvs[] = $loopRes['env'];
                }
                foreach ($loopBreakEnvs as $bEnv) {
                    $liveEnvs[] = $bEnv;
                }
                $env = $this->mergeLimitEnvs($liveEnvs);
                continue;
            }

            if ($stmt instanceof Do_) {
                $baseEnv = $env;
                $loopBreakEnvs = [];
                $loopRes = $this->walkClosureLimitStmts($stmt->stmts, $baseEnv, $hits, $loopBreakEnvs);
                $liveEnvs = [];
                if (!$loopRes['terminated']) {
                    $liveEnvs[] = $loopRes['env'];
                }
                foreach ($loopBreakEnvs as $bEnv) {
                    $liveEnvs[] = $bEnv;
                }
                if ($liveEnvs === []) {
                    return ['env' => $baseEnv, 'terminated' => true];
                }
                $env = $this->mergeLimitEnvs($liveEnvs);
            }
        }

        return ['env' => $env, 'terminated' => false];
    }

    /**
     * Merges reachable variable environments conservatively:
     * a variable is `'unkeyed'` if ANY reachable path leaves it unkeyed,
     * `'keyed'` only if ALL reachable paths leave it keyed, otherwise `'unknown'` (omitted).
     *
     * @param list<array<string, array{state: string, line: int, method: string}>> $envs
     * @return array<string, array{state: string, line: int, method: string}>
     */
    private function mergeLimitEnvs(array $envs): array
    {
        if ($envs === []) {
            return [];
        }
        if (count($envs) === 1) {
            return $envs[0];
        }

        $allVars = [];
        foreach ($envs as $env) {
            foreach ($env as $varName => $_) {
                $allVars[$varName] = true;
            }
        }

        $merged = [];
        foreach (array_keys($allVars) as $varName) {
            $unkeyedEntry = null;
            $allKeyed = true;

            foreach ($envs as $env) {
                $entry = $env[$varName] ?? null;
                if ($entry === null) {
                    $allKeyed = false;
                    continue;
                }
                if ($entry['state'] === 'unkeyed') {
                    if ($unkeyedEntry === null) {
                        $unkeyedEntry = $entry;
                    }
                    $allKeyed = false;
                } elseif ($entry['state'] !== 'keyed') {
                    $allKeyed = false;
                }
            }

            if ($unkeyedEntry !== null) {
                $merged[$varName] = $unkeyedEntry;
            } elseif ($allKeyed) {
                $merged[$varName] = ['state' => 'keyed', 'line' => 0, 'method' => ''];
            }
        }

        return $merged;
    }

    /**
     * @param array<string, array{state: string, line: int, method: string}> $env
     * @param list<array{line: int, method: string}> $hits
     */
    private function collectUnkeyedLimitsInExpr(Expr $expr, array $env, array &$hits): void
    {
        if ($expr instanceof Assign) {
            $this->collectUnkeyedLimitsInExpr($expr->expr, $env, $hits);

            return;
        }

        if ($expr instanceof Array_) {
            foreach ($expr->items as $item) {
                if ($item !== null) {
                    $this->collectUnkeyedLimitsInExpr($item->value, $env, $hits);
                }
            }

            return;
        }

        if ($expr instanceof Ternary) {
            if ($expr->if !== null) {
                $this->collectUnkeyedLimitsInExpr($expr->if, $env, $hits);
            } else {
                $this->collectUnkeyedLimitsInExpr($expr->cond, $env, $hits);
            }
            $this->collectUnkeyedLimitsInExpr($expr->else, $env, $hits);

            return;
        }

        if ($expr instanceof Coalesce) {
            $this->collectUnkeyedLimitsInExpr($expr->left, $env, $hits);
            $this->collectUnkeyedLimitsInExpr($expr->right, $env, $hits);

            return;
        }

        if ($expr instanceof Match_) {
            foreach ($expr->arms as $arm) {
                $this->collectUnkeyedLimitsInExpr($arm->body, $env, $hits);
            }

            return;
        }

        $info = $this->classifyLimitExpr($expr, $env);
        if ($info['kind'] === 'unkeyed') {
            $hits[] = [
                'line' => $info['line'],
                'method' => $info['method'],
            ];
        }
    }

    /**
     * Classifies an expression as `'keyed'`, `'unkeyed'`, or `'unknown'`.
     *
     * @param array<string, array{state: string, line: int, method: string}> $env
     * @return array{kind: string, line: int, method: string}
     */
    private function classifyLimitExpr(Expr $expr, array $env): array
    {
        $chain = $this->flattenLimitChain($expr);
        $root = $chain['root'];
        $hasBy = $chain['hasBy'];

        if ($root instanceof Ternary) {
            if ($hasBy) {
                return ['kind' => 'keyed', 'line' => $expr->getStartLine(), 'method' => ''];
            }
            $left = $root->if !== null
                ? $this->classifyLimitExpr($root->if, $env)
                : $this->classifyLimitExpr($root->cond, $env);
            $right = $this->classifyLimitExpr($root->else, $env);
            if ($left['kind'] === 'unkeyed') {
                return $left;
            }
            if ($right['kind'] === 'unkeyed') {
                return $right;
            }
            if ($left['kind'] === 'keyed' && $right['kind'] === 'keyed') {
                return ['kind' => 'keyed', 'line' => $expr->getStartLine(), 'method' => ''];
            }

            return ['kind' => 'unknown', 'line' => $expr->getStartLine(), 'method' => ''];
        }

        if ($root instanceof Coalesce) {
            if ($hasBy) {
                return ['kind' => 'keyed', 'line' => $expr->getStartLine(), 'method' => ''];
            }
            $left = $this->classifyLimitExpr($root->left, $env);
            $right = $this->classifyLimitExpr($root->right, $env);
            if ($left['kind'] === 'unkeyed') {
                return $left;
            }
            if ($right['kind'] === 'unkeyed') {
                return $right;
            }
            if ($left['kind'] === 'keyed' && $right['kind'] === 'keyed') {
                return ['kind' => 'keyed', 'line' => $expr->getStartLine(), 'method' => ''];
            }

            return ['kind' => 'unknown', 'line' => $expr->getStartLine(), 'method' => ''];
        }

        if ($root instanceof Match_) {
            if ($hasBy) {
                return ['kind' => 'keyed', 'line' => $expr->getStartLine(), 'method' => ''];
            }
            $allKeyed = $root->arms !== [];
            foreach ($root->arms as $arm) {
                $armInfo = $this->classifyLimitExpr($arm->body, $env);
                if ($armInfo['kind'] === 'unkeyed') {
                    return $armInfo;
                }
                if ($armInfo['kind'] !== 'keyed') {
                    $allKeyed = false;
                }
            }

            return ['kind' => $allKeyed ? 'keyed' : 'unknown', 'line' => $expr->getStartLine(), 'method' => ''];
        }

        if ($root instanceof Array_) {
            $hasItems = false;
            $allKeyed = true;
            foreach ($root->items as $item) {
                if ($item === null) {
                    continue;
                }
                $hasItems = true;
                $itemInfo = $this->classifyLimitExpr($item->value, $env);
                if ($itemInfo['kind'] === 'unkeyed') {
                    return $itemInfo;
                }
                if ($itemInfo['kind'] !== 'keyed') {
                    $allKeyed = false;
                }
            }

            return ['kind' => ($hasItems && $allKeyed) ? 'keyed' : 'unknown', 'line' => $expr->getStartLine(), 'method' => ''];
        }

        if ($root instanceof StaticCall && $root->class instanceof Name && $root->name instanceof Identifier) {
            $classShort = strtolower($root->class->getLast());
            $methodRaw = $root->name->toString();
            $methodLower = strtolower($methodRaw);

            if ($classShort === 'limit') {
                if ($methodLower === 'none') {
                    return ['kind' => 'unknown', 'line' => $root->getStartLine(), 'method' => $methodRaw];
                }
                if (in_array($methodLower, self::LIMIT_FACTORY_METHODS, true)) {
                    return [
                        'kind' => $hasBy ? 'keyed' : 'unkeyed',
                        'line' => $root->getStartLine(),
                        'method' => $methodRaw,
                    ];
                }
            }
        }

        if ($root instanceof Variable && is_string($root->name)) {
            $entry = $env[$root->name] ?? null;
            if ($entry !== null) {
                if ($entry['state'] === 'keyed') {
                    return ['kind' => 'keyed', 'line' => $expr->getStartLine(), 'method' => ''];
                }
                if ($entry['state'] === 'unkeyed') {
                    if ($hasBy) {
                        return ['kind' => 'keyed', 'line' => $expr->getStartLine(), 'method' => $entry['method']];
                    }

                    return [
                        'kind' => 'unkeyed',
                        'line' => $expr->getStartLine(),
                        'method' => $entry['method'],
                    ];
                }
            }
        }

        return ['kind' => 'unknown', 'line' => $expr->getStartLine(), 'method' => ''];
    }

    /**
     * @return array{root: Expr, hasBy: bool}
     */
    private function flattenLimitChain(Expr $expr): array
    {
        $hasBy = false;
        $cur = $expr;

        while ($cur instanceof MethodCall || $cur instanceof NullsafeMethodCall) {
            if ($cur->name instanceof Identifier && strtolower($cur->name->toString()) === 'by') {
                $hasBy = true;
            }
            $cur = $cur->var;
        }

        return ['root' => $cur, 'hasBy' => $hasBy];
    }
}
