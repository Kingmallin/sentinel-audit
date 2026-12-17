<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\AttributeGroup;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BinaryOp\Coalesce;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\NullsafePropertyFetch;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Do_;
use PhpParser\Node\Stmt\Expression;
use PhpParser\Node\Stmt\For_;
use PhpParser\Node\Stmt\Foreach_;
use PhpParser\Node\Stmt\Function_;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\Return_;
use PhpParser\Node\Stmt\Switch_;
use PhpParser\Node\Stmt\TryCatch;
use PhpParser\Node\Stmt\While_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpSymbolIndex;

/**
 * Detects Inertia.js prop over-exposure of raw Eloquent models/collections and
 * Livewire security flaws: client-tamperable public properties lacking #[Locked]
 * and unprotected public action methods performing model mutations without authorization.
 */
final class LaravelInertiaLivewireRule extends AbstractRule
{
    /** @var list<string> */
    private const SENSITIVE_LIVEWIRE_PROPS = [
        'userid', 'user_id',
        'tenantid', 'tenant_id',
        'role', 'roles',
        'isadmin', 'is_admin',
        'price', 'amount', 'total', 'discount',
        'orderid', 'order_id',
        'accountid', 'account_id',
        'ownerid', 'owner_id',
        'permissions',
    ];

    /** @var list<string> */
    private const LIVEWIRE_LIFECYCLE_EXACT = [
        'mount', 'boot', 'booted', 'render',
        'rules', 'messages', 'validationattributes', 'listeners',
        'querystring', 'paginationview', 'paginationsimpleview',
        'exception', 'placeholder',
    ];

    /** @var list<string> */
    private const LIVEWIRE_LIFECYCLE_PREFIXES = [
        'hydrate', 'dehydrate', 'updating', 'updated', 'rendering', 'rendered',
    ];

    /** @var list<string> */
    private const NARROWING_METHODS = [
        'only', 'select', 'selectraw', 'addselect', 'pluck', 'tosafearray', 'makehidden', 'setvisible',
        'map', 'transform', 'count', 'exists', 'doesntexist',
        'sum', 'avg', 'min', 'max', 'value', 'id', 'getkey', 'getauthidentifier',
    ];

    /** @var list<string> */
    private const RAW_MODEL_QUERY_METHODS = [
        'all', 'get', 'find', 'findorfail', 'first', 'firstorfail',
        'paginate', 'simplepaginate', 'cursorpaginate',
    ];

    /** @var list<string> */
    private const PASSTHROUGH_RAW_METHODS = [
        'load', 'loadmissing', 'loadcount', 'loadsum', 'toarray', 'tojson',
        'withquerystring', 'appends', 'append', 'setappends', 'makevisible',
        'refresh', 'fresh', 'withpath', 'fragment', 'values', 'sortby',
        'sortbydesc', 'reverse', 'take', 'slice', 'filter', 'reject',
        'unique', 'tap', 'setattribute', 'mergecasts',
    ];

    /** @var list<string> */
    private const QUERY_BUILDER_METHODS = [
        'query', 'where', 'orwhere', 'wherein', 'wherenotin', 'wherenull', 'wherenotnull',
        'wherehas', 'orwherehas', 'wherebetween', 'wheredate', 'wherecolumn', 'with',
        'without', 'withcount', 'orderby', 'orderbydesc', 'latest', 'oldest', 'limit',
        'offset', 'skip', 'take', 'when', 'unless', 'scopes', 'withoutglobalscope',
        'withoutglobalscopes', 'withtrashed', 'onlytrashed', 'join', 'leftjoin',
    ];

    /** @var list<string> */
    private const RELATION_PROPERTY_NAMES = [
        'user', 'users', 'account', 'accounts', 'customer', 'customers',
        'order', 'orders', 'invoice', 'invoices', 'payment', 'payments',
        'subscription', 'subscriptions', 'tenant', 'tenants',
        'organization', 'organizations', 'team', 'teams', 'member', 'members',
        'employee', 'employees', 'patient', 'patients', 'student', 'students',
        'client', 'clients', 'profile', 'profiles', 'company', 'companies',
        'post', 'posts', 'project', 'projects', 'document', 'documents',
        'ticket', 'tickets', 'lead', 'leads', 'contact', 'contacts',
        'product', 'products', 'comment', 'comments', 'record', 'records',
        'roles', 'permissions', 'tokens', 'notifications', 'messages',
        'transactions', 'sessions', 'items', 'addresses', 'cards',
        'owner', 'author', 'creator', 'manager', 'parent', 'children',
        'attachments', 'files', 'bookings', 'appointments', 'entries',
    ];

    /** @var list<string> */
    private const NON_MODEL_STATIC_CLASSES = [
        'config', 'cache', 'session', 'cookie', 'storage', 'file', 'arr', 'str',
        'route', 'request', 'response', 'redirect', 'view', 'gate', 'validator',
        'log', 'event', 'bus', 'queue', 'mail', 'notification', 'broadcast',
        'db', 'schema', 'artisan', 'http', 'url', 'lang', 'app', 'carbon',
        'date', 'inertia', 'livewire', 'collection', 'ratelimiter', 'hash',
        'crypt', 'password', 'auth', 'vite', 'collect', 'env',
    ];

    /** @var list<string> */
    private const KNOWN_MODEL_SHORT_NAMES = [
        'user', 'account', 'customer', 'order', 'invoice', 'payment',
        'subscription', 'tenant', 'organization', 'team', 'member',
        'employee', 'patient', 'student', 'client', 'profile', 'company',
        'admin', 'post', 'project', 'document', 'ticket', 'lead', 'contact',
        'product', 'comment', 'record', 'model',
    ];

    /** @var list<string> */
    private const SAFE_TYPE_SUFFIXES = [
        'resource', 'data', 'dto', 'viewmodel', 'presenter', 'transformer',
        'service', 'repository', 'request', 'controller', 'policy', 'action',
        'manager', 'factory', 'helper', 'guard', 'provider', 'form', 'collection',
    ];

    /** @var list<string> */
    private const MUTATION_METHODS = [
        'delete', 'forcedelete', 'update', 'save',
    ];

    private const LIVEWIRE_AUTHZ_REGEX = '/->authorize\s*\(|\bGate::|\->can\s*\(|\->cannot\s*\(|\babort\s*\(\s*(?:401|403)\b|\babort_if\s*\(|\babort_unless\s*\(|\bPolicy\b|AuthorizationException|AccessDeniedException|->where\s*\(\s*[\'"](?:user_id|owner_id|tenant_id|account_id)[\'"]\s*,\s*(?:auth\(\)->id\(\)|Auth::id\(\)|auth\(\)->user\(\)->id)/i';

    public function id(): string
    {
        return 'LARAVEL_INERTIA_LIVEWIRE';
    }

    public function title(): string
    {
        return 'Laravel Inertia prop over-exposure or Livewire tamperable property / unprotected action';
    }

    public function description(): string
    {
        return 'Detects raw Eloquent models/collections serialized into Inertia props, Livewire public properties vulnerable to client tampering without #[Locked], and Livewire public mutating actions lacking authorization checks.';
    }

    public function category(): Category
    {
        return Category::phpLaravel();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-200';
    }

    public function owasp(): ?string
    {
        return 'A01:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->language !== 'php') {
            return false;
        }

        return stripos($target->content, 'Inertia') !== false
            || stripos($target->content, 'Livewire') !== false;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $findings = [];
        $finder = new NodeFinder();

        if (stripos($target->content, 'Inertia') !== false) {
            $this->analyzeInertia($ast, $target, $context, $finder, $findings);
        }

        if (stripos($target->content, 'Livewire') !== false) {
            $this->analyzeLivewire($ast, $target, $context, $finder, $findings);
        }

        return $this->deduplicateFindings($findings);
    }

    /**
     * @param list<Node> $ast
     * @param list<Finding> $findings
     */
    private function analyzeInertia(
        array $ast,
        ScanTarget $target,
        ScanContext $context,
        NodeFinder $finder,
        array &$findings
    ): void {
        $isInertiaMiddlewareFile = stripos($target->content, 'HandleInertiaRequests') !== false
            || preg_match('/use\s+Inertia\\\\Middleware\b/i', $target->content) === 1;

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $node = $scope['node'];
            $stmts = $node === null ? $this->extractTopLevelOnlyStmts($scope['stmts']) : $scope['stmts'];
            if ($stmts === []) {
                continue;
            }
            [$rawModelVars, $builderVars] = $this->collectRawModelVars($node, $stmts, $context);

            // 1. Inertia::render('Page', $props) and Inertia::share(...)
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $cls = strtolower($call->class->getLast());
                $method = strtolower($call->name->toString());
                if ($cls !== 'inertia') {
                    continue;
                }

                $args = $call->getArgs();
                if ($method === 'render' && isset($args[1])) {
                    $this->inspectInertiaPropsExpr($args[1]->value, $rawModelVars, $builderVars, $target, $context, $findings, 'Inertia::render()');
                } elseif ($method === 'share') {
                    if (isset($args[1])) {
                        $this->inspectInertiaPropsExpr($args[1]->value, $rawModelVars, $builderVars, $target, $context, $findings, 'Inertia::share()');
                    } elseif (isset($args[0])) {
                        $this->inspectInertiaPropsExpr($args[0]->value, $rawModelVars, $builderVars, $target, $context, $findings, 'Inertia::share()');
                    }
                }
            }

            // 2. inertia('Page', $props) helper function
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name || strtolower($call->name->toString()) !== 'inertia') {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $args = $call->getArgs();
                if (isset($args[1])) {
                    $this->inspectInertiaPropsExpr($args[1]->value, $rawModelVars, $builderVars, $target, $context, $findings, 'inertia()');
                }
            }

            // 2b. Chained Inertia::render('Show')->with('user', $user) / ->with(['user' => $user]) / inertia()->render(...)
            $inertiaRespVars = [];
            foreach ($finder->findInstanceOf($stmts, Assign::class) as $assign) {
                if ($assign->var instanceof Variable && is_string($assign->var->name) && $this->isInertiaResponseExpr($assign->expr, $inertiaRespVars)) {
                    $inertiaRespVars[$assign->var->name] = true;
                }
            }
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                if ($method === 'with' && $this->isInertiaResponseExpr($call->var, $inertiaRespVars)) {
                    $args = $call->getArgs();
                    if (isset($args[1])) {
                        $this->inspectInertiaPropsExpr($args[1]->value, $rawModelVars, $builderVars, $target, $context, $findings, 'Inertia::render()->with()');
                    } elseif (isset($args[0])) {
                        $this->inspectInertiaPropsExpr($args[0]->value, $rawModelVars, $builderVars, $target, $context, $findings, 'Inertia::render()->with()');
                    }
                } elseif ($method === 'render' && $this->isInertiaHelperExpr($call->var)) {
                    $args = $call->getArgs();
                    if (isset($args[1])) {
                        $this->inspectInertiaPropsExpr($args[1]->value, $rawModelVars, $builderVars, $target, $context, $findings, 'inertia()->render()');
                    }
                }
            }

            // 3. HandleInertiaRequests::share() returned props
            if (
                $isInertiaMiddlewareFile
                && $node instanceof ClassMethod
                && strtolower($node->name->toString()) === 'share'
            ) {
                foreach ($finder->findInstanceOf($stmts, Return_::class) as $ret) {
                    if ($ret->expr !== null) {
                        $this->inspectInertiaPropsExpr($ret->expr, $rawModelVars, $builderVars, $target, $context, $findings, 'HandleInertiaRequests::share()');
                    }
                }
            }
        }
    }

    /**
     * Collects both raw Eloquent model/collection variables and query-builder variables across the scope,
     * recursing into If_/ElseIf_/Else_/TryCatch/Switch_/loop statements.
     *
     * @param list<Node> $stmts
     * @return array{0: array<string, string>, 1: array<string, array{class: string, narrowed: bool}>}
     */
    private function collectRawModelVars(?Node $scopeNode, array $stmts, ScanContext $context): array
    {
        $rawVars = [];
        $builderVars = [];

        if ($scopeNode instanceof ClassMethod || $scopeNode instanceof Function_) {
            foreach ($scopeNode->getParams() as $param) {
                if (!$param->var instanceof Variable || !is_string($param->var->name)) {
                    continue;
                }
                $typeName = PhpSymbolIndex::extractTypeName($param->type);
                if ($typeName !== null && $this->isModelTypeName($typeName)) {
                    $rawVars[$param->var->name] = sprintf('full %s model parameter ($%s)', $this->shortTypeName($typeName), $param->var->name);
                }
            }
        }

        $this->walkRawModelStatements($stmts, $rawVars, $builderVars, $context, false);

        return [$rawVars, $builderVars];
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, string> $rawVars
     * @param array<string, array{class: string, narrowed: bool}> $builderVars
     */
    private function walkRawModelStatements(
        array $stmts,
        array &$rawVars,
        array &$builderVars,
        ScanContext $context,
        bool $inBranch
    ): void {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Expression) {
                if ($stmt->expr instanceof Assign && $stmt->expr->var instanceof Variable && is_string($stmt->expr->var->name)) {
                    $varName = $stmt->expr->var->name;
                    $rhs = $stmt->expr->expr;
                    $label = $this->describeRawModelExpr($rhs, $rawVars, $builderVars, $context);
                    if ($label !== null) {
                        $rawVars[$varName] = $label;
                        unset($builderVars[$varName]);
                    } else {
                        $builderInfo = $this->describeQueryBuilderExpr($rhs, $rawVars, $builderVars, $context);
                        if ($builderInfo !== null) {
                            $builderVars[$varName] = $builderInfo;
                            unset($rawVars[$varName]);
                        } elseif (!$inBranch) {
                            unset($rawVars[$varName]);
                            unset($builderVars[$varName]);
                        }
                    }
                } elseif ($stmt->expr instanceof MethodCall) {
                    // Track in-place narrowing on a query builder variable: $q->select(['id', 'name']);
                    $chain = $this->flattenMethodChain($stmt->expr);
                    if ($chain['root'] instanceof Variable && is_string($chain['root']->name) && isset($builderVars[$chain['root']->name])) {
                        foreach ($chain['methods'] as $mInfo) {
                            if (in_array($mInfo['name'], self::NARROWING_METHODS, true)) {
                                $builderVars[$chain['root']->name]['narrowed'] = true;
                                break;
                            }
                        }
                    }
                }
                continue;
            }

            if ($stmt instanceof If_) {
                $this->walkRawModelStatements($stmt->stmts, $rawVars, $builderVars, $context, true);
                foreach ($stmt->elseifs as $elseif) {
                    $this->walkRawModelStatements($elseif->stmts, $rawVars, $builderVars, $context, true);
                }
                if ($stmt->else !== null) {
                    $this->walkRawModelStatements($stmt->else->stmts, $rawVars, $builderVars, $context, true);
                }
                continue;
            }

            if ($stmt instanceof TryCatch) {
                $this->walkRawModelStatements($stmt->stmts, $rawVars, $builderVars, $context, true);
                foreach ($stmt->catches as $catch) {
                    $this->walkRawModelStatements($catch->stmts, $rawVars, $builderVars, $context, true);
                }
                if ($stmt->finally !== null) {
                    $this->walkRawModelStatements($stmt->finally->stmts, $rawVars, $builderVars, $context, true);
                }
                continue;
            }

            if ($stmt instanceof Switch_) {
                foreach ($stmt->cases as $case) {
                    $this->walkRawModelStatements($case->stmts, $rawVars, $builderVars, $context, true);
                }
                continue;
            }

            if ($stmt instanceof Foreach_ || $stmt instanceof For_ || $stmt instanceof While_ || $stmt instanceof Do_) {
                $this->walkRawModelStatements($stmt->stmts, $rawVars, $builderVars, $context, true);
            }
        }
    }

    /**
     * Recognizes query-builder assignments such as `$q = User::query()`, `$q = User::where(...)`,
     * `$q = $q->where(...)`, or `$q = $request->user()->orders()`.
     *
     * @param array<string, string> $rawVars
     * @param array<string, array{class: string, narrowed: bool}> $builderVars
     * @return array{class: string, narrowed: bool}|null
     */
    private function describeQueryBuilderExpr(Expr $expr, array $rawVars, array $builderVars, ScanContext $context): ?array
    {
        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            if (!$this->isLikelyModelStaticClass($expr->class, $context)) {
                return null;
            }
            $method = strtolower($expr->name->toString());
            if (in_array($method, self::QUERY_BUILDER_METHODS, true)) {
                return ['class' => $expr->class->getLast(), 'narrowed' => false];
            }
            if (in_array($method, ['select', 'selectraw', 'addselect'], true)) {
                return ['class' => $expr->class->getLast(), 'narrowed' => true];
            }

            return null;
        }

        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            $chain = $this->flattenMethodChain($expr);
            $methods = $chain['methods'];
            $root = $chain['root'];
            $narrowed = false;

            foreach ($methods as $mInfo) {
                if (in_array($mInfo['name'], self::RAW_MODEL_QUERY_METHODS, true)) {
                    return null; // Already executed, not a builder
                }
                if (in_array($mInfo['name'], self::NARROWING_METHODS, true)) {
                    $narrowed = true;
                }
            }

            if ($root instanceof StaticCall && $root->class instanceof Name && $root->name instanceof Identifier) {
                if (!$this->isLikelyModelStaticClass($root->class, $context)) {
                    return null;
                }
                $rootMethod = strtolower($root->name->toString());
                if (in_array($rootMethod, self::RAW_MODEL_QUERY_METHODS, true)) {
                    return null;
                }
                if (in_array($rootMethod, ['select', 'selectraw', 'addselect'], true)) {
                    $narrowed = true;
                }

                return ['class' => $root->class->getLast(), 'narrowed' => $narrowed];
            }

            if ($root instanceof Variable && is_string($root->name) && isset($builderVars[$root->name])) {
                return [
                    'class' => $builderVars[$root->name]['class'],
                    'narrowed' => $builderVars[$root->name]['narrowed'] || $narrowed,
                ];
            }

            if ($this->isAuthUserChainStart($root, $methods) && count($methods) >= 2) {
                return ['class' => 'User relation', 'narrowed' => $narrowed];
            }

            if ($root instanceof Variable && is_string($root->name) && isset($rawVars[$root->name]) && $methods !== []) {
                $firstM = $methods[0]['name'];
                if (in_array($firstM, self::RELATION_PROPERTY_NAMES, true)) {
                    return ['class' => ucfirst($firstM), 'narrowed' => $narrowed];
                }
            }
        }

        return null;
    }

    /**
     * @param array<string, string> $rawModelVars
     * @param array<string, array{class: string, narrowed: bool}> $builderVars
     * @param list<Finding> $findings
     */
    private function inspectInertiaPropsExpr(
        Expr $expr,
        array $rawModelVars,
        array $builderVars,
        ScanTarget $target,
        ScanContext $context,
        array &$findings,
        string $sinkLabel
    ): void {
        // Handle `array_merge(parent::share($request), [...])`
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return;
            }
            $fn = strtolower($expr->name->toString());
            if ($fn === 'array_merge') {
                foreach ($expr->getArgs() as $arg) {
                    $this->inspectInertiaPropsExpr($arg->value, $rawModelVars, $builderVars, $target, $context, $findings, $sinkLabel);
                }

                return;
            }

            if ($fn === 'compact') {
                foreach ($expr->getArgs() as $arg) {
                    if ($arg->value instanceof String_ && isset($rawModelVars[$arg->value->value])) {
                        $line = $arg->value->getStartLine();
                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                '%s exposes unnarrowed model/collection "$%s" (%s) via compact() to client-side Inertia page props, risking leakage of hidden attributes, PII, or internal columns.',
                                $sinkLabel,
                                $arg->value->value,
                                $rawModelVars[$arg->value->value]
                            ),
                            'Project only required fields via ->only([...]), ->select([...]), an API Resource (*Resource::make/::collection), or a typed DTO (*Data::from) before passing to Inertia.',
                            $line,
                            $target->lineAt($line),
                            Severity::high()
                        );
                    }
                }

                return;
            }
        }

        if ($expr instanceof Array_) {
            foreach ($expr->items as $item) {
                if ($item === null) {
                    continue;
                }
                if ($item->unpack) {
                    $this->inspectInertiaPropsExpr($item->value, $rawModelVars, $builderVars, $target, $context, $findings, $sinkLabel);
                    continue;
                }

                $propName = $item->key instanceof String_ ? $item->key->value : null;
                if ($item->value instanceof Array_) {
                    $this->inspectInertiaPropsExpr($item->value, $rawModelVars, $builderVars, $target, $context, $findings, $sinkLabel);
                    continue;
                }

                $rawLabel = $this->describeRawModelExpr($item->value, $rawModelVars, $builderVars, $context);
                if ($rawLabel !== null) {
                    $line = $item->value->getStartLine();
                    $keyDesc = $propName !== null ? sprintf('prop "%s"', $propName) : 'Inertia prop';
                    $findings[] = $this->finding(
                        $target,
                        sprintf(
                            '%s passes unnarrowed %s into %s, exposing full Eloquent model/collection attributes in client-side Inertia JSON payloads.',
                            $sinkLabel,
                            $rawLabel,
                            $keyDesc
                        ),
                        'Narrow props with ->only([...]), ->select([...]), a Laravel Resource (*Resource::make/::collection), DTO (*Data::from), or an explicit array of safe fields.',
                        $line,
                        $target->lineAt($line),
                        Severity::high()
                    );
                }
            }

            return;
        }

        // Direct non-array expression passed as props (e.g. Inertia::render('Page', $user))
        $rawLabel = $this->describeRawModelExpr($expr, $rawModelVars, $builderVars, $context);
        if ($rawLabel !== null) {
            $line = $expr->getStartLine();
            $findings[] = $this->finding(
                $target,
                sprintf('%s passes unnarrowed %s directly as Inertia props, risking sensitive attribute exposure in serialized page JSON.', $sinkLabel, $rawLabel),
                'Use ->only([...]), ->select([...]), an API Resource, or an explicit array of allowed fields instead of serializing raw models.',
                $line,
                $target->lineAt($line),
                Severity::high()
            );
        }
    }

    /**
     * Returns a short description if $expr evaluates to a raw/unnarrowed Eloquent model or collection,
     * or null if it is safely narrowed (Resource, DTO, ->only, ->select, scalar property, literal array).
     *
     * @param array<string, string> $rawModelVars
     * @param array<string, array{class: string, narrowed: bool}> $builderVars
     */
    private function describeRawModelExpr(Expr $expr, array $rawModelVars, array $builderVars, ScanContext $context): ?string
    {
        if ($this->isExplicitlySafeExpr($expr)) {
            return null;
        }

        // Relation property fetches on raw models: `$request->user()->orders`, `auth()->user()->invoices`, `$user->roles`
        if ($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) {
            if ($expr->name instanceof Identifier) {
                $propLower = strtolower($expr->name->toString());
                if (in_array($propLower, self::RELATION_PROPERTY_NAMES, true)) {
                    $ownerLabel = $this->describeRawModelExpr($expr->var, $rawModelVars, $builderVars, $context);
                    if ($ownerLabel !== null) {
                        return sprintf('%s->%s relation', $ownerLabel, $expr->name->toString());
                    }
                }
            }

            return null;
        }

        if ($expr instanceof ArrowFunction) {
            return $this->describeRawModelExpr($expr->expr, $rawModelVars, $builderVars, $context);
        }

        if ($expr instanceof Closure) {
            $finder = new NodeFinder();
            foreach ($finder->findInstanceOf($expr->stmts, Return_::class) as $ret) {
                if ($ret->expr !== null) {
                    $res = $this->describeRawModelExpr($ret->expr, $rawModelVars, $builderVars, $context);
                    if ($res !== null) {
                        return $res;
                    }
                }
            }

            return null;
        }

        if ($expr instanceof Ternary) {
            $ifRes = $expr->if !== null
                ? $this->describeRawModelExpr($expr->if, $rawModelVars, $builderVars, $context)
                : $this->describeRawModelExpr($expr->cond, $rawModelVars, $builderVars, $context);
            if ($ifRes !== null) {
                return $ifRes;
            }

            return $this->describeRawModelExpr($expr->else, $rawModelVars, $builderVars, $context);
        }

        if ($expr instanceof Coalesce) {
            $left = $this->describeRawModelExpr($expr->left, $rawModelVars, $builderVars, $context);
            if ($left !== null) {
                return $left;
            }

            return $this->describeRawModelExpr($expr->right, $rawModelVars, $builderVars, $context);
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            return $rawModelVars[$expr->name] ?? null;
        }

        // Raw Auth::user() or Model::all() / Model::get() / Model::find(...)
        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return null;
            }
            $cls = $expr->class->getLast();
            $lowerCls = strtolower($cls);
            $method = strtolower($expr->name->toString());

            if ($lowerCls === 'auth' && $method === 'user') {
                return 'Auth::user()';
            }

            if ($this->isLikelyModelStaticClass($expr->class, $context) && in_array($method, self::RAW_MODEL_QUERY_METHODS, true)) {
                $args = $expr->getArgs();
                // Allow explicit column list (`User::all(['id', 'name'])`) or single-string key lookup (`Setting::get('site_name')`)
                if ($method === 'all' && isset($args[0]) && $args[0]->value instanceof Array_) {
                    return null;
                }
                if ($method === 'get' && isset($args[0]) && ($args[0]->value instanceof Array_ || $args[0]->value instanceof String_)) {
                    return null;
                }

                return sprintf('%s::%s()', $cls, $expr->name->toString());
            }

            return null;
        }

        // Method call chains: $request->user(), auth()->user(), User::with(...)->get(), $q->get(), ->load(), ->toArray(), ->withQueryString(), ->through(), ->appends()
        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            $chain = $this->flattenMethodChain($expr);
            $methods = $chain['methods'];

            // Any narrowing method anywhere in the chain makes it safe
            foreach ($methods as $mInfo) {
                if (in_array($mInfo['name'], self::NARROWING_METHODS, true)) {
                    return null;
                }
                // `->get(['id', 'name'])` / `->get('name')` / `->first(['id', 'name'])` with explicit columns is safe
                if (
                    in_array($mInfo['name'], ['get', 'first', 'firstorfail'], true)
                    && isset($mInfo['args'][0])
                    && ($mInfo['args'][0]->value instanceof Array_ || ($mInfo['name'] === 'get' && $mInfo['args'][0]->value instanceof String_))
                ) {
                    return null;
                }
                // `->through(fn ($u) => ...)` is safe ONLY if the callback narrows the model
                if ($mInfo['name'] === 'through' && isset($mInfo['args'][0])) {
                    if ($this->throughCallbackNarrowsModel($mInfo['args'][0]->value, $rawModelVars, $builderVars, $context)) {
                        return null;
                    }
                }
            }

            $root = $chain['root'];

            // Static root narrowing call (e.g. User::select(['id', 'name'])->get(), User::pluck('email'))
            if ($root instanceof StaticCall && $root->name instanceof Identifier) {
                if (in_array(strtolower($root->name->toString()), self::NARROWING_METHODS, true)) {
                    return null;
                }
            }

            // Locate the last query-execution method or passthrough/through tail in the chain
            $last = $methods[count($methods) - 1]['name'] ?? '';
            $isPassthroughTail = in_array($last, self::PASSTHROUGH_RAW_METHODS, true) || $last === 'through';

            // 1. `$request->user()` / `auth()->user()` / `Auth::guard(...)->user()` (optionally followed by ->load()/->toArray()/etc.)
            if ($this->isAuthUserChainStart($root, $methods)) {
                if ($last === 'user') {
                    return '$request->user() / auth()->user()';
                }
                if ($this->allMethodsAfterIndexArePassthrough($methods, $this->indexOfMethod($methods, 'user'))) {
                    return sprintf('$request->user()->%s()', $last);
                }
                // `$request->user()->orders()->get()` / `->paginate()->withQueryString()`
                $qIdx = $this->lastRawQueryMethodIndex($methods);
                if ($qIdx !== null && $this->allMethodsAfterIndexArePassthrough($methods, $qIdx)) {
                    return sprintf('$request->user()->...->%s()', $last);
                }
            }

            // 2. Chained static Eloquent query ending in `->get()`, `->paginate()->withQueryString()`, `->paginate()->appends(...)`, `->paginate()->through(...)`, `->first()->load(...)`, `->get()->toArray()`
            if ($root instanceof StaticCall && $root->class instanceof Name && $root->name instanceof Identifier) {
                $cls = $root->class->getLast();
                $rootMethod = strtolower($root->name->toString());
                if (strtolower($cls) === 'auth' && $rootMethod === 'user') {
                    if ($this->allMethodsAfterIndexArePassthrough($methods, -1)) {
                        return sprintf('Auth::user()->%s()', $last);
                    }
                    $qIdx = $this->lastRawQueryMethodIndex($methods);
                    if ($qIdx !== null && $this->allMethodsAfterIndexArePassthrough($methods, $qIdx)) {
                        return sprintf('Auth::user()->...->%s()', $last);
                    }
                } elseif ($this->isLikelyModelStaticClass($root->class, $context)) {
                    if (in_array($rootMethod, self::RAW_MODEL_QUERY_METHODS, true) && $this->allMethodsAfterIndexArePassthrough($methods, -1)) {
                        return sprintf('%s::%s()->%s()', $cls, $root->name->toString(), $last);
                    }
                    $qIdx = $this->lastRawQueryMethodIndex($methods);
                    if ($qIdx !== null && $this->allMethodsAfterIndexArePassthrough($methods, $qIdx)) {
                        return sprintf('%s::...->%s()', $cls, $last);
                    }
                }
            }

            // 3. Tracked query-builder variable: `$q = User::query(); $q->get()` / `$q->paginate()->withQueryString()`
            if ($root instanceof Variable && is_string($root->name) && isset($builderVars[$root->name])) {
                if (!$builderVars[$root->name]['narrowed']) {
                    $qIdx = $this->lastRawQueryMethodIndex($methods);
                    if ($qIdx !== null && $this->allMethodsAfterIndexArePassthrough($methods, $qIdx)) {
                        return sprintf('%s query ($%s)->%s()', $builderVars[$root->name]['class'], $root->name, $last);
                    }
                }
            }

            // 4. Passthrough or relation query on an already-tracked raw model variable or relation property fetch (`$user->load('roles')`, `$user->toArray()`, `$request->user()->orders->toArray()`, `$user->orders()->get()`)
            $rootLabel = $this->describeRawModelExpr($root, $rawModelVars, $builderVars, $context);
            if ($rootLabel !== null) {
                if ($isPassthroughTail && $this->allMethodsAfterIndexArePassthrough($methods, -1)) {
                    return sprintf('%s->%s()', $rootLabel, $last);
                }
                $qIdx = $this->lastRawQueryMethodIndex($methods);
                if ($qIdx !== null && $this->allMethodsAfterIndexArePassthrough($methods, $qIdx)) {
                    return sprintf('%s->...->%s()', $rootLabel, $last);
                }
            }
        }

        return null;
    }

    /**
     * Checks whether a `->through($callback)` callback narrows the paginated model (e.g. returning an explicit array of scalars or `->only([...])` or a Resource)
     * rather than returning the raw model itself (`fn ($u) => $u`, `fn ($u) => $u->load(...)`, `fn ($u) => $u->toArray()`).
     *
     * @param array<string, string> $rawModelVars
     * @param array<string, array{class: string, narrowed: bool}> $builderVars
     */
    private function throughCallbackNarrowsModel(Expr $callback, array $rawModelVars, array $builderVars, ScanContext $context): bool
    {
        if ($this->isExplicitlySafeExpr($callback)) {
            return true;
        }

        if ($callback instanceof ArrowFunction) {
            $cbRaw = $rawModelVars;
            if (isset($callback->params[0]) && $callback->params[0]->var instanceof Variable && is_string($callback->params[0]->var->name)) {
                $cbRaw[$callback->params[0]->var->name] = 'paginated model ($' . $callback->params[0]->var->name . ')';
            }

            return !$this->exprContainsRawModel($callback->expr, $cbRaw, $builderVars, $context);
        }

        if ($callback instanceof Closure) {
            $cbRaw = $rawModelVars;
            if (isset($callback->params[0]) && $callback->params[0]->var instanceof Variable && is_string($callback->params[0]->var->name)) {
                $cbRaw[$callback->params[0]->var->name] = 'paginated model ($' . $callback->params[0]->var->name . ')';
            }
            $finder = new NodeFinder();
            $returns = $finder->findInstanceOf($callback->stmts, Return_::class);
            if ($returns === []) {
                return false;
            }
            foreach ($returns as $ret) {
                if ($ret->expr !== null && $this->exprContainsRawModel($ret->expr, $cbRaw, $builderVars, $context)) {
                    return false;
                }
            }

            return true;
        }

        return false;
    }

    /**
     * @param array<string, string> $rawModelVars
     * @param array<string, array{class: string, narrowed: bool}> $builderVars
     */
    private function exprContainsRawModel(Expr $expr, array $rawModelVars, array $builderVars, ScanContext $context): bool
    {
        if ($expr instanceof Array_) {
            foreach ($expr->items as $item) {
                if ($item !== null && $this->exprContainsRawModel($item->value, $rawModelVars, $builderVars, $context)) {
                    return true;
                }
            }

            return false;
        }

        return $this->describeRawModelExpr($expr, $rawModelVars, $builderVars, $context) !== null;
    }

    /**
     * @param list<array{name: string, args: list<Node\Arg>}> $methods
     */
    private function isAuthUserChainStart(Expr $root, array $methods): bool
    {
        $userIdx = $this->indexOfMethod($methods, 'user');
        if ($userIdx === null) {
            return false;
        }
        if ($userIdx === 0) {
            return ($root instanceof Variable && is_string($root->name) && stripos($root->name, 'request') !== false)
                || ($root instanceof FuncCall && $root->name instanceof Name && in_array(strtolower($root->name->toString()), ['auth', 'request'], true))
                || ($root instanceof StaticCall && $root->class instanceof Name && strtolower($root->class->getLast()) === 'auth');
        }

        return ($root instanceof FuncCall && $root->name instanceof Name && strtolower($root->name->toString()) === 'auth')
            || ($root instanceof StaticCall && $root->class instanceof Name && strtolower($root->class->getLast()) === 'auth');
    }

    /**
     * @param list<array{name: string, args: list<Node\Arg>}> $methods
     */
    private function indexOfMethod(array $methods, string $name): ?int
    {
        foreach ($methods as $idx => $mInfo) {
            if ($mInfo['name'] === $name) {
                return $idx;
            }
        }

        return null;
    }

    /**
     * @param list<array{name: string, args: list<Node\Arg>}> $methods
     */
    private function lastRawQueryMethodIndex(array $methods): ?int
    {
        $lastIdx = null;
        foreach ($methods as $idx => $mInfo) {
            if (in_array($mInfo['name'], self::RAW_MODEL_QUERY_METHODS, true)) {
                $lastIdx = $idx;
            }
        }

        return $lastIdx;
    }

    /**
     * @param list<array{name: string, args: list<Node\Arg>}> $methods
     */
    private function allMethodsAfterIndexArePassthrough(array $methods, int $index): bool
    {
        $count = count($methods);
        for ($i = $index + 1; $i < $count; $i++) {
            $m = $methods[$i]['name'];
            if (!in_array($m, self::PASSTHROUGH_RAW_METHODS, true) && $m !== 'through') {
                return false;
            }
        }

        return true;
    }

    private function isExplicitlySafeExpr(Expr $expr): bool
    {
        if (
            $expr instanceof String_
            || $expr instanceof Node\Scalar\Int_
            || $expr instanceof Node\Scalar\Float_
            || $expr instanceof Expr\ConstFetch
        ) {
            return true;
        }

        // `new UserResource($user)` / `new UserData(...)`
        if ($expr instanceof New_ && $expr->class instanceof Name) {
            $lower = strtolower($expr->class->getLast());
            foreach (self::SAFE_TYPE_SUFFIXES as $suffix) {
                if (str_ends_with($lower, $suffix)) {
                    return true;
                }
            }
        }

        // `UserResource::make(...)`, `UserResource::collection(...)`, `UserData::from(...)`
        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            $lowerCls = strtolower($expr->class->getLast());
            foreach (self::SAFE_TYPE_SUFFIXES as $suffix) {
                if (str_ends_with($lowerCls, $suffix)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @return array{root: Expr, methods: list<array{name: string, args: list<Node\Arg>}>}
     */
    private function flattenMethodChain(Expr $expr): array
    {
        $methods = [];
        $cur = $expr;

        while ($cur instanceof MethodCall || $cur instanceof NullsafeMethodCall) {
            $name = $cur->name instanceof Identifier ? strtolower($cur->name->toString()) : '';
            $args = (method_exists($cur, 'isFirstClassCallable') && $cur->isFirstClassCallable())
                ? []
                : $cur->getArgs();
            array_unshift($methods, ['name' => $name, 'args' => $args]);
            $cur = $cur->var;
        }

        return ['root' => $cur, 'methods' => $methods];
    }

    /**
     * @param list<Node> $ast
     * @param list<Finding> $findings
     */
    private function analyzeLivewire(
        array $ast,
        ScanTarget $target,
        ScanContext $context,
        NodeFinder $finder,
        array &$findings
    ): void {
        foreach ($finder->findInstanceOf($ast, Class_::class) as $class) {
            if (!$this->isLivewireComponent($class, $target)) {
                continue;
            }

            $className = $class->name !== null ? $class->name->toString() : 'LivewireComponent';
            $classText = $target->sliceLines($class->getStartLine(), $class->getEndLine());
            $classHasValidation = preg_match('/->validate\s*\(|function\s+rules\s*\(|\$rules\s*=/i', $classText) === 1;

            // 1. Public tamperable properties lacking #[Locked] / #[Computed] / #[Validate] / #[Rule]
            foreach ($class->getProperties() as $prop) {
                if (!$prop->isPublic()) {
                    continue;
                }
                if ($this->hasAttribute($prop->attrGroups, ['locked', 'computed', 'validate', 'rule'])) {
                    continue;
                }

                $isArrayTyped = $this->isArrayPropertyType($prop->type);
                $declaredType = PhpSymbolIndex::extractTypeName($prop->type);
                if ($declaredType === null) {
                    $doc = $prop->getDocComment();
                    if ($doc !== null && preg_match('/@var\s+\??([\\\\A-Za-z_][\\\\A-Za-z0-9_]*)/', $doc->getText(), $dm) === 1) {
                        $declaredType = $dm[1];
                    }
                }
                $isModelType = $declaredType !== null && $this->isModelTypeName($declaredType);

                foreach ($prop->props as $propItem) {
                    $propName = $propItem->name->toString();
                    $lowerProp = strtolower($propName);
                    $line = $propItem->getStartLine();
                    $isArrayProp = $isArrayTyped || $propItem->default instanceof Array_;

                    if (in_array($lowerProp, self::SENSITIVE_LIVEWIRE_PROPS, true)) {
                        // Exempt array form-bound properties unless directly used in billing/authz without validation
                        if ($isArrayProp && ($classHasValidation || !$this->isPropUsedInBillingOrAuthz($propName, $classText))) {
                            continue;
                        }
                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                'Livewire component %s exposes sensitive/ownership/billing property "$%s" as public without #[Locked], allowing attackers to tamper with its value in Livewire update requests (CWE-472).',
                                $className,
                                $propName
                            ),
                            sprintf('Add the #[Locked] attribute to "$%s", make it protected/private, or re-derive it server-side from auth() / database records.', $propName),
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                            null,
                            ['component' => $className, 'property' => $propName],
                            'CWE-472'
                        );
                    } elseif ($isModelType) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                'Livewire component %s exposes public model property "$%s" (%s) without #[Locked], enabling client-side state tampering and attribute exposure.',
                                $className,
                                $propName,
                                $this->shortTypeName((string) $declaredType)
                            ),
                            sprintf('Add #[Locked] to "$%s" or store only safe scalar form fields / use a Livewire Form object with strict server-side authorization.', $propName),
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                            null,
                            ['component' => $className, 'property' => $propName, 'type' => $declaredType]
                        );
                    }
                }
            }

            // 2. Public Livewire action methods mutating models without authorization
            foreach ($class->getMethods() as $method) {
                if (!$method->isPublic() || $method->isStatic()) {
                    continue;
                }
                $stmts = $method->getStmts();
                if ($stmts === null || $stmts === []) {
                    continue;
                }
                if ($this->hasAttribute($method->attrGroups, ['computed'])) {
                    continue;
                }

                $methodName = $method->name->toString();
                if ($this->isLivewireLifecycleMethod($methodName)) {
                    continue;
                }

                $mutations = $this->findAllModelMutations($stmts, $finder, $context);
                if ($mutations === []) {
                    continue;
                }

                $methodText = $this->stripPhpComments($target->sliceLines($method->getStartLine(), $method->getEndLine()));
                if (preg_match(self::LIVEWIRE_AUTHZ_REGEX, $methodText) === 1) {
                    continue;
                }
                $varExprs = $this->collectMethodVarExprs($stmts, $finder);
                $unscopedMutation = null;
                foreach ($mutations as $mut) {
                    if (!$this->isAuthUserScopedMutation($mut['node'], $varExprs)) {
                        $unscopedMutation = $mut;
                        break;
                    }
                }
                if ($unscopedMutation === null) {
                    continue;
                }

                $line = $unscopedMutation['line'];
                $findings[] = $this->finding(
                    $target,
                    sprintf(
                        'Livewire public action %s::%s() performs model mutation (%s) without an explicit authorization check (authorize/Gate/can/Policy/abort_if), allowing unauthorized client invocations (CWE-862).',
                        $className,
                        $methodName,
                        $unscopedMutation['label']
                    ),
                    'Authorize the authenticated user at the start of the action via $this->authorize(...), Gate::authorize(...), or ownership-scoped queries before mutating records.',
                    $line,
                    $target->lineAt($line),
                    Severity::high(),
                    null,
                    ['component' => $className, 'method' => $methodName],
                    'CWE-862'
                );
            }
        }
    }

    private function isLivewireComponent(Class_ $class, ScanTarget $target): bool
    {
        if ($class->extends === null) {
            return false;
        }

        $resolved = ltrim(PhpSymbolIndex::resolvedName($class->extends), '\\');
        $lowerResolved = strtolower($resolved);
        if (str_starts_with($lowerResolved, 'livewire\\')) {
            return true;
        }
        if (str_starts_with($lowerResolved, 'illuminate\\view\\')) {
            return false;
        }

        $short = strtolower($class->extends->getLast());
        if ($short === 'component' || str_ends_with($short, 'livewirecomponent')) {
            return preg_match('/use\s+Livewire\\\\(?:Volt\\\\)?Component\b|extends\s+\\\\?Livewire\\\\/i', $target->content) === 1;
        }

        return false;
    }

    /**
     * @param list<AttributeGroup> $attrGroups
     * @param list<string> $names
     */
    private function hasAttribute(array $attrGroups, array $names): bool
    {
        foreach ($attrGroups as $group) {
            foreach ($group->attrs as $attr) {
                $short = strtolower($attr->name->getLast());
                if (in_array($short, $names, true)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function isLivewireLifecycleMethod(string $methodName): bool
    {
        $lower = strtolower($methodName);
        if (str_starts_with($lower, '__')) {
            return true;
        }
        if (in_array($lower, self::LIVEWIRE_LIFECYCLE_EXACT, true)) {
            return true;
        }
        foreach (self::LIVEWIRE_LIFECYCLE_PREFIXES as $prefix) {
            if (str_starts_with($lower, $prefix)) {
                return true;
            }
        }
        if (str_starts_with($lower, 'get') && str_ends_with($lower, 'property') && strlen($lower) > 11) {
            return true;
        }

        return false;
    }

    /**
     * Collects ALL model mutations in a method (in source-line order) so an auth()->user()
     * mutation earlier in the method never hides a subsequent unscoped model mutation.
     *
     * @param list<Node> $stmts
     * @return list<array{node: Node, line: int, label: string}>
     */
    private function findAllModelMutations(array $stmts, NodeFinder $finder, ScanContext $context): array
    {
        $mutations = [];

        foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
            if ($call->class instanceof Name && $call->name instanceof Identifier) {
                $cls = $call->class->getLast();
                $method = strtolower($call->name->toString());
                if ($method === 'destroy' && $this->isLikelyModelStaticClass($call->class, $context)) {
                    $mutations[] = [
                        'node' => $call,
                        'line' => $call->getStartLine(),
                        'label' => $cls . '::destroy()',
                    ];
                }
            }
        }

        foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
            if (!$call->name instanceof Identifier) {
                continue;
            }
            $method = strtolower($call->name->toString());
            if (!in_array($method, self::MUTATION_METHODS, true)) {
                continue;
            }

            // Skip non-model receivers like Storage::disk()->delete() or Cache::...->delete() or $this->form->save()
            $chain = $this->flattenMethodChain($call);
            $root = $chain['root'];
            if ($root instanceof StaticCall && $root->class instanceof Name) {
                if (in_array(strtolower($root->class->getLast()), self::NON_MODEL_STATIC_CLASSES, true)) {
                    continue;
                }
            }
            if ($root instanceof Variable && is_string($root->name)) {
                if (in_array(strtolower($root->name), ['cache', 'session', 'storage', 'cookie', 'redis', 'disk', 'filesystem', 'form'], true)) {
                    continue;
                }
            }
            if ($root instanceof PropertyFetch && $root->var instanceof Variable && $root->var->name === 'this' && $root->name instanceof Identifier) {
                $propLower = strtolower($root->name->toString());
                if (
                    $propLower === 'form'
                    || str_ends_with($propLower, 'form')
                    || in_array($propLower, ['cache', 'session', 'storage', 'cookie', 'redis', 'disk', 'filesystem'], true)
                ) {
                    continue;
                }
            }

            $mutations[] = [
                'node' => $call,
                'line' => $call->name->getStartLine(),
                'label' => '->' . $call->name->toString() . '()',
            ];
        }

        usort($mutations, static function (array $a, array $b): int {
            return $a['line'] <=> $b['line'];
        });

        return $mutations;
    }

    /**
     * @param array<string, bool> $inertiaRespVars
     */
    private function isInertiaResponseExpr(Expr $expr, array $inertiaRespVars, int $depth = 0): bool
    {
        if ($depth > 8) {
            return false;
        }
        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            return strtolower($expr->class->getLast()) === 'inertia'
                && strtolower($expr->name->toString()) === 'render';
        }
        if ($this->isInertiaHelperExpr($expr)) {
            return true;
        }
        if ($expr instanceof Variable && is_string($expr->name) && isset($inertiaRespVars[$expr->name])) {
            return true;
        }
        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            $m = strtolower($expr->name->toString());
            if (in_array($m, ['with', 'withviewdata', 'rootview', 'render'], true)) {
                return $this->isInertiaResponseExpr($expr->var, $inertiaRespVars, $depth + 1);
            }
        }

        return false;
    }

    private function isInertiaHelperExpr(Expr $expr): bool
    {
        return $expr instanceof FuncCall
            && $expr->name instanceof Name
            && strtolower($expr->name->toString()) === 'inertia';
    }

    /**
     * Strips PHP comments (`//`, `#`, `/* ... *\/`, `/** ... *\/`) while preserving string literals
     * and PHP 8 attributes (`#[...]`) so commented-out auth checks cannot suppress Livewire findings.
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
     * @param list<Node> $stmts
     * @return array<string, Expr>
     */
    private function collectMethodVarExprs(array $stmts, NodeFinder $finder): array
    {
        $varExprs = [];
        foreach ($finder->findInstanceOf($stmts, Assign::class) as $assign) {
            if ($assign->var instanceof Variable && is_string($assign->var->name)) {
                $varExprs[$assign->var->name] = $assign->expr;
            }
        }

        return $varExprs;
    }

    /**
     * Checks whether a mutation targets the authenticated user or a relation thereof,
     * resolving local variables (`$user = auth()->user(); $user->update(...)`),
     * `$request->user()->update(...)`, and `Auth::user()->relation->update(...)`.
     *
     * @param array<string, Expr> $varExprs
     */
    private function isAuthUserScopedMutation(Node $node, array $varExprs = [], int $depth = 0): bool
    {
        if ($depth > 8 || !$node instanceof Expr) {
            return false;
        }

        if ($node instanceof Variable && is_string($node->name)) {
            if (isset($varExprs[$node->name])) {
                return $this->isAuthUserScopedMutation($varExprs[$node->name], $varExprs, $depth + 1);
            }

            return false;
        }

        if ($node instanceof PropertyFetch || $node instanceof NullsafePropertyFetch) {
            return $this->isAuthUserScopedMutation($node->var, $varExprs, $depth + 1);
        }

        if ($node instanceof StaticCall && $node->class instanceof Name && $node->name instanceof Identifier) {
            return strtolower($node->class->getLast()) === 'auth' && strtolower($node->name->toString()) === 'user';
        }

        if ($node instanceof MethodCall || $node instanceof NullsafeMethodCall) {
            $m = $node->name instanceof Identifier ? strtolower($node->name->toString()) : '';
            if ($m === 'user') {
                $recv = $node->var;
                if ($recv instanceof FuncCall && $recv->name instanceof Name && in_array(strtolower($recv->name->toString()), ['auth', 'request'], true)) {
                    return true;
                }
                if ($recv instanceof StaticCall && $recv->class instanceof Name && in_array(strtolower($recv->class->getLast()), ['auth', 'request'], true)) {
                    return true;
                }
                if ($recv instanceof Variable && is_string($recv->name) && preg_match('/request|^req$/i', $recv->name) === 1) {
                    return true;
                }
                if ($recv instanceof MethodCall) {
                    $recvChain = $this->flattenMethodChain($recv);
                    $recvRoot = $recvChain['root'];
                    if (
                        ($recvRoot instanceof FuncCall && $recvRoot->name instanceof Name && strtolower($recvRoot->name->toString()) === 'auth')
                        || ($recvRoot instanceof StaticCall && $recvRoot->class instanceof Name && strtolower($recvRoot->class->getLast()) === 'auth')
                    ) {
                        return true;
                    }
                }
            }

            return $this->isAuthUserScopedMutation($node->var, $varExprs, $depth + 1);
        }

        return false;
    }

    private function isArrayPropertyType(?Node $type): bool
    {
        if ($type instanceof Identifier) {
            return strtolower($type->toString()) === 'array';
        }
        if ($type instanceof Node\NullableType && $type->type instanceof Identifier) {
            return strtolower($type->type->toString()) === 'array';
        }

        return false;
    }

    private function isPropUsedInBillingOrAuthz(string $propName, string $classText): bool
    {
        $quoted = preg_quote($propName, '/');
        if (preg_match('/\$this->' . $quoted . '\b/', $classText) !== 1) {
            return false;
        }

        return preg_match('/(?:syncRoles|assignRole|givePermissionTo|syncPermissions|charge|checkout|stripe|payment|billing|invoice|->update\s*\(|->forceFill\s*\(|::create\s*\()[^;\n]*\$this->' . $quoted . '\b/i', $classText) === 1
            || preg_match('/\$this->' . $quoted . '\b[^;\n]*(?:is_admin|role|permission|amount|price|total|discount|balance|credit|tenant_id|user_id)/i', $classText) === 1;
    }

    private function isModelTypeName(string $typeName): bool
    {
        $clean = ltrim(trim($typeName), '\\');
        if ($clean === '') {
            return false;
        }

        $lower = strtolower($clean);
        if (in_array($lower, ['int', 'integer', 'string', 'float', 'double', 'bool', 'boolean', 'array', 'object', 'callable', 'iterable', 'mixed', 'void', 'null', 'self', 'static', 'parent', 'stdclass'], true)) {
            return false;
        }

        $short = strtolower($this->shortTypeName($clean));
        foreach (self::SAFE_TYPE_SUFFIXES as $suffix) {
            if (str_ends_with($short, $suffix)) {
                return false;
            }
        }

        if (str_contains($lower, '\\models\\') || str_contains($lower, '\\entities\\') || str_contains($lower, '\\entity\\')) {
            return true;
        }

        return in_array($short, self::KNOWN_MODEL_SHORT_NAMES, true);
    }

    /**
     * Tightened static model class check: requires explicit `*\Models\*` / `*\Entities\*` namespace,
     * `PhpSymbolIndex` Eloquent Model inheritance, or `KNOWN_MODEL_SHORT_NAMES` (excluding non-model facades/helpers).
     */
    private function isLikelyModelStaticClass(Name $classNode, ScanContext $context): bool
    {
        $short = $classNode->getLast();
        $lower = strtolower($short);
        if (in_array($lower, self::NON_MODEL_STATIC_CLASSES, true)) {
            return false;
        }
        foreach (self::SAFE_TYPE_SUFFIXES as $suffix) {
            if (str_ends_with($lower, $suffix)) {
                return false;
            }
        }

        $resolved = ltrim(PhpSymbolIndex::resolvedName($classNode), '\\');
        $lowerResolved = strtolower($resolved);
        if (
            str_contains($lowerResolved, '\\models\\')
            || str_contains($lowerResolved, '\\entities\\')
            || str_contains($lowerResolved, '\\entity\\')
        ) {
            return true;
        }

        if (in_array($lower, self::KNOWN_MODEL_SHORT_NAMES, true)) {
            return true;
        }

        // Check PhpSymbolIndex for Eloquent Model / Authenticatable / Pivot inheritance
        $symbolIndex = $context->symbolIndex();
        $queue = [$resolved, $short];
        $visited = [];
        while ($queue !== []) {
            $curr = array_shift($queue);
            $lowCurr = strtolower(ltrim($curr, '\\'));
            if ($lowCurr === '' || isset($visited[$lowCurr])) {
                continue;
            }
            $visited[$lowCurr] = true;
            $meta = $symbolIndex->findClass($curr);
            if ($meta === null) {
                continue;
            }
            foreach ($meta['extends'] as $ext) {
                $lowExt = strtolower(ltrim($ext, '\\'));
                $extShort = $this->shortTypeName($lowExt);
                if (
                    str_contains($lowExt, 'eloquent\\model')
                    || str_contains($lowExt, 'foundation\\auth\\user')
                    || in_array($extShort, ['model', 'authenticatable', 'pivot'], true)
                ) {
                    return true;
                }
                $queue[] = $ext;
            }
        }

        return false;
    }

    private function shortTypeName(string $typeName): string
    {
        $pos = strrpos($typeName, '\\');

        return $pos !== false ? substr($typeName, $pos + 1) : $typeName;
    }

    /**
     * Unwraps Namespace_ nodes in top-level scopes and strips ClassLike/Function_ declarations
     * so class methods and functions are never double-scanned under the top-level scope.
     *
     * @param list<Node> $stmts
     * @return list<Node>
     */
    private function extractTopLevelOnlyStmts(array $stmts): array
    {
        $out = [];
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Namespace_) {
                foreach ($stmt->stmts as $inner) {
                    if (!$inner instanceof Node\Stmt\ClassLike && !$inner instanceof Function_) {
                        $out[] = $inner;
                    }
                }
            } elseif (!$stmt instanceof Node\Stmt\ClassLike && !$stmt instanceof Function_) {
                $out[] = $stmt;
            }
        }

        return $out;
    }

    /**
     * @param list<Finding> $findings
     * @return list<Finding>
     */
    private function deduplicateFindings(array $findings): array
    {
        $seen = [];
        $unique = [];
        foreach ($findings as $finding) {
            $key = ($finding->line ?? 0) . '|' . $finding->description;
            if (!isset($seen[$key])) {
                $seen[$key] = true;
                $unique[] = $finding;
            }
        }

        return $unique;
    }
}
