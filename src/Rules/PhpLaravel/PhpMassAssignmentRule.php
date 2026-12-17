<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\BinaryOp\Plus;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\Property;
use PhpParser\Node\Stmt\Return_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class PhpMassAssignmentRule extends AbstractRule
{
    private const MASS_ASSIGN_METHODS = ['create', 'update', 'fill', 'forcefill', 'firstorcreate', 'updateorcreate', 'insert'];
    private const UNFILTERED_REQUEST_METHODS = ['all', 'input', 'post', 'query'];
    private const NON_MODEL_FACADES = [
        'db', 'cache', 'config', 'log', 'route', 'session', 'storage', 'http', 'auth', 'gate',
        'event', 'bus', 'queue', 'mail', 'notification', 'view', 'redirect', 'response', 'request',
        'validator', 'rule', 'str', 'arr', 'carbon', 'collection', 'schema', 'file', 'hash',
        'crypt', 'url', 'cookie', 'blade', 'lang', 'app', 'artisan', 'broadcast', 'process',
    ];
    private const ELOQUENT_BUILDER_METHODS = [
        'where', 'orwhere', 'wherein', 'wherenotin', 'wherebetween', 'wherenotbetween',
        'wherenull', 'wherenotnull', 'wheredate', 'wherecolumn', 'wherejsoncontains',
        'wherehas', 'orwherehas', 'wherekey', 'query', 'select', 'with', 'withoutglobalscope',
        'withoutglobalscopes', 'orderby', 'latest', 'oldest', 'limit', 'take', 'when', 'unless',
    ];
    private const SENSITIVE_FILLABLE_FIELDS = [
        'is_admin', 'isadmin', 'admin', 'is_superuser', 'superuser', 'role', 'role_id',
        'roles', 'permissions', 'privilege', 'privileges', 'tenant_id', 'organization_id',
        'balance', 'credit', 'credits', 'is_verified', 'email_verified_at', 'is_staff',
    ];

    public function id(): string
    {
        return 'PHP_MASS_ASSIGNMENT';
    }

    public function title(): string
    {
        return 'Mass-assignment protection disabled, privileged $fillable field, or unvalidated input persisted';
    }

    public function description(): string
    {
        return 'Flags Eloquent models with $guarded = [] or privileged fields in $fillable (e.g. is_admin, tenant_id), and controllers passing $request->all()/$request->except()/$_POST into create/update/fill/forceFill.';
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
        return 'CWE-915';
    }

    public function owasp(): ?string
    {
        return 'A01:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->language === 'php' || $target->isLaravelRuntime();
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->isLaravelRuntime()) {
            $findings = [];
            foreach ((array) ($target->metadata['models'] ?? []) as $model) {
                if (!is_array($model)) {
                    continue;
                }
                if (($model['guarded'] ?? null) === [] && ($model['fillable'] ?? []) === []) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Eloquent model "%s" sets $guarded = [] with no $fillable allowlist, disabling mass-assignment protection.', (string) ($model['class'] ?? 'Unknown')),
                        'Define an explicit protected $fillable = [...] allowlist on the model.',
                        null,
                        sprintf('%s::$guarded = []', (string) ($model['class'] ?? 'Model')),
                    );
                }
            }

            return $findings;
        }

        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];

        // 1. Model properties: protected $guarded = [] OR sensitive fields in protected $fillable
        foreach ($finder->findInstanceOf($ast, Property::class) as $prop) {
            foreach ($prop->props as $propItem) {
                $propName = $propItem->name->toString();
                if ($propName === 'guarded' && $propItem->default instanceof Array_ && $propItem->default->items === []) {
                    $line = $prop->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        'Model defines "$guarded = []", allowing any database column (such as is_admin or role_id) to be mass-assigned from request arrays.',
                        'Replace $guarded = [] with an explicit protected $fillable = [...] allowlist of client-editable columns.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                } elseif ($propName === 'fillable' && $propItem->default instanceof Array_) {
                    $risky = [];
                    foreach ($propItem->default->items as $item) {
                        if ($item->value instanceof String_) {
                            $col = strtolower($item->value->value);
                            if (in_array($col, self::SENSITIVE_FILLABLE_FIELDS, true)) {
                                $risky[] = $item->value->value;
                            }
                        }
                    }
                    if ($risky !== []) {
                        $line = $prop->getStartLine();
                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                'Model $fillable allowlist exposes security-sensitive column(s): %s. Attackers can escalate privileges or jump tenants via mass assignment.',
                                implode(', ', $risky)
                            ),
                            'Remove privileged/ownership columns (is_admin, role, tenant_id, balance) from $fillable and set them explicitly in server-side business logic.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                            null,
                            ['risky_fillable' => $risky],
                        );
                    }
                }
            }
        }

        // 2. Model::unguard()
        $seenKeys = [];
        foreach ($finder->findInstanceOf($ast, StaticCall::class) as $call) {
            if (!$call->name instanceof Identifier) {
                continue;
            }
            $method = strtolower($call->name->toString());

            if ($method === 'unguard') {
                $line = $call->getStartLine();
                $key = 'unguard:' . $line;
                if (!isset($seenKeys[$key])) {
                    $seenKeys[$key] = true;
                    $findings[] = $this->finding(
                        $target,
                        'Model::unguard() globally disables Eloquent mass-assignment protection.',
                        'Avoid Model::unguard() in application code (keep it strictly in seeders if needed) and use $fillable + $request->validated().',
                        $line,
                        $target->lineAt($line),
                    );
                }
            }
        }

        // 2b. FormRequest::rules() returning nested bare 'array' rules without child allowlist
        foreach ($finder->findInstanceOf($ast, Class_::class) as $classNode) {
            $className = $classNode->name !== null ? strtolower($classNode->name->toString()) : '';
            $extendsName = $classNode->extends instanceof Name ? strtolower($classNode->extends->getLast()) : '';
            $isFormRequestClass = str_ends_with($extendsName, 'request') || str_ends_with($className, 'request');
            if (!$isFormRequestClass) {
                continue;
            }
            foreach ($classNode->getMethods() as $classMethod) {
                if (strtolower($classMethod->name->toString()) !== 'rules') {
                    continue;
                }
                $methodStmts = $classMethod->getStmts() ?? [];
                foreach ($finder->findInstanceOf($methodStmts, Return_::class) as $ret) {
                    if ($ret->expr instanceof Array_) {
                        $this->checkValidationRulesArray($ret->expr, $target, null, $findings, $seenKeys, true);
                    }
                }
            }
        }

        // 3. Scope-level dataflow checks:
        //    - Arbitrary $_SESSION[$dynamicKey] = ... writes (CWE-915)
        //    - DB::table(...)->update($taintedVar) / insert / upsert & Model::where(...)->update($taintedVar) bypassing Eloquent $fillable
        //    - Direct & variable-indirect Model::create($data) / ->update($data) / ->fill($data) / ->forceFill($data)
        //    - Nested array validation ('settings' => 'array' or ['required', 'array']) without child key rules
        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $tainted = $scope['taintedVars'];
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            /** @var array<string, bool> $requestVars */
            $requestVars = $scope['requestVars'] ?? [];
            $scopeLines = $this->scopeSlice($target, $scope['node']);

            // 3a. $_SESSION[$dynamicKey] = $val where $dynamicKey is tainted (or foreach ($_POST as $k => $v) $_SESSION[$k] = $v)
            $foreachKeyVars = [];
            foreach ($finder->findInstanceOf($stmts, Node\Stmt\Foreach_::class) as $fe) {
                if ($context->taintAnalyzer->taintSourceForScope($fe->expr, $scope) !== null
                    && $fe->keyVar instanceof Variable && is_string($fe->keyVar->name)) {
                    $foreachKeyVars[$fe->keyVar->name] = true;
                }
            }
            foreach ($finder->findInstanceOf($stmts, Node\Expr\Assign::class) as $assign) {
                if ($assign->var instanceof Node\Expr\ArrayDimFetch
                    && $assign->var->var instanceof Variable && $assign->var->var->name === '_SESSION'
                    && $assign->var->dim !== null
                    && !$assign->var->dim instanceof String_) {
                    $dim = $assign->var->dim;
                    $isTaintedKey = $context->taintAnalyzer->taintSourceForScope($dim, $scope) !== null
                        || ($dim instanceof Variable && is_string($dim->name) && isset($foreachKeyVars[$dim->name]));
                    if ($isTaintedKey) {
                        $line = $assign->getStartLine();
                        $key = 'session_dyn:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'User-controlled key is written directly into $_SESSION[$key], allowing attackers to overwrite privileged session keys such as user_id or is_admin (CWE-915).',
                                'Restrict writable session keys to an explicit hardcoded allowlist (e.g. in_array($key, ["theme", "locale"], true)).',
                                $line,
                                $target->lineAt($line),
                                Severity::critical(),
                            );
                        }
                    }
                }
            }

            // 3b. Query Builder DB::table(...)->update/insert/upsert($tainted) AND Eloquent Model::where(...)->update($tainted) bypassing $fillable
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $m = strtolower($call->name->toString());
                $line = $call->name->getStartLine();
                $args = $call->getArgs();

                $isDbTable = in_array($m, ['update', 'insert', 'upsert'], true)
                    && $this->isDbTableReceiver($call->var, $varExprs);

                $eloquentBuilderModel = !$isDbTable && in_array($m, ['update', 'upsert'], true)
                    ? $this->eloquentQueryBuilderModel($call->var, $varExprs)
                    : null;

                if ($isDbTable || $eloquentBuilderModel !== null) {
                    if ($args === []) {
                        continue;
                    }
                    $arg0 = $args[0]->value;
                    // Skip explicit hardcoded array literals ['name' => $val]
                    if ($arg0 instanceof Array_) {
                        continue;
                    }
                    if ($this->isAllowlistFilteredExpr($arg0, $varExprs)) {
                        continue;
                    }
                    $src = $context->taintAnalyzer->taintSourceForScope($arg0, $scope);
                    if ($src !== null && !str_contains($src, 'validated') && !str_contains($src, 'only')) {
                        $key = 'mass_assign:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $detail = $isDbTable
                                ? sprintf('Query Builder DB::table()->%s() passes unvalidated/unallowlisted input (%s). Query Builder bypasses Eloquent $fillable/$guarded completely, allowing arbitrary column overwrites like is_admin (CWE-915).', $call->name->toString(), $src)
                                : sprintf('Eloquent query builder %s::where()->%s() passes unvalidated/unallowlisted input (%s). Mass update on a query builder bypasses Eloquent $fillable/$guarded protection completely (CWE-915).', $eloquentBuilderModel, $call->name->toString(), $src);
                            $findings[] = $this->finding(
                                $target,
                                $detail,
                                'Pass an explicit associative array of validated columns (or use $request->only([...]) / $request->validated()) when calling query builder update/insert.',
                                $line,
                                $target->lineAt($line),
                                Severity::critical(),
                            );
                        }
                    }
                    // Handled by 3b — never duplicate in 3d checkMassAssignArgs
                    continue;
                }

                // 3d (MethodCall). $model->create/update/fill/forceFill/firstOrCreate/updateOrCreate/insert(...)
                if (in_array($m, self::MASS_ASSIGN_METHODS, true)) {
                    $this->checkMassAssignArgs($args, $call->name->toString(), $line, $target, $varExprs, $requestVars, $findings, $seenKeys);
                }
            }

            // 3d (StaticCall). Model::create($data) / Model::firstOrCreate($data) / Model::updateOrCreate(...)
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                if (in_array($method, self::MASS_ASSIGN_METHODS, true)) {
                    $this->checkMassAssignArgs($call->getArgs(), $call->name->toString(), $call->getStartLine(), $target, $varExprs, $requestVars, $findings, $seenKeys);
                }
            }

            // 3c. Nested array validation ('settings' => 'array' or ['required', 'array']) without child key rules
            $validatedVarNames = $this->collectValidatedVarNames($stmts);
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier || strtolower($call->name->toString()) !== 'validate') {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $args = $call->getArgs();
                if (!isset($args[0]) || !$args[0]->value instanceof Array_) {
                    continue;
                }
                $callVars = $validatedVarNames;
                foreach ($finder->findInstanceOf($stmts, Node\Expr\Assign::class) as $assign) {
                    if ($assign->expr === $call && $assign->var instanceof Variable && is_string($assign->var->name)) {
                        $callVars[$assign->var->name] = true;
                    }
                }
                $varNamesList = array_keys($callVars);
                $isInlineMassAssign = $this->isExprPassedToMassAssign($call, $stmts);
                $varAlt = $varNamesList !== []
                    ? implode('|', array_map(static function (string $v): string {
                        return preg_quote($v, '/');
                    }, $varNamesList))
                    : 'validated';

                $massAssignsWhole = $isInlineMassAssign
                    || preg_match('/(?:->update|->fill|->forceFill|::create|->create|->insert|->upsert|::firstOrCreate|::updateOrCreate)\s*\(\s*(?:\$(?:' . $varAlt . ')\b|\$\w+->validated\s*\(\s*\)|\$\w+->safe\s*\(\s*\)->(?:all|except|only)\s*\()/i', $scopeLines) === 1;
                $hasAnyMassAssign = $massAssignsWhole
                    || preg_match('/(?:->update|->fill|->forceFill|::create|->create|->insert|->upsert|::firstOrCreate|::updateOrCreate|->save)\s*\(/i', $scopeLines) === 1;

                if (!$hasAnyMassAssign) {
                    continue;
                }

                $this->checkValidationRulesArray($args[0]->value, $target, $scopeLines, $findings, $seenKeys, false, $varNamesList, $massAssignsWhole);
            }
        }

        return $findings;
    }

    private function scopeSlice(ScanTarget $target, ?Node $node): string
    {
        if ($node === null) {
            return $target->content;
        }

        return $target->sliceLines($node->getStartLine(), $node->getEndLine());
    }

    /**
     * @param array<string, Expr> $varExprs
     */
    private function isDbTableReceiver(Expr $expr, array $varExprs, int $depth = 0): bool
    {
        if ($depth > 10) {
            return false;
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            return strtolower($expr->class->getLast()) === 'db'
                && strtolower($expr->name->toString()) === 'table';
        }

        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            $m = strtolower($expr->name->toString());
            if ($m === 'table') {
                return $this->isDbConnectionReceiver($expr->var, $varExprs, $depth + 1);
            }

            return $this->isDbTableReceiver($expr->var, $varExprs, $depth + 1);
        }

        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name])) {
            return $this->isDbTableReceiver($varExprs[$expr->name], $varExprs, $depth + 1);
        }

        return false;
    }

    /**
     * @param array<string, Expr> $varExprs
     */
    private function isDbConnectionReceiver(Expr $expr, array $varExprs, int $depth = 0): bool
    {
        if ($depth > 10) {
            return false;
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            return strtolower($expr->class->getLast()) === 'db'
                && strtolower($expr->name->toString()) === 'connection';
        }

        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            if (strtolower($expr->name->toString()) === 'connection') {
                return true;
            }

            return $this->isDbConnectionReceiver($expr->var, $varExprs, $depth + 1);
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            if (isset($varExprs[$expr->name])) {
                return $this->isDbConnectionReceiver($varExprs[$expr->name], $varExprs, $depth + 1);
            }

            return preg_match('/^(?:db|conn|connection|database)$/i', $expr->name) === 1;
        }

        return false;
    }

    /**
     * Returns the Eloquent Model class name if $expr is an Eloquent query builder chain
     * such as `User::where(...)->...` or `User::query()->...` (whose `->update()` bypasses `$fillable`).
     *
     * @param array<string, Expr> $varExprs
     */
    private function eloquentQueryBuilderModel(Expr $expr, array $varExprs, int $depth = 0): ?string
    {
        if ($depth > 10) {
            return null;
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            $cls = $expr->class->getLast();
            $lowerCls = strtolower($cls);
            $method = strtolower($expr->name->toString());

            if (
                !in_array($lowerCls, self::NON_MODEL_FACADES, true)
                && in_array($method, self::ELOQUENT_BUILDER_METHODS, true)
            ) {
                return $cls;
            }

            return null;
        }

        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            $method = strtolower($expr->name->toString());
            // Terminal single-model fetchers return a Model instance (which respects $fillable), not a Builder
            if (in_array($method, ['first', 'firstorfail', 'find', 'findorfail', 'sole', 'get', 'all'], true)) {
                return null;
            }

            return $this->eloquentQueryBuilderModel($expr->var, $varExprs, $depth + 1);
        }

        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name])) {
            return $this->eloquentQueryBuilderModel($varExprs[$expr->name], $varExprs, $depth + 1);
        }

        return null;
    }

    /**
     * @param array<string, Expr> $varExprs
     */
    private function isAllowlistFilteredExpr(Expr $expr, array $varExprs, int $depth = 0): bool
    {
        if ($depth > 5) {
            return false;
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            return strtolower($expr->class->getLast()) === 'arr' && strtolower($expr->name->toString()) === 'only';
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return strtolower($expr->name->toString()) === 'array_intersect_key';
        }

        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            $m = strtolower($expr->name->toString());
            if (in_array($m, ['only', 'validated', 'safe'], true)) {
                return true;
            }
            if (in_array($m, ['all', 'except'], true) && $this->isSafeValidatedReceiver($expr->var, $varExprs)) {
                return true;
            }
        }

        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name])) {
            return $this->isAllowlistFilteredExpr($varExprs[$expr->name], $varExprs, $depth + 1);
        }

        return false;
    }

    /**
     * Returns true when $receiver resolves strictly to `$request->safe()` or `$request->validated()`
     * (excluding `collect(...)` so `DB::table()->update(collect($request->all())->all())` stays caught).
     *
     * @param array<string, Expr> $varExprs
     */
    private function isSafeValidatedReceiver(Expr $receiver, array $varExprs = [], int $depth = 0): bool
    {
        if ($depth > 5) {
            return false;
        }
        if ($receiver instanceof MethodCall && $receiver->name instanceof Identifier) {
            if (in_array(strtolower($receiver->name->toString()), ['safe', 'validated'], true)) {
                return true;
            }
        }
        if ($receiver instanceof Variable && is_string($receiver->name) && isset($varExprs[$receiver->name])) {
            return $this->isSafeValidatedReceiver($varExprs[$receiver->name], $varExprs, $depth + 1);
        }

        return false;
    }

    /**
     * Collects variable names assigned from `$request->validate(...)`, `$request->validated()`,
     * or `$request->safe()->all()/only()/except()` within a scope.
     *
     * @param list<Node> $stmts
     * @return array<string, bool>
     */
    private function collectValidatedVarNames(array $stmts): array
    {
        $names = ['validated' => true];
        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf($stmts, Node\Expr\Assign::class) as $assign) {
            if (!$assign->var instanceof Variable || !is_string($assign->var->name)) {
                continue;
            }
            $rhs = $assign->expr;
            if ($rhs instanceof MethodCall && $rhs->name instanceof Identifier) {
                $m = strtolower($rhs->name->toString());
                if (in_array($m, ['validate', 'validated'], true)) {
                    $names[$assign->var->name] = true;
                } elseif (in_array($m, ['all', 'only', 'except'], true) && $this->isSafeValidatedReceiver($rhs->var)) {
                    $names[$assign->var->name] = true;
                }
            }
        }

        return $names;
    }

    /**
     * @param list<Node> $stmts
     */
    private function isExprPassedToMassAssign(Expr $targetExpr, array $stmts): bool
    {
        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $mc) {
            if (!$mc->name instanceof Identifier) {
                continue;
            }
            if (method_exists($mc, 'isFirstClassCallable') && $mc->isFirstClassCallable()) {
                continue;
            }
            $m = strtolower($mc->name->toString());
            if (!in_array($m, self::MASS_ASSIGN_METHODS, true) && $m !== 'upsert') {
                continue;
            }
            foreach ($mc->getArgs() as $arg) {
                if ($arg->value === $targetExpr) {
                    return true;
                }
            }
        }
        foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $sc) {
            if (!$sc->name instanceof Identifier) {
                continue;
            }
            if (method_exists($sc, 'isFirstClassCallable') && $sc->isFirstClassCallable()) {
                continue;
            }
            $m = strtolower($sc->name->toString());
            if (!in_array($m, self::MASS_ASSIGN_METHODS, true) && $m !== 'upsert') {
                continue;
            }
            foreach ($sc->getArgs() as $arg) {
                if ($arg->value === $targetExpr) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Inspects a validation rules Array_ AST node (both multiline $request->validate([...]) and FormRequest::rules())
     * for bare `'array'` rules that allow unvalidated nested keys through `$request->validated()`.
     *
     * @param list<Finding> $findings
     * @param array<string, bool> $seenKeys
     * @param list<string> $validatedVarNames
     */
    private function checkValidationRulesArray(
        Array_ $rulesArr,
        ScanTarget $target,
        ?string $scopeLines,
        array &$findings,
        array &$seenKeys,
        bool $isFormRequest,
        array $validatedVarNames = ['validated'],
        bool $massAssignsWhole = true
    ): void {
        $definedKeys = [];
        $bareArrayKeys = [];

        foreach ($rulesArr->items as $item) {
            if ($item === null || !$item->key instanceof String_) {
                continue;
            }
            $k = $item->key->value;
            $definedKeys[] = $k;
            if (!str_contains($k, '.') && $this->hasBareArrayRule($item->value)) {
                $bareArrayKeys[] = ['key' => $k, 'line' => $item->getStartLine()];
            }
        }

        foreach ($bareArrayKeys as $entry) {
            $keyName = $entry['key'];
            $entryLine = $entry['line'];

            // Safe exclusion: Arr::only($validated['key'], [...]) or array_intersect_key($validated['key'], ...)
            if (
                $scopeLines !== null
                && preg_match('/\b(?:Arr::only|array_intersect_key)\s*\([^;\n]*[\'"]' . preg_quote($keyName, '/') . '[\'"]\s*\]/i', $scopeLines) === 1
            ) {
                continue;
            }

            $prefix = $keyName . '.';
            $hasChildRule = false;
            $hasNamedChildRule = false;
            foreach ($definedKeys as $dk) {
                if (str_starts_with($dk, $prefix)) {
                    $hasChildRule = true;
                    if (!str_starts_with($dk, $keyName . '.*')) {
                        $hasNamedChildRule = true;
                    }
                }
            }

            $dedupKey = 'nested_array:' . $entryLine . ':' . $keyName;
            if (isset($seenKeys[$dedupKey])) {
                continue;
            }

            $varAlt = $validatedVarNames !== []
                ? implode('|', array_map(static function (string $v): string {
                    return preg_quote($v, '/');
                }, $validatedVarNames))
                : 'validated';
            $extractsParentKey = $scopeLines !== null
                && preg_match('/\$(?:' . $varAlt . ')\s*\[\s*[\'"]' . preg_quote($keyName, '/') . '[\'"]\s*\](?!\s*\[)/', $scopeLines) === 1;

            if (!$hasChildRule) {
                if (!$isFormRequest && !$massAssignsWhole && !$extractsParentKey) {
                    continue;
                }
                $seenKeys[$dedupKey] = true;
                $findings[] = $this->finding(
                    $target,
                    sprintf('Validation rule for "%s" only checks that it is an "array" without validating child keys ("%s.*"), allowing arbitrary unvalidated nested keys to pass through $request->validated() into mass assignment (CWE-915).', $keyName, $keyName),
                    sprintf('Define explicit rules for allowed nested keys (or use "array:allowed_key1,allowed_key2" / "list") and extract only those keys instead of persisting the whole "%s" array.', $keyName),
                    $entryLine,
                    $target->lineAt($entryLine),
                    Severity::high(),
                );
            } elseif ($isFormRequest) {
                if ($hasNamedChildRule) {
                    $seenKeys[$dedupKey] = true;
                    $findings[] = $this->finding(
                        $target,
                        sprintf('FormRequest parent rule "%s" => "array" causes Laravel\'s $request->validated() to include ALL nested keys under "%s", even extra unvalidated keys beyond the declared child rules (CWE-915).', $keyName, $keyName),
                        sprintf('Use "array:allowed_key1,allowed_key2" (Laravel array key allowlist) or omit the parent "array" rule / use Arr::only($validated["%s"], [...]) so extra nested keys are stripped.', $keyName),
                        $entryLine,
                        $target->lineAt($entryLine),
                        Severity::high(),
                    );
                }
            } elseif ($scopeLines !== null && $hasNamedChildRule) {
                if ($massAssignsWhole || $extractsParentKey) {
                    $seenKeys[$dedupKey] = true;
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Parent rule "%s" => "array" causes Laravel\'s $request->validated() to include ALL nested keys under "%s", even extra unvalidated keys beyond the declared child rules (CWE-915).', $keyName, $keyName),
                        sprintf('Use "array:allowed_key1,allowed_key2" (Laravel array key allowlist) or Arr::only($validated["%s"], [...]) so extra nested keys are stripped.', $keyName),
                        $entryLine,
                        $target->lineAt($entryLine),
                        Severity::high(),
                    );
                }
            }
        }
    }

    /**
     * Checks whether a validation rule AST expression includes a bare `'array'` rule
     * while excluding safe key-allowlisted `'array:k1,k2'` and `'list'` rules.
     */
    private function hasBareArrayRule(Expr $ruleExpr): bool
    {
        $tokens = [];

        if ($ruleExpr instanceof String_) {
            foreach (explode('|', $ruleExpr->value) as $part) {
                $tokens[] = strtolower(trim($part));
            }
        } elseif ($ruleExpr instanceof Array_) {
            foreach ($ruleExpr->items as $item) {
                if ($item !== null && $item->value instanceof String_) {
                    foreach (explode('|', $item->value->value) as $part) {
                        $tokens[] = strtolower(trim($part));
                    }
                }
            }
        } else {
            return false;
        }

        $hasBareArray = false;
        foreach ($tokens as $tok) {
            if ($tok === 'list' || str_starts_with($tok, 'array:')) {
                return false;
            }
            if ($tok === 'array') {
                $hasBareArray = true;
            }
        }

        return $hasBareArray;
    }

    /**
     * @param array<Node\Arg> $args
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $requestVars
     * @param list<Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function checkMassAssignArgs(
        array $args,
        string $methodName,
        int $line,
        ScanTarget $target,
        array $varExprs,
        array $requestVars,
        array &$findings,
        array &$seenKeys
    ): void {
        foreach ($args as $arg) {
            $val = $arg->value;

            // Direct unfiltered request payload: $request->all(), $request->input() (no args), $request->except(...)
            if ($val instanceof MethodCall && $val->name instanceof Identifier) {
                if (method_exists($val, 'isFirstClassCallable') && $val->isFirstClassCallable()) {
                    continue;
                }
                $innerMethod = strtolower($val->name->toString());
                $isAllOrUnfiltered = in_array($innerMethod, self::UNFILTERED_REQUEST_METHODS, true) && $val->getArgs() === [];
                $isExceptBlocklist = $innerMethod === 'except';

                if (
                    ($isAllOrUnfiltered || $isExceptBlocklist)
                    && !$this->isSafePayloadReceiver($val->var, $varExprs)
                    && $this->looksLikeRequestReceiver($val->var, $requestVars, $varExprs)
                ) {
                    $key = 'mass_assign:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                'Unvalidated request payload ($request->%s()) is passed directly into %s(), risking mass-assignment of unintended columns.',
                                $val->name->toString(),
                                $methodName
                            ),
                            'Validate input using a FormRequest or $request->validate(...) and pass $request->validated() or $request->only([...]) instead of $request->all() / $request->except().',
                            $line,
                            $target->lineAt($line),
                            strtolower($methodName) === 'forcefill' ? Severity::critical() : Severity::high(),
                        );
                    }
                    continue;
                }
            }

            // Direct raw superglobal: $_POST / $_GET / $_REQUEST
            if ($val instanceof Variable && is_string($val->name) && in_array($val->name, ['_POST', '_GET', '_REQUEST'], true)) {
                $key = 'mass_assign:' . $line;
                if (!isset($seenKeys[$key])) {
                    $seenKeys[$key] = true;
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Raw superglobal $%s is passed directly into %s() without field allowlisting.', $val->name, $methodName),
                        'Extract and validate only explicitly allowed fields before persisting to the database.',
                        $line,
                        $target->lineAt($line),
                        Severity::critical(),
                    );
                }
                continue;
            }

            // Variable-indirect or merged unfiltered payload: $data = $request->all(); Model::create($data);
            $indirectSrc = $this->unfilteredPayloadSource($val, $varExprs, $requestVars);
            if ($indirectSrc !== null) {
                $key = 'mass_assign:' . $line;
                if (!isset($seenKeys[$key])) {
                    $seenKeys[$key] = true;
                    $isSuperglobal = str_starts_with($indirectSrc, '$_');
                    $findings[] = $this->finding(
                        $target,
                        sprintf(
                            'Unvalidated request payload derived from %s is passed into %s() without field allowlisting, risking mass-assignment of unintended columns (CWE-915).',
                            $indirectSrc,
                            $methodName
                        ),
                        'Validate input using a FormRequest or $request->validate(...) and pass $request->validated() or $request->only([...]) instead of $request->all() / $request->except() / $_POST.',
                        $line,
                        $target->lineAt($line),
                        ($isSuperglobal || strtolower($methodName) === 'forcefill') ? Severity::critical() : Severity::high(),
                    );
                }
            }
        }
    }

    /**
     * @param array<string, Expr> $varExprs
     */
    private function isSafePayloadReceiver(Expr $receiver, array $varExprs = [], int $depth = 0): bool
    {
        if ($depth > 5) {
            return false;
        }
        if ($receiver instanceof MethodCall && $receiver->name instanceof Identifier) {
            $m = strtolower($receiver->name->toString());
            if (in_array($m, ['safe', 'validated'], true)) {
                return true;
            }

            return $this->isSafePayloadReceiver($receiver->var, $varExprs, $depth + 1);
        }
        if ($receiver instanceof FuncCall && $receiver->name instanceof Name) {
            return strtolower($receiver->name->toString()) === 'collect';
        }
        if ($receiver instanceof StaticCall && $receiver->class instanceof Name) {
            return in_array(strtolower($receiver->class->getLast()), ['collection', 'arr'], true);
        }
        if ($receiver instanceof Variable && is_string($receiver->name) && isset($varExprs[$receiver->name])) {
            return $this->isSafePayloadReceiver($varExprs[$receiver->name], $varExprs, $depth + 1);
        }

        return false;
    }

    /**
     * Traces an expression (through variable assignments, array_merge, and array +) back to an
     * unfiltered request payload (`$request->all()`, `$request->except()`, `$_POST`, etc.).
     *
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $requestVars
     */
    private function unfilteredPayloadSource(Expr $expr, array $varExprs, array $requestVars, int $depth = 0): ?string
    {
        if ($depth > 5) {
            return null;
        }

        if ($this->isAllowlistFilteredExpr($expr, $varExprs, $depth)) {
            return null;
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return null;
            }
            if (strtolower($expr->class->getLast()) === 'request') {
                $m = strtolower($expr->name->toString());
                if ((in_array($m, self::UNFILTERED_REQUEST_METHODS, true) && $expr->getArgs() === []) || $m === 'except') {
                    return 'Request::' . $expr->name->toString() . '()';
                }
            }

            return null;
        }

        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return null;
            }
            $m = strtolower($expr->name->toString());
            $isAllOrUnfiltered = in_array($m, self::UNFILTERED_REQUEST_METHODS, true) && $expr->getArgs() === [];
            $isExcept = $m === 'except';

            if (($isAllOrUnfiltered || $isExcept) && !$this->isSafePayloadReceiver($expr->var, $varExprs) && $this->looksLikeRequestReceiver($expr->var, $requestVars, $varExprs)) {
                return '$request->' . $expr->name->toString() . '()';
            }

            // $request->safe()->merge([...]) / ->replace([...]) merging unvalidated request values into a validated payload
            if (in_array($m, ['merge', 'replace'], true)) {
                foreach ($expr->getArgs() as $mArg) {
                    $nested = $this->unfilteredPayloadSource($mArg->value, $varExprs, $requestVars, $depth + 1);
                    if ($nested !== null) {
                        return $nested;
                    }
                    if ($mArg->value instanceof Array_) {
                        foreach ($mArg->value->items as $item) {
                            if ($item === null) {
                                continue;
                            }
                            if (
                                $item->value instanceof MethodCall
                                && $item->value->name instanceof Identifier
                                && $this->looksLikeRequestReceiver($item->value->var, $requestVars, $varExprs)
                                && in_array(strtolower($item->value->name->toString()), ['input', 'get', 'post', 'query', 'all', 'string', 'str', 'integer', 'float', 'boolean'], true)
                            ) {
                                return '$request->safe()->' . $m . '($request->' . $item->value->name->toString() . '())';
                            }
                            if (
                                $item->value instanceof Node\Expr\ArrayDimFetch
                                && $item->value->var instanceof Variable
                                && is_string($item->value->var->name)
                                && in_array($item->value->var->name, ['_POST', '_GET', '_REQUEST'], true)
                            ) {
                                return '$request->safe()->' . $m . '($' . $item->value->var->name . ')';
                            }
                        }
                    }
                }
            }

            return null;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            if (in_array($expr->name, ['_POST', '_GET', '_REQUEST'], true)) {
                return '$' . $expr->name;
            }
            if (isset($varExprs[$expr->name])) {
                return $this->unfilteredPayloadSource($varExprs[$expr->name], $varExprs, $requestVars, $depth + 1);
            }

            return null;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'array_merge') {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return null;
            }
            foreach ($expr->getArgs() as $arg) {
                $src = $this->unfilteredPayloadSource($arg->value, $varExprs, $requestVars, $depth + 1);
                if ($src !== null) {
                    return $src;
                }
            }
        }

        if ($expr instanceof Plus) {
            return $this->unfilteredPayloadSource($expr->left, $varExprs, $requestVars, $depth + 1)
                ?? $this->unfilteredPayloadSource($expr->right, $varExprs, $requestVars, $depth + 1);
        }

        return null;
    }

    /**
     * @param array<string, bool> $requestVars
     * @param array<string, Expr> $varExprs
     */
    private function looksLikeRequestReceiver(Expr $expr, array $requestVars, array $varExprs = [], int $depth = 0): bool
    {
        if ($depth > 5) {
            return false;
        }
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return strtolower($expr->name->toString()) === 'request';
        }
        if ($expr instanceof Variable && is_string($expr->name)) {
            if (isset($requestVars[$expr->name]) || preg_match('/req|^r$|^input$/i', $expr->name) === 1) {
                return true;
            }
            if (isset($varExprs[$expr->name])) {
                return $this->looksLikeRequestReceiver($varExprs[$expr->name], $requestVars, $varExprs, $depth + 1);
            }

            return false;
        }
        if ($expr instanceof PropertyFetch && $expr->name instanceof Identifier) {
            return preg_match('/req/i', $expr->name->toString()) === 1;
        }

        return false;
    }
}
