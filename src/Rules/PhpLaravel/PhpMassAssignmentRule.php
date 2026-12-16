<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Property;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class PhpMassAssignmentRule extends AbstractRule
{
    private const MASS_ASSIGN_METHODS = ['create', 'update', 'fill', 'forcefill', 'firstorcreate', 'updateorcreate', 'insert'];
    private const UNFILTERED_REQUEST_METHODS = ['all', 'input', 'post', 'query'];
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
        return Category::PhpLaravel;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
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
                        target: $target,
                        description: sprintf('Eloquent model "%s" sets $guarded = [] with no $fillable allowlist, disabling mass-assignment protection.', (string) ($model['class'] ?? 'Unknown')),
                        remediation: 'Define an explicit protected $fillable = [...] allowlist on the model.',
                        snippet: sprintf('%s::$guarded = []', (string) ($model['class'] ?? 'Model')),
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
                        target: $target,
                        description: 'Model defines "$guarded = []", allowing any database column (such as is_admin or role_id) to be mass-assigned from request arrays.',
                        remediation: 'Replace $guarded = [] with an explicit protected $fillable = [...] allowlist of client-editable columns.',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::High,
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
                            target: $target,
                            description: sprintf(
                                'Model $fillable allowlist exposes security-sensitive column(s): %s. Attackers can escalate privileges or jump tenants via mass assignment.',
                                implode(', ', $risky)
                            ),
                            remediation: 'Remove privileged/ownership columns (is_admin, role, tenant_id, balance) from $fillable and set them explicitly in server-side business logic.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::High,
                            metadata: ['risky_fillable' => $risky],
                        );
                    }
                }
            }
        }

        // 2. Model::create(...) / Model::unguard() / $model->forceFill($request->except(...))
        foreach ($finder->findInstanceOf($ast, StaticCall::class) as $call) {
            if (!$call->name instanceof Identifier) {
                continue;
            }
            $method = strtolower($call->name->toString());

            if ($method === 'unguard') {
                $line = $call->getStartLine();
                $findings[] = $this->finding(
                    target: $target,
                    description: 'Model::unguard() globally disables Eloquent mass-assignment protection.',
                    remediation: 'Avoid Model::unguard() in application code (keep it strictly in seeders if needed) and use $fillable + $request->validated().',
                    line: $line,
                    snippet: $target->lineAt($line),
                );
                continue;
            }

            if (in_array($method, self::MASS_ASSIGN_METHODS, true)) {
                $this->checkMassAssignArgs($call->getArgs(), $call->name->toString(), $call->getStartLine(), $target, $findings);
            }
        }

        foreach ($finder->findInstanceOf($ast, MethodCall::class) as $call) {
            if (!$call->name instanceof Identifier) {
                continue;
            }
            $method = strtolower($call->name->toString());
            if (in_array($method, self::MASS_ASSIGN_METHODS, true)) {
                $this->checkMassAssignArgs($call->getArgs(), $call->name->toString(), $call->name->getStartLine(), $target, $findings);
            }
        }

        // 3. Scope-level dataflow checks:
        //    - Arbitrary $_SESSION[$dynamicKey] = ... writes (CWE-915)
        //    - DB::table(...)->update($taintedVar) / insert($taintedVar) bypassing Eloquent $fillable
        //    - Nested array validation ('settings' => 'array') without explicit child key rules
        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $tainted = $scope['taintedVars'];

            // 3a. $_SESSION[$dynamicKey] = $val where $dynamicKey is tainted (or foreach ($_POST as $k => $v) $_SESSION[$k] = $v)
            $foreachKeyVars = [];
            foreach ($finder->findInstanceOf($stmts, Node\Stmt\Foreach_::class) as $fe) {
                if ($context->taintAnalyzer->taintSource($fe->expr, $tainted) !== null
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
                    $isTaintedKey = $context->taintAnalyzer->taintSource($dim, $tainted) !== null
                        || ($dim instanceof Variable && is_string($dim->name) && isset($foreachKeyVars[$dim->name]));
                    if ($isTaintedKey) {
                        $line = $assign->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'User-controlled key is written directly into $_SESSION[$key], allowing attackers to overwrite privileged session keys such as user_id or is_admin (CWE-915).',
                            remediation: 'Restrict writable session keys to an explicit hardcoded allowlist (e.g. in_array($key, ["theme", "locale"], true)).',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::Critical,
                        );
                    }
                }
            }

            // 3b. Query Builder DB::table(...)->update($var) / insert($var) bypassing $fillable
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                $m = strtolower($call->name->toString());
                if (!in_array($m, ['update', 'insert', 'upsert'], true)) {
                    continue;
                }
                $line = $call->name->getStartLine();
                $scopeLines = $this->scopeSlice($target, $scope['node']);
                if (stripos($scopeLines, 'DB::table') === false) {
                    continue;
                }
                $args = $call->getArgs();
                if ($args === []) {
                    continue;
                }
                $arg0 = $args[0]->value;
                // Skip explicit hardcoded array literals ['name' => $val]
                if ($arg0 instanceof Array_) {
                    continue;
                }
                $src = $context->taintAnalyzer->taintSource($arg0, $tainted);
                if ($src !== null && !str_contains($src, 'validated') && !str_contains($src, 'only')) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Query Builder DB::table()->%s() passes unvalidated/unallowlisted input (%s). Query Builder bypasses Eloquent $fillable/$guarded completely, allowing arbitrary column overwrites like is_admin (CWE-915).', $call->name->toString(), $src),
                        remediation: 'Pass an explicit associative array of validated columns (or use $request->only([...]) / $request->validated()) when calling DB::table()->update().',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::Critical,
                    );
                }
            }

            // 3c. Nested array validation ('settings' => 'array' or ['array']) without child key rules
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier || strtolower($call->name->toString()) !== 'validate') {
                    continue;
                }
                $args = $call->getArgs();
                if (!isset($args[0]) || !$args[0]->value instanceof Array_) {
                    continue;
                }
                $rulesArr = $args[0]->value;
                $definedKeys = [];
                $bareArrayKeys = [];
                foreach ($rulesArr->items as $item) {
                    if (!$item->key instanceof String_) {
                        continue;
                    }
                    $k = $item->key->value;
                    $definedKeys[] = $k;
                    if (!str_contains($k, '.')) {
                        $valLine = (string) $target->lineAt($item->getStartLine());
                        if (preg_match('/[\'"]array[\'"]|\barray\b(?=\s*[\'"|])/', $valLine) === 1) {
                            $bareArrayKeys[] = ['key' => $k, 'line' => $item->getStartLine()];
                        }
                    }
                }
                $scopeLines = $this->scopeSlice($target, $scope['node']);
                $massAssignsValidated = preg_match('/(?:->update|->fill|->forceFill|::create|->create|->insert)\s*\(\s*(?:\$validated|\$request->validated\s*\(\s*\))/i', $scopeLines) === 1;
                if (!$massAssignsValidated) {
                    continue;
                }

                foreach ($bareArrayKeys as $entry) {
                    $prefix = $entry['key'] . '.';
                    $hasChildRule = false;
                    foreach ($definedKeys as $dk) {
                        if (str_starts_with($dk, $prefix)) {
                            $hasChildRule = true;
                            break;
                        }
                    }
                    if (!$hasChildRule) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Validation rule for "%s" only checks that it is an "array" without validating child keys ("%s.*"), allowing arbitrary unvalidated nested keys to pass through $request->validated() into mass assignment (CWE-915).', $entry['key'], $entry['key']),
                            remediation: sprintf('Define explicit rules for allowed nested keys (e.g. "%s.theme" => ["string"]) and extract only those keys instead of persisting the whole "%s" array.', $entry['key'], $entry['key']),
                            line: $entry['line'],
                            snippet: $target->lineAt($entry['line']),
                            severity: Severity::High,
                        );
                    } else {
                        $extractsWholeParent = preg_match('/\$validated\s*\[\s*[\'"]' . preg_quote($entry['key'], '/') . '[\'"]\s*\]|->update\s*\(\s*\$validated\s*\)|::create\s*\(\s*\$validated\s*\)/', $scopeLines) === 1;
                        if ($extractsWholeParent) {
                            $findings[] = $this->finding(
                                target: $target,
                                description: sprintf('Parent rule "%s" => "array" causes Laravel\'s $request->validated() to include ALL nested keys under "%s", even extra unvalidated keys beyond the declared child rules (CWE-915).', $entry['key'], $entry['key']),
                                remediation: sprintf('Use "array:allowed_key1,allowed_key2" (Laravel array key allowlist) or Arr::only($validated["%s"], [...]) so extra nested keys are stripped.', $entry['key']),
                                line: $entry['line'],
                                snippet: $target->lineAt($entry['line']),
                                severity: Severity::High,
                            );
                        }
                    }
                }
            }
        }

        return $findings;
    }

    private function scopeSlice(ScanTarget $target, ?Node $node): string
    {
        if ($node === null) {
            return $target->content;
        }
        $lines = $target->lines();
        $start = max(0, $node->getStartLine() - 1);
        $end = max($start, $node->getEndLine() - 1);

        return implode("\n", array_slice($lines, $start, $end - $start + 1));
    }

    /**
     * @param array<Node\Arg> $args
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function checkMassAssignArgs(array $args, string $methodName, int $line, ScanTarget $target, array &$findings): void
    {
        foreach ($args as $arg) {
            $val = $arg->value;

            if ($val instanceof MethodCall && $val->name instanceof Identifier) {
                $innerMethod = strtolower($val->name->toString());
                // $request->all(), $request->input() (no args), OR $request->except(...) (blocklist still passes all other fields!)
                $isAllOrUnfiltered = in_array($innerMethod, self::UNFILTERED_REQUEST_METHODS, true) && $val->getArgs() === [];
                $isExceptBlocklist = $innerMethod === 'except';

                if ($isAllOrUnfiltered || $isExceptBlocklist) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf(
                            'Unvalidated request payload ($request->%s()) is passed directly into %s(), risking mass-assignment of unintended columns.',
                            $val->name->toString(),
                            $methodName
                        ),
                        remediation: 'Validate input using a FormRequest or $request->validate(...) and pass $request->validated() or $request->only([...]) instead of $request->all() / $request->except().',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: strtolower($methodName) === 'forcefill' ? Severity::Critical : Severity::High,
                    );
                }
            }

            if ($val instanceof Variable && is_string($val->name) && in_array($val->name, ['_POST', '_GET', '_REQUEST'], true)) {
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Raw superglobal $%s is passed directly into %s() without field allowlisting.', $val->name, $methodName),
                    remediation: 'Extract and validate only explicitly allowed fields before persisting to the database.',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: Severity::Critical,
                );
            }
        }
    }
}
