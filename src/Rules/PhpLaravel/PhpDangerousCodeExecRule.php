<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BooleanNot;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\Eval_;
use PhpParser\Node\Expr\Exit_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\ShellExec;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\Return_;
use PhpParser\Node\Stmt\Switch_;
use PhpParser\Node\Stmt\Throw_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\TaintState;

/**
 * AST + taint detector for PHP code execution, command injection, and dynamic dispatch:
 *  - eval() & backticks (`...`)
 *  - exec, shell_exec, system, passthru, proc_open, popen, pcntl_exec
 *  - Process::run($dynamicString), Process::fromShellCommandline($dynamic), escapeshellcmd()
 *  - Dynamic class instantiation: new $class()
 *  - Dynamic method dispatch: $obj->{$method}() / Class::$method()
 *  - User-controlled callbacks: call_user_func, array_map, array_filter, array_walk, usort, etc.
 */
final class PhpDangerousCodeExecRule extends AbstractRule
{
    private const SHELL_FUNCTIONS = [
        'exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen', 'pcntl_exec',
    ];

    /** Map of callback-accepting PHP functions => 0-based index of the callback argument */
    private const CALLBACK_FUNCTIONS = [
        'call_user_func' => 0,
        'call_user_func_array' => 0,
        'forward_static_call' => 0,
        'forward_static_call_array' => 0,
        'register_shutdown_function' => 0,
        'array_map' => 0,
        'array_filter' => 1,
        'array_walk' => 1,
        'array_walk_recursive' => 1,
        'array_reduce' => 1,
        'usort' => 1,
        'uasort' => 1,
        'uksort' => 1,
        'preg_replace_callback' => 1,
    ];

    public function id(): string
    {
        return 'PHP_DANGEROUS_CODE_EXEC';
    }

    public function title(): string
    {
        return 'Dynamic code execution, OS command injection, or untrusted dynamic dispatch';
    }

    public function description(): string
    {
        return 'Detects eval(), backticks, dynamic shell calls (exec/shell_exec/Process::fromShellCommandline), escapeshellcmd(), untrusted new $class(), $obj->{$method}(), and dynamic PHP callbacks (array_map/call_user_func).';
    }

    public function category(): Category
    {
        return Category::phpLaravel();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::critical();
    }

    public function cwe(): ?string
    {
        return 'CWE-78';
    }

    public function owasp(): ?string
    {
        return 'A03:2021';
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

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];

            // 1. eval()
            foreach ($finder->findInstanceOf($stmts, Eval_::class) as $evalNode) {
                $line = $evalNode->getStartLine();
                $findings[] = $this->finding(
                    $target,
                    'Use of eval() executes arbitrary PHP code and creates severe remote code execution risk.',
                    'Eliminate eval() entirely and use safe structured logic, parsers, or expression evaluators.',
                    $line,
                    $target->lineAt($line),
                    Severity::critical(),
                );
            }

            // 2. Backtick shell execution operator (`...`)
            foreach ($finder->findInstanceOf($stmts, ShellExec::class) as $shellExec) {
                $line = $shellExec->getStartLine();
                $hasDynamicPart = false;
                foreach ($shellExec->parts as $part) {
                    if (!$part instanceof Node\InterpolatedStringPart) {
                        $hasDynamicPart = true;
                        break;
                    }
                }
                $findings[] = $this->finding(
                    $target,
                    $hasDynamicPart
                        ? 'Backtick execution operator (`...`) executes a shell command with dynamic interpolation (OS command injection, CWE-78).'
                        : 'Backtick execution operator (`...`) executes an OS shell command.',
                    'Replace backticks with Symfony/Laravel Process using an explicit argument array (Process::run(["cmd", $arg])).',
                    $line,
                    $target->lineAt($line),
                    $hasDynamicPart ? Severity::critical() : Severity::medium(),
                );
            }

            // 3. Dynamic class instantiation: new $class(...)
            foreach ($finder->findInstanceOf($stmts, New_::class) as $newNode) {
                if (!$newNode->class instanceof Expr) {
                    continue;
                }
                if ($this->isAllowlistedExpression($newNode->class, $stmts, $scope['varExprs'], $scope, $context)) {
                    continue;
                }
                $src = $context->taintAnalyzer->taintSourceForScope($newNode->class, $scope, TaintState::CODE);
                $isParam = $newNode->class instanceof Variable && is_string($newNode->class->name) && in_array($newNode->class->name, $scope['params'], true);
                if ($src !== null || $isParam) {
                    $line = $newNode->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Dynamic class instantiation "new $class()" uses untrusted or unallowlisted input%s, allowing arbitrary class instantiation/gadget execution (CWE-470).', $src !== null ? ' (' . $src . ')' : ''),
                        'Resolve class names through a fixed associative map (e.g. match ($type) { "pdf" => PdfExporter::class }) instead of instantiating arbitrary class names.',
                        $line,
                        $target->lineAt($line),
                        Severity::critical(),
                    );
                }
            }

            // 4. Dynamic method invocation: $obj->{$method}(...)
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $methodCall) {
                if (!$methodCall->name instanceof Expr) {
                    continue;
                }
                if ($this->isAllowlistedExpression($methodCall->name, $stmts, $scope['varExprs'], $scope, $context)) {
                    continue;
                }
                $src = $context->taintAnalyzer->taintSourceForScope($methodCall->name, $scope, TaintState::CODE);
                $isParam = $methodCall->name instanceof Variable && is_string($methodCall->name->name) && in_array($methodCall->name->name, $scope['params'], true);
                if ($src !== null || $isParam) {
                    $line = $methodCall->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Dynamic method call "$obj->{$method}()" dispatches to a method name from untrusted/unallowlisted input%s (CWE-470).', $src !== null ? ' (' . $src . ')' : ''),
                        'Dispatch explicitly with a match/switch statement or verify the method name against a strict allowlist (in_array($method, [...], true)).',
                        $line,
                        $target->lineAt($line),
                        Severity::critical(),
                    );
                }
            }

            // 5. Function calls: shell functions, escapeshellcmd, variable functions, and callback functions (array_map, call_user_func, etc.)
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if ($call->name instanceof Variable && is_string($call->name->name)) {
                    $varFnSrc = $context->taintAnalyzer->taintSourceForScope($call->name, $scope, TaintState::CODE);
                    if ($varFnSrc !== null && !$this->isAllowlistedExpression($call->name, $stmts, $scope['varExprs'], $scope, $context)) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Variable function call "$%s()" uses untrusted input (%s), enabling arbitrary PHP function execution.', $call->name->name, $varFnSrc),
                            'Map user selections to an explicit allowlist of safe callables rather than invoking user-supplied function names.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                    continue;
                }

                if (!$call->name instanceof Name) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }

                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();

                // Callback-accepting functions (array_map, array_filter, call_user_func, usort, etc.)
                if (isset(self::CALLBACK_FUNCTIONS[$fn])) {
                    $cbIndex = self::CALLBACK_FUNCTIONS[$fn];
                    if (isset($args[$cbIndex])) {
                        $cbExpr = $args[$cbIndex]->value;
                        if (!$this->isSafeStaticCallable($cbExpr) && !$this->isAllowlistedExpression($cbExpr, $stmts, $scope['varExprs'], $scope, $context)) {
                            $src = $context->taintAnalyzer->taintSourceForScope($cbExpr, $scope, TaintState::CODE);
                            $isParam = $cbExpr instanceof Variable && is_string($cbExpr->name) && in_array($cbExpr->name, $scope['params'], true);
                            if ($src !== null || ($isParam && in_array($fn, ['call_user_func', 'call_user_func_array'], true))) {
                                $line = $call->getStartLine();
                                $findings[] = $this->finding(
                                    $target,
                                    sprintf('%s() invokes a callback derived from untrusted input (%s), allowing arbitrary PHP function/code execution (CWE-95).', $fn, $src ?? 'parameter'),
                                    'Pass a static closure or map user options through a strict allowlist (match/switch) instead of accepting arbitrary callback names.',
                                    $line,
                                    $target->lineAt($line),
                                    Severity::critical(),
                                );
                            }
                        }
                    }
                    continue;
                }

                if ($fn === 'escapeshellcmd' && $args !== []) {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        'escapeshellcmd() does not prevent OS argument injection (spaces and extra flags remain unquoted).',
                        'Pass arguments as an array to Symfony/Laravel Process::run(["cmd", $arg]) or escape individual values with escapeshellarg().',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                    continue;
                }

                if (!in_array($fn, self::SHELL_FUNCTIONS, true)) {
                    continue;
                }

                if ($args === [] || $args[0]->value instanceof String_) {
                    continue;
                }

                // PHP 7.4+ proc_open(array $command, ...) invokes execve directly with ZERO shell interpolation!
                // Skip when the command argument is an untainted array expression or array-typed parameter/variable.
                if ($fn === 'proc_open' && $this->isSafeArrayProcCommand($args[0]->value, $scope, $context)) {
                    continue;
                }

                $line = $call->getStartLine();
                $findings[] = $this->finding(
                    $target,
                    sprintf('OS command execution function %s() is called with a dynamic argument (command injection risk).', $fn),
                    'Use Symfony Process / Laravel Process with an argument array (no shell interpolation), or strictly validate and escapeshellarg() every argument.',
                    $line,
                    $target->lineAt($line),
                    Severity::critical(),
                );
            }

            // 6. Process::fromShellCommandline($dynamic) / Process::run($dynamicString) / StaticCall dynamic method
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if ($call->name instanceof Expr) {
                    $src = $context->taintAnalyzer->taintSourceForScope($call->name, $scope, TaintState::CODE);
                    if ($src !== null && !$this->isAllowlistedExpression($call->name, $stmts, $scope['varExprs'], $scope, $context)) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Dynamic static method call uses untrusted input (%s) (CWE-470).', $src),
                            'Dispatch via an explicit match/switch allowlist instead of variable static method names.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                    continue;
                }

                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                if (strtolower($call->class->getLast()) !== 'process') {
                    continue;
                }
                $method = strtolower($call->name->toString());
                if (!in_array($method, ['run', 'start', 'fromshellcommandline', 'command'], true)) {
                    continue;
                }
                $args = $call->getArgs();
                if ($args === []) {
                    continue;
                }

                $firstArg = $args[0]->value;
                // Array form Process::run(['convert', $in, $out]) and static literal strings are safe; dynamic shell strings are NOT!
                if (!$firstArg instanceof Array_ && !$firstArg instanceof String_) {
                    $src = $context->taintAnalyzer->taintSourceForScope($firstArg, $scope, TaintState::SHELL);
                    $isShellCmdLine = $method === 'fromshellcommandline';
                    if ($src !== null || $isShellCmdLine || $firstArg instanceof Node\Scalar\InterpolatedString || $firstArg instanceof Node\Expr\BinaryOp\Concat) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                'Process::%s() executes a dynamic shell command string%s, risking OS command or argument injection (CWE-78).',
                                $call->name->toString(),
                                $src !== null ? ' containing untrusted input (' . $src . ')' : ''
                            ),
                            'Pass the executable and arguments as an array (e.g. new Process(["convert", $in, $out]) or Process::run(["convert", $in, $out])) instead of a shell command string.',
                            $line,
                            $target->lineAt($line),
                            $isShellCmdLine ? Severity::critical() : Severity::high(),
                        );
                    }
                }
            }
        }

        return $findings;
    }

    private function isSafeStaticCallable(Expr $expr): bool
    {
        if ($expr instanceof String_ || $expr instanceof Closure || $expr instanceof ArrowFunction) {
            return true;
        }
        if ($expr instanceof Array_) {
            // Static callable array like [$this, 'format'] or [Foo::class, 'bar']
            if (count($expr->items) === 2 && $expr->items[1]->value instanceof String_) {
                return true;
            }
        }

        return false;
    }

    /**
     * Checks whether a dynamic variable was explicitly allowlisted via `!in_array($var, $allowed, true)`,
     * `in_array($var, $allowed, true)` (excluding denylist guards like `if (in_array($cls, $blocked)) abort(403)`),
     * `match (...)`, `switch (...)` (with a rejecting or reassigning `default:` branch), or lookup from a fixed map/constant array.
     *
     * @param list<Node> $stmts
     * @param array<string, Expr> $varExprs
     * @param array<string, mixed> $scope
     */
    private function isAllowlistedExpression(Expr $expr, array $stmts, array $varExprs, array $scope, ScanContext $context): bool
    {
        if (!$expr instanceof Variable || !is_string($expr->name)) {
            return false;
        }
        $varName = $expr->name;

        // Assigned via match (...) or fixed array map lookup like $map[$type] where $map is a literal array
        if (isset($varExprs[$varName])) {
            $assigned = $varExprs[$varName];
            if ($assigned instanceof Expr\Match_) {
                return true;
            }
            if ($assigned instanceof Expr\ArrayDimFetch && $assigned->var instanceof Variable && is_string($assigned->var->name)) {
                $mapVar = $assigned->var->name;
                if (isset($varExprs[$mapVar]) && $varExprs[$mapVar] instanceof Array_) {
                    return true;
                }
            }
            if ($assigned instanceof Expr\ArrayDimFetch && $assigned->var instanceof ClassConstFetch) {
                return true;
            }
        }

        $finder = new NodeFinder();

        // Check `if (!in_array($var, $allowed, ...))` or non-denylist `if (in_array($var, $allowed, ...))`
        foreach ($finder->findInstanceOf($stmts, If_::class) as $ifNode) {
            $cond = $ifNode->cond;
            if ($cond instanceof BooleanNot && $this->isAllowlistInArrayCall($cond->expr, $varName)) {
                return true;
            }
            if ($this->isAllowlistInArrayCall($cond, $varName) && !$this->isDenylistRejectionBlock($ifNode->stmts)) {
                return true;
            }
        }

        foreach ($finder->findInstanceOf($stmts, Ternary::class) as $tern) {
            if ($this->isAllowlistInArrayCall($tern->cond, $varName)) {
                return true;
            }
        }

        foreach ($finder->findInstanceOf($stmts, Switch_::class) as $sw) {
            if ($this->switchAllowlistsVar($sw, $varName, $scope, $context)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Verifies that `switch ($var)` actually enforces an allowlist on `$varName`:
     * it MUST have a `default:` branch that either rejects execution (return/throw/exit/die/abort)
     * or reassigns `$varName` to an untainted/hardcoded value.
     *
     * @param array<string, mixed> $scope
     */
    private function switchAllowlistsVar(Switch_ $switchNode, string $varName, array $scope, ScanContext $context): bool
    {
        if (!$this->exprReferencesVar($switchNode->cond, $varName)) {
            return false;
        }

        $defaultIdx = null;
        foreach ($switchNode->cases as $idx => $case) {
            if ($case->cond === null) {
                $defaultIdx = $idx;
                break;
            }
        }
        if ($defaultIdx === null) {
            return false;
        }

        // Collect effective default statements (handling empty fallthrough `default: case 'safe': $cls = Safe::class;`)
        $effectiveStmts = [];
        $caseCount = count($switchNode->cases);
        for ($i = $defaultIdx; $i < $caseCount; $i++) {
            $caseStmts = $switchNode->cases[$i]->stmts;
            if ($caseStmts !== []) {
                $effectiveStmts = $caseStmts;
                break;
            }
        }

        if ($effectiveStmts === []) {
            return false;
        }

        if ($this->isSwitchDefaultRejectionBlock($effectiveStmts)) {
            return true;
        }

        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf($effectiveStmts, Assign::class) as $assign) {
            if ($assign->var instanceof Variable && $assign->var->name === $varName) {
                if (
                    $assign->expr instanceof String_
                    || $assign->expr instanceof ClassConstFetch
                    || $context->taintAnalyzer->taintSourceForScope($assign->expr, $scope, TaintState::CODE) === null
                ) {
                    return true;
                }
            }
        }

        return false;
    }

    private function exprReferencesVar(Expr $expr, string $varName): bool
    {
        if ($expr instanceof Variable && $expr->name === $varName) {
            return true;
        }
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($expr->name->toString());
            if (in_array($fn, ['strtolower', 'strtoupper', 'trim', 'ltrim', 'rtrim'], true)) {
                $args = $expr->getArgs();
                if (isset($args[0])) {
                    return $this->exprReferencesVar($args[0]->value, $varName);
                }
            }
        }

        return false;
    }

    /**
     * @param list<Node\Stmt> $stmts
     */
    private function isSwitchDefaultRejectionBlock(array $stmts): bool
    {
        if ($stmts === []) {
            return false;
        }
        $finder = new NodeFinder();
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Throw_) {
                return true;
            }
            if ($stmt instanceof Node\Stmt\Expression) {
                if ($stmt->expr instanceof Exit_ || $stmt->expr instanceof Node\Expr\Throw_) {
                    return true;
                }
                if ($stmt->expr instanceof FuncCall && $stmt->expr->name instanceof Name
                    && in_array(strtolower($stmt->expr->name->toString()), ['abort', 'abort_if', 'abort_unless'], true)) {
                    return true;
                }
            }
            if ($stmt instanceof Return_) {
                // Early rejection return without performing dynamic instantiation/dispatch inside the default branch
                $hasDynamicExec = $finder->findFirst([$stmt], static function (Node $n): bool {
                    if ($n instanceof New_ && $n->class instanceof Expr) {
                        return true;
                    }
                    if ($n instanceof MethodCall && $n->name instanceof Expr) {
                        return true;
                    }
                    if ($n instanceof StaticCall && $n->name instanceof Expr) {
                        return true;
                    }
                    if ($n instanceof FuncCall && $n->name instanceof Variable) {
                        return true;
                    }

                    return false;
                }) !== null;
                if (!$hasDynamicExec) {
                    return true;
                }
            }
        }

        return false;
    }

    private function isAllowlistInArrayCall(Expr $expr, string $varName): bool
    {
        if (!$expr instanceof FuncCall || !$expr->name instanceof Name) {
            return false;
        }
        if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
            return false;
        }
        if (!in_array(strtolower($expr->name->toString()), ['in_array', 'array_key_exists'], true)) {
            return false;
        }
        $args = $expr->getArgs();
        if (count($args) < 2) {
            return false;
        }
        if (!$args[0]->value instanceof Variable || $args[0]->value->name !== $varName) {
            return false;
        }
        if (
            $args[1]->value instanceof Variable
            && is_string($args[1]->value->name)
            && preg_match('/block|deny|denied|forbid|black|ban|disallow|exclude|reject|unsafe|danger/i', $args[1]->value->name) === 1
        ) {
            return false;
        }

        return true;
    }

    /**
     * @param list<Node\Stmt> $stmts
     */
    private function isDenylistRejectionBlock(array $stmts): bool
    {
        if ($stmts === []) {
            return false;
        }
        $finder = new NodeFinder();
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Throw_) {
                return true;
            }
            if ($stmt instanceof Node\Stmt\Expression) {
                if ($stmt->expr instanceof Exit_ || $stmt->expr instanceof Node\Expr\Throw_) {
                    return true;
                }
                if ($stmt->expr instanceof FuncCall && $stmt->expr->name instanceof Name
                    && in_array(strtolower($stmt->expr->name->toString()), ['abort', 'abort_if', 'abort_unless'], true)) {
                    return true;
                }
            }
            if ($stmt instanceof Return_) {
                // Early rejection return without performing dynamic instantiation/call inside the branch
                $hasExec = $finder->findFirst([$stmt], static fn (Node $n): bool => $n instanceof New_ || $n instanceof MethodCall || $n instanceof FuncCall) !== null;
                if (!$hasExec) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Returns true when proc_open()'s first argument is an untainted array command (PHP 7.4+ bypasses /bin/sh).
     *
     * @param array<string, mixed> $scope
     */
    private function isSafeArrayProcCommand(Expr $cmdExpr, array $scope, ScanContext $context): bool
    {
        if ($context->taintAnalyzer->taintSourceForScope($cmdExpr, $scope, TaintState::SHELL) !== null) {
            return false;
        }

        /** @var array<string, Expr> $varExprs */
        $varExprs = $scope['varExprs'] ?? [];
        if ($this->isArrayReturningExpr($cmdExpr, $varExprs)) {
            return true;
        }

        if ($cmdExpr instanceof Variable && is_string($cmdExpr->name)) {
            $varName = $cmdExpr->name;
            $node = $scope['node'] ?? null;
            if ($node instanceof \PhpParser\Node\FunctionLike) {
                foreach ($node->getParams() as $param) {
                    if (
                        $param->var instanceof Variable
                        && $param->var->name === $varName
                        && $param->type instanceof Identifier
                        && strtolower($param->type->toString()) === 'array'
                    ) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * @param array<string, Expr> $varExprs
     */
    private function isArrayReturningExpr(Expr $expr, array $varExprs, int $depth = 0): bool
    {
        if ($depth > 5) {
            return false;
        }
        if ($expr instanceof Array_) {
            return true;
        }
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return in_array(strtolower($expr->name->toString()), ['array_merge', 'array_values', 'array_filter', 'array_slice'], true);
        }
        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name])) {
            return $this->isArrayReturningExpr($varExprs[$expr->name], $varExprs, $depth + 1);
        }

        return false;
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
}
