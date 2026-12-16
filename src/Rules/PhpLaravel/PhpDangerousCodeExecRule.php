<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\Eval_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\ShellExec;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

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
        return Category::PhpLaravel;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Critical;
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
            $tainted = $scope['taintedVars'];
            $scopeText = $this->scopeSlice($target, $scope['node']);

            // 1. eval()
            foreach ($finder->findInstanceOf($stmts, Eval_::class) as $evalNode) {
                $line = $evalNode->getStartLine();
                $findings[] = $this->finding(
                    target: $target,
                    description: 'Use of eval() executes arbitrary PHP code and creates severe remote code execution risk.',
                    remediation: 'Eliminate eval() entirely and use safe structured logic, parsers, or expression evaluators.',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: Severity::Critical,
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
                    target: $target,
                    description: $hasDynamicPart
                        ? 'Backtick execution operator (`...`) executes a shell command with dynamic interpolation (OS command injection, CWE-78).'
                        : 'Backtick execution operator (`...`) executes an OS shell command.',
                    remediation: 'Replace backticks with Symfony/Laravel Process using an explicit argument array (Process::run(["cmd", $arg])).',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: $hasDynamicPart ? Severity::Critical : Severity::Medium,
                );
            }

            // 3. Dynamic class instantiation: new $class(...)
            foreach ($finder->findInstanceOf($stmts, New_::class) as $newNode) {
                if (!$newNode->class instanceof Expr) {
                    continue;
                }
                if ($this->isAllowlistedExpression($newNode->class, $scopeText, $scope['varExprs'])) {
                    continue;
                }
                $src = $context->taintAnalyzer->taintSource($newNode->class, $tainted);
                $isParam = $newNode->class instanceof Variable && is_string($newNode->class->name) && in_array($newNode->class->name, $scope['params'], true);
                if ($src !== null || $isParam) {
                    $line = $newNode->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Dynamic class instantiation "new $class()" uses untrusted or unallowlisted input%s, allowing arbitrary class instantiation/gadget execution (CWE-470).', $src !== null ? ' (' . $src . ')' : ''),
                        remediation: 'Resolve class names through a fixed associative map (e.g. match ($type) { "pdf" => PdfExporter::class }) instead of instantiating arbitrary class names.',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::Critical,
                    );
                }
            }

            // 4. Dynamic method invocation: $obj->{$method}(...)
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $methodCall) {
                if (!$methodCall->name instanceof Expr) {
                    continue;
                }
                if ($this->isAllowlistedExpression($methodCall->name, $scopeText, $scope['varExprs'])) {
                    continue;
                }
                $src = $context->taintAnalyzer->taintSource($methodCall->name, $tainted);
                $isParam = $methodCall->name instanceof Variable && is_string($methodCall->name->name) && in_array($methodCall->name->name, $scope['params'], true);
                if ($src !== null || $isParam) {
                    $line = $methodCall->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Dynamic method call "$obj->{$method}()" dispatches to a method name from untrusted/unallowlisted input%s (CWE-470).', $src !== null ? ' (' . $src . ')' : ''),
                        remediation: 'Dispatch explicitly with a match/switch statement or verify the method name against a strict allowlist (in_array($method, [...], true)).',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::Critical,
                    );
                }
            }

            // 5. Function calls: shell functions, escapeshellcmd, variable functions, and callback functions (array_map, call_user_func, etc.)
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if ($call->name instanceof Variable && is_string($call->name->name) && isset($tainted[$call->name->name])) {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Variable function call "$%s()" uses untrusted input (%s), enabling arbitrary PHP function execution.', $call->name->name, $tainted[$call->name->name]),
                        remediation: 'Map user selections to an explicit allowlist of safe callables rather than invoking user-supplied function names.',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::Critical,
                    );
                    continue;
                }

                if (!$call->name instanceof Name) {
                    continue;
                }

                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();

                // Callback-accepting functions (array_map, array_filter, call_user_func, usort, etc.)
                if (isset(self::CALLBACK_FUNCTIONS[$fn])) {
                    $cbIndex = self::CALLBACK_FUNCTIONS[$fn];
                    if (isset($args[$cbIndex])) {
                        $cbExpr = $args[$cbIndex]->value;
                        if (!$this->isSafeStaticCallable($cbExpr) && !$this->isAllowlistedExpression($cbExpr, $scopeText, $scope['varExprs'])) {
                            $src = $context->taintAnalyzer->taintSource($cbExpr, $tainted);
                            $isParam = $cbExpr instanceof Variable && is_string($cbExpr->name) && in_array($cbExpr->name, $scope['params'], true);
                            if ($src !== null || ($isParam && in_array($fn, ['call_user_func', 'call_user_func_array'], true))) {
                                $line = $call->getStartLine();
                                $findings[] = $this->finding(
                                    target: $target,
                                    description: sprintf('%s() invokes a callback derived from untrusted input (%s), allowing arbitrary PHP function/code execution (CWE-95).', $fn, $src ?? 'parameter'),
                                    remediation: 'Pass a static closure or map user options through a strict allowlist (match/switch) instead of accepting arbitrary callback names.',
                                    line: $line,
                                    snippet: $target->lineAt($line),
                                    severity: Severity::Critical,
                                );
                            }
                        }
                    }
                    continue;
                }

                if ($fn === 'escapeshellcmd' && $args !== []) {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'escapeshellcmd() does not prevent OS argument injection (spaces and extra flags remain unquoted).',
                        remediation: 'Pass arguments as an array to Symfony/Laravel Process::run(["cmd", $arg]) or escape individual values with escapeshellarg().',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::High,
                    );
                    continue;
                }

                if (!in_array($fn, self::SHELL_FUNCTIONS, true)) {
                    continue;
                }

                if ($args === [] || $args[0]->value instanceof String_) {
                    continue;
                }

                $line = $call->getStartLine();
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('OS command execution function %s() is called with a dynamic argument (command injection risk).', $fn),
                    remediation: 'Use Symfony Process / Laravel Process with an argument array (no shell interpolation), or strictly validate and escapeshellarg() every argument.',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: Severity::Critical,
                );
            }

            // 6. Process::fromShellCommandline($dynamic) / Process::run($dynamicString) / StaticCall dynamic method
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if ($call->name instanceof Expr) {
                    $src = $context->taintAnalyzer->taintSource($call->name, $tainted);
                    if ($src !== null && !$this->isAllowlistedExpression($call->name, $scopeText, $scope['varExprs'])) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Dynamic static method call uses untrusted input (%s) (CWE-470).', $src),
                            remediation: 'Dispatch via an explicit match/switch allowlist instead of variable static method names.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::Critical,
                        );
                    }
                    continue;
                }

                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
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
                    $src = $context->taintAnalyzer->taintSource($firstArg, $tainted);
                    $isShellCmdLine = $method === 'fromshellcommandline';
                    if ($src !== null || $isShellCmdLine || $firstArg instanceof Node\Scalar\InterpolatedString || $firstArg instanceof Node\Expr\BinaryOp\Concat) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf(
                                'Process::%s() executes a dynamic shell command string%s, risking OS command or argument injection (CWE-78).',
                                $call->name->toString(),
                                $src !== null ? ' containing untrusted input (' . $src . ')' : ''
                            ),
                            remediation: 'Pass the executable and arguments as an array (e.g. new Process(["convert", $in, $out]) or Process::run(["convert", $in, $out])) instead of a shell command string.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: $isShellCmdLine ? Severity::Critical : Severity::High,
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
     * Checks whether a dynamic variable was explicitly allowlisted via in_array(..., [...], true),
     * match (...), or lookup from a fixed map/constant array.
     *
     * @param array<string, Expr> $varExprs
     */
    private function isAllowlistedExpression(Expr $expr, string $scopeText, array $varExprs): bool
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
            if ($assigned instanceof Expr\ArrayDimFetch && $assigned->var instanceof Expr\ClassConstFetch) {
                return true;
            }
        }

        // Checked via in_array($varName, ..., true) in the same scope
        if (preg_match('/in_array\s*\(\s*\$' . preg_quote($varName, '/') . '\b/i', $scopeText) === 1) {
            return true;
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
