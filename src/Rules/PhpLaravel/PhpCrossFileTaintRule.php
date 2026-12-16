<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Pass-2 inter-procedural taint rule: flags callers passing tainted client input
 * into helper services, repositories, Eloquent scopes, or queued Laravel Jobs
 * whose summary in CrossFileTaintIndex reaches a dangerous sink in another file.
 */
final class PhpCrossFileTaintRule extends AbstractRule
{
    public function id(): string
    {
        return 'PHP_CROSS_FILE_TAINT';
    }

    public function title(): string
    {
        return 'Cross-file taint flow into helper, model scope, or queued Job sink';
    }

    public function description(): string
    {
        return 'Uses 2-pass call-graph analysis to flag untrusted request input passed into services, repositories, Eloquent scopes, or Laravel Job dispatch() calls that reach SQLi, command injection, SSRF, or path traversal sinks in another file.';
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
        return 'CWE-89';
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
        $index = $context->crossFileIndex;
        if ($index === null) {
            return [];
        }

        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $tainted = $scope['taintedVars'];

            // Infer local variable class types from typehints (`ReportService $reports`) and `new ClassName(...)`
            $varTypes = [];
            if ($scope['node'] instanceof ClassMethod || $scope['node'] instanceof Function_) {
                foreach ($scope['node']->getParams() as $param) {
                    if ($param->type instanceof Name && $param->var instanceof Variable && is_string($param->var->name)) {
                        $varTypes[$param->var->name] = $param->type->getLast();
                    }
                }
            }
            foreach ($finder->findInstanceOf($stmts, Assign::class) as $assign) {
                if ($assign->var instanceof Variable && is_string($assign->var->name)
                    && $assign->expr instanceof New_ && $assign->expr->class instanceof Name) {
                    $varTypes[$assign->var->name] = $assign->expr->class->getLast();
                }
            }

            // 1. Static calls: Service::method($tainted), Model::scope($tainted), Job::dispatch($tainted)
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                $cls = $call->class->getLast();
                $method = $call->name->toString();
                $sinks = $index->sinksFor($cls, $method);
                if ($sinks === []) {
                    continue;
                }
                $this->checkCallArgs($call->getArgs(), $sinks, sprintf('%s::%s()', $cls, $method), $call->getStartLine(), $target, $tainted, $context, $findings);
            }

            // 2. Method calls: $repo->find($tainted), $reports->run($tainted), Profile::query()->search($tainted)
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                $method = $call->name->toString();
                $cls = null;

                if ($call->var instanceof Variable && is_string($call->var->name)) {
                    $cls = $varTypes[$call->var->name] ?? null;
                } elseif ($call->var instanceof StaticCall && $call->var->class instanceof Name) {
                    // Profile::query()->search($tainted)
                    $cls = $call->var->class->getLast();
                } elseif ($call->var instanceof New_ && $call->var->class instanceof Name) {
                    $cls = $call->var->class->getLast();
                }

                $sinks = $index->sinksFor($cls, $method);
                if ($sinks === []) {
                    continue;
                }
                $calleeLabel = ($cls !== null ? $cls . '->' : '->') . $method . '()';
                $this->checkCallArgs($call->getArgs(), $sinks, $calleeLabel, $call->name->getStartLine(), $target, $tainted, $context, $findings);
            }

            // 3. `dispatch(new ExportJob($tainted))` or `new ExportJob($tainted)`
            foreach ($finder->findInstanceOf($stmts, New_::class) as $newNode) {
                if (!$newNode->class instanceof Name) {
                    continue;
                }
                $cls = $newNode->class->getLast();
                $sinks = $index->sinksFor($cls, '__construct');
                if ($sinks === []) {
                    continue;
                }
                $this->checkCallArgs($newNode->getArgs(), $sinks, sprintf('new %s()', $cls), $newNode->getStartLine(), $target, $tainted, $context, $findings);
            }

            // 4. Standalone helper function calls: helperFunc($tainted)
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = $call->name->getLast();
                $sinks = $index->sinksFor(null, $fn);
                if ($sinks === []) {
                    continue;
                }
                $this->checkCallArgs($call->getArgs(), $sinks, $fn . '()', $call->getStartLine(), $target, $tainted, $context, $findings);
            }
        }

        return $findings;
    }

    /**
     * @param array<Node\Arg> $args
     * @param array<int, array{kind: string, cwe: string, sinkFile: string, sinkLine: int, summary: string}> $sinks
     * @param array<string, string> $tainted
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function checkCallArgs(
        array $args,
        array $sinks,
        string $calleeLabel,
        int $line,
        ScanTarget $target,
        array $tainted,
        ScanContext $context,
        array &$findings,
    ): void {
        foreach ($sinks as $paramIdx => $sink) {
            if (!isset($args[$paramIdx])) {
                continue;
            }
            // Avoid self-reporting a sink inside the exact same file & line
            if ($sink['sinkFile'] === $target->relativePath && abs($sink['sinkLine'] - $line) <= 2) {
                continue;
            }

            $src = $context->taintAnalyzer->taintSource($args[$paramIdx]->value, $tainted);
            if ($src === null) {
                continue;
            }

            $severity = in_array($sink['kind'], ['sqli', 'cmdi'], true) ? Severity::Critical : Severity::High;

            $findings[] = $this->finding(
                target: $target,
                description: sprintf(
                    'Untrusted input (%s) passed to %s (arg #%d) flows across files into %s (%s).',
                    $src,
                    $calleeLabel,
                    $paramIdx + 1,
                    $sink['summary'],
                    $sink['cwe']
                ),
                remediation: 'Validate and sanitize/allowlist the input before passing it across service, scope, or Job boundaries, and parameterize the underlying sink.',
                line: $line,
                snippet: $target->lineAt($line),
                severity: $severity,
                metadata: [
                    'sink_file' => $sink['sinkFile'],
                    'sink_line' => $sink['sinkLine'],
                    'sink_kind' => $sink['kind'],
                    'sink_cwe' => $sink['cwe'],
                ],
            );
            break;
        }
    }
}
