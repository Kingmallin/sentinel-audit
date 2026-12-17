<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\CrossFileTaintIndex;
use SentinelAudit\Parsers\PhpSymbolIndex;
use SentinelAudit\Parsers\TaintState;

/**
 * Pass-2 native multi-hop inter-procedural taint rule: flags callers passing tainted client input
 * across 1..6 hops through services, repositories, constructor-injected properties ($this->svc),
 * DTOs, helper functions, Eloquent scopes, or queued Laravel Jobs into dangerous sinks.
 */
final class PhpCrossFileTaintRule extends AbstractRule
{
    public function id(): string
    {
        return 'PHP_CROSS_FILE_TAINT';
    }

    public function title(): string
    {
        return 'Cross-file taint flow into helper, service, DTO, model scope, or queued Job sink';
    }

    public function description(): string
    {
        return 'Uses native multi-hop call-graph and sanitizer-aware taint analysis to trace untrusted input across services, repositories, constructor-injected dependencies, DTOs, Eloquent scopes, and Laravel Jobs into SQLi, CMDi, SSRF, path traversal, XSS, SSTI, open redirect, header injection, or deserialization sinks.';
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
        $index = $context->crossFileIndex();
        if ($index === null) {
            return [];
        }

        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $symbols = $context->symbolIndex();
        $finder = new NodeFinder();
        $scopes = $context->taintAnalyzer->analyzeScopes($ast, $target->identifier);
        $findings = [];

        /**
         * Enclosing scope contexts for inheriting `$localTypes` and inter-procedural taint into nested closures.
         *
         * @var list<array{
         *   startPos: int,
         *   endPos: int,
         *   localTypes: array<string, string>,
         *   sim: array{tainted: array<string, string>, masks: array<string, int>, stmtSnapshots: list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}>}
         * }>
         */
        $outerContexts = [];

        foreach ($scopes as $scope) {
            /** @var list<Node> $stmts */
            $stmts = $scope['stmts'];
            /** @var array<string, bool> $requestVars */
            $requestVars = $scope['requestVars'] ?? [];
            /** @var ?string $enclosingClass */
            $enclosingClass = $scope['className'] ?? null;
            $parentClass = null;
            if ($enclosingClass !== null) {
                $clsMeta = $symbols->findClass($enclosingClass);
                if ($clsMeta !== null && $clsMeta['extends'] !== []) {
                    $parentClass = $clsMeta['extends'][0];
                }
            }

            $node = $scope['node'];
            $paramTypes = [];
            $paramNames = [];
            if ($node instanceof ClassMethod || $node instanceof Function_ || $node instanceof Closure || $node instanceof ArrowFunction) {
                foreach ($node->getParams() as $param) {
                    if ($param->var instanceof Variable && is_string($param->var->name)) {
                        $paramNames[] = $param->var->name;
                        $rawType = PhpSymbolIndex::extractTypeName($param->type);
                        $tName = $rawType !== null
                            ? PhpSymbolIndex::resolveRelativeTypeName($rawType, $enclosingClass, $parentClass)
                            : null;
                        if ($tName !== null && !PhpSymbolIndex::isScalarTypeName($tName)) {
                            $paramTypes[$param->var->name] = $tName;
                        }
                    }
                }
            }

            // Inherit outer `$localTypes` and index-enriched taint into nested Closure / ArrowFunction scopes
            $inheritedTypes = [];
            $seedTainted = [];
            $seedMasks = [];

            if ($node instanceof Closure || $node instanceof ArrowFunction) {
                $outer = $this->findEnclosingContext($node, $outerContexts);
                if ($outer !== null) {
                    $inheritedTypes = $outer['localTypes'];
                    foreach ($paramNames as $pName) {
                        unset($inheritedTypes[$pName]);
                    }

                    $outerSnap = $index->snapshotStateForNode($node, $outer['sim']);
                    if ($node instanceof ArrowFunction) {
                        $seedTainted = $outerSnap['tainted'];
                        $seedMasks = $outerSnap['masks'];
                        foreach ($paramNames as $pName) {
                            unset($seedTainted[$pName], $seedMasks[$pName]);
                            $this->unsetDtoPrefix($pName, $seedTainted, $seedMasks);
                        }
                    } else {
                        if (!$node->static) {
                            foreach ($outerSnap['tainted'] as $k => $src) {
                                if (str_starts_with($k, '$this->')) {
                                    $seedTainted[$k] = $src;
                                    $seedMasks[$k] = $outerSnap['masks'][$k] ?? TaintState::ALL;
                                }
                            }
                        }
                        foreach ($node->uses as $useVar) {
                            if ($useVar->var instanceof Variable && is_string($useVar->var->name)) {
                                $uName = $useVar->var->name;
                                if (in_array($uName, $paramNames, true)) {
                                    continue;
                                }
                                if (isset($outerSnap['tainted'][$uName])) {
                                    $seedTainted[$uName] = $outerSnap['tainted'][$uName];
                                    $seedMasks[$uName] = $outerSnap['masks'][$uName] ?? TaintState::ALL;
                                }
                                $dtoPrefix = '$' . $uName . '->';
                                foreach ($outerSnap['tainted'] as $k => $src) {
                                    if (str_starts_with($k, $dtoPrefix)) {
                                        $seedTainted[$k] = $src;
                                        $seedMasks[$k] = $outerSnap['masks'][$k] ?? TaintState::ALL;
                                    }
                                }
                                if ($useVar->byRef && isset($outer['sim']['tainted'][$uName])) {
                                    $seedTainted[$uName] = $seedTainted[$uName] ?? $outer['sim']['tainted'][$uName];
                                    $seedMasks[$uName] = ($seedMasks[$uName] ?? TaintState::NONE) | ($outer['sim']['masks'][$uName] ?? TaintState::ALL);
                                }
                            }
                        }
                    }
                }
            }

            $localTypes = $index->inferLocalVarTypes(
                $stmts,
                array_merge($inheritedTypes, $paramTypes),
                $finder,
                $enclosingClass,
                $symbols
            );

            // Statement-sequential, branch-aware, flow-sensitive inter-procedural simulation:
            // handles ALL RHS expressions (coalesce, concat, array dim fetch, property fetch, built-ins, DTOs),
            // safe reassignments killing taint, and allowlist guards!
            $sim = $index->simulateScopeWithIndex(
                $stmts,
                $seedTainted,
                $seedMasks,
                $requestVars,
                $localTypes,
                $enclosingClass,
                $symbols,
                $context->taintAnalyzer,
                false
            );

            // Save context so nested closures inherit `$localTypes` and index-enriched snapshots
            [$scopeStartPos, $scopeEndPos] = $this->scopeRange($node, $stmts);
            if ($scopeStartPos >= 0 && $scopeEndPos >= $scopeStartPos) {
                $outerContexts[] = [
                    'startPos' => $scopeStartPos,
                    'endPos' => $scopeEndPos,
                    'localTypes' => $localTypes,
                    'sim' => $sim,
                ];
            }

            // Collect outgoing calls in this scope (excluding ALL nested Closure/ArrowFunction/ClassLike/Function_ bodies)
            $calls = [];
            $this->collectCallsInScope($stmts, $calls);

            foreach ($calls as $call) {
                [$calleeClass, $calleeMethod, $args, $isMethodCall] = $index->resolveCallTargetWithKind($call, $localTypes, $enclosingClass, $symbols);
                if ($calleeMethod === null || $args === []) {
                    continue;
                }

                $sinks = $index->sinksFor($calleeClass, $calleeMethod, $isMethodCall);
                if ($sinks === []) {
                    continue;
                }

                $mappedArgs = $index->mapArgsToParamIndices($calleeClass, $calleeMethod, $args, $isMethodCall);
                $callSnap = $index->snapshotStateForNode($call, $sim);

                $line = ($call instanceof MethodCall || $call instanceof NullsafeMethodCall) && $call->name instanceof Identifier
                    ? $call->name->getStartLine()
                    : $call->getStartLine();

                $label = $this->formatCalleeLabel($call, $calleeClass, $calleeMethod);

                $this->checkCallArgs(
                    $mappedArgs,
                    $sinks,
                    $label,
                    $line,
                    $target,
                    $callSnap['tainted'],
                    $callSnap['masks'],
                    $requestVars,
                    $localTypes,
                    $enclosingClass,
                    $symbols,
                    $index,
                    $context,
                    $findings
                );
            }
        }

        return $findings;
    }

    /**
     * Walks AST nodes in this scope to collect call sites while unconditionally excluding ALL nested
     * Closure, ArrowFunction, ClassLike, and Function_ bodies (preventing zero-arg closures without `use()`
     * from inheriting outer taint snapshots).
     *
     * @param list<Node> $nodes
     * @param list<Node> $out
     */
    private function collectCallsInScope(array $nodes, array &$out): void
    {
        foreach ($nodes as $node) {
            if ($node instanceof Closure || $node instanceof ArrowFunction || $node instanceof ClassLike || $node instanceof Function_) {
                continue;
            }
            if ($node instanceof MethodCall || $node instanceof NullsafeMethodCall || $node instanceof StaticCall || $node instanceof FuncCall || $node instanceof New_) {
                $out[] = $node;
            }
            foreach ($node->getSubNodeNames() as $subName) {
                $sub = $node->$subName;
                if ($sub instanceof Node) {
                    $this->collectCallsInScope([$sub], $out);
                } elseif (is_array($sub)) {
                    $subNodes = [];
                    foreach ($sub as $item) {
                        if ($item instanceof Node) {
                            $subNodes[] = $item;
                        }
                    }
                    if ($subNodes !== []) {
                        $this->collectCallsInScope($subNodes, $out);
                    }
                }
            }
        }
    }

    /**
     * @param list<Node> $stmts
     * @return array{0: int, 1: int}
     */
    private function scopeRange(?Node $node, array $stmts): array
    {
        if ($node !== null && $node->getStartFilePos() >= 0 && $node->getEndFilePos() >= $node->getStartFilePos()) {
            return [$node->getStartFilePos(), $node->getEndFilePos()];
        }
        $min = PHP_INT_MAX;
        $max = -1;
        foreach ($stmts as $s) {
            $sp = $s->getStartFilePos();
            $ep = $s->getEndFilePos();
            if ($sp >= 0 && $sp < $min) {
                $min = $sp;
            }
            if ($ep > $max) {
                $max = $ep;
            }
        }

        return $min <= $max ? [$min, $max] : [-1, -1];
    }

    /**
     * @param list<array{startPos: int, endPos: int, localTypes: array<string, string>, sim: array<string, mixed>}> $outerContexts
     * @return array{startPos: int, endPos: int, localTypes: array<string, string>, sim: array<string, mixed>}|null
     */
    private function findEnclosingContext(Node $closure, array $outerContexts): ?array
    {
        $pos = $closure->getStartFilePos();
        $endPos = $closure->getEndFilePos();
        if ($pos < 0 || $endPos < $pos) {
            return null;
        }

        $best = null;
        $bestSpan = PHP_INT_MAX;
        foreach ($outerContexts as $ctx) {
            if ($ctx['startPos'] <= $pos && $ctx['endPos'] >= $endPos) {
                $span = $ctx['endPos'] - $ctx['startPos'];
                if ($span < $bestSpan) {
                    $bestSpan = $span;
                    $best = $ctx;
                }
            }
        }

        return $best;
    }

    /**
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     */
    private function unsetDtoPrefix(string $varName, array &$tainted, array &$masks): void
    {
        $prefix = '$' . $varName . '->';
        foreach (array_keys($tainted) as $k) {
            if (str_starts_with($k, $prefix)) {
                unset($tainted[$k], $masks[$k]);
            }
        }
    }

    private function formatCalleeLabel(Node $call, ?string $calleeClass, string $calleeMethod): string
    {
        if ($call instanceof New_) {
            $short = $calleeClass !== null
                ? substr($calleeClass, (int) strrpos('\\' . $calleeClass, '\\'))
                : 'object';

            return 'new ' . $short . '()';
        }
        if ($calleeClass === null) {
            return $calleeMethod . '()';
        }
        $short = substr($calleeClass, (int) strrpos('\\' . $calleeClass, '\\'));
        if ($call instanceof StaticCall) {
            return $short . '::' . $calleeMethod . '()';
        }

        return $short . '->' . $calleeMethod . '()';
    }

    /**
     * @param array<int, Node\Arg> $mappedArgs
     * @param array<int, list<array{kind: string, cwe: string, requiredMask: int, sinkFile: string, sinkLine: int, summary: string, hops: list<string>, dtoProp: ?string}>> $sinksByParam
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     * @param list<Finding> $findings
     */
    private function checkCallArgs(
        array $mappedArgs,
        array $sinksByParam,
        string $calleeLabel,
        int $line,
        ScanTarget $target,
        array $tainted,
        array $masks,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        PhpSymbolIndex $symbols,
        CrossFileTaintIndex $index,
        ScanContext $context,
        array &$findings
    ): void {
        foreach ($sinksByParam as $paramIdx => $sinkList) {
            if (!isset($mappedArgs[$paramIdx])) {
                continue;
            }

            foreach ($sinkList as $sink) {
                // Skip self-reporting the exact same line in the same file
                if ($sink['sinkFile'] === $target->relativePath && $sink['sinkLine'] === $line) {
                    continue;
                }

                $argEval = $index->evalSinkArg(
                    $mappedArgs[$paramIdx]->value,
                    $sink['dtoProp'] ?? null,
                    $tainted,
                    $masks,
                    $requestVars,
                    $localTypes,
                    $enclosingClass,
                    $symbols,
                    $context->taintAnalyzer,
                    false
                );

                if ($argEval['source'] === null || $argEval['mask'] === TaintState::NONE) {
                    continue;
                }

                // Sanitizer-aware bitmask check: skip if the argument was sanitized for this sink kind!
                if (($argEval['mask'] & $sink['requiredMask']) === 0) {
                    continue;
                }

                $severity = in_array($sink['kind'], ['sqli', 'cmdi', 'code', 'ssti', 'deserialize'], true)
                    ? Severity::critical()
                    : Severity::high();

                $hopChain = $sink['hops'];
                $hopCount = count($hopChain);
                $flowDesc = $hopCount > 1
                    ? sprintf(' (via %d hops: %s)', $hopCount, implode(' -> ', $hopChain))
                    : '';

                $flowScopePhrase = $sink['sinkFile'] === $target->relativePath
                    ? 'flows into'
                    : 'flows across files into';

                $findings[] = $this->finding(
                    $target,
                    sprintf(
                        'Untrusted input (%s) passed to %s (arg #%d) %s %s%s (%s).',
                        $argEval['source'],
                        $calleeLabel,
                        $paramIdx + 1,
                        $flowScopePhrase,
                        $sink['summary'],
                        $flowDesc,
                        $sink['cwe']
                    ),
                    'Validate, allowlist, or sanitize the input for the target sink before passing it across service, DTO, scope, or Job boundaries, and parameterize the underlying sink.',
                    $line,
                    $target->lineAt($line),
                    $severity,
                    null,
                    [
                        'sink_file' => $sink['sinkFile'],
                        'sink_line' => $sink['sinkLine'],
                        'sink_kind' => $sink['kind'],
                        'sink_cwe' => $sink['cwe'],
                        'taint_path' => $hopChain,
                    ],
                    $sink['cwe']
                );
            }
        }
    }
}
