<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Include_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\ShellExec;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\ScanTarget;

/**
 * Pass-1 inter-procedural summary builder for PHP & Laravel repositories.
 * Summarizes which method parameters, Eloquent scope arguments, and Laravel Job
 * constructor arguments flow into dangerous sinks (SQLi, Command Exec, SSRF, Path Traversal/LFI).
 */
final class CrossFileTaintIndex
{
    /**
     * Map of lowercase "classname::methodname" (or "functionname") =>
     *   array<int, array{kind: string, cwe: string, sinkFile: string, sinkLine: int, summary: string}>
     *
     * @var array<string, array<int, array{kind: string, cwe: string, sinkFile: string, sinkLine: int, summary: string}>>
     */
    private array $methodSinks = [];

    /**
     * Secondary lookup by lowercase method name alone for untyped $obj->method(...) calls
     * when unique or unambiguous across the scanned repo.
     *
     * @var array<string, list<array{class: string, paramIndex: int, kind: string, cwe: string, sinkFile: string, sinkLine: int, summary: string}>>
     */
    private array $byMethodName = [];

    /**
     * @param iterable<ScanTarget> $targets
     */
    public static function build(iterable $targets, PhpAstParser $parser): self
    {
        $index = new self();
        $finder = new NodeFinder();

        foreach ($targets as $target) {
            if ($target->language !== 'php') {
                continue;
            }
            $ast = $parser->parse($target->content, $target->identifier);
            if ($ast === null) {
                continue;
            }

            // 1. Standalone helper functions
            foreach ($finder->findInstanceOf($ast, Function_::class) as $fn) {
                $fnName = $fn->name->toString();
                $paramNames = $index->extractParamNames($fn->getParams());
                $sinks = $index->findParameterSinks($fn->getStmts(), $paramNames, [], $target->relativePath);
                foreach ($sinks as $paramIdx => $sink) {
                    $index->addMethodSink(strtolower($fnName), $paramIdx, $sink);
                }
            }

            // 2. Classes: regular methods, Eloquent scopes (scopeXxx), and queued Jobs (__construct -> handle)
            foreach ($finder->findInstanceOf($ast, Class_::class) as $class) {
                if ($class->name === null) {
                    continue;
                }
                $className = $class->name->toString();
                $lowerClass = strtolower($className);

                // Extract constructor param -> property mappings (supports PHP 8 promoted properties AND $this->prop = $param)
                $ctorPropToParam = [];
                foreach ($class->getMethods() as $method) {
                    if (strtolower($method->name->toString()) !== '__construct') {
                        continue;
                    }
                    $ctorParams = $index->extractParamNames($method->getParams());
                    foreach ($method->getParams() as $idx => $param) {
                        if ($param->flags !== 0 && $param->var instanceof Variable && is_string($param->var->name)) {
                            // Promoted property: public string $arg
                            $ctorPropToParam[$param->var->name] = $idx;
                        }
                    }
                    foreach ($finder->findInstanceOf($method->getStmts() ?? [], Assign::class) as $assign) {
                        if (
                            $assign->var instanceof PropertyFetch
                            && $assign->var->var instanceof Variable && $assign->var->var->name === 'this'
                            && $assign->var->name instanceof Identifier
                            && $assign->expr instanceof Variable && is_string($assign->expr->name)
                            && isset($ctorParams[$assign->expr->name])
                        ) {
                            $ctorPropToParam[$assign->var->name->toString()] = $ctorParams[$assign->expr->name];
                        }
                    }
                }

                foreach ($class->getMethods() as $method) {
                    $mName = $method->name->toString();
                    $lowerMethod = strtolower($mName);
                    $stmts = $method->getStmts() ?? [];
                    if ($stmts === []) {
                        continue;
                    }

                    $paramNames = $index->extractParamNames($method->getParams());

                    // Regular method parameter sinks
                    $sinks = $index->findParameterSinks($stmts, $paramNames, [], $target->relativePath);
                    foreach ($sinks as $paramIdx => $sink) {
                        $index->addClassMethodSink($className, $mName, $paramIdx, $sink);

                        // Eloquent scope: `scopeSearch($query, $term)` => called externally as `Model::search($term)` (arg index - 1)
                        if (str_starts_with($lowerMethod, 'scope') && strlen($mName) > 5 && $paramIdx >= 1) {
                            $publicScopeName = lcfirst(substr($mName, 5));
                            $index->addClassMethodSink($className, $publicScopeName, $paramIdx - 1, $sink);
                        }
                    }

                    // Queued Job / invokable command: constructor property flowing into handle() or __invoke()
                    if ($ctorPropToParam !== [] && in_array($lowerMethod, ['handle', '__invoke', 'run', 'execute'], true)) {
                        $jobSinks = $index->findParameterSinks($stmts, [], $ctorPropToParam, $target->relativePath);
                        foreach ($jobSinks as $ctorParamIdx => $sink) {
                            foreach (['__construct', 'dispatch', 'dispatchsync', 'dispatchafterresponse', 'dispatchif', 'dispatchunless'] as $dispatchMethod) {
                                $adjustedIdx = in_array($dispatchMethod, ['dispatchif', 'dispatchunless'], true)
                                    ? $ctorParamIdx + 1
                                    : $ctorParamIdx;
                                $index->addClassMethodSink($className, $dispatchMethod, $adjustedIdx, $sink);
                            }
                        }
                    }
                }
            }
        }

        return $index;
    }

    /**
     * @return array<int, array{kind: string, cwe: string, sinkFile: string, sinkLine: int, summary: string}>
     */
    public function sinksFor(?string $className, string $methodName): array
    {
        $lowerMethod = strtolower($methodName);
        if ($className !== null && $className !== '') {
            $key = strtolower($className) . '::' . $lowerMethod;
            if (isset($this->methodSinks[$key])) {
                return $this->methodSinks[$key];
            }
        }

        // Fallback to standalone function
        if ($className === null && isset($this->methodSinks[$lowerMethod])) {
            return $this->methodSinks[$lowerMethod];
        }

        // Fallback to unambiguous method name across scanned classes when receiver class wasn't statically typed
        if ($className === null && isset($this->byMethodName[$lowerMethod])) {
            $entries = $this->byMethodName[$lowerMethod];
            $uniqueClasses = array_unique(array_column($entries, 'class'));
            if (count($uniqueClasses) === 1) {
                $out = [];
                foreach ($entries as $e) {
                    $out[$e['paramIndex']] = [
                        'kind' => $e['kind'],
                        'cwe' => $e['cwe'],
                        'sinkFile' => $e['sinkFile'],
                        'sinkLine' => $e['sinkLine'],
                        'summary' => $e['summary'],
                    ];
                }

                return $out;
            }
        }

        return [];
    }

    /**
     * @param array{kind: string, cwe: string, sinkFile: string, sinkLine: int, summary: string} $sink
     */
    private function addMethodSink(string $key, int $paramIdx, array $sink): void
    {
        $this->methodSinks[$key][$paramIdx] ??= $sink;
    }

    /**
     * @param array{kind: string, cwe: string, sinkFile: string, sinkLine: int, summary: string} $sink
     */
    private function addClassMethodSink(string $className, string $methodName, int $paramIdx, array $sink): void
    {
        $key = strtolower($className) . '::' . strtolower($methodName);
        $this->methodSinks[$key][$paramIdx] ??= $sink;

        $lowerM = strtolower($methodName);
        $this->byMethodName[$lowerM][] = [
            'class' => $className,
            'paramIndex' => $paramIdx,
            'kind' => $sink['kind'],
            'cwe' => $sink['cwe'],
            'sinkFile' => $sink['sinkFile'],
            'sinkLine' => $sink['sinkLine'],
            'summary' => $sink['summary'],
        ];
    }

    /**
     * @param list<Node\Param> $params
     * @return array<string, int> Map of paramName => 0-based index
     */
    private function extractParamNames(array $params): array
    {
        $map = [];
        foreach ($params as $idx => $param) {
            if ($param->var instanceof Variable && is_string($param->var->name)) {
                $map[$param->var->name] = $idx;
            }
        }

        return $map;
    }

    /**
     * Traces parameter variables and constructor-assigned `$this->prop` references through local
     * assignments inside a method body to detect which parameter indices reach dangerous sinks.
     *
     * @param list<Node> $stmts
     * @param array<string, int> $paramIndices
     * @param array<string, int> $propIndices
     * @return array<int, array{kind: string, cwe: string, sinkFile: string, sinkLine: int, summary: string}>
     */
    private function findParameterSinks(array $stmts, array $paramIndices, array $propIndices, string $filePath): array
    {
        $finder = new NodeFinder();
        $varToParam = $paramIndices;

        // Propagate parameter/property flows through local assignments (2 passes)
        $assigns = $finder->findInstanceOf($stmts, Assign::class);
        for ($pass = 0; $pass < 2; $pass++) {
            foreach ($assigns as $assign) {
                if (!$assign->var instanceof Variable || !is_string($assign->var->name)) {
                    continue;
                }
                $hit = $this->exprParamIndex($assign->expr, $varToParam, $propIndices);
                if ($hit !== null) {
                    $varToParam[$assign->var->name] = $hit;
                }
            }
        }

        $sinks = [];

        // 1. SQLi sinks: DB::table/raw/select/statement, ->whereRaw/orderByRaw/selectRaw, ->query/exec, mysqli_query
        foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            $cls = strtolower($call->class->getLast());
            $m = strtolower($call->name->toString());
            $args = $call->getArgs();
            if ($args === []) {
                continue;
            }

            if ($cls === 'db' && in_array($m, ['table', 'raw', 'select', 'selectone', 'statement', 'unprepared'], true)) {
                foreach ($this->allExprParamIndices($args[0]->value, $varToParam, $propIndices) as $pIdx) {
                    $sinks[$pIdx] ??= [
                        'kind' => 'sqli',
                        'cwe' => 'CWE-89',
                        'sinkFile' => $filePath,
                        'sinkLine' => $call->getStartLine(),
                        'summary' => sprintf('SQL injection sink DB::%s() at %s:%d', $call->name->toString(), $filePath, $call->getStartLine()),
                    ];
                }
            } elseif ($cls === 'process' && in_array($m, ['run', 'start', 'fromshellcommandline'], true) && !$args[0]->value instanceof Expr\Array_) {
                foreach ($this->allExprParamIndices($args[0]->value, $varToParam, $propIndices) as $pIdx) {
                    $sinks[$pIdx] ??= [
                        'kind' => 'cmdi',
                        'cwe' => 'CWE-78',
                        'sinkFile' => $filePath,
                        'sinkLine' => $call->getStartLine(),
                        'summary' => sprintf('OS command execution sink Process::%s() at %s:%d', $call->name->toString(), $filePath, $call->getStartLine()),
                    ];
                }
            } elseif ($cls === 'http' && in_array($m, ['get', 'post', 'put', 'delete', 'head'], true)) {
                foreach ($this->allExprParamIndices($args[0]->value, $varToParam, $propIndices) as $pIdx) {
                    $sinks[$pIdx] ??= [
                        'kind' => 'ssrf',
                        'cwe' => 'CWE-918',
                        'sinkFile' => $filePath,
                        'sinkLine' => $call->getStartLine(),
                        'summary' => sprintf('SSRF sink Http::%s() at %s:%d', $call->name->toString(), $filePath, $call->getStartLine()),
                    ];
                }
            }
        }

        foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
            if (!$call->name instanceof Identifier) {
                continue;
            }
            $m = strtolower($call->name->toString());
            $args = $call->getArgs();
            if ($args === []) {
                continue;
            }

            if (in_array($m, [
                'whereraw', 'orwhereraw', 'selectraw', 'orderbyraw', 'groupbyraw', 'havingraw',
                'query', 'exec',
                'createquery', 'createnativequery',
                'executequery', 'executestatement', 'executeupdate',
                'fetchallassociative', 'fetchassociative', 'fetchone', 'fetchfirstcolumn', 'fetchnumeric',
            ], true)) {
                foreach ($this->allExprParamIndices($args[0]->value, $varToParam, $propIndices) as $pIdx) {
                    $sinks[$pIdx] ??= [
                        'kind' => 'sqli',
                        'cwe' => 'CWE-89',
                        'sinkFile' => $filePath,
                        'sinkLine' => $call->name->getStartLine(),
                        'summary' => sprintf('SQL/DQL injection sink ->%s() at %s:%d', $call->name->toString(), $filePath, $call->name->getStartLine()),
                    ];
                }
            } elseif (
                in_array($m, ['where', 'andwhere', 'orwhere', 'having', 'andhaving', 'orhaving'], true)
                && count($args) === 1
                && ($args[0]->value instanceof Expr\BinaryOp\Concat || $args[0]->value instanceof Node\Scalar\InterpolatedString)
            ) {
                foreach ($this->allExprParamIndices($args[0]->value, $varToParam, $propIndices) as $pIdx) {
                    $sinks[$pIdx] ??= [
                        'kind' => 'sqli',
                        'cwe' => 'CWE-89',
                        'sinkFile' => $filePath,
                        'sinkLine' => $call->name->getStartLine(),
                        'summary' => sprintf('Doctrine QueryBuilder injection sink ->%s() at %s:%d', $call->name->toString(), $filePath, $call->name->getStartLine()),
                    ];
                }
            }
        }

        // 2. Shell exec / eval / backticks / filesystem / SSRF procedural calls
        foreach ($finder->findInstanceOf($stmts, ShellExec::class) as $sh) {
            foreach ($sh->parts as $part) {
                if ($part instanceof Expr) {
                    foreach ($this->allExprParamIndices($part, $varToParam, $propIndices) as $pIdx) {
                        $sinks[$pIdx] ??= [
                            'kind' => 'cmdi',
                            'cwe' => 'CWE-78',
                            'sinkFile' => $filePath,
                            'sinkLine' => $sh->getStartLine(),
                            'summary' => sprintf('OS command execution (backticks) at %s:%d', $filePath, $sh->getStartLine()),
                        ];
                    }
                }
            }
        }

        foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
            if (!$call->name instanceof Name) {
                continue;
            }
            $fn = strtolower($call->name->toString());
            $args = $call->getArgs();
            if ($args === []) {
                continue;
            }

            if (in_array($fn, ['exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen'], true)) {
                foreach ($this->allExprParamIndices($args[0]->value, $varToParam, $propIndices) as $pIdx) {
                    $sinks[$pIdx] ??= [
                        'kind' => 'cmdi',
                        'cwe' => 'CWE-78',
                        'sinkFile' => $filePath,
                        'sinkLine' => $call->getStartLine(),
                        'summary' => sprintf('OS command execution sink %s() at %s:%d', $fn, $filePath, $call->getStartLine()),
                    ];
                }
            } elseif (in_array($fn, ['mysqli_query', 'pg_query'], true)) {
                $sqlArg = count($args) >= 2 ? $args[1]->value : $args[0]->value;
                foreach ($this->allExprParamIndices($sqlArg, $varToParam, $propIndices) as $pIdx) {
                    $sinks[$pIdx] ??= [
                        'kind' => 'sqli',
                        'cwe' => 'CWE-89',
                        'sinkFile' => $filePath,
                        'sinkLine' => $call->getStartLine(),
                        'summary' => sprintf('SQL injection sink %s() at %s:%d', $fn, $filePath, $call->getStartLine()),
                    ];
                }
            } elseif (in_array($fn, ['readfile', 'unlink', 'file_put_contents'], true)) {
                foreach ($this->allExprParamIndices($args[0]->value, $varToParam, $propIndices) as $pIdx) {
                    $sinks[$pIdx] ??= [
                        'kind' => 'path',
                        'cwe' => 'CWE-22',
                        'sinkFile' => $filePath,
                        'sinkLine' => $call->getStartLine(),
                        'summary' => sprintf('Filesystem sink %s() at %s:%d', $fn, $filePath, $call->getStartLine()),
                    ];
                }
            }
        }

        foreach ($finder->findInstanceOf($stmts, Include_::class) as $inc) {
            foreach ($this->allExprParamIndices($inc->expr, $varToParam, $propIndices) as $pIdx) {
                $sinks[$pIdx] ??= [
                    'kind' => 'path',
                    'cwe' => 'CWE-98',
                    'sinkFile' => $filePath,
                    'sinkLine' => $inc->getStartLine(),
                    'summary' => sprintf('LFI sink include/require at %s:%d', $filePath, $inc->getStartLine()),
                ];
            }
        }

        return $sinks;
    }

    /**
     * @param array<string, int> $varToParam
     * @param array<string, int> $propIndices
     */
    private function exprParamIndex(Expr $expr, array $varToParam, array $propIndices): ?int
    {
        $all = $this->allExprParamIndices($expr, $varToParam, $propIndices);

        return $all[0] ?? null;
    }

    /**
     * @param array<string, int> $varToParam
     * @param array<string, int> $propIndices
     * @return list<int>
     */
    private function allExprParamIndices(Expr $expr, array $varToParam, array $propIndices): array
    {
        // Ignore pure integer/float/bool casts
        if ($expr instanceof Expr\Cast\Int_ || $expr instanceof Expr\Cast\Double || $expr instanceof Expr\Cast\Bool_) {
            return [];
        }

        $finder = new NodeFinder();
        $found = [];

        foreach ($finder->findInstanceOf([$expr], Variable::class) as $var) {
            if (is_string($var->name) && isset($varToParam[$var->name])) {
                $found[] = $varToParam[$var->name];
            }
        }

        if ($propIndices !== []) {
            foreach ($finder->findInstanceOf([$expr], PropertyFetch::class) as $pf) {
                if ($pf->var instanceof Variable && $pf->var->name === 'this' && $pf->name instanceof Identifier) {
                    $propName = $pf->name->toString();
                    if (isset($propIndices[$propName])) {
                        $found[] = $propIndices[$propName];
                    }
                }
            }
        }

        return array_values(array_unique($found));
    }
}
