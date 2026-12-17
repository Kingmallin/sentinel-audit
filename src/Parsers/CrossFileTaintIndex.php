<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\AssignOp\Coalesce as AssignCoalesce;
use PhpParser\Node\Expr\AssignOp\Concat as AssignConcat;
use PhpParser\Node\Expr\BinaryOp\BooleanAnd;
use PhpParser\Node\Expr\BinaryOp\BooleanOr;
use PhpParser\Node\Expr\BinaryOp\Coalesce;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\BinaryOp\Div;
use PhpParser\Node\Expr\BinaryOp\LogicalAnd;
use PhpParser\Node\Expr\BinaryOp\LogicalOr;
use PhpParser\Node\Expr\BinaryOp\Minus;
use PhpParser\Node\Expr\BinaryOp\Mod;
use PhpParser\Node\Expr\BinaryOp\Mul;
use PhpParser\Node\Expr\BinaryOp\Plus;
use PhpParser\Node\Expr\BinaryOp\Pow;
use PhpParser\Node\Expr\Cast;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\ErrorSuppress;
use PhpParser\Node\Expr\Exit_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Include_;
use PhpParser\Node\Expr\List_;
use PhpParser\Node\Expr\Match_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\NullsafePropertyFetch;
use PhpParser\Node\Expr\Print_;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\ShellExec;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\Throw_ as ThrowExpr;
use PhpParser\Node\Expr\UnaryMinus;
use PhpParser\Node\Expr\UnaryPlus;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\InterpolatedStringPart;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Break_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\Continue_;
use PhpParser\Node\Stmt\Declare_;
use PhpParser\Node\Stmt\Do_;
use PhpParser\Node\Stmt\Echo_;
use PhpParser\Node\Stmt\Else_;
use PhpParser\Node\Stmt\ElseIf_;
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
use SentinelAudit\Core\ScanTarget;

/**
 * Native PHP 7.4+ multi-hop inter-procedural taint summary engine.
 *
 * Computes 4 summary kinds per callable and propagates them to a bounded fixed point (max 6 hops):
 *  1. paramToSinks   — which parameter indices (and optional DTO property names) reach dangerous sinks
 *  2. paramToReturn  — which parameter indices flow to the return value (helpers, normalizers, DTO factories)
 *  3. sourceToReturn — helpers/wrappers that directly return untrusted request input
 *  4. Per-field DTO / Job / Builder property flows — constructor & setter params -> $this->prop -> getter / sink
 *
 * Propagates summaries across inheritance (`extends`), `use` traits, and transitive `implements` interfaces
 * using PhpSymbolIndex, with zero external dependencies.
 */
final class CrossFileTaintIndex
{
    private const MAX_FIXED_POINT_ITERATIONS = 6;
    private const MAX_HOPS = 6;

    private const GENERIC_FALLBACK_METHODS = [
        'dispatch', 'dispatchsync', 'dispatchafterresponse', 'dispatchif', 'dispatchunless',
        '__construct', '__invoke', 'run', 'handle', 'execute', 'get', 'query',
        'set', 'save', 'update', 'delete', 'create', 'find', 'all', 'send', 'call',
        'process', 'render', 'build', 'make', 'apply', 'index', 'show', 'store', 'destroy',
    ];

    private const JOB_DISPATCH_METHODS = [
        '__construct', 'dispatch', 'dispatchsync', 'dispatchafterresponse', 'dispatchif', 'dispatchunless',
    ];

    private const HTTP_METHOD_VERBS = [
        'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'PURGE', 'TRACE',
    ];

    /**
     * Map of lowercase callable key ("fqcn::method", "short::method", or "fn") =>
     *   array<int, list<array{kind: string, cwe: string, requiredMask: int, sinkFile: string, sinkLine: int, summary: string, hops: list<string>, dtoProp: ?string}>>
     *
     * @var array<string, array<int, list<array{kind: string, cwe: string, requiredMask: int, sinkFile: string, sinkLine: int, summary: string, hops: list<string>, dtoProp: ?string}>>>
     */
    private array $methodSinks = [];

    /**
     * Class-indexed sinks for O(1) inheritance lookup: lowercaseClass => lowercaseMethod => paramIdx => sinkList.
     *
     * @var array<string, array<string, array<int, list<array{kind: string, cwe: string, requiredMask: int, sinkFile: string, sinkLine: int, summary: string, hops: list<string>, dtoProp: ?string}>>>>
     */
    private array $sinksByClass = [];

    /**
     * Map of lowercase callable key => array<int, int> (paramIdx => preservedTaintMask).
     *
     * @var array<string, array<int, int>>
     */
    private array $paramToReturn = [];

    /**
     * Class-indexed paramToReturn: lowercaseClass => lowercaseMethod => array<int, int>.
     *
     * @var array<string, array<string, array<int, int>>>
     */
    private array $paramToReturnByClass = [];

    /**
     * Map of lowercase callable key => array<int, array<string, int>> (paramIdx => srcDtoPropName => preservedMask)
     * for DTO extractor helpers (e.g. `H::extract(SearchDto $d) { return $d->query; }`).
     *
     * @var array<string, array<int, array<string, int>>>
     */
    private array $dtoParamToReturn = [];

    /**
     * Class-indexed dtoParamToReturn: lowercaseFqcn => lowercaseMethod => paramIdx => srcDtoPropName => preservedMask.
     *
     * @var array<string, array<string, array<int, array<string, int>>>>
     */
    private array $dtoParamToReturnByClass = [];

    /**
     * Map of lowercase callable key => array<int, array<string, int>> (paramIdx => propName => preservedMask)
     * for factory methods returning a DTO (e.g. `FilterDto::fromInput($x)` returning `new self($x)`).
     *
     * @var array<string, array<int, array<string, int>>>
     */
    private array $paramToDtoReturn = [];

    /**
     * Class-indexed paramToDtoReturn: lowercaseFqcn => lowercaseMethod => array<int, array<string, int>>.
     *
     * @var array<string, array<string, array<int, array<string, int>>>>
     */
    private array $paramToDtoReturnByClass = [];

    /**
     * Map of lowercase callable key => array{source: string, mask: int, file: string, line: int}.
     *
     * @var array<string, array{source: string, mask: int, file: string, line: int}>
     */
    private array $sourceToReturn = [];

    /**
     * Class-indexed sourceToReturn: lowercaseFqcn => lowercaseMethod => array{source: string, mask: int, file: string, line: int}.
     *
     * @var array<string, array<string, array{source: string, mask: int, file: string, line: int}>>
     */
    private array $sourceToReturnByClass = [];

    /**
     * Map of lowercase callable key => array<string, int> (paramName => paramIdx) for PHP 8 named arguments.
     *
     * @var array<string, array<string, int>>
     */
    private array $paramNameMap = [];

    /**
     * Class-indexed paramNameMap: lowercaseFqcn => lowercaseMethod => array<string, int>.
     *
     * @var array<string, array<string, array<string, int>>>
     */
    private array $paramNameMapByClass = [];

    /**
     * Map of lowercase callable key => constructed class FQCN for factory methods/functions without native return types.
     *
     * @var array<string, string>
     */
    private array $factoryReturnClass = [];

    /**
     * Class-indexed factoryReturnClass: lowercaseFqcn => lowercaseMethod => classFqcn.
     *
     * @var array<string, array<string, string>>
     */
    private array $factoryReturnClassByClass = [];

    /**
     * Map of lowercase FQCN => array<string, int> (propName => ctorParamIdx).
     *
     * @var array<string, array<string, int>>
     */
    private array $ctorPropMap = [];

    /**
     * Map of lowercase FQCN => array<string, int> (propName => preserved taint bitmask after __construct).
     *
     * @var array<string, array<string, int>>
     */
    private array $ctorPropMaskMap = [];

    /**
     * Map of lowercase FQCN => array<string, array{prop: string, paramIdx: int}> (lowerSetterMethod => ...).
     *
     * @var array<string, array<string, array{prop: string, paramIdx: int}>>
     */
    private array $setterPropMap = [];

    /**
     * Map of lowercase FQCN => array<string, string> (lowerGetterMethod => propName).
     *
     * @var array<string, array<string, string>>
     */
    private array $getterPropMap = [];

    /**
     * Map of lowercase FQCN => array<string, true> of all known properties (declared + promoted + setter/getter).
     *
     * @var array<string, array<string, bool>>
     */
    private array $classProps = [];

    /**
     * Secondary lookup by lowercase method name alone when receiver class is statically unknown.
     *
     * @var array<string, list<array{class: string, paramIndex: int, sink: array{kind: string, cwe: string, requiredMask: int, sinkFile: string, sinkLine: int, summary: string, hops: list<string>, dtoProp: ?string}}>>
     */
    private array $byMethodName = [];

    /**
     * Repository-wide symbol index used for collision-free class resolution and method-name ambiguity checks.
     */
    private ?PhpSymbolIndex $symbols = null;

    /**
     * Set of all declared standalone functions by exact lowercase FQN (global or namespaced).
     *
     * @var array<string, bool>
     */
    private array $declaredFunctions = [];

    /**
     * Unambiguous short-name fallback table for standalone functions: lowercase shortName => deduplicated list of lowercase FQNs.
     *
     * @var array<string, list<string>>
     */
    private array $funcShortToFqcns = [];

    /**
     * @param iterable<ScanTarget> $targets
     */
    public static function build(
        iterable $targets,
        PhpAstParser $parser,
        ?PhpSymbolIndex $symbolIndex = null,
        ?PhpTaintAnalyzer $taintAnalyzer = null
    ): self {
        $index = new self();
        $symbols = $symbolIndex ?? PhpSymbolIndex::build($targets, $parser);
        $index->symbols = $symbols;
        $taint = $taintAnalyzer ?? new PhpTaintAnalyzer();
        $finder = new NodeFinder();

        /** @var list<array<string, mixed>> $callables */
        $callables = [];

        foreach ($targets as $target) {
            if ($target->language !== 'php') {
                continue;
            }
            try {
                $ast = $parser->parse($target->content, $target->identifier);
                if ($ast === null) {
                    continue;
                }

                // 1. Standalone functions (NEVER write namespaced functions into global short-name keys!)
                foreach ($finder->findInstanceOf($ast, Function_::class) as $fn) {
                    $shortFn = $fn->name->toString();
                    $fqFn = PhpSymbolIndex::resolvedNodeName($fn, $shortFn);
                    $lowerFqFn = strtolower($fqFn);
                    $lowerShortFn = strtolower($shortFn);

                    $index->declaredFunctions[$lowerFqFn] = true;
                    if (!isset($index->funcShortToFqcns[$lowerShortFn]) || !in_array($lowerFqFn, $index->funcShortToFqcns[$lowerShortFn], true)) {
                        $index->funcShortToFqcns[$lowerShortFn][] = $lowerFqFn;
                    }

                    [$paramNames, $paramTypes, $requestVars] = $index->extractParams($fn->getParams());
                    $index->paramNameMap[$lowerFqFn] = $paramNames;

                    $stmts = $fn->getStmts() ?? [];
                    if ($stmts === []) {
                        continue;
                    }

                    $callables[] = [
                        'keys' => [$lowerFqFn],
                        'label' => $shortFn . '()',
                        'classFqcn' => null,
                        'classShort' => null,
                        'methodName' => $shortFn,
                        'fqName' => $fqFn,
                        'file' => $target->relativePath,
                        'stmts' => $stmts,
                        'paramNames' => $paramNames,
                        'paramTypes' => $paramTypes,
                        'ctorPropToParam' => [],
                        'requestVars' => $requestVars,
                    ];
                }

                // 2. Classes, traits, enums (keyed EXCLUSIVELY by exact lowercase FQCN — zero short-name pollution!)
                foreach ($finder->findInstanceOf($ast, ClassLike::class) as $classLike) {
                    if ($classLike->name === null) {
                        continue;
                    }
                    $shortClass = $classLike->name->toString();
                    $fqClass = PhpSymbolIndex::resolvedNodeName($classLike, $shortClass);
                    $lowerFq = strtolower($fqClass);
                    $clsMeta = $symbols->findClass($fqClass);
                    $parentClass = ($clsMeta !== null && $clsMeta['extends'] !== []) ? $clsMeta['extends'][0] : null;

                    // Declared properties
                    foreach ($classLike->getProperties() as $propDecl) {
                        foreach ($propDecl->props as $pItem) {
                            $pName = $pItem->name->toString();
                            $index->classProps[$lowerFq][$pName] = true;
                        }
                    }

                    // Extract & simulate constructor param -> property mappings (honoring sanitization & guards!)
                    $ctorPropToParam = [];
                    foreach ($classLike->getMethods() as $method) {
                        if (strtolower($method->name->toString()) !== '__construct') {
                            continue;
                        }
                        [$ctorParams, $ctorParamTypes, $ctorReqVars] = $index->extractParams($method->getParams(), $fqClass, $parentClass);
                        $index->recordClassParamNames($fqClass, '__construct', $ctorParams);

                        $promotedProps = [];
                        foreach ($method->getParams() as $idx => $param) {
                            if ($param->flags !== 0 && $param->var instanceof Variable && is_string($param->var->name)) {
                                $promotedProps[$param->var->name] = $idx;
                                $index->classProps[$lowerFq][$param->var->name] = true;
                            }
                        }

                        $ctorStmts = $method->getStmts() ?? [];
                        foreach ($finder->findInstanceOf($ctorStmts, Assign::class) as $assign) {
                            if (
                                $assign->var instanceof PropertyFetch
                                && $assign->var->var instanceof Variable
                                && $assign->var->var->name === 'this'
                                && $assign->var->name instanceof Identifier
                            ) {
                                $index->classProps[$lowerFq][$assign->var->name->toString()] = true;
                            }
                        }

                        if ($ctorStmts === []) {
                            foreach ($promotedProps as $pName => $idx) {
                                $ctorPropToParam[$pName] = $idx;
                                $index->ctorPropMaskMap[$lowerFq][$pName] = TaintState::ALL;
                            }
                        } else {
                            $ctorLocalTypes = $index->inferLocalVarTypes($ctorStmts, $ctorParamTypes, $finder, $fqClass, $symbols);
                            foreach ($ctorParams as $pName => $idx) {
                                $seedT = [$pName => '__PARAM__'];
                                $seedM = [$pName => TaintState::ALL];
                                if (isset($promotedProps[$pName])) {
                                    $seedT['$this->' . $pName] = '__PARAM__';
                                    $seedM['$this->' . $pName] = TaintState::ALL;
                                }
                                $ctorSim = $index->simulateScopeWithIndex(
                                    $ctorStmts,
                                    $seedT,
                                    $seedM,
                                    $ctorReqVars,
                                    $ctorLocalTypes,
                                    $fqClass,
                                    $symbols,
                                    $taint,
                                    true
                                );
                                foreach ($ctorSim['tainted'] as $k => $src) {
                                    if ($src !== '__PARAM__' || !str_starts_with($k, '$this->')) {
                                        continue;
                                    }
                                    $propName = substr($k, 7);
                                    if ($propName === '' || str_contains($propName, '->')) {
                                        continue;
                                    }
                                    $mask = $ctorSim['masks'][$k] ?? TaintState::ALL;
                                    if (($mask & TaintState::ALL_INJECTION) === 0) {
                                        continue;
                                    }
                                    $ctorPropToParam[$propName] = $idx;
                                    $index->ctorPropMaskMap[$lowerFq][$propName] = ($index->ctorPropMaskMap[$lowerFq][$propName] ?? 0) | $mask;
                                    $index->classProps[$lowerFq][$propName] = true;
                                }
                            }
                        }
                    }
                    if ($ctorPropToParam !== []) {
                        $index->ctorPropMap[$lowerFq] = $ctorPropToParam;
                    }

                    foreach ($classLike->getMethods() as $method) {
                        $mName = $method->name->toString();
                        $lowerMethod = strtolower($mName);
                        [$paramNames, $paramTypes, $requestVars] = $index->extractParams($method->getParams(), $fqClass, $parentClass);
                        $index->recordClassParamNames($fqClass, $mName, $paramNames);

                        $stmts = $method->getStmts() ?? [];
                        if ($stmts === []) {
                            continue;
                        }

                        // Track setters ($this->prop = $param) & getters (return $this->prop;)
                        if ($lowerMethod !== '__construct') {
                            foreach ($finder->findInstanceOf($stmts, Assign::class) as $assign) {
                                if (
                                    $assign->var instanceof PropertyFetch
                                    && $assign->var->var instanceof Variable
                                    && $assign->var->var->name === 'this'
                                    && $assign->var->name instanceof Identifier
                                    && $assign->expr instanceof Variable
                                    && is_string($assign->expr->name)
                                    && isset($paramNames[$assign->expr->name])
                                ) {
                                    $pName = $assign->var->name->toString();
                                    $entry = ['prop' => $pName, 'paramIdx' => $paramNames[$assign->expr->name]];
                                    $index->setterPropMap[$lowerFq][$lowerMethod] = $entry;
                                    $index->classProps[$lowerFq][$pName] = true;
                                }
                            }

                            foreach ($finder->findInstanceOf($stmts, Return_::class) as $ret) {
                                if (
                                    $ret->expr instanceof PropertyFetch
                                    && $ret->expr->var instanceof Variable
                                    && $ret->expr->var->name === 'this'
                                    && $ret->expr->name instanceof Identifier
                                ) {
                                    $propName = $ret->expr->name->toString();
                                    $index->getterPropMap[$lowerFq][$lowerMethod] = $propName;
                                    $index->classProps[$lowerFq][$propName] = true;
                                } elseif ($ret->expr instanceof New_ && $ret->expr->class instanceof Name) {
                                    $created = $index->resolveClassName($ret->expr->class, $fqClass, $symbols);
                                    if ($created !== null) {
                                        $index->recordFactoryReturnClass($fqClass, $mName, $created);
                                    }
                                }
                            }
                        }

                        $callables[] = [
                            'keys' => [$lowerFq . '::' . $lowerMethod],
                            'label' => $shortClass . '::' . $mName . '()',
                            'classFqcn' => $fqClass,
                            'classShort' => $shortClass,
                            'methodName' => $mName,
                            'fqName' => $fqClass . '::' . $mName,
                            'file' => $target->relativePath,
                            'stmts' => $stmts,
                            'paramNames' => $paramNames,
                            'paramTypes' => $paramTypes,
                            'ctorPropToParam' => $ctorPropToParam,
                            'requestVars' => $requestVars,
                        ];
                    }
                }
            } catch (\Throwable $e) {
                continue;
            }
        }

        // Pre-index AST nodes (returns, calls, localTypes) and detect setter/fluent DTO factory return classes
        foreach ($callables as &$c) {
            $c['returns'] = $finder->findInstanceOf($c['stmts'], Return_::class);
            $c['calls'] = $finder->find(
                $c['stmts'],
                static fn (Node $n): bool => $n instanceof MethodCall || $n instanceof NullsafeMethodCall || $n instanceof StaticCall || $n instanceof FuncCall || $n instanceof New_
            );
            $c['localTypes'] = $index->inferLocalVarTypes($c['stmts'], $c['paramTypes'], $finder, $c['classFqcn'], $symbols);
        }
        unset($c);

        // Record factory return classes for setter-populated (`$d = new self(); $d->setX($q); return $d;`)
        // and fluent-chain (`return (new self())->setX($q);`) factory methods/functions without native return types.
        $discoveredFactories = false;
        foreach ($callables as $c) {
            foreach ($c['returns'] as $ret) {
                if (!$ret instanceof Return_ || $ret->expr === null) {
                    continue;
                }
                $retCls = $index->resolveExprClass($ret->expr, $c['localTypes'], $c['classFqcn'], $symbols);
                if ($retCls !== null) {
                    if ($c['classFqcn'] !== null) {
                        $prev = $index->factoryReturnClassFor((string) $c['classFqcn'], (string) $c['methodName']);
                        if ($prev === null) {
                            $index->recordFactoryReturnClass((string) $c['classFqcn'], (string) $c['methodName'], $retCls);
                            $discoveredFactories = true;
                        }
                    } else {
                        $fnKey = strtolower((string) $c['fqName']);
                        if (!isset($index->factoryReturnClass[$fnKey])) {
                            $index->factoryReturnClass[$fnKey] = $retCls;
                            $discoveredFactories = true;
                        }
                    }
                }
            }
        }

        // Re-infer localTypes once if new factory return classes were discovered, then extract direct sink specs
        foreach ($callables as &$c) {
            if ($discoveredFactories) {
                $c['localTypes'] = $index->inferLocalVarTypes($c['stmts'], $c['paramTypes'], $finder, $c['classFqcn'], $symbols);
            }
            $c['sinkSpecs'] = $index->collectDirectSinkSpecs(
                $c['stmts'],
                (string) $c['file'],
                $finder,
                $c['requestVars'],
                $c['localTypes'],
                $c['classFqcn'],
                $symbols,
                $taint
            );
        }
        unset($c);

        // Pass 1: Direct 1-hop summaries
        foreach ($callables as $c) {
            $index->analyzeDirectCallable($c, $symbols, $taint);
        }

        // Pass 1.5: Propagate inheritance (traits, parent classes, transitive interfaces)
        $index->propagateInheritance($symbols);

        // Pass 2..N: Bounded fixed-point multi-hop propagation across call edges, Jobs, Scopes & DTOs
        for ($iter = 0; $iter < self::MAX_FIXED_POINT_ITERATIONS; $iter++) {
            $changed = false;
            foreach ($callables as $c) {
                if ($index->propagateCallableIteration($c, $symbols, $taint)) {
                    $changed = true;
                }
            }
            if ($index->propagateInheritance($symbols)) {
                $changed = true;
            }
            if (!$changed) {
                break;
            }
        }

        return $index;
    }

    /**
     * @return array<int, list<array{kind: string, cwe: string, requiredMask: int, sinkFile: string, sinkLine: int, summary: string, hops: list<string>, dtoProp: ?string}>>
     */
    public function sinksFor(?string $className, string $methodName, bool $isMethodCall = true): array
    {
        $lowerMethod = strtolower($methodName);

        if (!$isMethodCall) {
            $fnKey = $this->resolveFunctionKey($methodName);

            return $fnKey !== null ? ($this->methodSinks[$fnKey] ?? []) : [];
        }

        if ($className !== null && $className !== '') {
            $clsKey = $this->resolveClassKey($className);

            return $clsKey !== null ? ($this->sinksByClass[$clsKey][$lowerMethod] ?? []) : [];
        }

        // Unambiguous method name fallback when receiver class could not be statically resolved (NEVER for FuncCall or generic methods)
        if (
            !in_array($lowerMethod, self::GENERIC_FALLBACK_METHODS, true)
            && isset($this->byMethodName[$lowerMethod])
        ) {
            $entries = $this->byMethodName[$lowerMethod];
            $uniqueClasses = array_values(array_unique(array_column($entries, 'class')));
            if (count($uniqueClasses) === 1 && $this->isMethodUnambiguousInRepo($lowerMethod, (string) $uniqueClasses[0])) {
                $out = [];
                foreach ($entries as $e) {
                    $out[$e['paramIndex']][] = $e['sink'];
                }

                return $out;
            }
        }

        return [];
    }

    /**
     * @return array<int, int> Map of paramIdx => preservedMask
     */
    public function paramReturnMasksFor(?string $className, string $methodName, bool $isMethodCall = true): array
    {
        $lowerMethod = strtolower($methodName);

        if (!$isMethodCall) {
            $fnKey = $this->resolveFunctionKey($methodName);

            return $fnKey !== null ? ($this->paramToReturn[$fnKey] ?? []) : [];
        }

        if ($className !== null && $className !== '') {
            $clsKey = $this->resolveClassKey($className);

            return $clsKey !== null ? ($this->paramToReturnByClass[$clsKey][$lowerMethod] ?? []) : [];
        }

        return [];
    }

    /**
     * @return array<int, array<string, int>> Map of paramIdx => (srcDtoPropName => preservedMask)
     */
    public function dtoParamReturnMasksFor(?string $className, string $methodName, bool $isMethodCall = true): array
    {
        $lowerMethod = strtolower($methodName);

        if (!$isMethodCall) {
            $fnKey = $this->resolveFunctionKey($methodName);

            return $fnKey !== null ? ($this->dtoParamToReturn[$fnKey] ?? []) : [];
        }

        if ($className !== null && $className !== '') {
            $clsKey = $this->resolveClassKey($className);

            return $clsKey !== null ? ($this->dtoParamToReturnByClass[$clsKey][$lowerMethod] ?? []) : [];
        }

        return [];
    }

    /**
     * @return array<int, array<string, int>> Map of paramIdx => (propName => preservedMask)
     */
    public function paramDtoReturnFor(?string $className, string $methodName, bool $isMethodCall = true): array
    {
        $lowerMethod = strtolower($methodName);

        if (!$isMethodCall) {
            $fnKey = $this->resolveFunctionKey($methodName);

            return $fnKey !== null ? ($this->paramToDtoReturn[$fnKey] ?? []) : [];
        }

        if ($className !== null && $className !== '') {
            $clsKey = $this->resolveClassKey($className);

            return $clsKey !== null ? ($this->paramToDtoReturnByClass[$clsKey][$lowerMethod] ?? []) : [];
        }

        return [];
    }

    /**
     * @return array{source: string, mask: int, file: string, line: int}|null
     */
    public function sourceReturnFor(?string $className, string $methodName, bool $isMethodCall = true): ?array
    {
        $lowerMethod = strtolower($methodName);

        if (!$isMethodCall) {
            $fnKey = $this->resolveFunctionKey($methodName);

            return $fnKey !== null ? ($this->sourceToReturn[$fnKey] ?? null) : null;
        }

        if ($className !== null && $className !== '') {
            $clsKey = $this->resolveClassKey($className);

            return $clsKey !== null ? ($this->sourceToReturnByClass[$clsKey][$lowerMethod] ?? null) : null;
        }

        return null;
    }

    /**
     * Maps call arguments (both positional and PHP 8 named arguments) to callee parameter indices.
     *
     * @param list<Node\Arg> $args
     * @return array<int, Node\Arg>
     */
    public function mapArgsToParamIndices(?string $className, string $methodName, array $args, bool $isMethodCall = true): array
    {
        $hasNamed = false;
        foreach ($args as $arg) {
            if ($arg->name instanceof Identifier) {
                $hasNamed = true;
                break;
            }
        }
        if (!$hasNamed) {
            return $args;
        }

        $nameToIdx = $this->paramNameMapFor($className, $methodName, $isMethodCall);
        $mapped = [];
        $pos = 0;

        foreach ($args as $arg) {
            if ($arg->name instanceof Identifier) {
                $pName = $arg->name->toString();
                if (isset($nameToIdx[$pName])) {
                    $mapped[$nameToIdx[$pName]] = $arg;
                }
            } else {
                $mapped[$pos] = $arg;
                $pos++;
            }
        }

        return $mapped;
    }

    /**
     * @return array<string, int>
     */
    public function dtoCtorPropsFor(string $className): array
    {
        $clsKey = $this->resolveClassKey($className);

        return $clsKey !== null ? ($this->ctorPropMap[$clsKey] ?? []) : [];
    }

    public function ctorPropMaskFor(string $className, string $propName): int
    {
        $clsKey = $this->resolveClassKey($className);
        if ($clsKey === null) {
            return TaintState::ALL;
        }

        return $this->ctorPropMaskMap[$clsKey][$propName] ?? TaintState::ALL;
    }

    /**
     * Returns all known property names on a class (constructor, setter, getter, or declared properties).
     *
     * @return list<string>
     */
    public function dtoPropsFor(string $className): array
    {
        $clsKey = $this->resolveClassKey($className);
        if ($clsKey === null) {
            return [];
        }
        $props = [];
        if (isset($this->classProps[$clsKey])) {
            $props = array_keys($this->classProps[$clsKey]);
        }
        if (isset($this->ctorPropMap[$clsKey])) {
            $props = array_merge($props, array_keys($this->ctorPropMap[$clsKey]));
        }
        if (isset($this->setterPropMap[$clsKey])) {
            foreach ($this->setterPropMap[$clsKey] as $entry) {
                $props[] = $entry['prop'];
            }
        }
        if (isset($this->getterPropMap[$clsKey])) {
            $props = array_merge($props, array_values($this->getterPropMap[$clsKey]));
        }

        return array_values(array_unique($props));
    }

    /**
     * @return array{prop: string, paramIdx: int}|null
     */
    public function setterPropFor(string $className, string $methodName): ?array
    {
        $clsKey = $this->resolveClassKey($className);
        if ($clsKey === null) {
            return null;
        }

        return $this->setterPropMap[$clsKey][strtolower($methodName)] ?? null;
    }

    public function getterPropFor(string $className, string $methodName): ?string
    {
        $clsKey = $this->resolveClassKey($className);
        if ($clsKey === null) {
            return null;
        }

        return $this->getterPropMap[$clsKey][strtolower($methodName)] ?? null;
    }

    /**
     * Resolves a class/interface/trait/enum name to its canonical lowercase FQCN key using PhpSymbolIndex,
     * with strict collision safety: exact FQCN or global-namespace class first; unqualified short-name fallback
     * ONLY when no global class exists AND the short name is unambiguous across the entire repository.
     */
    private function resolveClassKey(string $className): ?string
    {
        $clean = strtolower(ltrim($className, '\\'));
        if ($clean === '') {
            return null;
        }

        if ($this->symbols !== null) {
            $meta = $this->symbols->findClass($className);
            if ($meta !== null) {
                return strtolower($meta['fqcn']);
            }
            // Explicit FQCN not found in symbol index, OR ambiguous unqualified short name with multiple classes
            if (str_contains($clean, '\\') || $this->symbols->findAllByName($clean) !== []) {
                // Allow exact match for external unindexed interfaces whose summaries were bubbled up
                if (
                    str_contains($clean, '\\')
                    && (
                        isset($this->sinksByClass[$clean])
                        || isset($this->paramToReturnByClass[$clean])
                        || isset($this->dtoParamToReturnByClass[$clean])
                        || isset($this->paramToDtoReturnByClass[$clean])
                        || isset($this->sourceToReturnByClass[$clean])
                        || isset($this->paramNameMapByClass[$clean])
                        || isset($this->factoryReturnClassByClass[$clean])
                    )
                ) {
                    return $clean;
                }

                return null;
            }
        }

        if (
            isset($this->sinksByClass[$clean])
            || isset($this->paramToReturnByClass[$clean])
            || isset($this->dtoParamToReturnByClass[$clean])
            || isset($this->paramToDtoReturnByClass[$clean])
            || isset($this->sourceToReturnByClass[$clean])
            || isset($this->paramNameMapByClass[$clean])
            || isset($this->factoryReturnClassByClass[$clean])
            || isset($this->ctorPropMap[$clean])
            || isset($this->setterPropMap[$clean])
            || isset($this->getterPropMap[$clean])
            || isset($this->classProps[$clean])
        ) {
            return $clean;
        }

        return null;
    }

    /**
     * Resolves a standalone function name to its canonical lowercase FQN key without cross-namespace pollution:
     * 1. Exact lowercase FQN match (whether global `runquery` or namespaced `app\safe\runquery`)
     * 2. PHP runtime fallback for namespaced unresolved call -> true global-namespace function ONLY (never another namespace!)
     * 3. Truly unqualified short name with no global match -> unambiguous repo-wide match (count === 1) ONLY
     */
    private function resolveFunctionKey(string $fnName): ?string
    {
        $clean = strtolower(ltrim($fnName, '\\'));
        if ($clean === '') {
            return null;
        }

        if (isset($this->declaredFunctions[$clean])) {
            return $clean;
        }

        $lastSlash = strrpos($clean, '\\');
        if ($lastSlash !== false) {
            $shortFn = substr($clean, $lastSlash + 1);
            // Only fall back to an actual global-namespace declaration (never an unrelated namespaced function!)
            if (isset($this->declaredFunctions[$shortFn])) {
                return $shortFn;
            }

            return null;
        }

        $candidates = $this->funcShortToFqcns[$clean] ?? [];
        if (count($candidates) === 1) {
            return $candidates[0];
        }

        return null;
    }

    /**
     * Checks that no other unrelated class in the repository declares `$lowerMethod` before allowing
     * receiver-unknown `byMethodName` fallback.
     */
    private function isMethodUnambiguousInRepo(string $lowerMethod, string $sinkClassFqcn): bool
    {
        if ($this->symbols === null) {
            return true;
        }

        $declarers = $this->symbols->classesDeclaringMethod($lowerMethod);
        if (count($declarers) > 1) {
            return false;
        }

        $sinkLower = strtolower(ltrim($sinkClassFqcn, '\\'));
        if (count($declarers) === 1 && $declarers[0] !== $sinkLower) {
            $meta = $this->symbols->findClass($sinkClassFqcn);
            $isRelated = false;
            if ($meta !== null) {
                $visited = [$sinkLower => true];
                $queue = array_merge($meta['traits'], $meta['extends']);
                while ($queue !== []) {
                    $p = array_shift($queue);
                    $pMeta = $this->symbols->findClass($p);
                    $pKey = $pMeta !== null ? strtolower($pMeta['fqcn']) : strtolower(ltrim($p, '\\'));
                    if (isset($visited[$pKey])) {
                        continue;
                    }
                    $visited[$pKey] = true;
                    if ($pKey === $declarers[0]) {
                        $isRelated = true;
                        break;
                    }
                    if ($pMeta !== null) {
                        foreach (array_merge($pMeta['traits'], $pMeta['extends']) as $gp) {
                            $queue[] = $gp;
                        }
                    }
                }
            }
            if (!$isRelated) {
                return false;
            }
        }

        if ($declarers === [] && count($this->symbols->classesDeclaringMethod('scope' . $lowerMethod)) > 1) {
            return false;
        }

        return true;
    }

    /**
     * Evaluates an argument expression against a sink that may target a specific DTO property (`dtoProp`).
     *
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     * @return array{source: ?string, mask: int}
     */
    public function evalSinkArg(
        Expr $argExpr,
        ?string $dtoProp,
        array $tainted,
        array $masks,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        ?PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint,
        bool $paramOnlyMode = false
    ): array {
        if ($dtoProp !== null) {
            return $this->evalDtoProp(
                $argExpr,
                $dtoProp,
                $tainted,
                $masks,
                $requestVars,
                $localTypes,
                $enclosingClass,
                $symbols,
                $taint,
                $paramOnlyMode
            );
        }

        $eval = $this->evalWithIndex(
            $argExpr,
            $tainted,
            $masks,
            $requestVars,
            $localTypes,
            $enclosingClass,
            $symbols,
            $taint,
            $paramOnlyMode
        );
        if ($eval['source'] !== null && $eval['mask'] !== TaintState::NONE) {
            return $eval;
        }

        // For untyped callee parameters (`dtoProp === null`), if a DTO variable has any tainted field, propagate it
        if ($argExpr instanceof Variable && is_string($argExpr->name)) {
            $prefix = '$' . $argExpr->name . '->';
            $acc = ['source' => null, 'mask' => TaintState::NONE];
            foreach ($tainted as $k => $src) {
                if (str_starts_with($k, $prefix)) {
                    $acc = $this->mergeEvalTaints($acc, ['source' => $src, 'mask' => $masks[$k] ?? TaintState::ALL]);
                }
            }
            if ($acc['source'] !== null) {
                return $acc;
            }
        }

        return $eval;
    }

    /**
     * Pass 1: Direct intra-procedural summary extraction for a single callable.
     *
     * @param array<string, mixed> $c
     */
    private function analyzeDirectCallable(array $c, PhpSymbolIndex $symbols, PhpTaintAnalyzer $taint): void
    {
        /** @var list<Node> $stmts */
        $stmts = $c['stmts'];
        /** @var list<Return_> $returns */
        $returns = $c['returns'];
        /** @var list<array{expr: Expr, kind: string, line: int, summary: string}> $sinkSpecs */
        $sinkSpecs = $c['sinkSpecs'];
        /** @var array<string, int> $paramNames */
        $paramNames = $c['paramNames'];
        /** @var array<string, int> $ctorPropToParam */
        $ctorPropToParam = $c['ctorPropToParam'];
        /** @var array<string, bool> $requestVars */
        $requestVars = $c['requestVars'];
        /** @var array<string, string> $localTypes */
        $localTypes = $c['localTypes'];
        $enclosingClass = $c['classFqcn'];
        $file = (string) $c['file'];
        $methodName = (string) $c['methodName'];
        $lowerMethod = strtolower($methodName);

        if ($returns === [] && $sinkSpecs === []) {
            return;
        }

        // 1. Source-to-return (widen mask across ALL return statements — never break on the first!)
        if ($returns !== []) {
            $srcScope = $this->simulateScopeWithIndex($stmts, [], [], $requestVars, $localTypes, $enclosingClass, $symbols, $taint, false);
            foreach ($returns as $ret) {
                if ($ret->expr === null) {
                    continue;
                }
                $retSnap = $this->snapshotStateForNode($ret, $srcScope);
                $eval = $this->evalWithIndex($ret->expr, $retSnap['tainted'], $retSnap['masks'], $requestVars, $localTypes, $enclosingClass, $symbols, $taint, false);
                if ($eval['source'] !== null && ($eval['mask'] & TaintState::ALL_INJECTION) !== 0) {
                    $this->recordSourceReturn($c, $eval['source'], $eval['mask'], $file, $ret->getStartLine());
                }
            }
        }

        // 2. Per-parameter direct sink & param-to-return analysis (paramOnlyMode = true so $_GET never clobbers __PARAM__!)
        /** @var array<string, string> $paramTypes */
        $paramTypes = $c['paramTypes'] ?? [];
        foreach ($paramNames as $pName => $paramIdx) {
            $dtoProps = isset($paramTypes[$pName]) ? $this->dtoPropsFor($paramTypes[$pName]) : [];
            if ($dtoProps !== []) {
                // Per-field DTO analysis: simulate EACH property independently so tainting $dto->q never taints $dto->table
                if ($sinkSpecs !== [] || $returns !== []) {
                    foreach ($dtoProps as $propName) {
                        $propKey = '$' . $pName . '->' . $propName;
                        $dtoSim = $this->simulateScopeWithIndex($stmts, [$propKey => '__PARAM__'], [$propKey => TaintState::ALL], $requestVars, $localTypes, $enclosingClass, $symbols, $taint, true);
                        if ($sinkSpecs !== []) {
                            $sinks = $this->evaluateSinkSpecs($sinkSpecs, $dtoSim, $requestVars, $localTypes, $enclosingClass, $symbols, $file, $taint, true);
                            foreach ($sinks as $sink) {
                                $sink['dtoProp'] = $propName;
                                $this->recordCallableSink($c, $paramIdx, $sink);
                            }
                        }
                        foreach ($returns as $ret) {
                            if ($ret->expr === null) {
                                continue;
                            }
                            $retSnap = $this->snapshotStateForNode($ret, $dtoSim);
                            $retEval = $this->evalWithIndex($ret->expr, $retSnap['tainted'], $retSnap['masks'], $requestVars, $localTypes, $enclosingClass, $symbols, $taint, true);
                            if ($retEval['source'] === '__PARAM__' && ($retEval['mask'] & TaintState::ALL_INJECTION) !== 0) {
                                $this->recordDtoParamReturn($c, $paramIdx, $propName, $retEval['mask']);
                            }
                        }
                    }
                }
                continue;
            }

            $sim = $this->simulateScopeWithIndex($stmts, [$pName => '__PARAM__'], [$pName => TaintState::ALL], $requestVars, $localTypes, $enclosingClass, $symbols, $taint, true);

            foreach ($returns as $ret) {
                if ($ret->expr === null) {
                    continue;
                }
                $retSnap = $this->snapshotStateForNode($ret, $sim);
                $this->recordReturnFlowsForParam($c, $paramIdx, $ret->expr, $retSnap['tainted'], $retSnap['masks'], $requestVars, $localTypes, $enclosingClass, $symbols, $taint);
            }

            if ($sinkSpecs !== []) {
                $sinks = $this->evaluateSinkSpecs($sinkSpecs, $sim, $requestVars, $localTypes, $enclosingClass, $symbols, $file, $taint, true);
                foreach ($sinks as $sink) {
                    $this->recordCallableSink($c, $paramIdx, $sink);
                }
            }
        }

        // 3. Queued Job / Command / Builder: constructor property flowing into handle()/__invoke()/run()/execute()
        if ($sinkSpecs !== [] && $c['classShort'] !== null && $ctorPropToParam !== [] && in_array($lowerMethod, ['handle', '__invoke', 'run', 'execute'], true)) {
            $this->analyzeJobCtorProps($c, $ctorPropToParam, $sinkSpecs, [], $symbols, $taint);
        }
    }

    /**
     * One fixed-point iteration propagating callee summaries into caller summaries (multi-hop, Jobs, Scopes & DTOs).
     *
     * @param array<string, mixed> $c
     */
    private function propagateCallableIteration(array $c, PhpSymbolIndex $symbols, PhpTaintAnalyzer $taint): bool
    {
        /** @var list<Node> $calls */
        $calls = $c['calls'];
        /** @var list<Return_> $returns */
        $returns = $c['returns'];
        /** @var list<array{expr: Expr, kind: string, line: int, summary: string}> $sinkSpecs */
        $sinkSpecs = $c['sinkSpecs'];
        /** @var array<string, int> $paramNames */
        $paramNames = $c['paramNames'];
        /** @var array<string, string> $paramTypes */
        $paramTypes = $c['paramTypes'];
        /** @var array<string, string> $localTypes */
        $localTypes = $c['localTypes'];
        $enclosingClass = $c['classFqcn'];
        $lowerMethod = strtolower((string) $c['methodName']);

        $relevantSinkCalls = [];
        $hasReturnHelperCall = false;
        $hasSourceReturnCall = false;

        foreach ($calls as $call) {
            [$calleeClass, $calleeMethod, $args, $isMethodCall] = $this->resolveCallTargetWithKind($call, $localTypes, $enclosingClass, $symbols);
            if ($calleeMethod === null) {
                continue;
            }
            $cSinks = $this->sinksFor($calleeClass, $calleeMethod, $isMethodCall);
            if ($cSinks !== []) {
                $mappedArgs = $this->mapArgsToParamIndices($calleeClass, $calleeMethod, $args, $isMethodCall);
                $relevantSinkCalls[] = [$call, $mappedArgs, $cSinks];
            }
            if (
                !$hasReturnHelperCall
                && (
                    $this->paramReturnMasksFor($calleeClass, $calleeMethod, $isMethodCall) !== []
                    || $this->dtoParamReturnMasksFor($calleeClass, $calleeMethod, $isMethodCall) !== []
                    || $this->paramDtoReturnFor($calleeClass, $calleeMethod, $isMethodCall) !== []
                )
            ) {
                $hasReturnHelperCall = true;
            }
            if (!$hasSourceReturnCall && $this->sourceReturnFor($calleeClass, $calleeMethod, $isMethodCall) !== null) {
                $hasSourceReturnCall = true;
            }
        }

        // Check both ctor-based and setter-only / declared-property DTO parameters
        $dtoParamProps = [];
        foreach ($paramTypes as $pName => $pType) {
            $props = $this->dtoPropsFor($pType);
            if ($props !== []) {
                $dtoParamProps[$pName] = $props;
            }
        }
        $hasDtoParam = $dtoParamProps !== [];
        $hasDtoSinkWork = $hasDtoParam && ($sinkSpecs !== [] || $relevantSinkCalls !== [] || ($returns !== [] && $hasReturnHelperCall));

        $isJobHandler = $c['classShort'] !== null && in_array($lowerMethod, ['handle', '__invoke', 'run', 'execute'], true);
        $jobCtorProps = $isJobHandler ? $this->dtoCtorPropsFor((string) $c['classFqcn']) : [];
        if ($jobCtorProps === [] && $isJobHandler) {
            $jobCtorProps = $c['ctorPropToParam'];
        }
        $hasJobWork = $isJobHandler && $jobCtorProps !== [] && ($relevantSinkCalls !== [] || $hasReturnHelperCall);

        if ($relevantSinkCalls === [] && !$hasReturnHelperCall && !$hasSourceReturnCall && !$hasDtoSinkWork && !$hasJobWork) {
            return false;
        }

        $changed = false;
        /** @var list<Node> $stmts */
        $stmts = $c['stmts'];
        /** @var array<string, bool> $requestVars */
        $requestVars = $c['requestVars'];
        $callerLabel = (string) $c['label'];
        $file = (string) $c['file'];

        // 1. Propagate per-parameter through outgoing calls, helper returns, direct sinks using helpers, and per-field DTOs
        if ($relevantSinkCalls !== [] || $hasReturnHelperCall || $hasDtoSinkWork) {
            foreach ($paramNames as $pName => $paramIdx) {
                // Per-field DTO parameter flow: simulate EACH property independently so tainting $dto->q never fires on $dto->table!
                if (isset($dtoParamProps[$pName])) {
                    if ($sinkSpecs === [] && $relevantSinkCalls === [] && $returns === []) {
                        continue;
                    }
                    foreach ($dtoParamProps[$pName] as $propName) {
                        $propKey = '$' . $pName . '->' . $propName;
                        $dtoSim = $this->simulateScopeWithIndex(
                            $stmts,
                            [$propKey => '__PARAM__'],
                            [$propKey => TaintState::ALL],
                            $requestVars,
                            $localTypes,
                            $enclosingClass,
                            $symbols,
                            $taint,
                            true
                        );

                        if ($returns !== []) {
                            foreach ($returns as $ret) {
                                if ($ret->expr === null) {
                                    continue;
                                }
                                $retSnap = $this->snapshotStateForNode($ret, $dtoSim);
                                $retEval = $this->evalWithIndex($ret->expr, $retSnap['tainted'], $retSnap['masks'], $requestVars, $localTypes, $enclosingClass, $symbols, $taint, true);
                                if ($retEval['source'] === '__PARAM__' && ($retEval['mask'] & TaintState::ALL_INJECTION) !== 0) {
                                    if ($this->recordDtoParamReturn($c, $paramIdx, $propName, $retEval['mask'])) {
                                        $changed = true;
                                    }
                                }
                            }
                        }

                        if ($sinkSpecs !== []) {
                            $dtoSinks = $this->evaluateSinkSpecs($sinkSpecs, $dtoSim, $requestVars, $localTypes, $enclosingClass, $symbols, $file, $taint, true);
                            foreach ($dtoSinks as $sink) {
                                $sink['dtoProp'] = $propName;
                                if ($this->recordCallableSink($c, $paramIdx, $sink)) {
                                    $changed = true;
                                }
                            }
                        }

                        foreach ($relevantSinkCalls as [$call, $mappedArgs, $calleeSinks]) {
                            $callSnap = $this->snapshotStateForNode($call, $dtoSim);
                            foreach ($calleeSinks as $calleeParamIdx => $sinkList) {
                                if (!isset($mappedArgs[$calleeParamIdx])) {
                                    continue;
                                }
                                foreach ($sinkList as $sink) {
                                    $argEval = $this->evalSinkArg(
                                        $mappedArgs[$calleeParamIdx]->value,
                                        $sink['dtoProp'] ?? null,
                                        $callSnap['tainted'],
                                        $callSnap['masks'],
                                        $requestVars,
                                        $localTypes,
                                        $enclosingClass,
                                        $symbols,
                                        $taint,
                                        true
                                    );
                                    if ($argEval['source'] !== '__PARAM__' || ($argEval['mask'] & $sink['requiredMask']) === 0) {
                                        continue;
                                    }
                                    if ($this->recordPropagatedSink($c, $paramIdx, $sink, $callerLabel, $file, $call->getStartLine(), $propName)) {
                                        $changed = true;
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }

                $sim = $this->simulateScopeWithIndex($stmts, [$pName => '__PARAM__'], [$pName => TaintState::ALL], $requestVars, $localTypes, $enclosingClass, $symbols, $taint, true);

                if ($returns !== [] && ($hasReturnHelperCall || $hasDtoParam)) {
                    foreach ($returns as $ret) {
                        if ($ret->expr === null) {
                            continue;
                        }
                        $retSnap = $this->snapshotStateForNode($ret, $sim);
                        if ($this->recordReturnFlowsForParam($c, $paramIdx, $ret->expr, $retSnap['tainted'], $retSnap['masks'], $requestVars, $localTypes, $enclosingClass, $symbols, $taint)) {
                            $changed = true;
                        }
                    }
                }

                // Direct sinks that wrap helper calls (e.g. DB::raw(normalize($x)))
                if ($sinkSpecs !== [] && $hasReturnHelperCall) {
                    $directSinks = $this->evaluateSinkSpecs($sinkSpecs, $sim, $requestVars, $localTypes, $enclosingClass, $symbols, $file, $taint, true);
                    foreach ($directSinks as $sink) {
                        if ($this->recordCallableSink($c, $paramIdx, $sink)) {
                            $changed = true;
                        }
                    }
                }

                // Outgoing multi-hop sink calls
                foreach ($relevantSinkCalls as [$call, $mappedArgs, $calleeSinks]) {
                    $callSnap = $this->snapshotStateForNode($call, $sim);
                    foreach ($calleeSinks as $calleeParamIdx => $sinkList) {
                        if (!isset($mappedArgs[$calleeParamIdx])) {
                            continue;
                        }
                        foreach ($sinkList as $sink) {
                            $argEval = $this->evalSinkArg(
                                $mappedArgs[$calleeParamIdx]->value,
                                $sink['dtoProp'] ?? null,
                                $callSnap['tainted'],
                                $callSnap['masks'],
                                $requestVars,
                                $localTypes,
                                $enclosingClass,
                                $symbols,
                                $taint,
                                true
                            );
                            if ($argEval['source'] !== '__PARAM__' || ($argEval['mask'] & $sink['requiredMask']) === 0) {
                                continue;
                            }
                            if ($this->recordPropagatedSink($c, $paramIdx, $sink, $callerLabel, $file, $call->getStartLine(), null)) {
                                $changed = true;
                            }
                        }
                    }
                }
            }
        }

        // 2. Multi-hop Queued Job / Command / Builder: $this->prop -> outgoing repository/service calls -> dispatch*
        if ($hasJobWork) {
            if ($this->analyzeJobCtorProps($c, $jobCtorProps, $sinkSpecs, $relevantSinkCalls, $symbols, $taint)) {
                $changed = true;
            }
        }

        // 3. Propagate sourceToReturn across helper chains (widen bitmask across all returns!)
        if ($hasSourceReturnCall && $returns !== []) {
            $srcSim = $this->simulateScopeWithIndex($stmts, [], [], $requestVars, $localTypes, $enclosingClass, $symbols, $taint, false);
            foreach ($returns as $ret) {
                if ($ret->expr === null) {
                    continue;
                }
                $retSnap = $this->snapshotStateForNode($ret, $srcSim);
                $eval = $this->evalWithIndex($ret->expr, $retSnap['tainted'], $retSnap['masks'], $requestVars, $localTypes, $enclosingClass, $symbols, $taint, false);
                if ($eval['source'] !== null && ($eval['mask'] & TaintState::ALL_INJECTION) !== 0) {
                    if ($this->recordSourceReturn($c, $eval['source'], $eval['mask'], $file, $ret->getStartLine())) {
                        $changed = true;
                    }
                }
            }
        }

        return $changed;
    }

    /**
     * Propagates summaries across traits, parent classes, and transitively implemented interfaces.
     * Respects PHP precedence (own method > trait method > parent class method), skips synthetic
     * Eloquent scope & Job aliases when overridden, and walks class extends transitively when bubbling to interfaces.
     */
    private function propagateInheritance(PhpSymbolIndex $symbols): bool
    {
        $changed = false;

        foreach ($symbols->allClasses() as $meta) {
            $fqcn = $meta['fqcn'];
            $lowerFq = strtolower($fqcn);

            // 1. Copy summaries from used traits (overridden only by own methods) and parent classes
            //    (overridden by own methods OR trait methods), respecting synthetic scope & Job overrides.
            $sources = [];
            foreach ($meta['traits'] as $trait) {
                $sources[] = [$trait, true];
            }
            foreach ($meta['extends'] as $parent) {
                $sources[] = [$parent, false];
            }

            foreach ($sources as [$parent, $isTrait]) {
                $parentMeta = $symbols->findClass($parent);
                $parentKey = $parentMeta !== null ? strtolower($parentMeta['fqcn']) : strtolower(ltrim($parent, '\\'));

                // Sinks
                foreach ($this->sinksByClass[$parentKey] ?? [] as $methodPart => $paramMap) {
                    if ($this->childOverridesMethod($symbols, $fqcn, $methodPart, $isTrait)) {
                        continue;
                    }
                    foreach ($paramMap as $pIdx => $sinkList) {
                        foreach ($sinkList as $sink) {
                            if ($this->addClassSink($fqcn, $methodPart, $pIdx, $sink)) {
                                $changed = true;
                            }
                        }
                    }
                }

                // paramToReturn
                foreach ($this->paramToReturnByClass[$parentKey] ?? [] as $methodPart => $pMap) {
                    if ($this->childOverridesMethod($symbols, $fqcn, $methodPart, $isTrait)) {
                        continue;
                    }
                    foreach ($pMap as $pIdx => $mask) {
                        if ($this->addClassParamReturn($fqcn, $methodPart, $pIdx, $mask)) {
                            $changed = true;
                        }
                    }
                }

                // dtoParamToReturn
                foreach ($this->dtoParamToReturnByClass[$parentKey] ?? [] as $methodPart => $pMap) {
                    if ($this->childOverridesMethod($symbols, $fqcn, $methodPart, $isTrait)) {
                        continue;
                    }
                    foreach ($pMap as $pIdx => $propMasks) {
                        foreach ($propMasks as $prop => $mask) {
                            if ($this->addClassDtoParamReturn($fqcn, $methodPart, $pIdx, $prop, $mask)) {
                                $changed = true;
                            }
                        }
                    }
                }

                // paramToDtoReturn
                foreach ($this->paramToDtoReturnByClass[$parentKey] ?? [] as $methodPart => $pMap) {
                    if ($this->childOverridesMethod($symbols, $fqcn, $methodPart, $isTrait)) {
                        continue;
                    }
                    foreach ($pMap as $pIdx => $propMasks) {
                        foreach ($propMasks as $prop => $mask) {
                            if ($this->addClassParamDtoReturn($fqcn, $methodPart, $pIdx, $prop, $mask)) {
                                $changed = true;
                            }
                        }
                    }
                }

                // sourceToReturn
                foreach ($this->sourceToReturnByClass[$parentKey] ?? [] as $methodPart => $srcInfo) {
                    if ($this->childOverridesMethod($symbols, $fqcn, $methodPart, $isTrait)) {
                        continue;
                    }
                    if ($this->addClassSourceReturn($fqcn, $methodPart, $srcInfo['source'], $srcInfo['mask'], $srcInfo['file'], $srcInfo['line'])) {
                        $changed = true;
                    }
                }

                // paramNameMap
                foreach ($this->paramNameMapByClass[$parentKey] ?? [] as $methodPart => $pNames) {
                    if ($this->childOverridesMethod($symbols, $fqcn, $methodPart, $isTrait)) {
                        continue;
                    }
                    if (!isset($this->paramNameMapByClass[$lowerFq][$methodPart])) {
                        $this->recordClassParamNames($fqcn, $methodPart, $pNames);
                        $changed = true;
                    }
                }

                // factoryReturnClass
                foreach ($this->factoryReturnClassByClass[$parentKey] ?? [] as $methodPart => $retCls) {
                    if ($this->childOverridesMethod($symbols, $fqcn, $methodPart, $isTrait)) {
                        continue;
                    }
                    if (!isset($this->factoryReturnClassByClass[$lowerFq][$methodPart])) {
                        $this->recordFactoryReturnClass($fqcn, $methodPart, $retCls);
                        $changed = true;
                    }
                }

                // DTO ctorPropMap (only if child does not declare/trait-override its own __construct)
                $overridesCtor = $isTrait
                    ? $symbols->hasDeclaredMethod($fqcn, '__construct')
                    : $symbols->hasDeclaredOrTraitMethod($fqcn, '__construct');
                if (!$overridesCtor && isset($this->ctorPropMap[$parentKey])) {
                    foreach ($this->ctorPropMap[$parentKey] as $prop => $idx) {
                        if (!isset($this->ctorPropMap[$lowerFq][$prop])) {
                            $this->ctorPropMap[$lowerFq][$prop] = $idx;
                            if (isset($this->ctorPropMaskMap[$parentKey][$prop])) {
                                $this->ctorPropMaskMap[$lowerFq][$prop] = $this->ctorPropMaskMap[$parentKey][$prop];
                            }
                            $changed = true;
                        }
                    }
                }

                // DTO setterPropMap
                foreach ($this->setterPropMap[$parentKey] ?? [] as $setterM => $entry) {
                    if ($this->childOverridesMethod($symbols, $fqcn, $setterM, $isTrait)) {
                        continue;
                    }
                    if (!isset($this->setterPropMap[$lowerFq][$setterM])) {
                        $this->setterPropMap[$lowerFq][$setterM] = $entry;
                        $changed = true;
                    }
                }

                // DTO getterPropMap
                foreach ($this->getterPropMap[$parentKey] ?? [] as $getterM => $prop) {
                    if ($this->childOverridesMethod($symbols, $fqcn, $getterM, $isTrait)) {
                        continue;
                    }
                    if (!isset($this->getterPropMap[$lowerFq][$getterM])) {
                        $this->getterPropMap[$lowerFq][$getterM] = $prop;
                        $changed = true;
                    }
                }

                // classProps
                foreach ($this->classProps[$parentKey] ?? [] as $prop => $_true) {
                    if (!isset($this->classProps[$lowerFq][$prop])) {
                        $this->classProps[$lowerFq][$prop] = true;
                        $changed = true;
                    }
                }
            }

            // 2. Bubble concrete class/enum summaries UP to ALL interfaces implemented directly, via ancestor
            //    classes (`extends`), and via transitive interface `extends`!
            if ($meta['kind'] === 'class' || $meta['kind'] === 'enum') {
                $allIfaces = $symbols->allImplementedInterfaces($fqcn);
                foreach ($allIfaces as $iface) {
                    foreach ($this->sinksByClass[$lowerFq] ?? [] as $methodPart => $paramMap) {
                        foreach ($paramMap as $pIdx => $sinkList) {
                            foreach ($sinkList as $sink) {
                                if ($this->addClassSink($iface, $methodPart, $pIdx, $sink)) {
                                    $changed = true;
                                }
                            }
                        }
                    }
                    foreach ($this->paramToReturnByClass[$lowerFq] ?? [] as $methodPart => $pMap) {
                        foreach ($pMap as $pIdx => $mask) {
                            if ($this->addClassParamReturn($iface, $methodPart, $pIdx, $mask)) {
                                $changed = true;
                            }
                        }
                    }
                    foreach ($this->dtoParamToReturnByClass[$lowerFq] ?? [] as $methodPart => $pMap) {
                        foreach ($pMap as $pIdx => $propMasks) {
                            foreach ($propMasks as $prop => $mask) {
                                if ($this->addClassDtoParamReturn($iface, $methodPart, $pIdx, $prop, $mask)) {
                                    $changed = true;
                                }
                            }
                        }
                    }
                    foreach ($this->paramToDtoReturnByClass[$lowerFq] ?? [] as $methodPart => $pMap) {
                        foreach ($pMap as $pIdx => $propMasks) {
                            foreach ($propMasks as $prop => $mask) {
                                if ($this->addClassParamDtoReturn($iface, $methodPart, $pIdx, $prop, $mask)) {
                                    $changed = true;
                                }
                            }
                        }
                    }
                    foreach ($this->sourceToReturnByClass[$lowerFq] ?? [] as $methodPart => $srcInfo) {
                        if ($this->addClassSourceReturn($iface, $methodPart, $srcInfo['source'], $srcInfo['mask'], $srcInfo['file'], $srcInfo['line'])) {
                            $changed = true;
                        }
                    }
                    foreach ($this->paramNameMapByClass[$lowerFq] ?? [] as $methodPart => $pNames) {
                        $ifaceLower = strtolower(ltrim($iface, '\\'));
                        if (!isset($this->paramNameMapByClass[$ifaceLower][$methodPart])) {
                            $this->recordClassParamNames($iface, $methodPart, $pNames);
                            $changed = true;
                        }
                    }
                }
            }
        }

        return $changed;
    }

    /**
     * Checks whether `$fqcn` overrides `$methodPart` (directly for trait sources, or directly/via trait for parent
     * classes), including synthetic Eloquent scope aliases (`search` overridden by `scopeSearch`) and synthetic
     * Job dispatch aliases (`dispatch*`/`__construct` overridden by `handle`/`__invoke`/`run`/`execute`).
     */
    private function childOverridesMethod(PhpSymbolIndex $symbols, string $fqcn, string $methodPart, bool $isTrait): bool
    {
        $hasMethod = static function (string $m) use ($symbols, $fqcn, $isTrait): bool {
            return $isTrait
                ? $symbols->hasDeclaredMethod($fqcn, $m)
                : $symbols->hasDeclaredOrTraitMethod($fqcn, $m);
        };

        if ($hasMethod($methodPart)) {
            return true;
        }

        // Synthetic Eloquent scope alias (e.g. parent `search` generated from `scopeSearch`)
        if (!str_starts_with($methodPart, 'scope') && $hasMethod('scope' . $methodPart)) {
            return true;
        }

        // Synthetic Job dispatch / constructor aliases generated from `handle` / `__invoke` / `run` / `execute`
        if (in_array($methodPart, self::JOB_DISPATCH_METHODS, true)) {
            foreach (['handle', '__invoke', 'run', 'execute'] as $handlerMethod) {
                if ($hasMethod($handlerMethod)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Extracts all direct dangerous sink expressions in a callable body ONCE.
     *
     * @param list<Node> $stmts
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     * @return list<array{expr: Expr, kind: string, line: int, summary: string}>
     */
    private function collectDirectSinkSpecs(
        array $stmts,
        string $filePath,
        NodeFinder $finder,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint
    ): array {
        $specs = [];

        $addSpec = static function (Expr $expr, string $kind, int $line, string $summary) use (&$specs): void {
            $specs[] = [
                'expr' => $expr,
                'kind' => $kind,
                'line' => $line,
                'summary' => $summary,
            ];
        };

        foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            $cls = strtolower($call->class->getLast());
            $m = strtolower($call->name->toString());
            $args = PhpTaintAnalyzer::safeArgs($call);
            if ($args === []) {
                continue;
            }
            $line = $call->getStartLine();

            if ($cls === 'db' && in_array($m, ['raw', 'select', 'selectone', 'scalar', 'insert', 'update', 'delete', 'statement', 'unprepared'], true)) {
                $qArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'query', 'value');
                if ($qArg !== null) {
                    $addSpec($qArg->value, 'sqli', $line, sprintf('DB::%s() at %s:%d', $call->name->toString(), $filePath, $line));
                }
            } elseif (in_array($cls, ['entitymanager', 'dbal'], true) && in_array($m, ['createquery', 'createnativequery', 'executequery', 'executestatement', 'executeupdate'], true)) {
                $qArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'sql', 'dql', 'query');
                if ($qArg !== null) {
                    $addSpec($qArg->value, 'sqli', $line, sprintf('Doctrine %s::%s() at %s:%d', $call->class->getLast(), $call->name->toString(), $filePath, $line));
                }
            } elseif ($cls === 'http' && in_array($m, ['get', 'post', 'put', 'patch', 'delete', 'head'], true)) {
                $urlArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'url');
                if ($urlArg !== null) {
                    $addSpec($urlArg->value, 'ssrf', $line, sprintf('Http::%s() at %s:%d', $call->name->toString(), $filePath, $line));
                }
            } elseif ($cls === 'http' && $m === 'send') {
                $urlArg = PhpTaintAnalyzer::resolveNamedArg($args, 1, 'url');
                if ($urlArg !== null) {
                    $addSpec($urlArg->value, 'ssrf', $line, sprintf('Http::send() at %s:%d', $filePath, $line));
                }
            } elseif ($cls === 'process' && $m === 'fromshellcommandline') {
                $cmdArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'command');
                if ($cmdArg !== null) {
                    $addSpec($cmdArg->value, 'cmdi', $line, sprintf('Process::fromShellCommandline() at %s:%d', $filePath, $line));
                }
            } elseif ($cls === 'redirect' && in_array($m, ['to', 'away'], true)) {
                $pathArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'path', 'to');
                if ($pathArg !== null) {
                    $addSpec($pathArg->value, 'redirect', $line, sprintf('Redirect::%s() at %s:%d', $call->name->toString(), $filePath, $line));
                }
            } elseif ($cls === 'blade' && in_array($m, ['render', 'compilestring'], true)) {
                $tplArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'string', 'value');
                if ($tplArg !== null) {
                    $addSpec($tplArg->value, 'ssti', $line, sprintf('Blade::%s() at %s:%d', $call->name->toString(), $filePath, $line));
                }
            } elseif ($cls === 'storage' && in_array($m, ['download', 'get', 'delete', 'put'], true)) {
                $pathArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'path', 'paths');
                if ($pathArg !== null) {
                    $addSpec($pathArg->value, 'path', $line, sprintf('Storage::%s() at %s:%d', $call->name->toString(), $filePath, $line));
                }
            }
        }

        $methodCalls = $finder->find(
            $stmts,
            static fn (Node $n): bool => $n instanceof MethodCall || $n instanceof NullsafeMethodCall
        );
        foreach ($methodCalls as $call) {
            if ((!$call instanceof MethodCall && !$call instanceof NullsafeMethodCall) || !$call->name instanceof Identifier) {
                continue;
            }
            $m = strtolower($call->name->toString());
            $args = PhpTaintAnalyzer::safeArgs($call);
            if ($args === []) {
                continue;
            }
            $line = $call->name->getStartLine();

            // Chained Laravel Http client: Http::withHeaders(...)->get($url) / Http::timeout(5)->send('GET', $url)
            if ($this->hasRootStaticClass($call->var, 'http')) {
                if (in_array($m, ['get', 'post', 'put', 'patch', 'delete', 'head'], true)) {
                    $urlArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'url');
                    if ($urlArg !== null) {
                        $addSpec($urlArg->value, 'ssrf', $line, sprintf('Http::...->%s() at %s:%d', $call->name->toString(), $filePath, $line));
                    }
                    continue;
                }
                if ($m === 'send') {
                    $urlArg = PhpTaintAnalyzer::resolveNamedArg($args, 1, 'url');
                    if ($urlArg !== null) {
                        $addSpec($urlArg->value, 'ssrf', $line, sprintf('Http::...->send() at %s:%d', $filePath, $line));
                    }
                    continue;
                }
            }

            if (in_array($m, ['whereraw', 'orwhereraw', 'selectraw', 'orderbyraw', 'groupbyraw', 'havingraw', 'orhavingraw', 'createquery', 'createnativequery', 'executequery', 'executestatement', 'executeupdate', 'fetchallassociative', 'fetchassociative', 'fetchone'], true)) {
                $sqlArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'sql', 'expression', 'dql', 'query');
                if ($sqlArg !== null) {
                    $addSpec($sqlArg->value, 'sqli', $line, sprintf('->%s() at %s:%d', $call->name->toString(), $filePath, $line));
                }
            } elseif (in_array($m, ['query', 'exec'], true)) {
                $sqlArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'query', 'statement');
                if ($sqlArg !== null && $this->isSqlQueryOrExecCall($call->var, $sqlArg->value, $requestVars, $localTypes, $enclosingClass, $symbols, $taint)) {
                    $addSpec($sqlArg->value, 'sqli', $line, sprintf('->%s() raw SQL at %s:%d', $call->name->toString(), $filePath, $line));
                }
            } elseif ($m === 'request') {
                $methodArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'method');
                $urlArg = PhpTaintAnalyzer::resolveNamedArg($args, 1, 'uri', 'url');
                if ($methodArg !== null && $urlArg !== null && $this->isHttpClientRequestCall($call->var, $methodArg->value, $requestVars, $localTypes, $enclosingClass, $symbols)) {
                    $addSpec($urlArg->value, 'ssrf', $line, sprintf('HTTP client ->request() at %s:%d', $filePath, $line));
                }
            } elseif ($m === 'download') {
                $pathArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'path', 'file');
                if ($pathArg !== null) {
                    $addSpec($pathArg->value, 'path', $line, sprintf('->download() at %s:%d', $filePath, $line));
                }
            }
        }

        foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
            if (!$call->name instanceof Name) {
                continue;
            }
            $fn = strtolower($call->name->toString());
            $args = PhpTaintAnalyzer::safeArgs($call);
            if ($args === []) {
                continue;
            }
            $line = $call->getStartLine();

            if (in_array($fn, ['exec', 'shell_exec', 'system', 'passthru', 'popen', 'proc_open'], true)) {
                $cmdArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'command');
                if ($cmdArg !== null) {
                    $addSpec($cmdArg->value, 'cmdi', $line, sprintf('%s() at %s:%d', $fn, $filePath, $line));
                }
            } elseif ($fn === 'curl_init') {
                $urlArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'url');
                if ($urlArg !== null) {
                    $addSpec($urlArg->value, 'ssrf', $line, sprintf('curl_init() at %s:%d', $filePath, $line));
                }
            } elseif (in_array($fn, ['file_get_contents', 'readfile', 'file_put_contents', 'fopen', 'unlink', 'copy', 'rename'], true)) {
                $pathArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'filename', 'from');
                if ($pathArg !== null) {
                    $addSpec($pathArg->value, 'path', $line, sprintf('%s() at %s:%d', $fn, $filePath, $line));
                }
            } elseif (in_array($fn, ['mysqli_query', 'mysql_query', 'pg_query', 'sqlite_query'], true)) {
                if ($fn === 'mysqli_query') {
                    $sqlArgNode = PhpTaintAnalyzer::resolveNamedArg($args, 1, 'query');
                    if ($sqlArgNode === null && count($args) === 1 && $args[0]->name === null) {
                        $sqlArgNode = $args[0];
                    }
                } elseif ($fn === 'pg_query') {
                    $sqlArgNode = PhpTaintAnalyzer::resolveNamedArg($args, isset($args[1]) ? 1 : 0, 'query');
                } else {
                    $sqlArgNode = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'query');
                }
                if ($sqlArgNode !== null) {
                    $addSpec($sqlArgNode->value, 'sqli', $line, sprintf('%s() at %s:%d', $fn, $filePath, $line));
                }
            } elseif ($fn === 'redirect') {
                $toArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'to');
                if ($toArg !== null) {
                    $addSpec($toArg->value, 'redirect', $line, sprintf('redirect() at %s:%d', $filePath, $line));
                }
            } elseif ($fn === 'header') {
                $hdrArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'header');
                if ($hdrArg !== null) {
                    $headerKind = $this->exprStartsWithLocationHeader($hdrArg->value) ? 'redirect' : 'header';
                    $addSpec($hdrArg->value, $headerKind, $line, sprintf('header() at %s:%d', $filePath, $line));
                }
            } elseif ($fn === 'printf') {
                foreach ($args as $arg) {
                    $addSpec($arg->value, 'xss', $line, sprintf('printf() at %s:%d', $filePath, $line));
                }
            } elseif ($fn === 'unserialize') {
                $dataArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'data');
                $optsArg = PhpTaintAnalyzer::resolveNamedArg($args, 1, 'options');
                if ($dataArg !== null && ($optsArg === null || !$this->disablesAllowedClasses($optsArg->value))) {
                    $addSpec($dataArg->value, 'deserialize', $line, sprintf('unserialize() at %s:%d', $filePath, $line));
                }
            }
        }

        foreach ($finder->findInstanceOf($stmts, Expr\Eval_::class) as $evalNode) {
            $line = $evalNode->getStartLine();
            $addSpec($evalNode->expr, 'code', $line, sprintf('eval() at %s:%d', $filePath, $line));
        }
        foreach ($finder->findInstanceOf($stmts, Include_::class) as $inc) {
            $line = $inc->getStartLine();
            $addSpec($inc->expr, 'lfi', $line, sprintf('include/require at %s:%d', $filePath, $line));
        }
        foreach ($finder->findInstanceOf($stmts, ShellExec::class) as $sh) {
            $line = $sh->getStartLine();
            foreach ($sh->parts as $part) {
                if ($part instanceof Expr) {
                    $addSpec($part, 'cmdi', $line, sprintf('backtick shell execution at %s:%d', $filePath, $line));
                }
            }
        }
        foreach ($finder->findInstanceOf($stmts, Echo_::class) as $echo) {
            $line = $echo->getStartLine();
            foreach ($echo->exprs as $expr) {
                $addSpec($expr, 'xss', $line, sprintf('echo at %s:%d', $filePath, $line));
            }
        }
        foreach ($finder->findInstanceOf($stmts, Print_::class) as $print) {
            $line = $print->getStartLine();
            $addSpec($print->expr, 'xss', $line, sprintf('print at %s:%d', $filePath, $line));
        }
        foreach ($finder->findInstanceOf($stmts, New_::class) as $newExpr) {
            if ($newExpr->class instanceof Name && strtolower($newExpr->class->getLast()) === 'htmlstring') {
                $args = PhpTaintAnalyzer::safeArgs($newExpr);
                if ($args !== []) {
                    $line = $newExpr->getStartLine();
                    $addSpec($args[0]->value, 'xss', $line, sprintf('new HtmlString() at %s:%d', $filePath, $line));
                }
            }
        }

        return $specs;
    }

    /**
     * Evaluates pre-extracted sink specs using `evalWithIndex()` and flow-sensitive pre-statement snapshots.
     *
     * @param list<array{expr: Expr, kind: string, line: int, summary: string}> $sinkSpecs
     * @param array{tainted: array<string, string>, masks: array<string, int>, stmtSnapshots: list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}>} $sim
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     * @return list<array{kind: string, cwe: string, requiredMask: int, sinkFile: string, sinkLine: int, summary: string, hops: list<string>, dtoProp: ?string}>
     */
    private function evaluateSinkSpecs(
        array $sinkSpecs,
        array $sim,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        ?PhpSymbolIndex $symbols,
        string $filePath,
        PhpTaintAnalyzer $taint,
        bool $paramOnlyMode = true
    ): array {
        $sinks = [];
        foreach ($sinkSpecs as $spec) {
            $reqMask = TaintState::maskForSinkKind($spec['kind']);
            $snap = $this->snapshotStateForNode($spec['expr'], $sim);
            $eval = $this->evalWithIndex(
                $spec['expr'],
                $snap['tainted'],
                $snap['masks'],
                $requestVars,
                $localTypes,
                $enclosingClass,
                $symbols,
                $taint,
                $paramOnlyMode
            );
            if ($eval['source'] === '__PARAM__' && ($eval['mask'] & $reqMask) !== 0) {
                $sinks[] = [
                    'kind' => $spec['kind'],
                    'cwe' => TaintState::cweForSinkKind($spec['kind']),
                    'requiredMask' => $reqMask,
                    'sinkFile' => $filePath,
                    'sinkLine' => $spec['line'],
                    'summary' => $spec['summary'],
                    'hops' => [$spec['summary']],
                    'dtoProp' => null,
                ];
            }
        }

        return $sinks;
    }

    /**
     * Statement-sequential, branch-aware, flow-sensitive inter-procedural simulator.
     * Public so PhpCrossFileTaintRule uses the exact same flow-sensitive engine as CrossFileTaintIndex.
     *
     * @param list<Node> $stmts
     * @param array<string, string> $seedTainted
     * @param array<string, int> $seedMasks
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     * @return array{
     *   tainted: array<string, string>,
     *   masks: array<string, int>,
     *   stmtSnapshots: list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}>
     * }
     */
    public function simulateScopeWithIndex(
        array $stmts,
        array $seedTainted,
        array $seedMasks,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        ?PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint,
        bool $paramOnlyMode = false
    ): array {
        $tainted = $seedTainted;
        $masks = $seedMasks;
        $snapshots = [];
        $snapshotIndex = [];

        $this->walkIndexStatements(
            $stmts,
            $tainted,
            $masks,
            $requestVars,
            $localTypes,
            $enclosingClass,
            $symbols,
            $taint,
            $paramOnlyMode,
            $snapshots,
            $snapshotIndex
        );

        return [
            'tainted' => $tainted,
            'masks' => $masks,
            'stmtSnapshots' => $snapshots,
        ];
    }

    /**
     * Looks up the innermost pre-statement snapshot from a `simulateScopeWithIndex()` result covering `$node`.
     *
     * @param array{
     *   tainted: array<string, string>,
     *   masks: array<string, int>,
     *   stmtSnapshots?: list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}>
     * } $sim
     * @return array{tainted: array<string, string>, masks: array<string, int>}
     */
    public function snapshotStateForNode(Node $node, array $sim): array
    {
        $snapshots = $sim['stmtSnapshots'] ?? [];
        if ($snapshots !== []) {
            $pos = $node->getStartFilePos();
            $endPos = $node->getEndFilePos();

            if ($pos >= 0 && $endPos >= $pos) {
                $best = null;
                $bestSpan = PHP_INT_MAX;
                foreach ($snapshots as $snap) {
                    if ($snap['startPos'] < 0 || $snap['endPos'] < $snap['startPos']) {
                        continue;
                    }
                    if ($snap['startPos'] <= $pos && $snap['endPos'] >= $endPos) {
                        $span = $snap['endPos'] - $snap['startPos'];
                        if ($span <= $bestSpan) {
                            $bestSpan = $span;
                            $best = $snap;
                        }
                    }
                }
                if ($best !== null) {
                    return ['tainted' => $best['tainted'], 'masks' => $best['masks']];
                }
            }

            $line = $node->getStartLine();
            if ($line > 0) {
                $best = null;
                $bestSpan = PHP_INT_MAX;
                foreach ($snapshots as $snap) {
                    if ($snap['startLine'] <= 0 || $snap['endLine'] < $snap['startLine']) {
                        continue;
                    }
                    if ($snap['startLine'] <= $line && $snap['endLine'] >= $line) {
                        $span = $snap['endLine'] - $snap['startLine'];
                        if ($span <= $bestSpan) {
                            $bestSpan = $span;
                            $best = $snap;
                        }
                    }
                }
                if ($best !== null) {
                    return ['tainted' => $best['tainted'], 'masks' => $best['masks']];
                }
            }
        }

        return ['tainted' => $sim['tainted'], 'masks' => $sim['masks']];
    }

    /**
     * Evaluates an expression using BOTH PhpTaintAnalyzer AND inter-procedural summaries
     * (`paramToReturn`, `sourceToReturn`, per-field DTO constructor/setter/getter flows),
     * merging compound expression masks via bitwise OR so mixed sanitized+tainted parts never lose bits.
     *
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     * @return array{source: ?string, mask: int}
     */
    public function evalWithIndex(
        Expr $expr,
        array $tainted,
        array $masks,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        ?PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint,
        bool $paramOnlyMode = false
    ): array {
        if ($expr instanceof ErrorSuppress) {
            return $this->evalWithIndex($expr->expr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
        }

        if ($expr instanceof Assign) {
            return $this->evalWithIndex($expr->expr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
        }

        if ($expr instanceof AssignConcat || $expr instanceof AssignCoalesce) {
            return $this->mergeEvalTaints(
                $this->evalWithIndex($expr->var, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode),
                $this->evalWithIndex($expr->expr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode)
            );
        }

        if ($expr instanceof Cast\Bool_) {
            return ['source' => null, 'mask' => TaintState::NONE];
        }

        if ($expr instanceof Cast\Int_ || $expr instanceof Cast\Double || $expr instanceof UnaryMinus || $expr instanceof UnaryPlus) {
            $inner = $this->evalWithIndex($expr->expr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
            if ($inner['source'] === null) {
                return ['source' => null, 'mask' => TaintState::NONE];
            }
            $rem = $inner['mask'] & TaintState::NUMERIC;

            return $rem === TaintState::NONE
                ? ['source' => null, 'mask' => TaintState::NONE]
                : ['source' => $inner['source'], 'mask' => $rem];
        }

        if ($expr instanceof Cast) {
            return $this->evalWithIndex($expr->expr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
        }

        if ($expr instanceof Minus || $expr instanceof Mul || $expr instanceof Div || $expr instanceof Mod || $expr instanceof Pow) {
            $merged = $this->mergeEvalTaints(
                $this->evalWithIndex($expr->left, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode),
                $this->evalWithIndex($expr->right, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode)
            );
            if ($merged['source'] === null) {
                return ['source' => null, 'mask' => TaintState::NONE];
            }
            $rem = $merged['mask'] & TaintState::NUMERIC;

            return $rem === TaintState::NONE
                ? ['source' => null, 'mask' => TaintState::NONE]
                : ['source' => $merged['source'], 'mask' => $rem];
        }

        if ($expr instanceof Plus) {
            $merged = $this->mergeEvalTaints(
                $this->evalWithIndex($expr->left, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode),
                $this->evalWithIndex($expr->right, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode)
            );
            if ($merged['source'] === null) {
                return ['source' => null, 'mask' => TaintState::NONE];
            }
            if ($expr->left instanceof Array_ || $expr->right instanceof Array_) {
                return $merged;
            }
            $rem = $merged['mask'] & TaintState::NUMERIC;

            return $rem === TaintState::NONE
                ? ['source' => null, 'mask' => TaintState::NONE]
                : ['source' => $merged['source'], 'mask' => $rem];
        }

        if ($expr instanceof Coalesce) {
            return $this->mergeEvalTaints(
                $this->evalWithIndex($expr->left, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode),
                $this->evalWithIndex($expr->right, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode)
            );
        }

        if ($expr instanceof Concat || $expr instanceof InterpolatedString) {
            return $this->evalConcatPartsWithIndex(
                PhpTaintAnalyzer::flattenConcatParts($expr),
                $tainted,
                $masks,
                $requestVars,
                $localTypes,
                $enclosingClass,
                $symbols,
                $taint,
                $paramOnlyMode
            );
        }

        if ($expr instanceof Ternary) {
            $ifBranch = $expr->if !== null
                ? $this->evalWithIndex($expr->if, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode)
                : $this->evalWithIndex($expr->cond, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
            $elseBranch = $this->evalWithIndex($expr->else, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);

            return $this->mergeEvalTaints($ifBranch, $elseBranch);
        }

        if ($expr instanceof Match_) {
            $acc = ['source' => null, 'mask' => TaintState::NONE];
            foreach ($expr->arms as $arm) {
                $acc = $this->mergeEvalTaints($acc, $this->evalWithIndex($arm->body, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode));
            }

            return $acc;
        }

        if ($expr instanceof Array_) {
            $acc = ['source' => null, 'mask' => TaintState::NONE];
            foreach ($expr->items as $item) {
                if ($item === null) {
                    continue;
                }
                if ($item->key instanceof Expr) {
                    $acc = $this->mergeEvalTaints($acc, $this->evalWithIndex($item->key, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode));
                }
                $acc = $this->mergeEvalTaints($acc, $this->evalWithIndex($item->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode));
            }

            return $acc;
        }

        if ($expr instanceof ArrayDimFetch) {
            return $this->evalWithIndex($expr->var, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
        }

        if ($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) {
            if ($expr->name instanceof Identifier) {
                $propEval = $this->evalDtoProp($expr->var, $expr->name->toString(), $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                if ($propEval['source'] !== null && $propEval['mask'] !== TaintState::NONE) {
                    return $propEval;
                }
            }

            $baseProp = $taint->evaluateTaint($expr, $tainted, $masks, $requestVars, $paramOnlyMode);
            if ($baseProp['source'] !== null && $baseProp['mask'] !== TaintState::NONE) {
                return $baseProp;
            }

            // Support `$h->getDto()->col` where `getDto()` is a helper returning tainted data
            if (!$expr->var instanceof Variable) {
                return $this->evalWithIndex($expr->var, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
            }

            return ['source' => null, 'mask' => TaintState::NONE];
        }

        // DTO construction: new FilterDto($tainted) (resolving self/static/parent, named args, and __construct sanitizer masks!)
        if ($expr instanceof New_ && $expr->class instanceof Name) {
            $cls = $this->resolveClassName($expr->class, $enclosingClass, $symbols);
            if ($cls !== null) {
                $dtoProps = $this->dtoCtorPropsFor($cls);
                if ($dtoProps !== []) {
                    $mappedArgs = $this->mapArgsToParamIndices($cls, '__construct', PhpTaintAnalyzer::safeArgs($expr), true);
                    $acc = ['source' => null, 'mask' => TaintState::NONE];
                    foreach ($dtoProps as $propName => $idx) {
                        if (isset($mappedArgs[$idx])) {
                            $argEval = $this->evalWithIndex($mappedArgs[$idx]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                            if ($argEval['source'] !== null) {
                                $comb = $argEval['mask'] & $this->ctorPropMaskFor($cls, $propName);
                                if ($comb !== TaintState::NONE) {
                                    $acc = $this->mergeEvalTaints($acc, ['source' => $argEval['source'], 'mask' => $comb]);
                                }
                            }
                        }
                    }

                    return $acc;
                }
            }

            return ['source' => null, 'mask' => TaintState::NONE];
        }

        // MethodCall / NullsafeMethodCall: DTO getters (any receiver!), sourceToReturn, paramToReturn, method sanitizers, Stringables, Request
        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            [$calleeClass, $calleeMethod, $args] = $this->resolveCallTargetWithKind($expr, $localTypes, $enclosingClass, $symbols);

            if ($calleeMethod !== null) {
                // 1. DTO getter on ANY receiver ($dto->getCol(), $this->dto->getCol(), (new FilterDto($x))->getCol(), FilterDto::fromInput($x)->getCol())
                if ($calleeClass !== null) {
                    $getterProp = $this->getterPropFor($calleeClass, $calleeMethod);
                    if ($getterProp !== null) {
                        return $this->evalDtoProp($expr->var, $getterProp, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                    }
                }

                // 2. sourceToReturn helper (skip in paramOnlyMode!)
                if (!$paramOnlyMode) {
                    $srcRet = $this->sourceReturnFor($calleeClass, $calleeMethod, true);
                    if ($srcRet !== null) {
                        return ['source' => $srcRet['source'], 'mask' => $srcRet['mask']];
                    }
                }

                // 3. paramToReturn & dtoParamToReturn helpers (OR-merge across all tainted args, supporting named args!)
                $paramRet = $this->paramReturnMasksFor($calleeClass, $calleeMethod, true);
                $dtoParamRet = $this->dtoParamReturnMasksFor($calleeClass, $calleeMethod, true);
                if ($paramRet !== [] || $dtoParamRet !== []) {
                    $mappedArgs = $this->mapArgsToParamIndices($calleeClass, $calleeMethod, $args, true);
                    $acc = ['source' => null, 'mask' => TaintState::NONE];
                    foreach ($paramRet as $pIdx => $preservedMask) {
                        if (isset($mappedArgs[$pIdx])) {
                            $argEval = $this->evalWithIndex($mappedArgs[$pIdx]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                            if ($argEval['source'] !== null) {
                                $combined = $argEval['mask'] & $preservedMask;
                                if ($combined !== TaintState::NONE) {
                                    $acc = $this->mergeEvalTaints($acc, ['source' => $argEval['source'], 'mask' => $combined]);
                                }
                            }
                        }
                    }
                    foreach ($dtoParamRet as $pIdx => $propMasks) {
                        if (!isset($mappedArgs[$pIdx])) {
                            continue;
                        }
                        foreach ($propMasks as $srcProp => $preservedMask) {
                            $argEval = $this->evalDtoProp($mappedArgs[$pIdx]->value, $srcProp, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                            if ($argEval['source'] !== null) {
                                $combined = $argEval['mask'] & $preservedMask;
                                if ($combined !== TaintState::NONE) {
                                    $acc = $this->mergeEvalTaints($acc, ['source' => $argEval['source'], 'mask' => $combined]);
                                }
                            }
                        }
                    }
                    if ($acc['source'] !== null) {
                        return $acc;
                    }
                }

                // 4. Receiver-aware method sanitizers wrapping helper/DTO calls ($pdo->quote($dto->getCol()), $purifier->clean(...))
                $lowerM = strtolower($calleeMethod);
                $recvHint = $calleeClass !== null ? strtolower($calleeClass) : $this->extractReceiverHint($expr->var);
                $clearMask = TaintState::clearMaskForMethod($recvHint, $lowerM);
                if ($clearMask !== TaintState::NONE) {
                    $argAcc = ['source' => null, 'mask' => TaintState::NONE];
                    foreach ($args as $arg) {
                        $argAcc = $this->mergeEvalTaints($argAcc, $this->evalWithIndex($arg->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode));
                    }
                    if ($argAcc['source'] === null) {
                        $argAcc = $this->evalWithIndex($expr->var, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                    }
                    if ($argAcc['source'] !== null) {
                        $rem = $argAcc['mask'] & ~$clearMask;

                        return $rem === TaintState::NONE
                            ? ['source' => null, 'mask' => TaintState::NONE]
                            : ['source' => $argAcc['source'], 'mask' => $rem];
                    }

                    return ['source' => null, 'mask' => TaintState::NONE];
                }

                // 5. Fluent Stringable chains on helper/DTO calls ($dto->getCol()->trim()->append(...))
                if (in_array($lowerM, ['tostring', 'trim', 'ltrim', 'rtrim', 'lower', 'upper', 'value', 'replace', 'replacefirst', 'replacelast', 'append', 'prepend', 'substr', 'squish', 'after', 'before', 'body', 'getcontents'], true)) {
                    $varEval = $this->evalWithIndex($expr->var, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                    if (in_array($lowerM, ['append', 'prepend', 'replace', 'replacefirst', 'replacelast'], true)) {
                        foreach ($args as $arg) {
                            $varEval = $this->mergeEvalTaints($varEval, $this->evalWithIndex($arg->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode));
                        }
                    }
                    if ($varEval['source'] !== null) {
                        return $varEval;
                    }
                }
            }

            return $taint->evaluateTaint($expr, $tainted, $masks, $requestVars, $paramOnlyMode);
        }

        // StaticCall: sourceToReturn, paramToReturn, static sanitizers, Str::of, Request::*
        if ($expr instanceof StaticCall) {
            [$calleeClass, $calleeMethod, $args] = $this->resolveCallTargetWithKind($expr, $localTypes, $enclosingClass, $symbols);

            if ($calleeMethod !== null) {
                if (!$paramOnlyMode) {
                    $srcRet = $this->sourceReturnFor($calleeClass, $calleeMethod, true);
                    if ($srcRet !== null) {
                        return ['source' => $srcRet['source'], 'mask' => $srcRet['mask']];
                    }
                }

                $paramRet = $this->paramReturnMasksFor($calleeClass, $calleeMethod, true);
                $dtoParamRet = $this->dtoParamReturnMasksFor($calleeClass, $calleeMethod, true);
                if ($paramRet !== [] || $dtoParamRet !== []) {
                    $mappedArgs = $this->mapArgsToParamIndices($calleeClass, $calleeMethod, $args, true);
                    $acc = ['source' => null, 'mask' => TaintState::NONE];
                    foreach ($paramRet as $pIdx => $preservedMask) {
                        if (isset($mappedArgs[$pIdx])) {
                            $argEval = $this->evalWithIndex($mappedArgs[$pIdx]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                            if ($argEval['source'] !== null) {
                                $combined = $argEval['mask'] & $preservedMask;
                                if ($combined !== TaintState::NONE) {
                                    $acc = $this->mergeEvalTaints($acc, ['source' => $argEval['source'], 'mask' => $combined]);
                                }
                            }
                        }
                    }
                    foreach ($dtoParamRet as $pIdx => $propMasks) {
                        if (!isset($mappedArgs[$pIdx])) {
                            continue;
                        }
                        foreach ($propMasks as $srcProp => $preservedMask) {
                            $argEval = $this->evalDtoProp($mappedArgs[$pIdx]->value, $srcProp, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                            if ($argEval['source'] !== null) {
                                $combined = $argEval['mask'] & $preservedMask;
                                if ($combined !== TaintState::NONE) {
                                    $acc = $this->mergeEvalTaints($acc, ['source' => $argEval['source'], 'mask' => $combined]);
                                }
                            }
                        }
                    }
                    if ($acc['source'] !== null) {
                        return $acc;
                    }
                }

                if ($expr->class instanceof Name) {
                    $clsShort = strtolower($expr->class->getLast());
                    $lowerM = strtolower($calleeMethod);
                    if ($clsShort === 'str' && $lowerM === 'of' && isset($args[0])) {
                        return $this->evalWithIndex($args[0]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                    }
                    $clearMask = TaintState::clearMaskForMethod($clsShort, $lowerM);
                    if ($clearMask !== TaintState::NONE) {
                        $argAcc = ['source' => null, 'mask' => TaintState::NONE];
                        foreach ($args as $arg) {
                            $argAcc = $this->mergeEvalTaints($argAcc, $this->evalWithIndex($arg->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode));
                        }
                        if ($argAcc['source'] !== null) {
                            $rem = $argAcc['mask'] & ~$clearMask;

                            return $rem === TaintState::NONE
                                ? ['source' => null, 'mask' => TaintState::NONE]
                                : ['source' => $argAcc['source'], 'mask' => $rem];
                        }

                        return ['source' => null, 'mask' => TaintState::NONE];
                    }
                }
            }

            return $taint->evaluateTaint($expr, $tainted, $masks, $requestVars, $paramOnlyMode);
        }

        // FuncCall: user-defined helper functions + PHP built-in functions wrapping helper/DTO calls (trim($dto->getCol()), sprintf(...))
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $rawFn = PhpSymbolIndex::resolvedName($expr->name);
            $fnLower = strtolower($expr->name->toString());
            $args = PhpTaintAnalyzer::safeArgs($expr);

            if (!$paramOnlyMode) {
                $srcRet = $this->sourceReturnFor(null, $rawFn, false);
                if ($srcRet !== null) {
                    return ['source' => $srcRet['source'], 'mask' => $srcRet['mask']];
                }
            }

            $paramRet = $this->paramReturnMasksFor(null, $rawFn, false);
            $dtoParamRet = $this->dtoParamReturnMasksFor(null, $rawFn, false);
            if ($paramRet !== [] || $dtoParamRet !== []) {
                $mappedArgs = $this->mapArgsToParamIndices(null, $rawFn, $args, false);
                $acc = ['source' => null, 'mask' => TaintState::NONE];
                foreach ($paramRet as $pIdx => $preservedMask) {
                    if (isset($mappedArgs[$pIdx])) {
                        $argEval = $this->evalWithIndex($mappedArgs[$pIdx]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                        if ($argEval['source'] !== null) {
                            $combined = $argEval['mask'] & $preservedMask;
                            if ($combined !== TaintState::NONE) {
                                $acc = $this->mergeEvalTaints($acc, ['source' => $argEval['source'], 'mask' => $combined]);
                            }
                        }
                    }
                }
                foreach ($dtoParamRet as $pIdx => $propMasks) {
                    if (!isset($mappedArgs[$pIdx])) {
                        continue;
                    }
                    foreach ($propMasks as $srcProp => $preservedMask) {
                        $argEval = $this->evalDtoProp($mappedArgs[$pIdx]->value, $srcProp, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                        if ($argEval['source'] !== null) {
                            $combined = $argEval['mask'] & $preservedMask;
                            if ($combined !== TaintState::NONE) {
                                $acc = $this->mergeEvalTaints($acc, ['source' => $argEval['source'], 'mask' => $combined]);
                            }
                        }
                    }
                }
                if ($acc['source'] !== null) {
                    return $acc;
                }
            }

            // Built-in PHP functions wrapping helper/DTO calls (supports PHP 8 reversed named args!)
            if ($fnLower === 'filter_var') {
                $valArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'value');
                if ($valArg === null) {
                    return ['source' => null, 'mask' => TaintState::NONE];
                }
                $inner = $this->evalWithIndex($valArg->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                if ($inner['source'] === null) {
                    return ['source' => null, 'mask' => TaintState::NONE];
                }
                // Delegate flag semantics to PhpTaintAnalyzer using a synthetic tainted variable
                $filterArg = PhpTaintAnalyzer::resolveNamedArg($args, 1, 'filter');
                $optionsArg = PhpTaintAnalyzer::resolveNamedArg($args, 2, 'options');
                $synth = new Variable('__sentinel_fv__');
                $synthArgs = [new Node\Arg($synth, false, false, [], new Identifier('value'))];
                if ($filterArg !== null) {
                    $synthArgs[] = new Node\Arg($filterArg->value, false, false, [], new Identifier('filter'));
                }
                if ($optionsArg !== null) {
                    $synthArgs[] = new Node\Arg($optionsArg->value, false, false, [], new Identifier('options'));
                }
                $synthCall = new FuncCall($expr->name, $synthArgs);

                return $taint->evaluateTaint($synthCall, ['__sentinel_fv__' => $inner['source']], ['__sentinel_fv__' => $inner['mask']], $requestVars, true);
            }

            if (in_array($fnLower, ['html_entity_decode', 'htmlspecialchars_decode'], true)) {
                $strArg = PhpTaintAnalyzer::resolveNamedArg($args, 0, 'string');
                if ($strArg === null) {
                    return ['source' => null, 'mask' => TaintState::NONE];
                }
                $inner = $this->evalWithIndex($strArg->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                if ($inner['source'] !== null) {
                    if (($inner['mask'] & TaintState::ALL_INJECTION) === 0) {
                        return $inner;
                    }

                    return ['source' => $inner['source'], 'mask' => $inner['mask'] | TaintState::HTML];
                }

                return ['source' => null, 'mask' => TaintState::NONE];
            }

            $clearMask = TaintState::clearMaskForFunction($fnLower);
            if ($clearMask !== TaintState::NONE) {
                $argAcc = ['source' => null, 'mask' => TaintState::NONE];
                foreach ($args as $arg) {
                    $argAcc = $this->mergeEvalTaints($argAcc, $this->evalWithIndex($arg->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode));
                }
                if ($argAcc['source'] === null) {
                    return ['source' => null, 'mask' => TaintState::NONE];
                }
                $rem = $argAcc['mask'] & ~$clearMask;

                return $rem === TaintState::NONE
                    ? ['source' => null, 'mask' => TaintState::NONE]
                    : ['source' => $argAcc['source'], 'mask' => $rem];
            }

            if (PhpTaintAnalyzer::isTaintPreservingFunction($fnLower)) {
                $argAcc = ['source' => null, 'mask' => TaintState::NONE];
                foreach ($args as $arg) {
                    $argAcc = $this->mergeEvalTaints($argAcc, $this->evalWithIndex($arg->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode));
                }

                return $argAcc;
            }

            return $taint->evaluateTaint($expr, $tainted, $masks, $requestVars, $paramOnlyMode);
        }

        return $taint->evaluateTaint($expr, $tainted, $masks, $requestVars, $paramOnlyMode);
    }

    /**
     * Evaluates flattened Concat / InterpolatedString parts using inter-procedural summaries while clearing ONLY
     * `TaintState::SSRF` on `urlencode()`/`rawurlencode()` segments after an untainted origin + path/query boundary.
     *
     * @param list<Node> $parts
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     * @return array{source: ?string, mask: int}
     */
    private function evalConcatPartsWithIndex(
        array $parts,
        array $tainted,
        array $masks,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        ?PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint,
        bool $paramOnlyMode
    ): array {
        $acc = ['source' => null, 'mask' => TaintState::NONE];
        $prefixPreview = '';
        $prefixSsrfUntainted = true;

        foreach ($parts as $part) {
            if ($part instanceof String_ || $part instanceof InterpolatedStringPart) {
                $prefixPreview .= $part->value;
                continue;
            }
            if (!$part instanceof Expr) {
                continue;
            }

            $partEval = $this->evalWithIndex($part, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
            if ($partEval['source'] !== null && $partEval['mask'] !== TaintState::NONE) {
                $isUrlEncoded = PhpTaintAnalyzer::isUrlEncodeCall($part)
                    || (($partEval['mask'] & (TaintState::HTML | TaintState::HEADER)) === 0 && ($partEval['mask'] & (TaintState::SSRF | TaintState::REDIRECT)) !== 0);

                if (
                    $isUrlEncoded
                    && $prefixSsrfUntainted
                    && TaintState::isSafeSsrfUrlEncodedPrefix($prefixPreview)
                ) {
                    $adjustedMask = $partEval['mask'] & ~(TaintState::SSRF | TaintState::REDIRECT);
                    $partEval = $adjustedMask === TaintState::NONE
                        ? ['source' => null, 'mask' => TaintState::NONE]
                        : ['source' => $partEval['source'], 'mask' => $adjustedMask];
                }
            }

            if ($partEval['source'] !== null && ($partEval['mask'] & (TaintState::SSRF | TaintState::REDIRECT)) !== 0) {
                $prefixSsrfUntainted = false;
            }
            $prefixPreview .= '__BASE__';

            $acc = $this->mergeEvalTaints($acc, $partEval);
        }

        return $acc;
    }

    /**
     * Resolves a call AST node into [?className, ?methodOrFuncName, args].
     *
     * @param array<string, string> $localTypes
     * @return array{0: ?string, 1: ?string, 2: list<Node\Arg>}
     */
    public function resolveCallTarget(Node $call, array $localTypes, ?string $enclosingClass, ?PhpSymbolIndex $symbols): array
    {
        [$cls, $method, $args] = $this->resolveCallTargetWithKind($call, $localTypes, $enclosingClass, $symbols);

        return [$cls, $method, $args];
    }

    /**
     * Resolves a call AST node into [?className, ?methodOrFuncName, args, isMethodCall].
     *
     * @param array<string, string> $localTypes
     * @return array{0: ?string, 1: ?string, 2: list<Node\Arg>, 3: bool}
     */
    public function resolveCallTargetWithKind(Node $call, array $localTypes, ?string $enclosingClass, ?PhpSymbolIndex $symbols): array
    {
        if ($call instanceof FuncCall) {
            if (!$call->name instanceof Name) {
                return [null, null, [], false];
            }

            return [null, PhpSymbolIndex::resolvedName($call->name), PhpTaintAnalyzer::safeArgs($call), false];
        }

        if ($call instanceof New_) {
            if (!$call->class instanceof Name) {
                return [null, null, [], true];
            }

            return [$this->resolveClassName($call->class, $enclosingClass, $symbols), '__construct', PhpTaintAnalyzer::safeArgs($call), true];
        }

        if ($call instanceof StaticCall) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                return [null, null, [], true];
            }
            $cls = $this->resolveClassName($call->class, $enclosingClass, $symbols);

            return [$cls, $call->name->toString(), PhpTaintAnalyzer::safeArgs($call), true];
        }

        if ($call instanceof MethodCall || $call instanceof NullsafeMethodCall) {
            if (!$call->name instanceof Identifier) {
                return [null, null, [], true];
            }
            $cls = $this->resolveExprClass($call->var, $localTypes, $enclosingClass, $symbols);

            return [$cls, $call->name->toString(), PhpTaintAnalyzer::safeArgs($call), true];
        }

        return [null, null, [], true];
    }

    /**
     * Resolves the class name of a receiver expression (`$svc`, `$this`, `$this->svc`, `new Foo()`,
     * `new self()`, `app(Foo::class)`, `Svc::make()`, `$a->getB()`).
     *
     * @param array<string, string> $localTypes
     */
    public function resolveExprClass(Expr $expr, array $localTypes, ?string $enclosingClass, ?PhpSymbolIndex $symbols): ?string
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            if ($expr->name === 'this') {
                return $enclosingClass;
            }

            return $localTypes[$expr->name] ?? null;
        }

        if ($expr instanceof New_ && $expr->class instanceof Name) {
            return $this->resolveClassName($expr->class, $enclosingClass, $symbols);
        }

        if ($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) {
            if ($expr->name instanceof Identifier) {
                $ownerClass = $this->resolveExprClass($expr->var, $localTypes, $enclosingClass, $symbols);
                if ($ownerClass !== null && $symbols !== null) {
                    return $symbols->resolvePropertyType($ownerClass, $expr->name->toString());
                }
            }
        }

        // PHP 8.1 Enum case receiver: Role::Admin->query(...) resolves to the Enum class `Role`
        if ($expr instanceof ClassConstFetch && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            if (strtolower($expr->name->toString()) !== 'class') {
                $ownerClass = $this->resolveClassName($expr->class, $enclosingClass, $symbols);
                if ($ownerClass !== null && $symbols !== null) {
                    $meta = $symbols->findClass($ownerClass);
                    if ($meta !== null && $meta['kind'] === 'enum') {
                        return $meta['fqcn'];
                    }
                }
            }
        }

        // Laravel container helpers & standalone DTO factory functions: app(Service::class), makeDto($q)
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $lowerFn = strtolower($expr->name->toString());
            if (in_array($lowerFn, ['app', 'resolve'], true)) {
                $args = PhpTaintAnalyzer::safeArgs($expr);
                if (isset($args[0]) && $args[0]->value instanceof ClassConstFetch && $args[0]->value->class instanceof Name) {
                    return $this->resolveClassName($args[0]->value->class, $enclosingClass, $symbols);
                }
            }
            $fnKey = $this->resolveFunctionKey(PhpSymbolIndex::resolvedName($expr->name));
            if ($fnKey !== null && isset($this->factoryReturnClass[$fnKey])) {
                return $this->factoryReturnClass[$fnKey];
            }
        }

        // Static factory calls: Service::make(), FilterDto::fromInput($x)
        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            $ownerClass = $this->resolveClassName($expr->class, $enclosingClass, $symbols);
            if ($ownerClass !== null) {
                $mName = $expr->name->toString();
                if ($symbols !== null) {
                    $retType = $symbols->resolveMethodReturnType($ownerClass, $mName);
                    if ($retType !== null) {
                        return $retType;
                    }
                }
                $factoryCls = $this->factoryReturnClassFor($ownerClass, $mName);
                if ($factoryCls !== null) {
                    return $factoryCls;
                }
            }
        }

        // Method chain return types (including fluent setters returning $this/self/static!)
        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            if ($expr->name instanceof Identifier) {
                $ownerClass = $this->resolveExprClass($expr->var, $localTypes, $enclosingClass, $symbols);
                if ($ownerClass !== null) {
                    $mName = $expr->name->toString();
                    if ($symbols !== null) {
                        $retType = $symbols->resolveMethodReturnType($ownerClass, $mName);
                        if ($retType !== null) {
                            return $retType;
                        }
                    }
                    $factoryCls = $this->factoryReturnClassFor($ownerClass, $mName);
                    if ($factoryCls !== null) {
                        return $factoryCls;
                    }
                    // Fluent setter convention: $dto->setFilter($x) returns $dto
                    if ($this->setterPropFor($ownerClass, $mName) !== null) {
                        return $ownerClass;
                    }
                }
            }
        }

        return null;
    }

    /**
     * Infers local variable types from typed params, `new Foo()`, `app(Foo::class)`, `resolve(Foo::class)`,
     * `$this->repo`, `$this->getSvc()`, `Svc::make()`, and local variable aliases.
     *
     * @param list<Node> $stmts
     * @param array<string, string> $paramTypes
     * @return array<string, string>
     */
    public function inferLocalVarTypes(
        array $stmts,
        array $paramTypes,
        NodeFinder $finder,
        ?string $enclosingClass = null,
        ?PhpSymbolIndex $symbols = null
    ): array {
        $types = $paramTypes;
        $assigns = $finder->findInstanceOf($stmts, Assign::class);

        for ($pass = 0; $pass < 2; $pass++) {
            $changed = false;
            foreach ($assigns as $assign) {
                if (!$assign->var instanceof Variable || !is_string($assign->var->name)) {
                    continue;
                }
                $resolved = $this->resolveExprClass($assign->expr, $types, $enclosingClass, $symbols);
                if ($resolved !== null && ($types[$assign->var->name] ?? null) !== $resolved) {
                    $types[$assign->var->name] = $resolved;
                    $changed = true;
                }
            }
            if (!$changed) {
                break;
            }
        }

        return $types;
    }

    /**
     * Evaluates a specific DTO property on ANY receiver expression (`$dto`, `$this->dto`,
     * `new FilterDto($x)`, `FilterDto::fromInput($x)`, `($dto->setCol($x))`).
     *
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     * @return array{source: ?string, mask: int}
     */
    private function evalDtoProp(
        Expr $receiver,
        string $propName,
        array $tainted,
        array $masks,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        ?PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint,
        bool $paramOnlyMode
    ): array {
        // 1. Variable receiver: `$dto` -> check `$dto->prop` ONLY (fallback to whole `$dto` only when no per-field entries exist)
        if ($receiver instanceof Variable && is_string($receiver->name)) {
            $pKey = '$' . $receiver->name . '->' . $propName;
            if (isset($tainted[$pKey])) {
                return ['source' => $tainted[$pKey], 'mask' => $masks[$pKey] ?? TaintState::ALL];
            }
            if (isset($tainted[$receiver->name])) {
                return ['source' => $tainted[$receiver->name], 'mask' => $masks[$receiver->name] ?? TaintState::ALL];
            }

            return ['source' => null, 'mask' => TaintState::NONE];
        }

        // 2. PropertyFetch receiver: `$this->dto->getCol()` -> check `$this->dto->col` or `$this->dto`
        if (($receiver instanceof PropertyFetch || $receiver instanceof NullsafePropertyFetch) && $receiver->var instanceof Variable && is_string($receiver->var->name) && $receiver->name instanceof Identifier) {
            $chainKey = '$' . $receiver->var->name . '->' . $receiver->name->toString() . '->' . $propName;
            if (isset($tainted[$chainKey])) {
                return ['source' => $tainted[$chainKey], 'mask' => $masks[$chainKey] ?? TaintState::ALL];
            }
            $baseKey = '$' . $receiver->var->name . '->' . $receiver->name->toString();
            if (isset($tainted[$baseKey])) {
                return ['source' => $tainted[$baseKey], 'mask' => $masks[$baseKey] ?? TaintState::ALL];
            }

            return ['source' => null, 'mask' => TaintState::NONE];
        }

        // 3. Inline DTO construction: `(new FilterDto($x, 'safe'))->getCol()` -> check ONLY ctor arg for `$propName`!
        if ($receiver instanceof New_ && $receiver->class instanceof Name) {
            $cls = $this->resolveClassName($receiver->class, $enclosingClass, $symbols);
            if ($cls !== null) {
                $ctorProps = $this->dtoCtorPropsFor($cls);
                if (isset($ctorProps[$propName])) {
                    $mappedArgs = $this->mapArgsToParamIndices($cls, '__construct', PhpTaintAnalyzer::safeArgs($receiver), true);
                    $idx = $ctorProps[$propName];
                    if (isset($mappedArgs[$idx])) {
                        $argEval = $this->evalWithIndex($mappedArgs[$idx]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                        if ($argEval['source'] !== null) {
                            $comb = $argEval['mask'] & $this->ctorPropMaskFor($cls, $propName);

                            return $comb === TaintState::NONE
                                ? ['source' => null, 'mask' => TaintState::NONE]
                                : ['source' => $argEval['source'], 'mask' => $comb];
                        }
                    }
                }
            }

            return ['source' => null, 'mask' => TaintState::NONE];
        }

        // 4. Static factory call: `(FilterDto::fromInput($x))->getCol()` -> check `paramToDtoReturn` or `paramToReturn`
        if ($receiver instanceof StaticCall) {
            [$cls, $mName, $args] = $this->resolveCallTargetWithKind($receiver, $localTypes, $enclosingClass, $symbols);
            if ($cls !== null && $mName !== null) {
                $dtoMap = $this->paramDtoReturnFor($cls, $mName, true);
                if ($dtoMap !== []) {
                    $mappedArgs = $this->mapArgsToParamIndices($cls, $mName, $args, true);
                    $acc = ['source' => null, 'mask' => TaintState::NONE];
                    foreach ($dtoMap as $pIdx => $propMasks) {
                        if (isset($propMasks[$propName], $mappedArgs[$pIdx])) {
                            $argEval = $this->evalWithIndex($mappedArgs[$pIdx]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                            if ($argEval['source'] !== null) {
                                $comb = $argEval['mask'] & $propMasks[$propName];
                                if ($comb !== TaintState::NONE) {
                                    $acc = $this->mergeEvalTaints($acc, ['source' => $argEval['source'], 'mask' => $comb]);
                                }
                            }
                        }
                    }

                    return $acc;
                }
            }

            return $this->evalWithIndex($receiver, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
        }

        // 4b. Standalone factory function call: `makeDto($x)->getCol()`
        if ($receiver instanceof FuncCall) {
            [$_cls, $fnName, $args] = $this->resolveCallTargetWithKind($receiver, $localTypes, $enclosingClass, $symbols);
            if ($fnName !== null) {
                $dtoMap = $this->paramDtoReturnFor(null, $fnName, false);
                if ($dtoMap !== []) {
                    $mappedArgs = $this->mapArgsToParamIndices(null, $fnName, $args, false);
                    $acc = ['source' => null, 'mask' => TaintState::NONE];
                    foreach ($dtoMap as $pIdx => $propMasks) {
                        if (isset($propMasks[$propName], $mappedArgs[$pIdx])) {
                            $argEval = $this->evalWithIndex($mappedArgs[$pIdx]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                            if ($argEval['source'] !== null) {
                                $comb = $argEval['mask'] & $propMasks[$propName];
                                if ($comb !== TaintState::NONE) {
                                    $acc = $this->mergeEvalTaints($acc, ['source' => $argEval['source'], 'mask' => $comb]);
                                }
                            }
                        }
                    }

                    return $acc;
                }
            }

            return $this->evalWithIndex($receiver, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
        }

        // 5. Fluent setter chain: `(new FilterDto())->setCol($x)->setOther('safe')->getCol()`
        if ($receiver instanceof MethodCall || $receiver instanceof NullsafeMethodCall) {
            [$cls, $mName, $args] = $this->resolveCallTargetWithKind($receiver, $localTypes, $enclosingClass, $symbols);
            if ($cls !== null && $mName !== null) {
                $setter = $this->setterPropFor($cls, $mName);
                if ($setter !== null) {
                    if ($setter['prop'] === $propName) {
                        $mappedArgs = $this->mapArgsToParamIndices($cls, $mName, $args, true);
                        if (isset($mappedArgs[$setter['paramIdx']])) {
                            return $this->evalWithIndex($mappedArgs[$setter['paramIdx']]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                        }

                        return ['source' => null, 'mask' => TaintState::NONE];
                    }

                    // Different property set in chain — recurse to inner receiver
                    return $this->evalDtoProp($receiver->var, $propName, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                }

                $dtoMap = $this->paramDtoReturnFor($cls, $mName, true);
                if ($dtoMap !== []) {
                    $mappedArgs = $this->mapArgsToParamIndices($cls, $mName, $args, true);
                    $acc = ['source' => null, 'mask' => TaintState::NONE];
                    foreach ($dtoMap as $pIdx => $propMasks) {
                        if (isset($propMasks[$propName], $mappedArgs[$pIdx])) {
                            $argEval = $this->evalWithIndex($mappedArgs[$pIdx]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                            if ($argEval['source'] !== null) {
                                $comb = $argEval['mask'] & $propMasks[$propName];
                                if ($comb !== TaintState::NONE) {
                                    $acc = $this->mergeEvalTaints($acc, ['source' => $argEval['source'], 'mask' => $comb]);
                                }
                            }
                        }
                    }

                    return $acc;
                }
            }

            return $this->evalWithIndex($receiver, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
        }

        return ['source' => null, 'mask' => TaintState::NONE];
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     * @param list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}> $snapshots
     * @param array<string, int> $snapshotIndex
     */
    private function walkIndexStatements(
        array $stmts,
        array &$tainted,
        array &$masks,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        ?PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint,
        bool $paramOnlyMode,
        array &$snapshots,
        array &$snapshotIndex
    ): void {
        foreach ($stmts as $stmt) {
            $this->recordIndexSnapshot($stmt, $tainted, $masks, $snapshots, $snapshotIndex);

            if ($stmt instanceof Expression) {
                $this->processIndexExpr($stmt->expr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                continue;
            }

            if ($stmt instanceof If_) {
                $this->processIndexConditionAssignments($stmt->cond, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, false);
                $baseT = $tainted;
                $baseM = $masks;

                $negatedGuarded = $this->branchAlwaysTerminates($stmt->stmts)
                    ? $taint->extractAllowlistCheckedVar($stmt->cond, true, $baseT, $baseM, $requestVars)
                    : null;
                $posGuarded = $taint->extractAllowlistCheckedVar($stmt->cond, false, $baseT, $baseM, $requestVars);

                $liveStates = [];

                // Primary `if` branch (walk BEFORE applying negated guard kill so sinks inside guard body still see taint!)
                $ifT = $baseT;
                $ifM = $baseM;
                if ($posGuarded !== null) {
                    unset($ifT[$posGuarded], $ifM[$posGuarded]);
                }
                $this->walkIndexStatements($stmt->stmts, $ifT, $ifM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                if (!$this->branchAlwaysTerminates($stmt->stmts)) {
                    $liveStates[] = [$ifT, $ifM];
                }

                // `elseif` branches evaluate conditions sequentially when prior branches were false
                $condBaseT = $baseT;
                $condBaseM = $baseM;
                foreach ($stmt->elseifs as $elseif) {
                    if ($elseif instanceof ElseIf_) {
                        $this->recordIndexSnapshot($elseif, $condBaseT, $condBaseM, $snapshots, $snapshotIndex);
                        $this->processIndexConditionAssignments($elseif->cond, $condBaseT, $condBaseM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, false);
                        $eiT = $condBaseT;
                        $eiM = $condBaseM;
                        $eiPos = $taint->extractAllowlistCheckedVar($elseif->cond, false, $condBaseT, $condBaseM, $requestVars);
                        if ($eiPos !== null) {
                            unset($eiT[$eiPos], $eiM[$eiPos]);
                        }
                        $this->walkIndexStatements($elseif->stmts, $eiT, $eiM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                        if (!$this->branchAlwaysTerminates($elseif->stmts)) {
                            $liveStates[] = [$eiT, $eiM];
                        }
                    }
                }

                // `else` branch or implicit fallthrough
                if ($stmt->else instanceof Else_) {
                    $elseT = $condBaseT;
                    $elseM = $condBaseM;
                    if ($stmt->elseifs === []) {
                        $negCondVar = $taint->extractAllowlistCheckedVar($stmt->cond, true, $baseT, $baseM, $requestVars);
                        if ($negCondVar !== null) {
                            unset($elseT[$negCondVar], $elseM[$negCondVar]);
                        }
                    }
                    $this->walkIndexStatements($stmt->else->stmts, $elseT, $elseM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                    if (!$this->branchAlwaysTerminates($stmt->else->stmts)) {
                        $liveStates[] = [$elseT, $elseM];
                    }
                } else {
                    $fallT = $condBaseT;
                    $fallM = $condBaseM;
                    if ($negatedGuarded !== null && $stmt->elseifs === []) {
                        unset($fallT[$negatedGuarded], $fallM[$negatedGuarded]);
                    }
                    $liveStates[] = [$fallT, $fallM];
                }

                if ($liveStates !== []) {
                    $joinedT = [];
                    $joinedM = [];
                    foreach ($liveStates as [$sT, $sM]) {
                        $this->mergeIndexState($joinedT, $joinedM, $sT, $sM);
                    }
                    $tainted = $joinedT;
                    $masks = $joinedM;
                } elseif ($negatedGuarded !== null) {
                    unset($tainted[$negatedGuarded], $masks[$negatedGuarded]);
                }
                continue;
            }

            if ($stmt instanceof Switch_) {
                $this->processIndexConditionAssignments($stmt->cond, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, false);
                $baseT = $tainted;
                $baseM = $masks;
                $hasDefault = false;
                $liveStates = [];
                $currT = $baseT;
                $currM = $baseM;
                $caseCount = count($stmt->cases);

                foreach ($stmt->cases as $idx => $case) {
                    if ($case->cond === null) {
                        $hasDefault = true;
                    }
                    if ($case->stmts === []) {
                        if ($case->cond === null || $idx === $caseCount - 1) {
                            $liveStates[] = [$currT, $currM];
                        }
                        continue;
                    }
                    $this->walkIndexStatements($case->stmts, $currT, $currM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                    if ($this->branchAlwaysTerminates($case->stmts)) {
                        $currT = $baseT;
                        $currM = $baseM;
                    } elseif ($this->caseEndsWithBreak($case->stmts) || $idx === $caseCount - 1) {
                        $liveStates[] = [$currT, $currM];
                        $currT = $baseT;
                        $currM = $baseM;
                    } else {
                        $this->mergeIndexState($currT, $currM, $baseT, $baseM);
                    }
                }

                if (!$hasDefault) {
                    $liveStates[] = [$baseT, $baseM];
                }

                if ($liveStates !== []) {
                    $joinedT = [];
                    $joinedM = [];
                    foreach ($liveStates as [$sT, $sM]) {
                        $this->mergeIndexState($joinedT, $joinedM, $sT, $sM);
                    }
                    $tainted = $joinedT;
                    $masks = $joinedM;
                }
                continue;
            }

            if ($stmt instanceof TryCatch) {
                $baseT = $tainted;
                $baseM = $masks;

                $tryT = $baseT;
                $tryM = $baseM;
                $this->walkIndexStatements($stmt->stmts, $tryT, $tryM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);

                $liveStates = [];
                if (!$this->branchAlwaysTerminates($stmt->stmts)) {
                    $liveStates[] = [$tryT, $tryM];
                }

                // Accumulate ALL taint reachable upon exiting `try` OR any `catch` (including terminating return/throw paths)
                $allExitT = [];
                $allExitM = [];
                $this->mergeIndexState($allExitT, $allExitM, $tryT, $tryM);

                $catchEntryT = $baseT;
                $catchEntryM = $baseM;
                $this->mergeIndexState($catchEntryT, $catchEntryM, $tryT, $tryM);

                foreach ($stmt->catches as $catch) {
                    $cT = $catchEntryT;
                    $cM = $catchEntryM;
                    $this->walkIndexStatements($catch->stmts, $cT, $cM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                    $this->mergeIndexState($allExitT, $allExitM, $cT, $cM);
                    if (!$this->branchAlwaysTerminates($catch->stmts)) {
                        $liveStates[] = [$cT, $cM];
                    }
                }

                if ($liveStates !== []) {
                    $normalT = [];
                    $normalM = [];
                    foreach ($liveStates as [$sT, $sM]) {
                        $this->mergeIndexState($normalT, $normalM, $sT, $sM);
                    }
                } else {
                    $normalT = $baseT;
                    $normalM = $baseM;
                }

                if ($stmt->finally !== null) {
                    $finallyT = $allExitT;
                    $finallyM = $allExitM;
                    $this->walkIndexStatements($stmt->finally->stmts, $finallyT, $finallyM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);

                    if ($liveStates !== [] && ($allExitT !== $normalT || $allExitM !== $normalM)) {
                        $postT = $normalT;
                        $postM = $normalM;
                        $dummySnapshots = [];
                        $dummyIdx = [];
                        $this->walkIndexStatements($stmt->finally->stmts, $postT, $postM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $dummySnapshots, $dummyIdx);
                        $tainted = $postT;
                        $masks = $postM;
                    } else {
                        $tainted = $finallyT;
                        $masks = $finallyM;
                    }
                } else {
                    $tainted = $normalT;
                    $masks = $normalM;
                }
                continue;
            }

            if ($stmt instanceof Foreach_) {
                $baseT = $tainted;
                $baseM = $masks;
                $iter = $this->evalWithIndex($stmt->expr, $baseT, $baseM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);

                $loopT = $baseT;
                $loopM = $baseM;
                $this->bindForeachVars($stmt, $iter, $loopT, $loopM);
                $this->walkIndexStatements($stmt->stmts, $loopT, $loopM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);

                $joinedT = $baseT;
                $joinedM = $baseM;
                $this->mergeIndexState($joinedT, $joinedM, $loopT, $loopM);

                if ($this->indexStateGrew($baseT, $baseM, $joinedT, $joinedM)) {
                    $pass2T = $joinedT;
                    $pass2M = $joinedM;
                    $iter2 = $this->evalWithIndex($stmt->expr, $pass2T, $pass2M, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                    $this->bindForeachVars($stmt, $iter2, $pass2T, $pass2M);
                    $this->walkIndexStatements($stmt->stmts, $pass2T, $pass2M, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                    $this->mergeIndexState($joinedT, $joinedM, $pass2T, $pass2M);
                }

                $tainted = $joinedT;
                $masks = $joinedM;
                continue;
            }

            if ($stmt instanceof For_) {
                foreach ($stmt->init as $initExpr) {
                    $this->recordIndexSnapshot($initExpr, $tainted, $masks, $snapshots, $snapshotIndex);
                    $this->processIndexExpr($initExpr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                }
                foreach ($stmt->cond as $condExpr) {
                    $this->processIndexConditionAssignments($condExpr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, false);
                }
                $baseT = $tainted;
                $baseM = $masks;
                $loopT = $baseT;
                $loopM = $baseM;

                $this->walkIndexStatements($stmt->stmts, $loopT, $loopM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                foreach ($stmt->loop as $loopExpr) {
                    $this->recordIndexSnapshot($loopExpr, $loopT, $loopM, $snapshots, $snapshotIndex);
                    $this->processIndexExpr($loopExpr, $loopT, $loopM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                }
                foreach ($stmt->cond as $condExpr) {
                    $this->processIndexConditionAssignments($condExpr, $loopT, $loopM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, false);
                }

                $joinedT = $baseT;
                $joinedM = $baseM;
                $this->mergeIndexState($joinedT, $joinedM, $loopT, $loopM);

                if ($this->indexStateGrew($baseT, $baseM, $joinedT, $joinedM)) {
                    $pass2T = $joinedT;
                    $pass2M = $joinedM;
                    $this->walkIndexStatements($stmt->stmts, $pass2T, $pass2M, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                    foreach ($stmt->loop as $loopExpr) {
                        $this->recordIndexSnapshot($loopExpr, $pass2T, $pass2M, $snapshots, $snapshotIndex);
                        $this->processIndexExpr($loopExpr, $pass2T, $pass2M, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                    }
                    foreach ($stmt->cond as $condExpr) {
                        $this->processIndexConditionAssignments($condExpr, $pass2T, $pass2M, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, false);
                    }
                    $this->mergeIndexState($joinedT, $joinedM, $pass2T, $pass2M);
                }

                $tainted = $joinedT;
                $masks = $joinedM;
                continue;
            }

            if ($stmt instanceof While_) {
                $this->processIndexConditionAssignments($stmt->cond, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, false);
                $baseT = $tainted;
                $baseM = $masks;
                $loopT = $baseT;
                $loopM = $baseM;

                $this->walkIndexStatements($stmt->stmts, $loopT, $loopM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                $this->processIndexConditionAssignments($stmt->cond, $loopT, $loopM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, false);

                $joinedT = $baseT;
                $joinedM = $baseM;
                $this->mergeIndexState($joinedT, $joinedM, $loopT, $loopM);

                if ($this->indexStateGrew($baseT, $baseM, $joinedT, $joinedM)) {
                    $pass2T = $joinedT;
                    $pass2M = $joinedM;
                    $this->walkIndexStatements($stmt->stmts, $pass2T, $pass2M, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                    $this->processIndexConditionAssignments($stmt->cond, $pass2T, $pass2M, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, false);
                    $this->mergeIndexState($joinedT, $joinedM, $pass2T, $pass2M);
                }

                $tainted = $joinedT;
                $masks = $joinedM;
                continue;
            }

            if ($stmt instanceof Do_) {
                $baseT = $tainted;
                $baseM = $masks;
                $loopT = $baseT;
                $loopM = $baseM;

                $this->walkIndexStatements($stmt->stmts, $loopT, $loopM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                $this->processIndexConditionAssignments($stmt->cond, $loopT, $loopM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, false);

                if ($this->indexStateGrew($baseT, $baseM, $loopT, $loopM)) {
                    $pass2T = $baseT;
                    $pass2M = $baseM;
                    $this->mergeIndexState($pass2T, $pass2M, $loopT, $loopM);
                    $this->walkIndexStatements($stmt->stmts, $pass2T, $pass2M, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
                    $this->processIndexConditionAssignments($stmt->cond, $pass2T, $pass2M, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, false);
                    $this->mergeIndexState($loopT, $loopM, $pass2T, $pass2M);
                }

                $tainted = $loopT;
                $masks = $loopM;
                continue;
            }

            if ($stmt instanceof Declare_ && $stmt->stmts !== null) {
                $this->walkIndexStatements($stmt->stmts, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex);
            }
        }
    }

    /**
     * Walks a condition expression (`if ($x = ...)`, `elseif (...)`, `while (...)`) to apply
     * side-effect assignments in evaluation order without descending into nested closures.
     *
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     * @param list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}> $snapshots
     * @param array<string, int> $snapshotIndex
     */
    private function processIndexConditionAssignments(
        Node $node,
        array &$tainted,
        array &$masks,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        ?PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint,
        bool $paramOnlyMode,
        array &$snapshots,
        array &$snapshotIndex,
        bool $conditional
    ): void {
        if ($node instanceof Closure || $node instanceof ArrowFunction || $node instanceof ClassLike || $node instanceof Function_) {
            return;
        }

        if ($node instanceof ErrorSuppress) {
            $this->processIndexConditionAssignments($node->expr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, $conditional);

            return;
        }

        if ($node instanceof Assign || $node instanceof AssignConcat || $node instanceof AssignCoalesce) {
            if ($conditional) {
                $tmpT = $tainted;
                $tmpM = $masks;
                $this->processIndexExpr($node, $tmpT, $tmpM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                $this->mergeIndexState($tainted, $masks, $tmpT, $tmpM);
            } else {
                $this->processIndexExpr($node, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
            }

            return;
        }

        if ($node instanceof BooleanAnd || $node instanceof BooleanOr || $node instanceof LogicalAnd || $node instanceof LogicalOr || $node instanceof Coalesce) {
            $this->processIndexConditionAssignments($node->left, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, $conditional);
            $this->recordIndexSnapshot($node->right, $tainted, $masks, $snapshots, $snapshotIndex);
            $this->processIndexConditionAssignments($node->right, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, true);

            return;
        }

        if ($node instanceof Ternary) {
            $this->processIndexConditionAssignments($node->cond, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, $conditional);
            if ($node->if !== null) {
                $this->processIndexConditionAssignments($node->if, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, true);
            }
            $this->processIndexConditionAssignments($node->else, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, true);

            return;
        }

        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $this->processIndexConditionAssignments($sub, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, $conditional);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->processIndexConditionAssignments($item, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode, $snapshots, $snapshotIndex, $conditional);
                    }
                }
            }
        }
    }

    /**
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     */
    private function processIndexExpr(
        Expr $expr,
        array &$tainted,
        array &$masks,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        ?PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint,
        bool $paramOnlyMode
    ): void {
        while ($expr instanceof ErrorSuppress) {
            $expr = $expr->expr;
        }

        // Allowlist guards: abort_unless(...) / abort_if(...)
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            $args = PhpTaintAnalyzer::safeArgs($expr);
            if ($fn === 'abort_unless' && isset($args[0])) {
                $var = $taint->extractAllowlistCheckedVar($args[0]->value, false, $tainted, $masks, $requestVars);
                if ($var !== null) {
                    unset($tainted[$var], $masks[$var]);
                }

                return;
            }
            if ($fn === 'abort_if' && isset($args[0])) {
                $var = $taint->extractAllowlistCheckedVar($args[0]->value, true, $tainted, $masks, $requestVars);
                if ($var !== null) {
                    unset($tainted[$var], $masks[$var]);
                }

                return;
            }
        }

        // Accumulating assignments: `.=` and `??=` on Variable, PropertyFetch, or ArrayDimFetch
        if ($expr instanceof AssignConcat || $expr instanceof AssignCoalesce) {
            $unwrappedRhs = $expr->expr;
            while ($unwrappedRhs instanceof ErrorSuppress) {
                $unwrappedRhs = $unwrappedRhs->expr;
            }
            if ($unwrappedRhs instanceof Assign || $unwrappedRhs instanceof AssignConcat || $unwrappedRhs instanceof AssignCoalesce) {
                $this->processIndexExpr($unwrappedRhs, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
            }

            $eval = $this->evalWithIndex($expr->expr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
            if ($eval['source'] !== null && $eval['mask'] !== TaintState::NONE) {
                if ($expr->var instanceof Variable && is_string($expr->var->name)) {
                    $tainted[$expr->var->name] = $tainted[$expr->var->name] ?? $eval['source'];
                    $masks[$expr->var->name] = ($masks[$expr->var->name] ?? TaintState::NONE) | $eval['mask'];
                } elseif ($expr->var instanceof PropertyFetch && $expr->var->var instanceof Variable && is_string($expr->var->var->name) && $expr->var->name instanceof Identifier) {
                    $pKey = '$' . $expr->var->var->name . '->' . $expr->var->name->toString();
                    $tainted[$pKey] = $tainted[$pKey] ?? $eval['source'];
                    $masks[$pKey] = ($masks[$pKey] ?? TaintState::NONE) | $eval['mask'];
                } elseif ($expr->var instanceof ArrayDimFetch) {
                    $root = $expr->var->var;
                    while ($root instanceof ArrayDimFetch) {
                        $root = $root->var;
                    }
                    if ($root instanceof Variable && is_string($root->name)) {
                        $tainted[$root->name] = $tainted[$root->name] ?? $eval['source'];
                        $masks[$root->name] = ($masks[$root->name] ?? TaintState::NONE) | $eval['mask'];
                    } elseif ($root instanceof PropertyFetch && $root->var instanceof Variable && is_string($root->var->name) && $root->name instanceof Identifier) {
                        $pKey = '$' . $root->var->name . '->' . $root->name->toString();
                        $tainted[$pKey] = $tainted[$pKey] ?? $eval['source'];
                        $masks[$pKey] = ($masks[$pKey] ?? TaintState::NONE) | $eval['mask'];
                    }
                }
            }

            return;
        }

        // Setter mutation on existing variable: $dto->setFilter($tainted) (per-field ONLY — never taints whole $dto!)
        if (($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) && $expr->name instanceof Identifier) {
            $this->applySetterChainMutation($expr, null, $tainted, $masks, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);

            return;
        }

        if (!$expr instanceof Assign) {
            return;
        }

        // Chained assignment (`$a = $b = $rhs` or `$a = @$b = $rhs`) inner-first
        $unwrappedRhs = $expr->expr;
        while ($unwrappedRhs instanceof ErrorSuppress) {
            $unwrappedRhs = $unwrappedRhs->expr;
        }
        if ($unwrappedRhs instanceof Assign || $unwrappedRhs instanceof AssignConcat || $unwrappedRhs instanceof AssignCoalesce) {
            $this->processIndexExpr($unwrappedRhs, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
        }

        // Simple variable assignment: $x = $rhs
        // Snapshot pre-assignment state BEFORE clearing $varName->* so self-reassignments like
        // `$d = $d->setTable('posts')`, `$d = new SearchDto($d->query, 'posts')`, and `$d = $d->query` work!
        if ($expr->var instanceof Variable && is_string($expr->var->name)) {
            $varName = $expr->var->name;
            $preT = $tainted;
            $preM = $masks;

            // Case A: Per-field DTO construction (`$dto = new SearchDto($q, 'users')`)
            if ($expr->expr instanceof New_ && $expr->expr->class instanceof Name) {
                $cls = $this->resolveClassName($expr->expr->class, $enclosingClass, $symbols);
                if ($cls !== null) {
                    $ctorProps = $this->dtoCtorPropsFor($cls);
                    if ($ctorProps !== []) {
                        $newFieldsT = [];
                        $newFieldsM = [];
                        $mappedArgs = $this->mapArgsToParamIndices($cls, '__construct', PhpTaintAnalyzer::safeArgs($expr->expr), true);
                        foreach ($ctorProps as $propName => $ctorIdx) {
                            if (isset($mappedArgs[$ctorIdx])) {
                                $argEval = $this->evalWithIndex($mappedArgs[$ctorIdx]->value, $preT, $preM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                                if ($argEval['source'] !== null) {
                                    $comb = $argEval['mask'] & $this->ctorPropMaskFor($cls, $propName);
                                    if ($comb !== TaintState::NONE) {
                                        $pKey = '$' . $varName . '->' . $propName;
                                        $newFieldsT[$pKey] = $argEval['source'];
                                        $newFieldsM[$pKey] = $comb;
                                    }
                                }
                            }
                        }
                        $this->clearVarDtoFields($varName, $tainted, $masks);
                        unset($tainted[$varName], $masks[$varName]);
                        foreach ($newFieldsT as $k => $src) {
                            $tainted[$k] = $src;
                            $masks[$k] = $newFieldsM[$k];
                        }

                        return;
                    }
                }
            }

            // Case B: Fluent DTO construction/setter chain (`$dto = (new SearchDto())->setQuery($q)` or `$d = $d->setTable('posts')`)
            if ($expr->expr instanceof MethodCall || $expr->expr instanceof NullsafeMethodCall) {
                if ($this->applySetterChainMutation($expr->expr, $varName, $tainted, $masks, $preT, $preM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode)) {
                    return;
                }
            }

            // Case C: DTO factory method (`$dto = FilterDto::fromInput($q)`)
            if ($expr->expr instanceof StaticCall || $expr->expr instanceof MethodCall || $expr->expr instanceof NullsafeMethodCall || $expr->expr instanceof FuncCall) {
                [$cls, $mName, $args, $isMethodCall] = $this->resolveCallTargetWithKind($expr->expr, $localTypes, $enclosingClass, $symbols);
                if ($mName !== null) {
                    $dtoMap = $this->paramDtoReturnFor($cls, $mName, $isMethodCall);
                    if ($dtoMap !== []) {
                        $newFieldsT = [];
                        $newFieldsM = [];
                        $mappedArgs = $this->mapArgsToParamIndices($cls, $mName, $args, $isMethodCall);
                        foreach ($dtoMap as $pIdx => $propMasks) {
                            if (!isset($mappedArgs[$pIdx])) {
                                continue;
                            }
                            $argEval = $this->evalWithIndex($mappedArgs[$pIdx]->value, $preT, $preM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                            if ($argEval['source'] === null) {
                                continue;
                            }
                            foreach ($propMasks as $propName => $preservedMask) {
                                $comb = $argEval['mask'] & $preservedMask;
                                if ($comb !== TaintState::NONE) {
                                    $pKey = '$' . $varName . '->' . $propName;
                                    $newFieldsT[$pKey] = $newFieldsT[$pKey] ?? $argEval['source'];
                                    $newFieldsM[$pKey] = ($newFieldsM[$pKey] ?? TaintState::NONE) | $comb;
                                }
                            }
                        }
                        $this->clearVarDtoFields($varName, $tainted, $masks);
                        unset($tainted[$varName], $masks[$varName]);
                        foreach ($newFieldsT as $k => $src) {
                            $tainted[$k] = $src;
                            $masks[$k] = $newFieldsM[$k];
                        }

                        return;
                    }
                }
            }

            // Case D: DTO variable alias copy (`$dto2 = $dto`)
            if ($expr->expr instanceof Variable && is_string($expr->expr->name)) {
                $srcPrefix = '$' . $expr->expr->name . '->';
                $newFieldsT = [];
                $newFieldsM = [];
                foreach ($preT as $k => $src) {
                    if (str_starts_with($k, $srcPrefix)) {
                        $suffix = substr($k, strlen($srcPrefix));
                        $newFieldsT['$' . $varName . '->' . $suffix] = $src;
                        $newFieldsM['$' . $varName . '->' . $suffix] = $preM[$k] ?? TaintState::ALL;
                    }
                }
                if ($newFieldsT !== [] && !isset($preT[$expr->expr->name])) {
                    $this->clearVarDtoFields($varName, $tainted, $masks);
                    unset($tainted[$varName], $masks[$varName]);
                    foreach ($newFieldsT as $k => $src) {
                        $tainted[$k] = $src;
                        $masks[$k] = $newFieldsM[$k];
                    }

                    return;
                }
            }

            // General scalar / expression assignment (reassignment kills previous taint!)
            $eval = $this->evalWithIndex($expr->expr, $preT, $preM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
            $this->clearVarDtoFields($varName, $tainted, $masks);
            if ($eval['source'] !== null && $eval['mask'] !== TaintState::NONE) {
                $tainted[$varName] = $eval['source'];
                $masks[$varName] = $eval['mask'];
            } else {
                unset($tainted[$varName], $masks[$varName]);
            }

            return;
        }

        // Array element write: $arr['k'] = $rhs; or $this->arr['k'] = $rhs;
        if ($expr->var instanceof ArrayDimFetch) {
            $eval = $this->evalWithIndex($expr->expr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
            $root = $expr->var->var;
            while ($root instanceof ArrayDimFetch) {
                $root = $root->var;
            }
            if ($root instanceof Variable && is_string($root->name) && $eval['source'] !== null && $eval['mask'] !== TaintState::NONE) {
                $tainted[$root->name] = $tainted[$root->name] ?? $eval['source'];
                $masks[$root->name] = ($masks[$root->name] ?? TaintState::NONE) | $eval['mask'];
            } elseif ($root instanceof PropertyFetch && $root->var instanceof Variable && is_string($root->var->name) && $root->name instanceof Identifier && $eval['source'] !== null && $eval['mask'] !== TaintState::NONE) {
                $pKey = '$' . $root->var->name . '->' . $root->name->toString();
                $tainted[$pKey] = $tainted[$pKey] ?? $eval['source'];
                $masks[$pKey] = ($masks[$pKey] ?? TaintState::NONE) | $eval['mask'];
            }

            return;
        }

        // Destructuring: [$a, $b] = $rhs; or list($a, $b) = $rhs;
        if ($expr->var instanceof Array_ || $expr->var instanceof List_) {
            $eval = $this->evalWithIndex($expr->expr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
            foreach ($expr->var->items as $item) {
                if ($item !== null && $item->value instanceof Variable && is_string($item->value->name)) {
                    if ($eval['source'] !== null && $eval['mask'] !== TaintState::NONE) {
                        $tainted[$item->value->name] = $eval['source'];
                        $masks[$item->value->name] = $eval['mask'];
                    } else {
                        unset($tainted[$item->value->name], $masks[$item->value->name]);
                    }
                }
            }

            return;
        }

        // Property write: $dto->prop = $rhs; or $this->prop = $rhs;
        if ($expr->var instanceof PropertyFetch && $expr->var->var instanceof Variable && is_string($expr->var->var->name) && $expr->var->name instanceof Identifier) {
            $eval = $this->evalWithIndex($expr->expr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
            $pKey = '$' . $expr->var->var->name . '->' . $expr->var->name->toString();
            if ($eval['source'] !== null && $eval['mask'] !== TaintState::NONE) {
                $tainted[$pKey] = $eval['source'];
                $masks[$pKey] = $eval['mask'];
            } else {
                unset($tainted[$pKey], $masks[$pKey]);
            }
        }
    }

    /**
     * Handles single or fluent DTO setter calls (`$dto->setA($x)->setB('safe')`, `$dto = (new Dto())->setA($x)`,
     * or self-reassignment `$d = $d->setTable('posts')`), evaluating RHS against pre-assignment `($evalT, $evalM)`
     * and updating ONLY the targeted per-field property keys without tainting the whole DTO object.
     *
     * @param MethodCall|NullsafeMethodCall $call
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, string> $evalT
     * @param array<string, int> $evalM
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     */
    private function applySetterChainMutation(
        Expr $call,
        ?string $assignTargetVar,
        array &$tainted,
        array &$masks,
        array $evalT,
        array $evalM,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        ?PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint,
        bool $paramOnlyMode
    ): bool {
        // Unwind chain outer-to-inner to check if any call is a known setter
        $chain = [];
        $curr = $call;
        while ($curr instanceof MethodCall || $curr instanceof NullsafeMethodCall) {
            if (!$curr->name instanceof Identifier) {
                break;
            }
            $chain[] = $curr;
            $curr = $curr->var;
        }
        $chain = array_reverse($chain);

        $rootClass = $this->resolveExprClass($curr, $localTypes, $enclosingClass, $symbols);
        if ($rootClass === null) {
            return false;
        }

        // Check whether at least one call in the chain is a registered setter on $rootClass
        $hasSetter = false;
        foreach ($chain as $mc) {
            if ($this->setterPropFor($rootClass, $mc->name->toString()) !== null) {
                $hasSetter = true;
                break;
            }
        }
        if (!$hasSetter) {
            return false;
        }

        // Determine target variable prefix
        $targetPrefix = null;
        if ($assignTargetVar !== null) {
            $targetPrefix = '$' . $assignTargetVar . '->';
            $this->clearVarDtoFields($assignTargetVar, $tainted, $masks);
            unset($tainted[$assignTargetVar], $masks[$assignTargetVar]);
            // Seed from root `new Dto(...)`, DTO factory, or existing `$dto` variable (including self-reassignment!)
            if ($curr instanceof New_ && $curr->class instanceof Name) {
                $ctorProps = $this->dtoCtorPropsFor($rootClass);
                $mappedCtor = $this->mapArgsToParamIndices($rootClass, '__construct', PhpTaintAnalyzer::safeArgs($curr), true);
                foreach ($ctorProps as $propName => $ctorIdx) {
                    if (isset($mappedCtor[$ctorIdx])) {
                        $argEval = $this->evalWithIndex($mappedCtor[$ctorIdx]->value, $evalT, $evalM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                        if ($argEval['source'] !== null) {
                            $comb = $argEval['mask'] & $this->ctorPropMaskFor($rootClass, $propName);
                            if ($comb !== TaintState::NONE) {
                                $tainted[$targetPrefix . $propName] = $argEval['source'];
                                $masks[$targetPrefix . $propName] = $comb;
                            }
                        }
                    }
                }
            } elseif ($curr instanceof Variable && is_string($curr->name)) {
                $srcPrefix = '$' . $curr->name . '->';
                foreach ($evalT as $k => $src) {
                    if (str_starts_with($k, $srcPrefix)) {
                        $suffix = substr($k, strlen($srcPrefix));
                        $tainted[$targetPrefix . $suffix] = $src;
                        $masks[$targetPrefix . $suffix] = $evalM[$k] ?? TaintState::ALL;
                    }
                }
            } elseif ($curr instanceof StaticCall || $curr instanceof FuncCall) {
                [$fCls, $fMethod, $fArgs, $fIsMethod] = $this->resolveCallTargetWithKind($curr, $localTypes, $enclosingClass, $symbols);
                if ($fMethod !== null) {
                    $dtoMap = $this->paramDtoReturnFor($fCls, $fMethod, $fIsMethod);
                    if ($dtoMap !== []) {
                        $mappedF = $this->mapArgsToParamIndices($fCls, $fMethod, $fArgs, $fIsMethod);
                        foreach ($dtoMap as $pIdx => $propMasks) {
                            if (!isset($mappedF[$pIdx])) {
                                continue;
                            }
                            $argEval = $this->evalWithIndex($mappedF[$pIdx]->value, $evalT, $evalM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                            if ($argEval['source'] === null) {
                                continue;
                            }
                            foreach ($propMasks as $propName => $preservedMask) {
                                $comb = $argEval['mask'] & $preservedMask;
                                if ($comb !== TaintState::NONE) {
                                    $tainted[$targetPrefix . $propName] = $tainted[$targetPrefix . $propName] ?? $argEval['source'];
                                    $masks[$targetPrefix . $propName] = ($masks[$targetPrefix . $propName] ?? TaintState::NONE) | $comb;
                                }
                            }
                        }
                    }
                }
            }
        } elseif ($curr instanceof Variable && is_string($curr->name)) {
            $targetPrefix = '$' . $curr->name . '->';
        } elseif (($curr instanceof PropertyFetch || $curr instanceof NullsafePropertyFetch) && $curr->var instanceof Variable && is_string($curr->var->name) && $curr->name instanceof Identifier) {
            $targetPrefix = '$' . $curr->var->name . '->' . $curr->name->toString() . '->';
        }

        if ($targetPrefix === null) {
            return false;
        }

        foreach ($chain as $mc) {
            $mName = $mc->name->toString();
            $setter = $this->setterPropFor($rootClass, $mName);
            if ($setter === null) {
                continue;
            }
            $mappedArgs = $this->mapArgsToParamIndices($rootClass, $mName, PhpTaintAnalyzer::safeArgs($mc), true);
            $pKey = $targetPrefix . $setter['prop'];
            if (isset($mappedArgs[$setter['paramIdx']])) {
                $argEval = $this->evalWithIndex($mappedArgs[$setter['paramIdx']]->value, $evalT, $evalM, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, $paramOnlyMode);
                if ($argEval['source'] !== null && $argEval['mask'] !== TaintState::NONE) {
                    $tainted[$pKey] = $argEval['source'];
                    $masks[$pKey] = $argEval['mask'];
                } else {
                    unset($tainted[$pKey], $masks[$pKey]);
                }
            }
        }

        return true;
    }

    /**
     * @param array<string, mixed> $c
     * @param array<string, int> $ctorPropToParam
     * @param list<array{expr: Expr, kind: string, line: int, summary: string}> $sinkSpecs
     * @param list<array{0: Node, 1: array<int, Node\Arg>, 2: array<int, list<array<string, mixed>>>}> $relevantSinkCalls
     */
    private function analyzeJobCtorProps(
        array $c,
        array $ctorPropToParam,
        array $sinkSpecs,
        array $relevantSinkCalls,
        PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint
    ): bool {
        $changed = false;
        /** @var list<Node> $stmts */
        $stmts = $c['stmts'];
        /** @var array<string, bool> $requestVars */
        $requestVars = $c['requestVars'];
        /** @var array<string, string> $localTypes */
        $localTypes = $c['localTypes'];
        $enclosingClass = $c['classFqcn'];
        $file = (string) $c['file'];
        $callerLabel = (string) $c['label'];
        $ctorNames = $this->paramNameMapFor((string) $c['classFqcn'], '__construct', true);

        foreach ($ctorPropToParam as $propName => $ctorParamIdx) {
            $propKey = '$this->' . $propName;
            $ctorMask = $this->ctorPropMaskFor((string) $c['classFqcn'], $propName);
            if (($ctorMask & TaintState::ALL_INJECTION) === 0) {
                continue;
            }
            $sim = $this->simulateScopeWithIndex(
                $stmts,
                [$propKey => '__PARAM__'],
                [$propKey => $ctorMask],
                $requestVars,
                $localTypes,
                $enclosingClass,
                $symbols,
                $taint,
                true
            );

            $foundSinks = [];
            if ($sinkSpecs !== []) {
                foreach ($this->evaluateSinkSpecs($sinkSpecs, $sim, $requestVars, $localTypes, $enclosingClass, $symbols, $file, $taint, true) as $sink) {
                    $foundSinks[] = $sink;
                }
            }

            foreach ($relevantSinkCalls as [$call, $mappedArgs, $calleeSinks]) {
                $callSnap = $this->snapshotStateForNode($call, $sim);
                foreach ($calleeSinks as $calleeParamIdx => $sinkList) {
                    if (!isset($mappedArgs[$calleeParamIdx])) {
                        continue;
                    }
                    foreach ($sinkList as $sink) {
                        $argEval = $this->evalSinkArg(
                            $mappedArgs[$calleeParamIdx]->value,
                            $sink['dtoProp'] ?? null,
                            $callSnap['tainted'],
                            $callSnap['masks'],
                            $requestVars,
                            $localTypes,
                            $enclosingClass,
                            $symbols,
                            $taint,
                            true
                        );
                        if ($argEval['source'] !== '__PARAM__' || ($argEval['mask'] & $sink['requiredMask']) === 0) {
                            continue;
                        }
                        if (count($sink['hops']) >= self::MAX_HOPS) {
                            continue;
                        }
                        $hopStr = sprintf('%s (%s:%d)', $callerLabel, $file, $call->getStartLine());
                        if (in_array($hopStr, $sink['hops'], true)) {
                            continue;
                        }
                        $propagated = $sink;
                        $propagated['dtoProp'] = null;
                        array_unshift($propagated['hops'], $hopStr);
                        $foundSinks[] = $propagated;
                    }
                }
            }

            foreach ($foundSinks as $sink) {
                foreach (self::JOB_DISPATCH_METHODS as $dispatchMethod) {
                    $isConditional = in_array($dispatchMethod, ['dispatchif', 'dispatchunless'], true);
                    $adjIdx = $isConditional ? $ctorParamIdx + 1 : $ctorParamIdx;
                    if ($this->addClassSink((string) $c['classFqcn'], $dispatchMethod, $adjIdx, $sink)) {
                        $changed = true;
                    }
                    if ($ctorNames !== [] && $dispatchMethod !== '__construct') {
                        $shifted = [];
                        foreach ($ctorNames as $n => $i) {
                            $shifted[$n] = $isConditional ? $i + 1 : $i;
                        }
                        $this->recordClassParamNames((string) $c['classFqcn'], $dispatchMethod, $shifted);
                    }
                }
            }
        }

        return $changed;
    }

    /**
     * Records both scalar `paramToReturn` and DTO `paramToDtoReturn` for a `return` expression during param simulation.
     *
     * @param array<string, mixed> $c
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     */
    private function recordReturnFlowsForParam(
        array $c,
        int $paramIdx,
        Expr $retExpr,
        array $tainted,
        array $masks,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint
    ): bool {
        $changed = false;

        // 1. Factory returning `new self($x)` / `new FilterDto($x)`: track per-field paramToDtoReturn AND paramToReturn
        if ($retExpr instanceof New_ && $retExpr->class instanceof Name) {
            $cls = $this->resolveClassName($retExpr->class, $enclosingClass, $symbols);
            if ($cls !== null) {
                $ctorProps = $this->dtoCtorPropsFor($cls);
                if ($ctorProps !== []) {
                    $mappedArgs = $this->mapArgsToParamIndices($cls, '__construct', PhpTaintAnalyzer::safeArgs($retExpr), true);
                    foreach ($ctorProps as $propName => $ctorIdx) {
                        if (!isset($mappedArgs[$ctorIdx])) {
                            continue;
                        }
                        $argEval = $this->evalWithIndex($mappedArgs[$ctorIdx]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, true);
                        if ($argEval['source'] === '__PARAM__') {
                            $comb = $argEval['mask'] & $this->ctorPropMaskFor($cls, $propName);
                            if (($comb & TaintState::ALL_INJECTION) !== 0) {
                                if ($this->recordParamDtoReturn($c, $paramIdx, $propName, $comb)) {
                                    $changed = true;
                                }
                                if ($this->recordParamReturn($c, $paramIdx, $comb)) {
                                    $changed = true;
                                }
                            }
                        }
                    }

                    return $changed;
                }
            }
        }

        // 2. Factory returning a setter-populated DTO variable (`$d = new self(); $d->setQuery($q); return $d;`)
        if ($retExpr instanceof Variable && is_string($retExpr->name)) {
            $prefix = '$' . $retExpr->name . '->';
            $foundDtoProp = false;
            foreach ($tainted as $k => $src) {
                if ($src !== '__PARAM__' || !str_starts_with($k, $prefix)) {
                    continue;
                }
                $propName = substr($k, strlen($prefix));
                if ($propName === '' || str_contains($propName, '->')) {
                    continue;
                }
                $mask = $masks[$k] ?? TaintState::ALL;
                if (($mask & TaintState::ALL_INJECTION) !== 0) {
                    $foundDtoProp = true;
                    if ($this->recordParamDtoReturn($c, $paramIdx, $propName, $mask)) {
                        $changed = true;
                    }
                    if ($this->recordParamReturn($c, $paramIdx, $mask)) {
                        $changed = true;
                    }
                }
            }
            if ($foundDtoProp) {
                return $changed;
            }
        }

        // 3. Factory returning a fluent setter chain (`return (new self())->setQuery($q);` or `return $d->setQuery($q);`)
        if ($retExpr instanceof MethodCall || $retExpr instanceof NullsafeMethodCall) {
            $tmpT = $tainted;
            $tmpM = $masks;
            if ($this->applySetterChainMutation($retExpr, '__sentinel_ret__', $tmpT, $tmpM, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, true)) {
                $prefix = '$__sentinel_ret__->';
                foreach ($tmpT as $k => $src) {
                    if ($src !== '__PARAM__' || !str_starts_with($k, $prefix)) {
                        continue;
                    }
                    $propName = substr($k, strlen($prefix));
                    if ($propName === '' || str_contains($propName, '->')) {
                        continue;
                    }
                    $mask = $tmpM[$k] ?? TaintState::ALL;
                    if (($mask & TaintState::ALL_INJECTION) !== 0) {
                        if ($this->recordParamDtoReturn($c, $paramIdx, $propName, $mask)) {
                            $changed = true;
                        }
                        if ($this->recordParamReturn($c, $paramIdx, $mask)) {
                            $changed = true;
                        }
                    }
                }

                return $changed;
            }
        }

        // 4. Factory delegating to another DTO factory (`return self::fromInput($q);`)
        if ($retExpr instanceof StaticCall || $retExpr instanceof MethodCall || $retExpr instanceof NullsafeMethodCall || $retExpr instanceof FuncCall) {
            [$fCls, $fMethod, $fArgs, $fIsMethod] = $this->resolveCallTargetWithKind($retExpr, $localTypes, $enclosingClass, $symbols);
            if ($fMethod !== null) {
                $dtoMap = $this->paramDtoReturnFor($fCls, $fMethod, $fIsMethod);
                if ($dtoMap !== []) {
                    $mappedArgs = $this->mapArgsToParamIndices($fCls, $fMethod, $fArgs, $fIsMethod);
                    foreach ($dtoMap as $fIdx => $propMasks) {
                        if (!isset($mappedArgs[$fIdx])) {
                            continue;
                        }
                        $argEval = $this->evalWithIndex($mappedArgs[$fIdx]->value, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, true);
                        if ($argEval['source'] !== '__PARAM__') {
                            continue;
                        }
                        foreach ($propMasks as $propName => $preservedMask) {
                            $comb = $argEval['mask'] & $preservedMask;
                            if (($comb & TaintState::ALL_INJECTION) !== 0) {
                                if ($this->recordParamDtoReturn($c, $paramIdx, $propName, $comb)) {
                                    $changed = true;
                                }
                                if ($this->recordParamReturn($c, $paramIdx, $comb)) {
                                    $changed = true;
                                }
                            }
                        }
                    }

                    return $changed;
                }
            }
        }

        // 5. Standard scalar / expression return
        $eval = $this->evalWithIndex($retExpr, $tainted, $masks, $requestVars, $localTypes, $enclosingClass, $symbols, $taint, true);
        if ($eval['source'] === '__PARAM__' && ($eval['mask'] & TaintState::ALL_INJECTION) !== 0) {
            if ($this->recordParamReturn($c, $paramIdx, $eval['mask'])) {
                $changed = true;
            }
        }

        return $changed;
    }

    /**
     * @param array<string, mixed> $c
     * @param array{kind: string, cwe: string, requiredMask: int, sinkFile: string, sinkLine: int, summary: string, hops: list<string>, dtoProp: ?string} $sink
     */
    private function recordPropagatedSink(
        array $c,
        int $paramIdx,
        array $sink,
        string $callerLabel,
        string $file,
        int $callLine,
        ?string $callerDtoProp
    ): bool {
        if (count($sink['hops']) >= self::MAX_HOPS) {
            return false;
        }
        $hopStr = sprintf('%s (%s:%d)', $callerLabel, $file, $callLine);
        if (in_array($hopStr, $sink['hops'], true)) {
            return false;
        }

        $propagated = $sink;
        $propagated['dtoProp'] = $callerDtoProp;
        array_unshift($propagated['hops'], $hopStr);

        return $this->recordCallableSink($c, $paramIdx, $propagated);
    }

    /**
     * @param array<string, mixed> $c
     * @param array{kind: string, cwe: string, requiredMask: int, sinkFile: string, sinkLine: int, summary: string, hops: list<string>, dtoProp: ?string} $sink
     */
    private function recordCallableSink(array $c, int $paramIdx, array $sink): bool
    {
        $added = false;
        if ($c['classShort'] !== null) {
            if ($this->addClassSink((string) $c['classFqcn'], (string) $c['methodName'], $paramIdx, $sink)) {
                $added = true;
            }

            // Eloquent scope alias (emitted in BOTH Pass 1 and fixed-point iterations!):
            // scopeSearch($query, $term) => Model::search($term) at arg index - 1
            $methodName = (string) $c['methodName'];
            $lowerMethod = strtolower($methodName);
            if (str_starts_with($lowerMethod, 'scope') && strlen($methodName) > 5 && $paramIdx >= 1) {
                $pubScope = lcfirst(substr($methodName, 5));
                if ($this->addClassSink((string) $c['classFqcn'], $pubScope, $paramIdx - 1, $sink)) {
                    $added = true;
                }
                /** @var array<string, int> $scopeParams */
                $scopeParams = $c['paramNames'] ?? [];
                $shifted = [];
                foreach ($scopeParams as $pName => $pIdx) {
                    if ($pIdx >= 1) {
                        $shifted[$pName] = $pIdx - 1;
                    }
                }
                if ($shifted !== []) {
                    $this->recordClassParamNames((string) $c['classFqcn'], $pubScope, $shifted);
                }
            }

            return $added;
        }

        foreach ($c['keys'] as $k) {
            if ($this->appendSinkToKey($k, $paramIdx, $sink)) {
                $added = true;
            }
        }

        return $added;
    }

    /**
     * @param array{kind: string, cwe: string, requiredMask: int, sinkFile: string, sinkLine: int, summary: string, hops: list<string>, dtoProp: ?string} $sink
     */
    private function addClassSink(string $fqcn, string $methodName, int $paramIdx, array $sink): bool
    {
        $clsKey = strtolower(ltrim($fqcn, '\\'));
        if ($clsKey === '') {
            return false;
        }
        $lowerM = strtolower($methodName);
        $added = $this->appendSinkToKey($clsKey . '::' . $lowerM, $paramIdx, $sink);
        $this->sinksByClass[$clsKey][$lowerM] = $this->methodSinks[$clsKey . '::' . $lowerM];

        if ($added && !in_array($lowerM, self::GENERIC_FALLBACK_METHODS, true)) {
            $this->byMethodName[$lowerM][] = [
                'class' => ltrim($fqcn, '\\'),
                'paramIndex' => $paramIdx,
                'sink' => $sink,
            ];
        }

        return $added;
    }

    /**
     * @param array{kind: string, cwe: string, requiredMask: int, sinkFile: string, sinkLine: int, summary: string, hops: list<string>, dtoProp: ?string} $sink
     */
    private function appendSinkToKey(string $key, int $paramIdx, array $sink): bool
    {
        $existing = $this->methodSinks[$key][$paramIdx] ?? [];
        $dtoProp = $sink['dtoProp'] ?? null;
        foreach ($existing as $e) {
            if (
                $e['sinkFile'] === $sink['sinkFile']
                && $e['sinkLine'] === $sink['sinkLine']
                && $e['kind'] === $sink['kind']
                && ($e['dtoProp'] ?? null) === $dtoProp
            ) {
                return false;
            }
        }
        $this->methodSinks[$key][$paramIdx][] = $sink;

        return true;
    }

    /**
     * @param array<string, mixed> $c
     */
    private function recordParamReturn(array $c, int $paramIdx, int $mask): bool
    {
        if ($c['classShort'] !== null) {
            return $this->addClassParamReturn((string) $c['classFqcn'], (string) $c['methodName'], $paramIdx, $mask);
        }

        $changed = false;
        foreach ($c['keys'] as $k) {
            $prev = $this->paramToReturn[$k][$paramIdx] ?? 0;
            $next = $prev | $mask;
            if ($next !== $prev) {
                $this->paramToReturn[$k][$paramIdx] = $next;
                $changed = true;
            }
        }

        return $changed;
    }

    private function addClassParamReturn(string $fqcn, string $methodName, int $paramIdx, int $mask): bool
    {
        $clsKey = strtolower(ltrim($fqcn, '\\'));
        if ($clsKey === '') {
            return false;
        }
        $lowerM = strtolower($methodName);
        $k = $clsKey . '::' . $lowerM;
        $prev = $this->paramToReturn[$k][$paramIdx] ?? 0;
        $next = $prev | $mask;
        if ($next !== $prev) {
            $this->paramToReturn[$k][$paramIdx] = $next;
            $this->paramToReturnByClass[$clsKey][$lowerM][$paramIdx] = $next;

            return true;
        }

        return false;
    }

    /**
     * @param array<string, mixed> $c
     */
    private function recordDtoParamReturn(array $c, int $paramIdx, string $srcPropName, int $mask): bool
    {
        if ($c['classShort'] !== null) {
            return $this->addClassDtoParamReturn((string) $c['classFqcn'], (string) $c['methodName'], $paramIdx, $srcPropName, $mask);
        }

        $changed = false;
        foreach ($c['keys'] as $k) {
            $prev = $this->dtoParamToReturn[$k][$paramIdx][$srcPropName] ?? 0;
            $next = $prev | $mask;
            if ($next !== $prev) {
                $this->dtoParamToReturn[$k][$paramIdx][$srcPropName] = $next;
                $changed = true;
            }
        }

        return $changed;
    }

    private function addClassDtoParamReturn(string $fqcn, string $methodName, int $paramIdx, string $srcPropName, int $mask): bool
    {
        $clsKey = strtolower(ltrim($fqcn, '\\'));
        if ($clsKey === '') {
            return false;
        }
        $lowerM = strtolower($methodName);
        $k = $clsKey . '::' . $lowerM;
        $prev = $this->dtoParamToReturn[$k][$paramIdx][$srcPropName] ?? 0;
        $next = $prev | $mask;
        if ($next !== $prev) {
            $this->dtoParamToReturn[$k][$paramIdx][$srcPropName] = $next;
            $this->dtoParamToReturnByClass[$clsKey][$lowerM][$paramIdx][$srcPropName] = $next;

            return true;
        }

        return false;
    }

    /**
     * @param array<string, mixed> $c
     */
    private function recordParamDtoReturn(array $c, int $paramIdx, string $propName, int $mask): bool
    {
        if ($c['classShort'] !== null) {
            return $this->addClassParamDtoReturn((string) $c['classFqcn'], (string) $c['methodName'], $paramIdx, $propName, $mask);
        }

        $changed = false;
        foreach ($c['keys'] as $k) {
            $prev = $this->paramToDtoReturn[$k][$paramIdx][$propName] ?? 0;
            $next = $prev | $mask;
            if ($next !== $prev) {
                $this->paramToDtoReturn[$k][$paramIdx][$propName] = $next;
                $changed = true;
            }
        }

        return $changed;
    }

    private function addClassParamDtoReturn(string $fqcn, string $methodName, int $paramIdx, string $propName, int $mask): bool
    {
        $clsKey = strtolower(ltrim($fqcn, '\\'));
        if ($clsKey === '') {
            return false;
        }
        $lowerM = strtolower($methodName);
        $k = $clsKey . '::' . $lowerM;
        $prev = $this->paramToDtoReturn[$k][$paramIdx][$propName] ?? 0;
        $next = $prev | $mask;
        if ($next !== $prev) {
            $this->paramToDtoReturn[$k][$paramIdx][$propName] = $next;
            $this->paramToDtoReturnByClass[$clsKey][$lowerM][$paramIdx][$propName] = $next;

            return true;
        }

        return false;
    }

    /**
     * @param array<string, mixed> $c
     */
    private function recordSourceReturn(array $c, string $source, int $mask, string $file, int $line): bool
    {
        if ($c['classShort'] !== null) {
            return $this->addClassSourceReturn((string) $c['classFqcn'], (string) $c['methodName'], $source, $mask, $file, $line);
        }

        $changed = false;
        foreach ($c['keys'] as $k) {
            $prev = $this->sourceToReturn[$k] ?? null;
            if ($prev === null) {
                $this->sourceToReturn[$k] = ['source' => $source, 'mask' => $mask, 'file' => $file, 'line' => $line];
                $changed = true;
            } else {
                $widened = $prev['mask'] | $mask;
                if ($widened !== $prev['mask']) {
                    $this->sourceToReturn[$k]['mask'] = $widened;
                    $changed = true;
                }
            }
        }

        return $changed;
    }

    private function addClassSourceReturn(string $fqcn, string $methodName, string $source, int $mask, string $file, int $line): bool
    {
        $clsKey = strtolower(ltrim($fqcn, '\\'));
        if ($clsKey === '') {
            return false;
        }
        $lowerM = strtolower($methodName);
        $k = $clsKey . '::' . $lowerM;
        $prev = $this->sourceToReturn[$k] ?? null;
        if ($prev === null) {
            $entry = ['source' => $source, 'mask' => $mask, 'file' => $file, 'line' => $line];
            $this->sourceToReturn[$k] = $entry;
            $this->sourceToReturnByClass[$clsKey][$lowerM] = $entry;

            return true;
        }

        $widened = $prev['mask'] | $mask;
        if ($widened !== $prev['mask']) {
            $this->sourceToReturn[$k]['mask'] = $widened;
            $this->sourceToReturnByClass[$clsKey][$lowerM]['mask'] = $widened;

            return true;
        }

        return false;
    }

    /**
     * @param array<string, int> $paramNames
     */
    private function recordClassParamNames(string $fqcn, string $methodName, array $paramNames): void
    {
        $clsKey = strtolower(ltrim($fqcn, '\\'));
        if ($clsKey === '') {
            return;
        }
        $lowerM = strtolower($methodName);
        $this->paramNameMap[$clsKey . '::' . $lowerM] = $paramNames;
        $this->paramNameMapByClass[$clsKey][$lowerM] = $paramNames;
    }

    private function recordFactoryReturnClass(string $fqcn, string $methodName, string $returnClass): void
    {
        $clsKey = strtolower(ltrim($fqcn, '\\'));
        if ($clsKey === '') {
            return;
        }
        $lowerM = strtolower($methodName);
        $this->factoryReturnClass[$clsKey . '::' . $lowerM] = $returnClass;
        $this->factoryReturnClassByClass[$clsKey][$lowerM] = $returnClass;
    }

    private function factoryReturnClassFor(string $className, string $methodName): ?string
    {
        $clsKey = $this->resolveClassKey($className);
        if ($clsKey === null) {
            return null;
        }

        return $this->factoryReturnClassByClass[$clsKey][strtolower($methodName)] ?? null;
    }

    /**
     * @return array<string, int>
     */
    private function paramNameMapFor(?string $className, string $methodName, bool $isMethodCall): array
    {
        $lowerMethod = strtolower($methodName);
        if (!$isMethodCall) {
            $fnKey = $this->resolveFunctionKey($methodName);

            return $fnKey !== null ? ($this->paramNameMap[$fnKey] ?? []) : [];
        }

        if ($className !== null && $className !== '') {
            $clsKey = $this->resolveClassKey($className);

            return $clsKey !== null ? ($this->paramNameMapByClass[$clsKey][$lowerMethod] ?? []) : [];
        }

        // Unambiguous fallback for dynamic method calls
        if ($className === null && isset($this->byMethodName[$lowerMethod])) {
            $uniqueClasses = array_values(array_unique(array_column($this->byMethodName[$lowerMethod], 'class')));
            if (count($uniqueClasses) === 1 && $this->isMethodUnambiguousInRepo($lowerMethod, (string) $uniqueClasses[0])) {
                $cls = strtolower(ltrim((string) $uniqueClasses[0], '\\'));

                return $this->paramNameMapByClass[$cls][$lowerMethod] ?? [];
            }
        }

        return [];
    }

    private function resolveClassName(Name $classNode, ?string $enclosingClass, ?PhpSymbolIndex $symbols): ?string
    {
        $raw = strtolower($classNode->toString());
        if ($raw === 'self' || $raw === 'static') {
            return $enclosingClass;
        }
        if ($raw === 'parent') {
            if ($enclosingClass !== null && $symbols !== null) {
                $meta = $symbols->findClass($enclosingClass);
                if ($meta !== null && $meta['extends'] !== []) {
                    return $meta['extends'][0];
                }
            }

            return null;
        }

        return PhpSymbolIndex::resolvedName($classNode);
    }

    private function hasRootStaticClass(Expr $expr, string $expectedLowerClass): bool
    {
        $curr = $expr;
        while ($curr instanceof MethodCall || $curr instanceof NullsafeMethodCall) {
            $curr = $curr->var;
        }

        return $curr instanceof StaticCall
            && $curr->class instanceof Name
            && strtolower($curr->class->getLast()) === $expectedLowerClass;
    }

    /**
     * Gates `->query()` and `->exec()` sinks: excludes Request, Redis, Cache, Search receivers
     * and requires either a SQL/DB receiver or a SQL-like argument.
     *
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     */
    private function isSqlQueryOrExecCall(
        Expr $receiver,
        Expr $firstArg,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        PhpSymbolIndex $symbols,
        PhpTaintAnalyzer $taint
    ): bool {
        // Explicit exclusions: HTTP Requests, Redis, Cache, Search/Scout/Elastic/Algolia/Solr, GraphQL
        if ($receiver instanceof Variable && is_string($receiver->name)) {
            $lowerVar = strtolower($receiver->name);
            if (isset($requestVars[$receiver->name]) || in_array($lowerVar, ['request', 'req', 'input', 'redis', 'cache', 'search', 'scout', 'elastic', 'elasticsearch', 'algolia', 'meilisearch', 'solr', 'sphinx', 'http', 'client', 'guzzle', 'graphql', 'gql'], true)) {
                return false;
            }
        }
        if ($receiver instanceof FuncCall && $receiver->name instanceof Name && strtolower($receiver->name->toString()) === 'request') {
            return false;
        }

        $cls = $this->resolveExprClass($receiver, $localTypes, $enclosingClass, $symbols);
        if ($cls !== null) {
            $lowerCls = strtolower($cls);
            if (
                str_contains($lowerCls, 'request')
                || str_contains($lowerCls, 'redis')
                || str_contains($lowerCls, 'search')
                || str_contains($lowerCls, 'elastic')
                || str_contains($lowerCls, 'algolia')
                || str_contains($lowerCls, 'meilisearch')
                || str_contains($lowerCls, 'solr')
                || str_contains($lowerCls, 'http')
                || str_contains($lowerCls, 'graphql')
            ) {
                return false;
            }
            if (
                str_contains($lowerCls, 'pdo')
                || str_contains($lowerCls, 'mysqli')
                || str_contains($lowerCls, 'sqlite')
                || str_contains($lowerCls, 'connection')
                || str_contains($lowerCls, 'database')
                || str_contains($lowerCls, 'dbal')
                || str_contains($lowerCls, 'entitymanager')
            ) {
                return true;
            }
        }

        $hint = $this->extractReceiverHint($receiver);
        if (
            in_array($hint, ['request', 'req', 'redis', 'cache', 'search', 'elastic', 'algolia', 'meilisearch', 'solr', 'graphql', 'gql'], true)
            || str_contains($hint, 'request')
            || str_contains($hint, 'redis')
            || str_contains($hint, 'search')
            || str_contains($hint, 'graphql')
        ) {
            return false;
        }
        if (
            in_array($hint, ['pdo', 'db', 'conn', 'connection', 'mysqli', 'sqlite', 'sqlite3', 'pgsql', 'database', 'dbal', 'em', 'getpdo', 'getconnection'], true)
            || str_contains($hint, 'pdo')
            || str_contains($hint, 'mysqli')
            || str_contains($hint, 'sqlite')
            || str_contains($hint, 'conn')
            || str_contains($hint, 'db')
        ) {
            return true;
        }

        // Fall back to checking if the argument itself looks like SQL (never match bare `$query`, which breaks GraphQL/search clients!)
        if ($taint->expressionLooksLikeSql($firstArg)) {
            return true;
        }
        if ($firstArg instanceof Variable && is_string($firstArg->name)) {
            $argLower = strtolower($firstArg->name);
            if (str_contains($argLower, 'sql')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Gates `->request($method, $url)` sinks: excludes Request receivers and requires either
     * an HTTP verb literal in arg 0 or an HTTP client receiver.
     *
     * @param array<string, bool> $requestVars
     * @param array<string, string> $localTypes
     */
    private function isHttpClientRequestCall(
        Expr $receiver,
        Expr $firstArg,
        array $requestVars,
        array $localTypes,
        ?string $enclosingClass,
        PhpSymbolIndex $symbols
    ): bool {
        if ($receiver instanceof Variable && is_string($receiver->name)) {
            $lowerVar = strtolower($receiver->name);
            if (isset($requestVars[$receiver->name]) || in_array($lowerVar, ['request', 'req'], true)) {
                return false;
            }
        }
        $cls = $this->resolveExprClass($receiver, $localTypes, $enclosingClass, $symbols);
        if ($cls !== null) {
            $lowerCls = strtolower($cls);
            if (str_contains($lowerCls, 'request') && !str_contains($lowerCls, 'client')) {
                return false;
            }
            if (str_contains($lowerCls, 'http') || str_contains($lowerCls, 'guzzle') || str_contains($lowerCls, 'client') || str_contains($lowerCls, 'curl')) {
                return true;
            }
        }
        if ($firstArg instanceof String_ && in_array(strtoupper(trim($firstArg->value)), self::HTTP_METHOD_VERBS, true)) {
            return true;
        }

        $hint = $this->extractReceiverHint($receiver);

        return str_contains($hint, 'http') || str_contains($hint, 'guzzle') || str_contains($hint, 'client') || str_contains($hint, 'curl');
    }

    private function exprStartsWithLocationHeader(Expr $expr): bool
    {
        if ($expr instanceof String_) {
            return stripos(ltrim($expr->value), 'location:') === 0;
        }
        if ($expr instanceof Concat) {
            return $this->exprStartsWithLocationHeader($expr->left);
        }
        if ($expr instanceof InterpolatedString && isset($expr->parts[0]) && $expr->parts[0] instanceof Node\InterpolatedStringPart) {
            return stripos(ltrim($expr->parts[0]->value), 'location:') === 0;
        }

        return false;
    }

    private function extractReceiverHint(Expr $receiver): string
    {
        if ($receiver instanceof Variable && is_string($receiver->name)) {
            return strtolower($receiver->name);
        }
        if (($receiver instanceof PropertyFetch || $receiver instanceof NullsafePropertyFetch) && $receiver->name instanceof Identifier) {
            return strtolower($receiver->name->toString());
        }
        if (($receiver instanceof MethodCall || $receiver instanceof NullsafeMethodCall) && $receiver->name instanceof Identifier) {
            return strtolower($receiver->name->toString());
        }
        if ($receiver instanceof StaticCall && $receiver->name instanceof Identifier) {
            return strtolower($receiver->name->toString());
        }

        return '';
    }

    /**
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     */
    private function clearVarDtoFields(string $varName, array &$tainted, array &$masks): void
    {
        $prefix = '$' . $varName . '->';
        foreach (array_keys($tainted) as $k) {
            if (str_starts_with($k, $prefix)) {
                unset($tainted[$k], $masks[$k]);
            }
        }
    }

    /**
     * @param array{source: ?string, mask: int} $iter
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     */
    private function bindForeachVars(Foreach_ $stmt, array $iter, array &$tainted, array &$masks): void
    {
        if ($iter['source'] !== null && $iter['mask'] !== TaintState::NONE) {
            if ($stmt->keyVar instanceof Variable && is_string($stmt->keyVar->name)) {
                $tainted[$stmt->keyVar->name] = $iter['source'];
                $masks[$stmt->keyVar->name] = $iter['mask'];
            }
            if ($stmt->valueVar instanceof Variable && is_string($stmt->valueVar->name)) {
                $tainted[$stmt->valueVar->name] = $iter['source'];
                $masks[$stmt->valueVar->name] = $iter['mask'];
            } elseif ($stmt->valueVar instanceof Array_ || $stmt->valueVar instanceof List_) {
                foreach ($stmt->valueVar->items as $item) {
                    if ($item !== null && $item->value instanceof Variable && is_string($item->value->name)) {
                        $tainted[$item->value->name] = $iter['source'];
                        $masks[$item->value->name] = $iter['mask'];
                    }
                }
            }
        } else {
            if ($stmt->keyVar instanceof Variable && is_string($stmt->keyVar->name)) {
                unset($tainted[$stmt->keyVar->name], $masks[$stmt->keyVar->name]);
            }
            if ($stmt->valueVar instanceof Variable && is_string($stmt->valueVar->name)) {
                unset($tainted[$stmt->valueVar->name], $masks[$stmt->valueVar->name]);
            } elseif ($stmt->valueVar instanceof Array_ || $stmt->valueVar instanceof List_) {
                foreach ($stmt->valueVar->items as $item) {
                    if ($item !== null && $item->value instanceof Variable && is_string($item->value->name)) {
                        unset($tainted[$item->value->name], $masks[$item->value->name]);
                    }
                }
            }
        }
    }

    /**
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}> $snapshots
     * @param array<string, int> $snapshotIndex
     */
    private function recordIndexSnapshot(
        Node $node,
        array $tainted,
        array $masks,
        array &$snapshots,
        array &$snapshotIndex
    ): void {
        $startPos = $node->getStartFilePos();
        $endPos = $node->getEndFilePos();
        $startLine = $node->getStartLine();
        $endLine = $node->getEndLine();

        $key = $startPos . ':' . $endPos . ':' . $startLine . ':' . $endLine;
        if (isset($snapshotIndex[$key])) {
            $idx = $snapshotIndex[$key];
            $this->mergeIndexState($snapshots[$idx]['tainted'], $snapshots[$idx]['masks'], $tainted, $masks);

            return;
        }

        $snapshotIndex[$key] = count($snapshots);
        $snapshots[] = [
            'startPos' => $startPos,
            'endPos' => $endPos,
            'startLine' => $startLine,
            'endLine' => $endLine,
            'tainted' => $tainted,
            'masks' => $masks,
        ];
    }

    /**
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, string> $branchTainted
     * @param array<string, int> $branchMasks
     */
    private function mergeIndexState(array &$tainted, array &$masks, array $branchTainted, array $branchMasks): void
    {
        foreach ($branchTainted as $var => $src) {
            $bMask = $branchMasks[$var] ?? TaintState::ALL;
            if ($bMask === TaintState::NONE) {
                continue;
            }
            if (!isset($tainted[$var]) || $src === '__PARAM__') {
                $tainted[$var] = $src;
            }
            $masks[$var] = ($masks[$var] ?? TaintState::NONE) | $bMask;
        }
    }

    /**
     * @param array<string, string> $baseT
     * @param array<string, int> $baseM
     * @param array<string, string> $nextT
     * @param array<string, int> $nextM
     */
    private function indexStateGrew(array $baseT, array $baseM, array $nextT, array $nextM): bool
    {
        foreach ($nextT as $var => $_src) {
            $nMask = $nextM[$var] ?? TaintState::ALL;
            $bMask = isset($baseT[$var]) ? ($baseM[$var] ?? TaintState::ALL) : TaintState::NONE;
            if (($nMask & ~$bMask) !== 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array{source: ?string, mask: int} $a
     * @param array{source: ?string, mask: int} $b
     * @return array{source: ?string, mask: int}
     */
    private function mergeEvalTaints(array $a, array $b): array
    {
        $mask = $a['mask'] | $b['mask'];
        if ($mask === TaintState::NONE) {
            return ['source' => null, 'mask' => TaintState::NONE];
        }
        if ($a['source'] === '__PARAM__' || $b['source'] === '__PARAM__') {
            $source = '__PARAM__';
        } else {
            $source = $a['source'] ?? $b['source'];
        }

        return ['source' => $source, 'mask' => $mask];
    }

    /**
     * @param list<Node> $stmts
     */
    private function branchAlwaysTerminates(array $stmts): bool
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Return_) {
                return true;
            }
            if ($stmt instanceof Expression) {
                $expr = $stmt->expr;
                while ($expr instanceof ErrorSuppress) {
                    $expr = $expr->expr;
                }
                if ($expr instanceof Exit_ || $expr instanceof ThrowExpr) {
                    return true;
                }
                if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'abort') {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param list<Node> $stmts
     */
    private function caseEndsWithBreak(array $stmts): bool
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Break_ || $stmt instanceof Continue_) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<Node\Param> $params
     * @return array{0: array<string, int>, 1: array<string, string>, 2: array<string, bool>}
     */
    private function extractParams(array $params, ?string $enclosingClass = null, ?string $parentClass = null): array
    {
        $names = [];
        $types = [];
        $requestVars = [];

        foreach ($params as $idx => $param) {
            if (!$param->var instanceof Variable || !is_string($param->var->name)) {
                continue;
            }
            $pName = $param->var->name;
            $names[$pName] = $idx;

            $rawType = PhpSymbolIndex::extractTypeName($param->type);
            $typeName = $rawType !== null
                ? PhpSymbolIndex::resolveRelativeTypeName($rawType, $enclosingClass, $parentClass)
                : null;

            if ($typeName !== null && !PhpSymbolIndex::isScalarTypeName($typeName)) {
                $types[$pName] = $typeName;
                $short = strtolower(substr($typeName, (int) strrpos('\\' . $typeName, '\\')));
                if (in_array($short, ['request', 'formrequest', 'serverrequestinterface', 'serverrequest', 'uploadedfile'], true) || str_ends_with($short, 'request')) {
                    $requestVars[$pName] = true;
                }
            }
        }

        return [$names, $types, $requestVars];
    }

    private function disablesAllowedClasses(Expr $expr): bool
    {
        if (!$expr instanceof Array_) {
            return false;
        }
        foreach ($expr->items as $item) {
            if ($item === null || !$item->key instanceof String_ || $item->key->value !== 'allowed_classes') {
                continue;
            }
            if ($item->value instanceof ConstFetch && strtolower($item->value->name->toString()) === 'false') {
                return true;
            }
            if ($item->value instanceof Array_ && $item->value->items === []) {
                return true;
            }
        }

        return false;
    }
}
