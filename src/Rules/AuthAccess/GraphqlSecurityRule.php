<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\BinaryOp\BooleanAnd;
use PhpParser\Node\Expr\BinaryOp\BooleanOr;
use PhpParser\Node\Expr\BinaryOp\Equal;
use PhpParser\Node\Expr\BinaryOp\Identical;
use PhpParser\Node\Expr\BinaryOp\NotEqual;
use PhpParser\Node\Expr\BinaryOp\NotIdentical;
use PhpParser\Node\Expr\BooleanNot;
use PhpParser\Node\Expr\CallLike;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\Int_;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\If_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects GraphQL production hardening flaws across PHP (Lighthouse, webonyx/graphql-php,
 * rebing/graphql-laravel) and JS/TS (Apollo Server, GraphQL Yoga, Mercurius):
 *  - Introspection explicitly enabled without env/debug guard
 *  - Missing or disabled query depth / query complexity limits
 *  - Unconditional GraphiQL / Playground UI or stack-trace debug flags (DebugFlag::INCLUDE_TRACE)
 */
final class GraphqlSecurityRule extends AbstractRule
{
    /** @var list<string> */
    private const SUPPORTS_KEYWORDS = [
        'lighthouse', 'graphql', 'apolloserver', 'createyoga',
        'mercurius', 'disableintrospection', 'querydepth', 'querycomplexity',
    ];

    /** @var list<string> */
    private const DEPTH_COMPLEXITY_KEYS = [
        'max_query_depth',
        'max_query_complexity',
        'query_max_depth',
        'query_max_complexity',
    ];

    private const PHP_DEV_ENV_VALUE_REGEX = '/\benv\s*\(\s*[\'"](?:APP_DEBUG|LIGHTHOUSE_DEBUG|GRAPHQL_DEBUG|GRAPHQL_PLAYGROUND)[\'"]|config\s*\(\s*[\'"]app\.debug[\'"]|->(?:isLocal|hasDebugModeEnabled)\s*\(|::(?:isLocal|hasDebugModeEnabled)\s*\(|!\s*(?:app\(\)|App|\$[A-Za-z_]\w*)\s*(?:->|::)isProduction\s*\(/i';

    private const JS_DEV_GUARD_REGEX = '/(?:process\.env\.NODE_ENV|import\.meta\.env\.MODE|\bNODE_ENV\b)\s*!==?\s*[\'"](?:production|prod)[\'"]|(?:process\.env\.NODE_ENV|import\.meta\.env\.MODE|\bNODE_ENV\b)\s*===?\s*[\'"](?:development|dev|local|test)[\'"]|[\'"](?:production|prod)[\'"]\s*!==?\s*(?:process\.env\.NODE_ENV|import\.meta\.env\.MODE|\bNODE_ENV\b)|[\'"](?:development|dev|local|test)[\'"]\s*===?\s*(?:process\.env\.NODE_ENV|import\.meta\.env\.MODE|\bNODE_ENV\b)|import\.meta\.env\.DEV\b|!\s*isProd(?:uction)?\b|\bisDev(?:elopment)?\b|\bisLocal\b|\b__DEV__\b|\bAPP_DEBUG\b/i';

    private const JS_PROD_GUARD_REGEX = '/(?:process\.env\.NODE_ENV|import\.meta\.env\.MODE|\bNODE_ENV\b)\s*===?\s*[\'"](?:production|prod)[\'"]|[\'"](?:production|prod)[\'"]\s*===?\s*(?:process\.env\.NODE_ENV|import\.meta\.env\.MODE|\bNODE_ENV\b)|import\.meta\.env\.PROD\b|(?<!!)\bisProd(?:uction)?\b(?!\s*===?\s*false)/i';

    private const JS_VALUE_ENV_GUARD_REGEX = '/process\.env\.NODE_ENV|import\.meta\.env|\bNODE_ENV\b|\bAPP_DEBUG\b|\bisDev(?:elopment)?\b|\bisLocal\b|\b__DEV__\b/i';

    public function id(): string
    {
        return 'GRAPHQL_SECURITY';
    }

    public function title(): string
    {
        return 'Insecure GraphQL production configuration (introspection, depth/complexity, or debug UI)';
    }

    public function description(): string
    {
        return 'Detects GraphQL servers/configs with introspection explicitly enabled in production, missing or disabled query depth/complexity limits, or unconditional GraphiQL/Playground and trace debugging.';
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
        return 'CWE-200';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if (!$target->isFile()) {
            return false;
        }
        if (!in_array($target->language, ['php', 'javascript', 'typescript'], true)) {
            return false;
        }

        $lower = strtolower($target->content);
        foreach (self::SUPPORTS_KEYWORDS as $kw) {
            if (str_contains($lower, $kw)) {
                return true;
            }
        }

        return false;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->language === 'php') {
            return $this->analyzePhp($target, $context);
        }

        if (in_array($target->language, ['javascript', 'typescript'], true)) {
            return $this->analyzeJsTs($target);
        }

        return [];
    }

    /**
     * @return list<Finding>
     */
    private function analyzePhp(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $findings = [];
        $finder = new NodeFinder();

        // Collect exact AST node IDs inside dev-only `if`/`elseif`/`else`/`ternary` branches
        // (properly handling positive `isProduction()` so `else` is guarded and `if` is NOT guarded!)
        $guardedNodeIds = $this->collectDevGuardedNodeIds($ast, $finder);

        // 1. Inspect config arrays (Lighthouse, rebing/graphql-laravel, custom GraphQL config)
        foreach ($finder->findInstanceOf($ast, Array_::class) as $array) {
            foreach ($array->items as $item) {
                if ($item === null || !$item->key instanceof String_) {
                    continue;
                }

                $key = strtolower(trim($item->key->value));
                $line = $item->getStartLine();
                $valExpr = $item->value;

                // Explicitly never flag Lighthouse `batchload_relations`
                if ($key === 'batchload_relations') {
                    continue;
                }

                if (isset($guardedNodeIds[spl_object_id($item)]) || isset($guardedNodeIds[spl_object_id($valExpr)])) {
                    continue;
                }

                // Resolve the effective production-time expression if wrapped in an env/debug ternary
                $effectiveProdExpr = $this->resolveProductionBranchExpr($valExpr);
                $valSlice = $target->sliceLines($effectiveProdExpr->getStartLine(), $effectiveProdExpr->getEndLine());
                $valEnvGuarded = $effectiveProdExpr !== $valExpr
                    ? false
                    : (preg_match(self::PHP_DEV_ENV_VALUE_REGEX, $valSlice) === 1);

                // 1A. Introspection enabled unconditionally (or in production branch)
                if ($key === 'disable_introspection') {
                    if (!$valEnvGuarded && ($this->isBoolLiteral($effectiveProdExpr, false) || $this->isDisableIntrospectionDisabled($effectiveProdExpr))) {
                        $findings[] = $this->finding(
                            $target,
                            'GraphQL configuration leaves schema introspection enabled unconditionally (`disable_introspection` is disabled without an APP_DEBUG/local environment guard), exposing the full API schema in production.',
                            'Set `disable_introspection` to `DisableIntrospection::ENABLED` in production or guard it with `config(\'app.debug\') ? DisableIntrospection::DISABLED : DisableIntrospection::ENABLED`.',
                            $line,
                            $target->lineAt($line),
                            Severity::medium()
                        );
                    }
                    continue;
                }

                if ($key === 'introspection') {
                    if (!$valEnvGuarded && $this->isBoolLiteral($effectiveProdExpr, true)) {
                        $findings[] = $this->finding(
                            $target,
                            'GraphQL configuration unconditionally enables schema introspection (`introspection => true`) without an environment or debug guard.',
                            'Disable introspection in production or guard it with `env(\'APP_DEBUG\', false)` / `app()->isLocal()`.',
                            $line,
                            $target->lineAt($line),
                            Severity::medium()
                        );
                    }
                    continue;
                }

                // 1B. Disabled query depth / complexity limits (CWE-400) — Lighthouse & rebing/graphql-laravel keys
                if (in_array($key, self::DEPTH_COMPLEXITY_KEYS, true)) {
                    if ($this->isZeroOrNullLimit($effectiveProdExpr)) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('GraphQL configuration disables `%s` (set to 0/null/false/DISABLED), leaving the endpoint vulnerable to deeply nested or expensive DoS queries (CWE-400).', $key),
                            sprintf('Configure a positive production limit for `%s` (e.g. `max_query_depth => 15`, `max_query_complexity => 200`).', $key),
                            $line,
                            $target->lineAt($line),
                            Severity::medium(),
                            null,
                            ['setting' => $key],
                            'CWE-400'
                        );
                    }
                    continue;
                }

                // 1C. Unconditional GraphiQL / Playground UI
                if ($key === 'graphiql' || $key === 'playground') {
                    if (!$valEnvGuarded && $this->isBoolLiteral($effectiveProdExpr, true)) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('GraphQL interactive IDE (`%s => true`) is enabled unconditionally without an APP_DEBUG or local environment guard.', $key),
                            sprintf('Guard `%s` with `env(\'APP_DEBUG\', false)` or `app()->isLocal()` so it is disabled in production.', $key),
                            $line,
                            $target->lineAt($line),
                            Severity::medium()
                        );
                    } elseif ($valExpr instanceof Array_) {
                        foreach ($valExpr->items as $subItem) {
                            if ($subItem !== null && $subItem->key instanceof String_ && strtolower($subItem->key->value) === 'enabled') {
                                if (isset($guardedNodeIds[spl_object_id($subItem)]) || isset($guardedNodeIds[spl_object_id($subItem->value)])) {
                                    continue;
                                }
                                $subLine = $subItem->getStartLine();
                                $subProdExpr = $this->resolveProductionBranchExpr($subItem->value);
                                $subSlice = $target->sliceLines($subProdExpr->getStartLine(), $subProdExpr->getEndLine());
                                $subGuarded = $subProdExpr !== $subItem->value
                                    ? false
                                    : (preg_match(self::PHP_DEV_ENV_VALUE_REGEX, $subSlice) === 1);
                                if (!$subGuarded && $this->isBoolLiteral($subProdExpr, true)) {
                                    $findings[] = $this->finding(
                                        $target,
                                        sprintf('GraphQL interactive IDE (`%s.enabled => true`) is enabled unconditionally without an APP_DEBUG or local environment guard.', $key),
                                        sprintf('Set `%s => [\'enabled\' => env(\'APP_DEBUG\', false)]` so the GraphQL IDE is never exposed in production.', $key),
                                        $subLine,
                                        $target->lineAt($subLine),
                                        Severity::medium()
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Unconditional `DebugFlag::INCLUDE_TRACE`
        foreach ($finder->findInstanceOf($ast, ClassConstFetch::class) as $constFetch) {
            if (!$constFetch->class instanceof Name || !$constFetch->name instanceof Identifier) {
                continue;
            }
            $cls = strtolower($constFetch->class->getLast());
            $constName = strtoupper($constFetch->name->toString());
            if (($cls === 'debugflag' || $cls === 'debug') && $constName === 'INCLUDE_TRACE') {
                if (isset($guardedNodeIds[spl_object_id($constFetch)])) {
                    continue;
                }
                $line = $constFetch->getStartLine();

                $findings[] = $this->finding(
                    $target,
                    'GraphQL error formatting unconditionally enables `DebugFlag::INCLUDE_TRACE` without an APP_DEBUG/local environment guard, leaking internal PHP stack traces to clients (CWE-209).',
                    'Gate `DebugFlag::INCLUDE_TRACE` behind `config(\'app.debug\') ? DebugFlag::INCLUDE_TRACE : DebugFlag::NONE`.',
                    $line,
                    $target->lineAt($line),
                    Severity::medium(),
                    null,
                    [],
                    'CWE-209'
                );
            }
        }

        // 3. `GraphQL::executeQuery(...)` without QueryDepth / QueryComplexity validation rules
        $fileHasDepthOrComplexity = preg_match('/\b(?:QueryDepth|QueryComplexity)\b/', $target->content) === 1;
        if (!$fileHasDepthOrComplexity) {
            foreach ($finder->findInstanceOf($ast, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (strtolower($call->class->getLast()) === 'graphql' && strtolower($call->name->toString()) === 'executequery') {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        'GraphQL::executeQuery() executes GraphQL queries without configuring `QueryDepth` or `QueryComplexity` validation rules, risking recursive query DoS (CWE-400).',
                        'Register `new QueryDepth(15)` and `new QueryComplexity(200)` via `DocumentValidator::addRule(...)` or pass them in `$validationRules` to `GraphQL::executeQuery()`.',
                        $line,
                        $target->lineAt($line),
                        Severity::medium(),
                        null,
                        [],
                        'CWE-400'
                    );
                }
            }
        }

        return $findings;
    }

    /**
     * @return list<Finding>
     */
    private function analyzeJsTs(ScanTarget $target): array
    {
        $findings = [];
        $stripped = $this->stripJsCommentsPreservingLines($target->content);
        $lines = preg_split('/\R/', $stripped) ?: [];
        $total = count($lines);

        // Track enclosing `if (...) { ... } else { ... }` env-guard blocks by brace depth
        // so unrelated mentions of NODE_ENV on adjacent properties NEVER mask vulnerable settings.
        $braceDepth = 0;
        /** @var list<array{depth: int, devGuarded: bool, isProdIf: bool}> $ifBlockStack */
        $ifBlockStack = [];
        $lastClosedWasProdIf = false;
        $lastClosedProdDepth = -1;

        for ($i = 0; $i < $total; $i++) {
            $lineNum = $i + 1;
            $line = $lines[$i];
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }

            // Detect `else {` immediately following a closed positive-production `if` block (dev-only else branch)
            if (preg_match('/^(?:\}\s*)?else\s*\{/', $trimmed) === 1) {
                $closingHere = str_starts_with($trimmed, '}');
                $effectiveDepth = $closingHere ? max(0, $braceDepth - 1) : $braceDepth;
                $wasProdIf = $lastClosedWasProdIf && $lastClosedProdDepth === $effectiveDepth;
                if ($closingHere && $ifBlockStack !== [] && $effectiveDepth <= $ifBlockStack[count($ifBlockStack) - 1]['depth']) {
                    $popped = array_pop($ifBlockStack);
                    $wasProdIf = $popped['isProdIf'];
                }
                $ifBlockStack[] = [
                    'depth' => $effectiveDepth,
                    'devGuarded' => $wasProdIf,
                    'isProdIf' => false,
                ];
                $lastClosedWasProdIf = false;
            } elseif (preg_match('/\bif\s*\((.+)\)\s*\{/', $trimmed, $ifMatch) === 1) {
                $condKind = $this->classifyJsEnvCondition($ifMatch[1]);
                $ifBlockStack[] = [
                    'depth' => $braceDepth,
                    'devGuarded' => $condKind === 'dev_branch_is_if',
                    'isProdIf' => $condKind === 'dev_branch_is_else',
                ];
                $lastClosedWasProdIf = false;
            }

            $inDevGuardedIf = false;
            foreach ($ifBlockStack as $frame) {
                if ($frame['devGuarded']) {
                    $inDevGuardedIf = true;
                    break;
                }
            }

            // 1. Unconditional `introspection: true`
            if (preg_match('/\bintrospection\s*:\s*true\b/', $line, $im, PREG_OFFSET_CAPTURE) === 1) {
                if (!$inDevGuardedIf && !$this->isJsPropertyValueOrInlineGuarded($line, (int) $im[0][1])) {
                    $findings[] = $this->finding(
                        $target,
                        'GraphQL server enables `introspection: true` unconditionally without a `NODE_ENV` production guard, exposing the full GraphQL schema in production.',
                        'Set `introspection: process.env.NODE_ENV !== \'production\'` (or false in production).',
                        $lineNum,
                        $target->lineAt($lineNum),
                        Severity::medium()
                    );
                }
            }

            // 2. Unconditional `playground: true` or `graphiql: true`
            if (preg_match('/\b(playground|graphiql)\s*:\s*true\b/i', $line, $m, PREG_OFFSET_CAPTURE) === 1) {
                if (!$inDevGuardedIf && !$this->isJsPropertyValueOrInlineGuarded($line, (int) $m[0][1])) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('GraphQL server enables `%s: true` unconditionally without a `NODE_ENV` guard, exposing an interactive query console in production.', $m[1][0]),
                        sprintf('Gate `%s` behind `process.env.NODE_ENV !== \'production\'`.', $m[1][0]),
                        $lineNum,
                        $target->lineAt($lineNum),
                        Severity::medium()
                    );
                }
            }

            // 3. Disabled query depth / complexity limits
            if (preg_match('/\b(maxDepth|queryDepth|depthLimit|maxComplexity)\s*:\s*(0|null|false|Infinity)\b/i', $line, $m) === 1) {
                $findings[] = $this->finding(
                    $target,
                    sprintf('GraphQL configuration disables `%s` (`%s`), allowing unbounded nested or expensive DoS queries (CWE-400).', $m[1], $m[2]),
                    sprintf('Set a positive numeric limit for `%s` (e.g. maxDepth: 10).', $m[1]),
                    $lineNum,
                    $target->lineAt($lineNum),
                    Severity::medium(),
                    null,
                    ['setting' => $m[1]],
                    'CWE-400'
                );
            }

            // 4. Unconditional stack traces in GraphQL error responses
            if (preg_match('/\b(?:includeStacktraceInErrorResponses\s*:\s*true|maskedErrors\s*:\s*false)\b/', $line, $em, PREG_OFFSET_CAPTURE) === 1) {
                if (!$inDevGuardedIf && !$this->isJsPropertyValueOrInlineGuarded($line, (int) $em[0][1])) {
                    $findings[] = $this->finding(
                        $target,
                        'GraphQL server exposes unmasked errors or stack traces unconditionally without a `NODE_ENV` guard (CWE-209).',
                        'Enable error masking in production and gate stack traces behind `process.env.NODE_ENV !== \'production\'`.',
                        $lineNum,
                        $target->lineAt($lineNum),
                        Severity::medium(),
                        null,
                        [],
                        'CWE-209'
                    );
                }
            }

            // Update brace depth and close ended `if`/`else` frames
            $braceDepth += $this->countBracesOutsideStrings($trimmed);
            if ($braceDepth < 0) {
                $braceDepth = 0;
            }

            $closedProd = false;
            $closedDepth = -1;
            while ($ifBlockStack !== [] && $braceDepth <= $ifBlockStack[count($ifBlockStack) - 1]['depth']) {
                $popped = array_pop($ifBlockStack);
                if ($popped['isProdIf']) {
                    $closedProd = true;
                    $closedDepth = $popped['depth'];
                }
            }
            if ($closedProd) {
                $lastClosedWasProdIf = true;
                $lastClosedProdDepth = $closedDepth;
            } elseif ($trimmed !== '}' && !str_ends_with($trimmed, '}')) {
                $lastClosedWasProdIf = false;
            }
        }

        return $findings;
    }

    /**
     * Collects object IDs of all AST nodes inside dev/debug-only branches of `If_`, `ElseIf_`,
     * `Else_`, and `Ternary` expressions. Positive production checks (`app()->isProduction()`,
     * `App::isProduction()`, `env('APP_ENV') === 'production'`) guard ONLY their `else` branch,
     * never their `if` branch.
     *
     * @param list<Node> $ast
     * @return array<int, bool>
     */
    private function collectDevGuardedNodeIds(array $ast, NodeFinder $finder): array
    {
        $guarded = [];

        foreach ($finder->findInstanceOf($ast, If_::class) as $ifNode) {
            $kind = $this->classifyPhpEnvCondition($ifNode->cond);
            if ($kind === 'dev_branch_is_if') {
                $this->markSubtreeGuarded($ifNode->stmts, $finder, $guarded);
            } elseif ($kind === 'dev_branch_is_else' && $ifNode->else !== null) {
                $this->markSubtreeGuarded($ifNode->else->stmts, $finder, $guarded);
            }

            foreach ($ifNode->elseifs as $elseIf) {
                if ($this->classifyPhpEnvCondition($elseIf->cond) === 'dev_branch_is_if') {
                    $this->markSubtreeGuarded($elseIf->stmts, $finder, $guarded);
                }
            }
        }

        foreach ($finder->findInstanceOf($ast, Ternary::class) as $ternary) {
            $kind = $this->classifyPhpEnvCondition($ternary->cond);
            if ($kind === 'dev_branch_is_if' && $ternary->if !== null) {
                $this->markSubtreeGuarded([$ternary->if], $finder, $guarded);
            } elseif ($kind === 'dev_branch_is_else') {
                $this->markSubtreeGuarded([$ternary->else], $finder, $guarded);
            }
        }

        return $guarded;
    }

    /**
     * @param list<Node> $nodes
     * @param array<int, bool> $guarded
     */
    private function markSubtreeGuarded(array $nodes, NodeFinder $finder, array &$guarded): void
    {
        foreach ($nodes as $root) {
            $guarded[spl_object_id($root)] = true;
        }
        foreach ($finder->find($nodes, static fn (Node $n): bool => true) as $descendant) {
            $guarded[spl_object_id($descendant)] = true;
        }
    }

    /**
     * When a config value is a ternary guarded by an env/debug condition, returns the branch
     * that actually executes in PRODUCTION (so `app()->isProduction() ? true : false` resolves to `true`,
     * while `env('APP_DEBUG', false) ? DISABLED : ENABLED` resolves to `ENABLED`).
     */
    private function resolveProductionBranchExpr(Expr $expr): Expr
    {
        if (!$expr instanceof Ternary) {
            return $expr;
        }

        $kind = $this->classifyPhpEnvCondition($expr->cond);
        if ($kind === 'dev_branch_is_if') {
            return $this->resolveProductionBranchExpr($expr->else);
        }
        if ($kind === 'dev_branch_is_else' && $expr->if !== null) {
            return $this->resolveProductionBranchExpr($expr->if);
        }

        return $expr;
    }

    /**
     * Classifies a PHP condition expression as:
     *  - 'dev_branch_is_if': true only in local/dev/debug (e.g. `!app()->isProduction()`, `app()->isLocal()`, `config('app.debug')`, `env('APP_ENV') !== 'production'`)
     *  - 'dev_branch_is_else': true in production (e.g. `app()->isProduction()`, `App::isProduction()`, `env('APP_ENV') === 'production'`)
     *  - 'none': unrelated condition
     */
    private function classifyPhpEnvCondition(Expr $cond): string
    {
        if ($cond instanceof BooleanNot) {
            $inner = $this->classifyPhpEnvCondition($cond->expr);
            if ($inner === 'dev_branch_is_if') {
                return 'dev_branch_is_else';
            }
            if ($inner === 'dev_branch_is_else') {
                return 'dev_branch_is_if';
            }

            return 'none';
        }

        if ($cond instanceof BooleanAnd) {
            $left = $this->classifyPhpEnvCondition($cond->left);
            $right = $this->classifyPhpEnvCondition($cond->right);
            if ($left === 'dev_branch_is_if' || $right === 'dev_branch_is_if') {
                return 'dev_branch_is_if';
            }
            if ($left === 'dev_branch_is_else' && $right === 'dev_branch_is_else') {
                return 'dev_branch_is_else';
            }

            return 'none';
        }

        if ($cond instanceof BooleanOr) {
            $left = $this->classifyPhpEnvCondition($cond->left);
            $right = $this->classifyPhpEnvCondition($cond->right);
            if ($left === 'dev_branch_is_if' && $right === 'dev_branch_is_if') {
                return 'dev_branch_is_if';
            }
            if ($left === 'dev_branch_is_else' && $right === 'dev_branch_is_else') {
                return 'dev_branch_is_else';
            }

            return 'none';
        }

        if ($cond instanceof Identical || $cond instanceof Equal || $cond instanceof NotIdentical || $cond instanceof NotEqual) {
            $isEqualOp = $cond instanceof Identical || $cond instanceof Equal;
            $sides = [[$cond->left, $cond->right], [$cond->right, $cond->left]];
            foreach ($sides as [$a, $b]) {
                if ($this->isPhpAppEnvExpr($a) && $b instanceof String_) {
                    $val = strtolower(trim($b->value));
                    if (in_array($val, ['production', 'prod', 'live'], true)) {
                        return $isEqualOp ? 'dev_branch_is_else' : 'dev_branch_is_if';
                    }
                    if (in_array($val, ['local', 'development', 'dev', 'testing', 'test', 'staging'], true)) {
                        return $isEqualOp ? 'dev_branch_is_if' : 'dev_branch_is_else';
                    }
                }
                if ($this->isPhpDebugFlagExpr($a) && $b instanceof ConstFetch) {
                    $bVal = strtolower($b->name->toString());
                    if ($bVal === 'true') {
                        return $isEqualOp ? 'dev_branch_is_if' : 'dev_branch_is_else';
                    }
                    if ($bVal === 'false') {
                        return $isEqualOp ? 'dev_branch_is_else' : 'dev_branch_is_if';
                    }
                }
            }

            return 'none';
        }

        if ($cond instanceof MethodCall || $cond instanceof NullsafeMethodCall || $cond instanceof StaticCall) {
            if (!$cond->name instanceof Identifier) {
                return 'none';
            }
            $m = strtolower($cond->name->toString());
            if ($m === 'isproduction') {
                return 'dev_branch_is_else';
            }
            if ($m === 'islocal' || $m === 'hasdebugmodeenabled') {
                return 'dev_branch_is_if';
            }
            if ($m === 'environment') {
                $args = $this->safeArgs($cond);
                if ($args === []) {
                    return 'none';
                }
                $envs = $this->extractStringLiteralsFromArgs($args);
                if ($envs !== []) {
                    $hasProd = false;
                    $hasDev = false;
                    foreach ($envs as $envName) {
                        if (in_array($envName, ['production', 'prod', 'live'], true)) {
                            $hasProd = true;
                        } elseif (in_array($envName, ['local', 'development', 'dev', 'testing', 'test', 'staging'], true)) {
                            $hasDev = true;
                        }
                    }
                    if ($hasProd && !$hasDev) {
                        return 'dev_branch_is_else';
                    }
                    if ($hasDev && !$hasProd) {
                        return 'dev_branch_is_if';
                    }
                }
            }
        }

        if ($cond instanceof FuncCall && $cond->name instanceof Name) {
            $fn = strtolower($cond->name->toString());
            if ($fn === 'in_array') {
                $args = $this->safeArgs($cond);
                if (isset($args[0], $args[1]) && $this->isPhpAppEnvExpr($args[0]->value) && $args[1]->value instanceof Array_) {
                    $envs = $this->extractStringLiteralsFromArgs([$args[1]]);
                    if ($envs !== []) {
                        $hasProd = false;
                        $hasDev = false;
                        foreach ($envs as $envName) {
                            if (in_array($envName, ['production', 'prod', 'live'], true)) {
                                $hasProd = true;
                            } elseif (in_array($envName, ['local', 'development', 'dev', 'testing', 'test', 'staging'], true)) {
                                $hasDev = true;
                            }
                        }
                        if ($hasProd && !$hasDev) {
                            return 'dev_branch_is_else';
                        }
                        if ($hasDev && !$hasProd) {
                            return 'dev_branch_is_if';
                        }
                    }
                }
            }
            if ($this->isPhpDebugFlagExpr($cond)) {
                return 'dev_branch_is_if';
            }
        }

        return 'none';
    }

    private function isPhpAppEnvExpr(Expr $expr): bool
    {
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            $args = $this->safeArgs($expr);
            if (($fn === 'env' || $fn === 'getenv') && isset($args[0]) && $args[0]->value instanceof String_) {
                return strtoupper(trim($args[0]->value->value)) === 'APP_ENV';
            }
            if ($fn === 'config' && isset($args[0]) && $args[0]->value instanceof String_) {
                return strtolower(trim($args[0]->value->value)) === 'app.env';
            }
        }

        if ($expr instanceof ArrayDimFetch && $expr->var instanceof Variable && is_string($expr->var->name)) {
            if (in_array($expr->var->name, ['_ENV', '_SERVER'], true) && $expr->dim instanceof String_) {
                return strtoupper(trim($expr->dim->value)) === 'APP_ENV';
            }
        }

        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall || $expr instanceof StaticCall) {
            if ($expr->name instanceof Identifier && strtolower($expr->name->toString()) === 'environment' && $this->safeArgs($expr) === []) {
                return true;
            }
        }

        return false;
    }

    private function isPhpDebugFlagExpr(Expr $expr): bool
    {
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            $args = $this->safeArgs($expr);
            if (($fn === 'env' || $fn === 'getenv') && isset($args[0]) && $args[0]->value instanceof String_) {
                return in_array(strtoupper(trim($args[0]->value->value)), ['APP_DEBUG', 'LIGHTHOUSE_DEBUG', 'GRAPHQL_DEBUG', 'GRAPHQL_PLAYGROUND'], true);
            }
            if ($fn === 'config' && isset($args[0]) && $args[0]->value instanceof String_) {
                return strtolower(trim($args[0]->value->value)) === 'app.debug';
            }
        }

        return false;
    }

    /**
     * @param list<Node\Arg> $args
     * @return list<string>
     */
    private function extractStringLiteralsFromArgs(array $args): array
    {
        $out = [];
        foreach ($args as $arg) {
            if ($arg->value instanceof String_) {
                $out[] = strtolower(trim($arg->value->value));
            } elseif ($arg->value instanceof Array_) {
                foreach ($arg->value->items as $item) {
                    if ($item !== null && $item->value instanceof String_) {
                        $out[] = strtolower(trim($item->value->value));
                    }
                }
            }
        }

        return $out;
    }

    private function classifyJsEnvCondition(string $condition): string
    {
        if (preg_match(self::JS_DEV_GUARD_REGEX, $condition) === 1 && preg_match(self::JS_PROD_GUARD_REGEX, $condition) !== 1) {
            return 'dev_branch_is_if';
        }
        if (preg_match(self::JS_PROD_GUARD_REGEX, $condition) === 1 && preg_match(self::JS_DEV_GUARD_REGEX, $condition) !== 1) {
            return 'dev_branch_is_else';
        }

        return 'none';
    }

    /**
     * Checks whether the matched JS/TS property's OWN value expression or an inline `if`/ternary
     * directly preceding it on the same line references a dev/NODE_ENV guard (never unrelated lines).
     */
    private function isJsPropertyValueOrInlineGuarded(string $line, int $matchOffset): bool
    {
        $prefix = substr($line, 0, $matchOffset);
        $tail = substr($line, $matchOffset);

        // 1. Property's own value expression (from `:` up to `,`, `;`, `}`, or EOL), e.g. `introspection: true && process.env.NODE_ENV !== 'production'`
        $colonPos = strpos($tail, ':');
        if ($colonPos !== false) {
            $afterColon = substr($tail, $colonPos + 1);
            $valExpr = preg_split('/[,;}]/', $afterColon, 2)[0] ?? $afterColon;
            if (preg_match(self::JS_VALUE_ENV_GUARD_REGEX, $valExpr) === 1) {
                return true;
            }
        }

        // 2. Single-line `if (<dev_guard>)` directly preceding on the same line
        if (preg_match('/\bif\s*\(([^)]+)\)\s*[^{]*$/', $prefix, $im) === 1) {
            if ($this->classifyJsEnvCondition($im[1]) === 'dev_branch_is_if') {
                return true;
            }
        }

        // 3. Inline ternary directly guarding this object literal on the same line
        $qPos = strrpos($prefix, '?');
        if ($qPos !== false) {
            $condPart = substr($prefix, 0, $qPos);
            $afterQ = substr($prefix, $qPos + 1);
            $inElseOfTernary = str_contains($afterQ, ':');
            $kind = $this->classifyJsEnvCondition($condPart);
            if (($kind === 'dev_branch_is_if' && !$inElseOfTernary) || ($kind === 'dev_branch_is_else' && $inElseOfTernary)) {
                return true;
            }
        }

        return false;
    }

    private function countBracesOutsideStrings(string $line): int
    {
        $delta = 0;
        $inSingle = false;
        $inDouble = false;
        $inBacktick = false;
        $len = strlen($line);

        for ($i = 0; $i < $len; $i++) {
            $ch = $line[$i];
            if ($ch === '\\' && ($inSingle || $inDouble || $inBacktick)) {
                $i++;
                continue;
            }
            if ($ch === "'" && !$inDouble && !$inBacktick) {
                $inSingle = !$inSingle;
            } elseif ($ch === '"' && !$inSingle && !$inBacktick) {
                $inDouble = !$inDouble;
            } elseif ($ch === '`' && !$inSingle && !$inDouble) {
                $inBacktick = !$inBacktick;
            } elseif (!$inSingle && !$inDouble && !$inBacktick) {
                if ($ch === '{') {
                    $delta++;
                } elseif ($ch === '}') {
                    $delta--;
                }
            }
        }

        return $delta;
    }

    private function isBoolLiteral(Expr $expr, bool $expected): bool
    {
        if (!$expr instanceof ConstFetch) {
            return false;
        }
        $val = strtolower($expr->name->toString());

        return $expected ? $val === 'true' : $val === 'false';
    }

    private function isDisableIntrospectionDisabled(Expr $expr): bool
    {
        if (!$expr instanceof ClassConstFetch || !$expr->class instanceof Name || !$expr->name instanceof Identifier) {
            return false;
        }

        return strtolower($expr->class->getLast()) === 'disableintrospection'
            && strtoupper($expr->name->toString()) === 'DISABLED';
    }

    private function isZeroOrNullLimit(Expr $expr): bool
    {
        if ($expr instanceof Int_ && $expr->value <= 0) {
            return true;
        }
        if ($expr instanceof ConstFetch && in_array(strtolower($expr->name->toString()), ['null', 'false'], true)) {
            return true;
        }
        if ($expr instanceof ClassConstFetch && $expr->name instanceof Identifier && strtoupper($expr->name->toString()) === 'DISABLED') {
            return true;
        }

        // `env('LIGHTHOUSE_MAX_QUERY_DEPTH', 0)` or `env('...', null)` or `env('...', QueryDepth::DISABLED)`
        if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'env') {
            $args = $this->safeArgs($expr);
            if (isset($args[1])) {
                return $this->isZeroOrNullLimit($args[1]->value);
            }
        }

        return false;
    }

    /**
     * @return list<Node\Arg>
     */
    private function safeArgs(CallLike $call): array
    {
        if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
            return [];
        }

        $args = [];
        foreach ($call->getRawArgs() as $rawArg) {
            if ($rawArg instanceof Node\Arg) {
                $args[] = $rawArg;
            }
        }

        return $args;
    }

    /**
     * Strips JS/TS line and block comments while preserving newline counts so line numbers remain exact.
     */
    private function stripJsCommentsPreservingLines(string $code): string
    {
        $result = preg_replace_callback(
            '/(\'(?:\\\\.|[^\'\\\\])*\'|"(?:\\\\.|[^"\\\\])*"|`(?:\\\\.|[^`\\\\])*`)|\/\*[\s\S]*?\*\/|\/\/[^\r\n]*/',
            static function (array $m): string {
                if (isset($m[1]) && $m[1] !== '') {
                    return $m[1];
                }

                return preg_replace('/[^\r\n]/', ' ', $m[0]) ?? '';
            },
            $code
        );

        return $result ?? $code;
    }
}
