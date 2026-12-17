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
use PhpParser\Node\Expr\CallLike;
use PhpParser\Node\Expr\Cast;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\ErrorSuppress;
use PhpParser\Node\Expr\Exit_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\List_;
use PhpParser\Node\Expr\Match_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\NullsafePropertyFetch;
use PhpParser\Node\Expr\PropertyFetch;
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
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\Continue_;
use PhpParser\Node\Stmt\Declare_;
use PhpParser\Node\Stmt\Do_;
use PhpParser\Node\Stmt\Else_;
use PhpParser\Node\Stmt\ElseIf_;
use PhpParser\Node\Stmt\Expression;
use PhpParser\Node\Stmt\For_;
use PhpParser\Node\Stmt\Foreach_;
use PhpParser\Node\Stmt\Function_;
use PhpParser\Node\Stmt\GroupUse;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\Namespace_;
use PhpParser\Node\Stmt\Nop;
use PhpParser\Node\Stmt\Return_;
use PhpParser\Node\Stmt\Switch_;
use PhpParser\Node\Stmt\TryCatch;
use PhpParser\Node\Stmt\Use_;
use PhpParser\Node\Stmt\While_;
use PhpParser\NodeFinder;

/**
 * Native PHP 7.4+ flow-sensitive intra-procedural AST taint and variable tracker
 * for PHP, Laravel, Symfony, and PSR-7.
 *
 * Capabilities:
 *  - Per-AST memoization so all AST rules share one analysis pass per file
 *  - Flow-sensitive pre-statement snapshots keyed by byte-offset range (with line fallback)
 *    so taint assignments, kills, branches, and allowlist guards apply accurately at each program point
 *  - Sink-aware bitmask taint (`TaintState`) recognizing targeted sanitizers (htmlspecialchars,
 *    escapeshellarg, basename, intval, PDO::quote, Purifier::clean, Str::slug, filter_var)
 *  - Full expression coverage: AssignOp\Concat (.=), chained Assign, ErrorSuppress (@), arithmetic
 *    numeric taint, arrays, destructuring, foreach k/v, property writes, Elvis ?:, Match_,
 *    Closures (including zero-arg `use(...)` closures) & ArrowFunctions, Laravel/Symfony/PSR-7 Requests
 */
final class PhpTaintAnalyzer
{
    private const SUPERGLOBALS = ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER'];

    private const REQUEST_INPUT_METHODS = [
        'input', 'query', 'post', 'all', 'only', 'except', 'cookie', 'header',
        'string', 'str', 'file', 'getcontent', 'bearertoken', 'fullurl', 'get',
        'validated', 'validate', 'route', 'json', 'date', 'enum', 'collect',
        'getqueryparams', 'getparsedbody', 'getcookieparams', 'getheaderline',
        'getheader', 'getheaders', 'getbody', 'getuploadedfiles', 'getserverparams',
        'getcontents',
    ];

    /**
     * Method names on a Request object that return raw HTTP input bags/streams and may be chained
     * (e.g. `$request->json()->get('k')`, `$request->getPayload()->all()`, `$request->getBody()->getContents()`).
     * Explicitly excludes `safe`, `validated`, `session`, `user`, `auth`, `route`, `validator`, etc.
     */
    private const REQUEST_INPUT_BAG_METHODS = [
        'query', 'request', 'headers', 'cookies', 'files', 'attributes',
        'json', 'getpayload', 'collect', 'str', 'string', 'input', 'getbody',
    ];

    private const REQUEST_NUMERIC_METHODS = [
        'integer', 'float',
    ];

    private const UPLOADED_FILE_METHODS = [
        'getclientoriginalname', 'getclientoriginalextension', 'getclientmimetype', 'getclientfilename',
    ];

    private const REQUEST_TYPE_HINTS = [
        'request', 'formrequest', 'serverrequestinterface', 'serverrequest', 'uploadedfile', 'uploadedfileinterface',
    ];

    private const REQUEST_SAFE_PROPERTIES = [
        'attributes', 'session', 'user', 'route', 'method',
    ];

    private const TAINT_PRESERVING_FUNCTIONS = [
        'trim', 'ltrim', 'rtrim', 'strtolower', 'strtoupper', 'mb_strtolower', 'mb_strtoupper',
        'substr', 'mb_substr', 'substr_replace', 'strrev', 'urldecode', 'rawurldecode',
        'base64_decode', 'json_decode', 'json_encode', 'serialize', 'parse_url',
        'stripslashes', 'addslashes', 'strip_tags', 'nl2br', 'str_replace', 'str_ireplace',
        'preg_replace', 'escapeshellcmd', 'sprintf', 'vsprintf', 'implode', 'join', 'explode',
        'dirname', 'realpath', 'storage_path', 'public_path', 'base_path', 'resource_path',
        'app_path', 'array_keys', 'array_values', 'array_map', 'array_filter', 'array_merge',
        'array_shift', 'array_pop', 'array_slice', 'array_column', 'reset', 'current', 'end',
        'ucfirst', 'lcfirst', 'ucwords', 'str_pad', 'wordwrap', 'html_entity_decode',
        'htmlspecialchars_decode', 'rawurlencode', 'urlencode', 'htmlspecialchars', 'htmlentities',
        'e', 'escapeshellarg', 'basename', 'mysqli_real_escape_string', 'pg_escape_string',
        'sqlite_escape_string', 'intval', 'floatval', 'doubleval', 'abs', 'filter_var', 'str',
    ];

    private const STRINGABLE_TAINT_METHODS = [
        'tostring', 'trim', 'ltrim', 'rtrim', 'lower', 'upper', 'value', 'replace',
        'replacefirst', 'replacelast', 'append', 'prepend', 'substr', 'squish',
        'after', 'before', 'headline', 'title', 'camel', 'snake', 'kebab', 'studly',
        'body', 'getcontents',
    ];

    private const HTML_SANITIZERS = [
        'htmlspecialchars', 'htmlentities', 'e', 'urlencode', 'rawurlencode', 'intval', 'floatval', 'abs',
    ];

    private const NUMERIC_VALIDATING_FILTERS = [
        'FILTER_VALIDATE_INT',
        'FILTER_VALIDATE_FLOAT',
    ];

    private const FULL_VALIDATING_FILTERS = [
        'FILTER_VALIDATE_BOOL',
        'FILTER_VALIDATE_BOOLEAN',
        'FILTER_VALIDATE_MAC',
    ];

    /** @var \SplObjectStorage<Node, list<array<string, mixed>>>|null */
    private ?\SplObjectStorage $astCache = null;

    /** @var array<string, list<array<string, mixed>>> */
    private array $keyCache = [];

    /**
     * Safely extracts concrete Arg nodes from any CallLike, returning an empty list
     * for PHP 8.1+ first-class callables (`htmlspecialchars(...)`) where `getArgs()` throws.
     *
     * @return list<Node\Arg>
     */
    public static function safeArgs(CallLike $call): array
    {
        if ($call->isFirstClassCallable()) {
            return [];
        }

        $args = [];
        foreach ($call->getRawArgs() as $arg) {
            if ($arg instanceof Node\Arg) {
                $args[] = $arg;
            }
        }

        return $args;
    }

    public static function isTaintPreservingFunction(string $lowerFn): bool
    {
        return in_array($lowerFn, self::TAINT_PRESERVING_FUNCTIONS, true);
    }

    /**
     * Resolves an argument by PHP 8 parameter name(s) first, falling back to positional index
     * among unnamed arguments.
     *
     * @param list<Node\Arg> $args
     */
    public static function resolveNamedArg(array $args, int $posIndex, string ...$paramNames): ?Node\Arg
    {
        if ($paramNames !== []) {
            foreach ($args as $arg) {
                if ($arg->name instanceof Identifier && in_array($arg->name->toString(), $paramNames, true)) {
                    return $arg;
                }
            }
        }

        $pos = 0;
        foreach ($args as $arg) {
            if ($arg->name instanceof Identifier) {
                continue;
            }
            if ($pos === $posIndex) {
                return $arg;
            }
            $pos++;
        }

        return null;
    }

    /**
     * Flattens nested Concat and InterpolatedString trees into an ordered list of literal parts and Expr nodes.
     *
     * @return list<Node>
     */
    public static function flattenConcatParts(Expr $expr): array
    {
        if ($expr instanceof Concat) {
            return array_merge(
                self::flattenConcatParts($expr->left),
                self::flattenConcatParts($expr->right)
            );
        }

        if ($expr instanceof InterpolatedString) {
            $out = [];
            foreach ($expr->parts as $part) {
                if ($part instanceof InterpolatedStringPart) {
                    $out[] = $part;
                } elseif ($part instanceof Expr) {
                    $out[] = $part;
                }
            }

            return $out;
        }

        return [$expr];
    }

    /**
     * Returns true when the expression is a direct `urlencode(...)` or `rawurlencode(...)` call.
     */
    public static function isUrlEncodeCall(Expr $expr): bool
    {
        while ($expr instanceof ErrorSuppress || $expr instanceof Cast\String_) {
            $expr = $expr->expr;
        }

        return $expr instanceof FuncCall
            && $expr->name instanceof Name
            && in_array(strtolower($expr->name->toString()), ['urlencode', 'rawurlencode'], true);
    }

    /**
     * Extract all independent analysis scopes (each function/method body, executable top-level script,
     * and relevant nested closures/arrow functions). Results are cached per AST/key.
     *
     * @param list<Node> $ast
     * @return list<array{
     *   name: ?string,
     *   className: ?string,
     *   node: ?Node,
     *   stmts: list<Node>,
     *   params: list<string>,
     *   requestVars: array<string, bool>,
     *   taintedVars: array<string, string>,
     *   allTaintedVars: array<string, string>,
     *   taintedMasks: array<string, int>,
     *   stmtSnapshots: list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}>,
     *   sqlVars: array<string, bool>,
     *   varExprs: array<string, Expr>
     * }>
     */
    public function analyzeScopes(array $ast, ?string $cacheKey = null): array
    {
        if ($cacheKey !== null && isset($this->keyCache[$cacheKey])) {
            return $this->keyCache[$cacheKey];
        }

        $firstNode = $ast[0] ?? null;
        if ($firstNode instanceof Node) {
            if ($this->astCache === null) {
                $this->astCache = new \SplObjectStorage();
            }
            if (isset($this->astCache[$firstNode])) {
                return $this->astCache[$firstNode];
            }
        }

        $finder = new NodeFinder();
        $scopes = [];

        // 1. Class methods (preserve enclosing class name for $this / property analysis)
        foreach ($finder->findInstanceOf($ast, ClassLike::class) as $classLike) {
            $className = $classLike->name !== null
                ? PhpSymbolIndex::resolvedNodeName($classLike, $classLike->name->toString())
                : null;
            $isRatchetComponent = $this->implementsMessageComponentInterface($classLike);

            foreach ($classLike->getMethods() as $method) {
                $stmts = $method->getStmts() ?? [];
                if ($stmts === []) {
                    continue;
                }
                [$params, $requestVars] = $this->extractParamMetadata($method->getParams());
                $seedTainted = [];
                $seedMasks = [];
                if (
                    $isRatchetComponent
                    && strtolower($method->name->toString()) === 'onmessage'
                    && isset($params[1])
                ) {
                    $msgParam = $params[1];
                    $seedTainted[$msgParam] = '$' . $msgParam . ' (WebSocket)';
                    $seedMasks[$msgParam] = TaintState::ALL;
                }
                $scope = $this->buildScope(
                    $method->name->toString(),
                    $className,
                    $method,
                    $stmts,
                    $params,
                    $requestVars,
                    $seedTainted,
                    $seedMasks
                );
                $scopes[] = $scope;
                $this->appendNestedClosures($scopes, $stmts, $className, $scope);
            }
        }

        // 2. Standalone functions
        foreach ($finder->findInstanceOf($ast, Function_::class) as $fn) {
            $stmts = $fn->getStmts() ?? [];
            if ($stmts === []) {
                continue;
            }
            [$params, $requestVars] = $this->extractParamMetadata($fn->getParams());
            $scope = $this->buildScope(
                $fn->name->toString(),
                null,
                $fn,
                $stmts,
                $params,
                $requestVars
            );
            $scopes[] = $scope;
            $this->appendNestedClosures($scopes, $stmts, null, $scope);
        }

        // 3. Executable top-level statements (legacy PHP scripts, routes/*.php)
        //    Unwrap Namespace_ blocks and ignore non-executable `use`/`declare`/`nop` declarations
        $topStmts = [];
        foreach ($ast as $node) {
            if ($node instanceof Namespace_) {
                foreach ($node->stmts as $nsStmt) {
                    if ($this->isExecutableTopLevelStmt($nsStmt)) {
                        $topStmts[] = $nsStmt;
                    }
                }
            } elseif ($this->isExecutableTopLevelStmt($node)) {
                $topStmts[] = $node;
            }
        }
        if ($topStmts !== []) {
            $scope = $this->buildScope(null, null, null, $topStmts, [], []);
            $scopes[] = $scope;
            $this->appendNestedClosures($scopes, $topStmts, null, $scope);
        }

        if ($firstNode instanceof Node && $this->astCache !== null) {
            $this->astCache[$firstNode] = $scopes;
        }
        if ($cacheKey !== null) {
            $this->keyCache[$cacheKey] = $scopes;
        }

        return $scopes;
    }

    /**
     * Evaluates an expression in the context of a scope returned by analyzeScopes() using
     * flow-sensitive pre-statement snapshots, sink-specific bitmasks (`taintedMasks`),
     * `allTaintedVars`, and typed `requestVars`.
     *
     * @param array<string, mixed> $scope
     */
    public function taintSourceForScope(
        Expr $expr,
        array $scope,
        ?int $requiredMask = null,
        bool $ignoreNumericCast = false
    ): ?string {
        $snap = $this->snapshotForNode($expr, $scope);
        /** @var array<string, bool> $requestVars */
        $requestVars = $scope['requestVars'] ?? [];

        return $this->taintSource($expr, $snap['tainted'], $ignoreNumericCast, $requiredMask, $snap['masks'], $requestVars);
    }

    /**
     * Looks up the innermost pre-statement taint snapshot covering $node (via byte-offset range,
     * falling back to line numbers, and finally end-of-scope state if no snapshot matches).
     *
     * @param array<string, mixed> $scope
     * @return array{tainted: array<string, string>, masks: array<string, int>}
     */
    public function snapshotForNode(Node $node, array $scope): array
    {
        /** @var list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}> $snapshots */
        $snapshots = $scope['stmtSnapshots'] ?? [];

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

        /** @var array<string, string> $fallbackTainted */
        $fallbackTainted = $scope['allTaintedVars'] ?? $scope['taintedVars'] ?? [];
        /** @var array<string, int> $fallbackMasks */
        $fallbackMasks = $scope['taintedMasks'] ?? [];

        return ['tainted' => $fallbackTainted, 'masks' => $fallbackMasks];
    }

    /**
     * Returns a short taint source label if the expression depends on untrusted client input,
     * or null if it appears static/safe for the requested sink mask.
     *
     * @param array<string, string> $taintedVars
     * @param array<string, int> $taintedMasks
     * @param array<string, bool> $requestVars
     */
    public function taintSource(
        Expr $expr,
        array $taintedVars = [],
        bool $ignoreNumericCast = false,
        ?int $requiredMask = null,
        array $taintedMasks = [],
        array $requestVars = []
    ): ?string {
        $eval = $this->evaluateTaint($expr, $taintedVars, $taintedMasks, $requestVars);
        if ($eval['source'] === null) {
            return null;
        }

        if ($requiredMask !== null) {
            return ($eval['mask'] & $requiredMask) !== 0 ? $eval['source'] : null;
        }

        if ($ignoreNumericCast) {
            return ($eval['mask'] & TaintState::ALL) !== 0 ? $eval['source'] : null;
        }

        // Clearing a single sink bit (e.g. htmlspecialchars clearing HTML) MUST NOT wipe out
        // remaining injection bits (SQL, PATH, SHELL, etc.) for sink-agnostic callers!
        return ($eval['mask'] & TaintState::ALL_INJECTION) !== 0 ? $eval['source'] : null;
    }

    /**
     * Evaluates an expression returning both its taint source label and active sink bitmask.
     *
     * @param array<string, string> $taintedVars
     * @param array<string, int> $taintedMasks
     * @param array<string, bool> $requestVars
     * @return array{source: ?string, mask: int}
     */
    public function evaluateTaint(
        Expr $expr,
        array $taintedVars = [],
        array $taintedMasks = [],
        array $requestVars = [],
        bool $ignoreExternalSources = false
    ): array {
        if ($expr instanceof ErrorSuppress) {
            return $this->evaluateTaint($expr->expr, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
        }

        if ($expr instanceof Assign) {
            return $this->evaluateTaint($expr->expr, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
        }

        if ($expr instanceof AssignConcat || $expr instanceof AssignCoalesce) {
            return $this->mergeTaints(
                $this->evaluateTaint($expr->var, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources),
                $this->evaluateTaint($expr->expr, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources)
            );
        }

        if ($expr instanceof Cast\Bool_) {
            return ['source' => null, 'mask' => TaintState::NONE];
        }

        if ($expr instanceof Cast\Int_ || $expr instanceof Cast\Double) {
            $inner = $this->evaluateTaint($expr->expr, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
            if ($inner['source'] === null) {
                return ['source' => null, 'mask' => TaintState::NONE];
            }
            $rem = $inner['mask'] & TaintState::NUMERIC;

            return $rem === TaintState::NONE
                ? ['source' => null, 'mask' => TaintState::NONE]
                : ['source' => $inner['source'], 'mask' => $rem];
        }

        if ($expr instanceof Cast) {
            return $this->evaluateTaint($expr->expr, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
        }

        if ($expr instanceof UnaryMinus || $expr instanceof UnaryPlus) {
            $inner = $this->evaluateTaint($expr->expr, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
            if ($inner['source'] === null) {
                return ['source' => null, 'mask' => TaintState::NONE];
            }
            $rem = $inner['mask'] & TaintState::NUMERIC;

            return $rem === TaintState::NONE
                ? ['source' => null, 'mask' => TaintState::NONE]
                : ['source' => $inner['source'], 'mask' => $rem];
        }

        if ($expr instanceof Minus || $expr instanceof Mul || $expr instanceof Div || $expr instanceof Mod || $expr instanceof Pow) {
            $merged = $this->mergeTaints(
                $this->evaluateTaint($expr->left, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources),
                $this->evaluateTaint($expr->right, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources)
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
            $merged = $this->mergeTaints(
                $this->evaluateTaint($expr->left, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources),
                $this->evaluateTaint($expr->right, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources)
            );
            if ($merged['source'] === null) {
                return ['source' => null, 'mask' => TaintState::NONE];
            }
            if ($this->looksLikeArrayOperand($expr->left) || $this->looksLikeArrayOperand($expr->right)) {
                return $merged;
            }
            $rem = $merged['mask'] & TaintState::NUMERIC;

            return $rem === TaintState::NONE
                ? ['source' => null, 'mask' => TaintState::NONE]
                : ['source' => $merged['source'], 'mask' => $rem];
        }

        if ($expr instanceof Coalesce) {
            return $this->mergeTaints(
                $this->evaluateTaint($expr->left, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources),
                $this->evaluateTaint($expr->right, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources)
            );
        }

        if ($expr instanceof Ternary) {
            $ifBranch = $expr->if !== null
                ? $this->evaluateTaint($expr->if, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources)
                : $this->evaluateTaint($expr->cond, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
            $elseBranch = $this->evaluateTaint($expr->else, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);

            return $this->mergeTaints($ifBranch, $elseBranch);
        }

        if ($expr instanceof Match_) {
            $acc = ['source' => null, 'mask' => TaintState::NONE];
            foreach ($expr->arms as $arm) {
                $acc = $this->mergeTaints($acc, $this->evaluateTaint($arm->body, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources));
            }

            return $acc;
        }

        if ($expr instanceof Concat || $expr instanceof InterpolatedString) {
            return $this->evaluateConcatParts(
                self::flattenConcatParts($expr),
                $taintedVars,
                $taintedMasks,
                $requestVars,
                $ignoreExternalSources
            );
        }

        if ($expr instanceof Array_) {
            $acc = ['source' => null, 'mask' => TaintState::NONE];
            foreach ($expr->items as $item) {
                if ($item === null) {
                    continue;
                }
                if ($item->key instanceof Expr) {
                    $acc = $this->mergeTaints($acc, $this->evaluateTaint($item->key, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources));
                }
                $acc = $this->mergeTaints($acc, $this->evaluateTaint($item->value, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources));
            }

            return $acc;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            if (!$ignoreExternalSources && in_array($expr->name, self::SUPERGLOBALS, true)) {
                return ['source' => '$' . $expr->name, 'mask' => TaintState::ALL];
            }
            if (isset($taintedVars[$expr->name])) {
                $mask = $taintedMasks[$expr->name] ?? TaintState::ALL;

                return ['source' => $taintedVars[$expr->name], 'mask' => $mask];
            }

            return ['source' => null, 'mask' => TaintState::NONE];
        }

        if ($expr instanceof ArrayDimFetch) {
            // Literal allowlist map lookup: $allowedMap[$userInput] (when $allowedMap itself is NOT tainted) -> safe!
            return $this->evaluateTaint($expr->var, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
        }

        if ($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) {
            $propKey = $this->propertyKey($expr);
            if ($propKey !== null && isset($taintedVars[$propKey])) {
                return ['source' => $taintedVars[$propKey], 'mask' => $taintedMasks[$propKey] ?? TaintState::ALL];
            }

            // Laravel magic property access on Request: $request->search, $request->email
            if (
                !$ignoreExternalSources
                && $expr->name instanceof Identifier
                && $this->isTypedRequestVar($expr->var, $requestVars)
                && !in_array(strtolower($expr->name->toString()), self::REQUEST_SAFE_PROPERTIES, true)
            ) {
                return ['source' => '$request->' . $expr->name->toString(), 'mask' => TaintState::ALL];
            }

            return $this->evaluateTaint($expr->var, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
        }

        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            $method = $expr->name instanceof Identifier ? strtolower($expr->name->toString()) : '';
            $args = self::safeArgs($expr);

            if (!$ignoreExternalSources) {
                // Symfony Request bags: $request->query->get('q'), $request->request->get('a'), $request->headers->get('X'), $request->cookies->get('c')
                if (
                    ($expr->var instanceof PropertyFetch || $expr->var instanceof NullsafePropertyFetch)
                    && $expr->var->name instanceof Identifier
                    && in_array(strtolower($expr->var->name->toString()), ['query', 'request', 'headers', 'cookies', 'files'], true)
                    && $this->isRequestReceiver($expr->var->var, $taintedVars, $requestVars)
                ) {
                    if (in_array($method, ['get', 'all', 'getstring'], true)) {
                        return ['source' => '$request->' . $expr->var->name->toString() . '->' . $method . '()', 'mask' => TaintState::ALL];
                    }
                    if ($method === 'getint') {
                        return ['source' => '$request->' . $expr->var->name->toString() . '->getInt()', 'mask' => TaintState::NUMERIC];
                    }
                }

                // Uploaded file metadata methods ($file->getClientOriginalName(), etc.)
                if (in_array($method, self::UPLOADED_FILE_METHODS, true)) {
                    if ($this->isUploadedFileReceiver($expr->var, $taintedVars, $requestVars)) {
                        return ['source' => '$request->' . $method . '()', 'mask' => TaintState::ALL];
                    }
                }

                // Numeric Request input methods: $request->integer('amount'), $request->float('price')
                if (in_array($method, self::REQUEST_NUMERIC_METHODS, true)) {
                    if ($this->isRequestReceiver($expr->var, $taintedVars, $requestVars)) {
                        return ['source' => '$request->' . $method . '()', 'mask' => TaintState::NUMERIC];
                    }
                }

                // String/array Request input methods: $request->input(...), $request->validate(...), PSR-7, etc.
                if (in_array($method, self::REQUEST_INPUT_METHODS, true)) {
                    if ($this->isRequestReceiver($expr->var, $taintedVars, $requestVars)) {
                        $label = $method === 'validate'
                            ? '$request->validate() [validated]'
                            : '$request->' . $method . '()';

                        return ['source' => $label, 'mask' => TaintState::ALL];
                    }
                }
            }

            // Receiver-aware method sanitizer (e.g. $pdo->quote($x), $purifier->clean($x), $str->slug($x))
            $receiverHint = $this->extractReceiverHint($expr->var);
            $clearMask = TaintState::clearMaskForMethod($receiverHint, $method);
            if ($clearMask !== TaintState::NONE) {
                $argTaint = $this->mergeArgsTaint($args, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
                if ($argTaint['source'] !== null) {
                    $rem = $argTaint['mask'] & ~$clearMask;

                    return $rem === TaintState::NONE
                        ? ['source' => null, 'mask' => TaintState::NONE]
                        : ['source' => $argTaint['source'], 'mask' => $rem];
                }
                // Fluent Stringable sanitizer: Str::of($x)->slug() or $request->str('k')->slug()
                $varTaint = $this->evaluateTaint($expr->var, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
                if ($varTaint['source'] !== null) {
                    $rem = $varTaint['mask'] & ~$clearMask;

                    return $rem === TaintState::NONE
                        ? ['source' => null, 'mask' => TaintState::NONE]
                        : ['source' => $varTaint['source'], 'mask' => $rem];
                }

                return ['source' => null, 'mask' => TaintState::NONE];
            }

            // Fluent Stringable / chained calls: $request->string('foo')->trim()->append($x)->toString()
            $varTaint = $this->evaluateTaint($expr->var, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
            if ($method === 'slug' && $varTaint['source'] !== null) {
                $rem = $varTaint['mask'] & ~TaintState::ALL_INJECTION;

                return $rem === TaintState::NONE
                    ? ['source' => null, 'mask' => TaintState::NONE]
                    : ['source' => $varTaint['source'], 'mask' => $rem];
            }

            // Bag / Collection / ValidatedInput merge/replace (e.g. `$request->safe()->merge(['role' => $request->input('role')])`)
            if (in_array($method, ['merge', 'replace'], true)) {
                $combined = $this->mergeTaints(
                    $varTaint,
                    $this->mergeArgsTaint($args, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources)
                );
                if ($combined['source'] !== null) {
                    return $combined;
                }
            }

            if (in_array($method, self::STRINGABLE_TAINT_METHODS, true)) {
                $combined = $varTaint;
                if (in_array($method, ['append', 'prepend', 'replace', 'replacefirst', 'replacelast'], true)) {
                    $combined = $this->mergeTaints($combined, $this->mergeArgsTaint($args, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources));
                }
                if ($combined['source'] !== null) {
                    return $combined;
                }
            }

            // Bag/collection retrieval on tainted $request->json() / $request->collect() / ->merge() / ->replace()
            if (
                $varTaint['source'] !== null
                && in_array($method, ['get', 'all', 'only', 'except', 'first', 'last', 'pull', 'value', 'toarray'], true)
                && (
                    str_contains($varTaint['source'], '->json()')
                    || str_contains($varTaint['source'], '->collect()')
                    || (
                        ($expr->var instanceof MethodCall || $expr->var instanceof NullsafeMethodCall)
                        && $expr->var->name instanceof Identifier
                        && in_array(strtolower($expr->var->name->toString()), ['merge', 'replace'], true)
                    )
                )
            ) {
                return $varTaint;
            }

            return ['source' => null, 'mask' => TaintState::NONE];
        }

        if ($expr instanceof StaticCall) {
            if ($expr->class instanceof Name && $expr->name instanceof Identifier) {
                $cls = strtolower($expr->class->getLast());
                $method = strtolower($expr->name->toString());
                $args = self::safeArgs($expr);

                if (!$ignoreExternalSources && $cls === 'request') {
                    if (in_array($method, self::REQUEST_NUMERIC_METHODS, true)) {
                        return ['source' => 'Request::' . $expr->name->toString() . '()', 'mask' => TaintState::NUMERIC];
                    }
                    if (in_array($method, self::REQUEST_INPUT_METHODS, true)) {
                        $label = $method === 'validate'
                            ? 'Request::validate() [validated]'
                            : 'Request::' . $expr->name->toString() . '()';

                        return ['source' => $label, 'mask' => TaintState::ALL];
                    }

                    return ['source' => null, 'mask' => TaintState::NONE];
                }

                if ($cls === 'str' && $method === 'of' && isset($args[0])) {
                    return $this->evaluateTaint($args[0]->value, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
                }

                $clearMask = TaintState::clearMaskForMethod($cls, $method);
                if ($clearMask !== TaintState::NONE) {
                    $argTaint = $this->mergeArgsTaint($args, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
                    if ($argTaint['source'] !== null) {
                        $rem = $argTaint['mask'] & ~$clearMask;

                        return $rem === TaintState::NONE
                            ? ['source' => null, 'mask' => TaintState::NONE]
                            : ['source' => $argTaint['source'], 'mask' => $rem];
                    }

                    return ['source' => null, 'mask' => TaintState::NONE];
                }
            }

            return ['source' => null, 'mask' => TaintState::NONE];
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            $args = self::safeArgs($expr);

            if (!$ignoreExternalSources) {
                if ($fn === 'request') {
                    return ['source' => 'request()', 'mask' => TaintState::ALL];
                }

                if ($fn === 'file_get_contents') {
                    $fileArg = self::resolveNamedArg($args, 0, 'filename');
                    if ($fileArg !== null && $fileArg->value instanceof String_ && $fileArg->value->value === 'php://input') {
                        return ['source' => 'php://input', 'mask' => TaintState::ALL];
                    }
                }
            }

            // filter_var($x, FILTER_VALIDATE_*) — supports PHP 8 reversed named arguments
            if ($fn === 'filter_var') {
                $valArg = self::resolveNamedArg($args, 0, 'value');
                if ($valArg === null) {
                    return ['source' => null, 'mask' => TaintState::NONE];
                }
                $inner = $this->evaluateTaint($valArg->value, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
                if ($inner['source'] === null) {
                    return ['source' => null, 'mask' => TaintState::NONE];
                }
                $filterArg = self::resolveNamedArg($args, 1, 'filter');
                $optionsArg = self::resolveNamedArg($args, 2, 'options');
                if ($filterArg !== null && $filterArg->value instanceof ConstFetch) {
                    $constName = strtoupper($filterArg->value->name->toString());
                    if ($constName === 'FILTER_VALIDATE_IP') {
                        $hasNoPriv = $optionsArg !== null && $this->exprReferencesConst($optionsArg->value, 'FILTER_FLAG_NO_PRIV_RANGE');
                        $hasNoRes = $optionsArg !== null && $this->exprReferencesConst($optionsArg->value, 'FILTER_FLAG_NO_RES_RANGE');
                        if ($hasNoPriv && $hasNoRes) {
                            $rem = $inner['mask'] & TaintState::NUMERIC;

                            return $rem === TaintState::NONE
                                ? ['source' => null, 'mask' => TaintState::NONE]
                                : ['source' => $inner['source'], 'mask' => $rem];
                        }

                        // Without both NO_PRIV_RANGE and NO_RES_RANGE, loopback/metadata IPs remain SSRF-tainted!
                        $rem = $inner['mask'] & (TaintState::SSRF | TaintState::NUMERIC);

                        return $rem === TaintState::NONE
                            ? ['source' => null, 'mask' => TaintState::NONE]
                            : ['source' => $inner['source'], 'mask' => $rem];
                    }
                    if (in_array($constName, self::NUMERIC_VALIDATING_FILTERS, true)) {
                        $rem = $inner['mask'] & TaintState::NUMERIC;

                        return $rem === TaintState::NONE
                            ? ['source' => null, 'mask' => TaintState::NONE]
                            : ['source' => $inner['source'], 'mask' => $rem];
                    }
                    if (in_array($constName, self::FULL_VALIDATING_FILTERS, true)) {
                        return ['source' => null, 'mask' => TaintState::NONE];
                    }
                }

                return $inner;
            }

            // Re-taint HTML when decoding escaped entities (never re-taint NUMERIC-only values like intval())
            if (in_array($fn, ['html_entity_decode', 'htmlspecialchars_decode'], true)) {
                $strArg = self::resolveNamedArg($args, 0, 'string');
                if ($strArg === null) {
                    return ['source' => null, 'mask' => TaintState::NONE];
                }
                $inner = $this->evaluateTaint($strArg->value, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
                if ($inner['source'] !== null) {
                    if (($inner['mask'] & TaintState::ALL_INJECTION) === 0) {
                        return $inner;
                    }

                    return ['source' => $inner['source'], 'mask' => $inner['mask'] | TaintState::HTML];
                }

                return ['source' => null, 'mask' => TaintState::NONE];
            }

            // Sink-specific sanitizers
            $clearMask = TaintState::clearMaskForFunction($fn);
            if ($clearMask !== TaintState::NONE) {
                $argTaint = $this->mergeArgsTaint($args, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
                if ($argTaint['source'] === null) {
                    return ['source' => null, 'mask' => TaintState::NONE];
                }
                $remaining = $argTaint['mask'] & ~$clearMask;

                return $remaining === TaintState::NONE
                    ? ['source' => null, 'mask' => TaintState::NONE]
                    : ['source' => $argTaint['source'], 'mask' => $remaining];
            }

            if (in_array($fn, self::TAINT_PRESERVING_FUNCTIONS, true)) {
                return $this->mergeArgsTaint($args, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
            }
        }

        return ['source' => null, 'mask' => TaintState::NONE];
    }

    /**
     * Checks whether an expression is safe for HTML output (escaped via htmlspecialchars/e/intval).
     */
    public function isHtmlEscaped(Expr $expr): bool
    {
        if (
            $expr instanceof String_
            || $expr instanceof Node\Scalar\Int_
            || $expr instanceof Node\Scalar\Float_
            || $expr instanceof Cast\Int_
            || $expr instanceof Cast\Double
            || $expr instanceof Cast\Bool_
        ) {
            return true;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return in_array(strtolower($expr->name->toString()), self::HTML_SANITIZERS, true);
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            $cls = strtolower($expr->class->getLast());
            $m = strtolower($expr->name->toString());

            return ($cls === 'purifier' && $m === 'clean');
        }

        return false;
    }

    /**
     * @param array<string, bool> $sqlVars
     */
    public function expressionLooksLikeSql(Expr $expr, array $sqlVars = []): bool
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            return isset($sqlVars[$expr->name]);
        }

        $texts = [];
        $this->collectLiteralStrings($expr, $texts);
        if ($texts === []) {
            return false;
        }

        return preg_match('/\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|FROM|WHERE|ORDER\s+BY)\b/i', implode(' ', $texts)) === 1;
    }

    /**
     * Evaluates flattened Concat / InterpolatedString parts while clearing ONLY `TaintState::SSRF`
     * on `urlencode()`/`rawurlencode()` segments that appear after an untainted origin + path/query boundary.
     *
     * @param list<Node> $parts
     * @param array<string, string> $taintedVars
     * @param array<string, int> $taintedMasks
     * @param array<string, bool> $requestVars
     * @return array{source: ?string, mask: int}
     */
    private function evaluateConcatParts(
        array $parts,
        array $taintedVars,
        array $taintedMasks,
        array $requestVars,
        bool $ignoreExternalSources
    ): array {
        $acc = ['source' => null, 'mask' => TaintState::NONE];
        $prefixPreview = '';
        $prefixSsrfUntainted = true;

        foreach ($parts as $part) {
            if ($part instanceof String_) {
                $prefixPreview .= $part->value;
                continue;
            }
            if ($part instanceof InterpolatedStringPart) {
                $prefixPreview .= $part->value;
                continue;
            }
            if (!$part instanceof Expr) {
                continue;
            }

            $partEval = $this->evaluateTaint($part, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources);
            if ($partEval['source'] !== null && $partEval['mask'] !== TaintState::NONE) {
                $isUrlEncoded = self::isUrlEncodeCall($part)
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

            $acc = $this->mergeTaints($acc, $partEval);
        }

        return $acc;
    }

    /**
     * @param list<array<string, mixed>> $scopes
     * @param list<Node> $stmts
     * @param array<string, mixed> $outerScope
     */
    private function appendNestedClosures(
        array &$scopes,
        array $stmts,
        ?string $className,
        array $outerScope
    ): void {
        $finder = new NodeFinder();
        $closures = [];
        $this->findDirectClosures($stmts, $closures);

        /** @var array<string, string> $outerEndTainted */
        $outerEndTainted = $outerScope['allTaintedVars'] ?? $outerScope['taintedVars'] ?? [];
        /** @var array<string, int> $outerEndMasks */
        $outerEndMasks = $outerScope['taintedMasks'] ?? [];
        /** @var array<string, bool> $outerRequestVars */
        $outerRequestVars = $outerScope['requestVars'] ?? [];

        $hasThisTaint = false;
        foreach ($outerEndTainted as $k => $_src) {
            if (str_starts_with($k, '$this->')) {
                $hasThisTaint = true;
                break;
            }
        }

        foreach ($closures as $closure) {
            if (!$closure instanceof Closure && !$closure instanceof ArrowFunction) {
                continue;
            }
            [$params, $reqVars] = $this->extractParamMetadata($closure->getParams());

            $bodyStmts = $closure instanceof ArrowFunction
                ? [new Return_($closure->expr, $closure->expr->getAttributes())]
                : $closure->stmts;

            if ($bodyStmts === []) {
                continue;
            }

            $shouldAnalyze = $params !== []
                || $reqVars !== []
                || ($closure instanceof Closure && ($closure->uses !== [] || (!$closure->static && $hasThisTaint)))
                || ($closure instanceof ArrowFunction && ($outerEndTainted !== [] || $outerRequestVars !== []))
                || $this->bodyUsesSuperglobalOrRequest($bodyStmts, $finder);

            if (!$shouldAnalyze) {
                // Still recurse in case an inner closure has its own params/superglobals (with empty outer state)
                $this->appendNestedClosures($scopes, $bodyStmts, $className, [
                    'allTaintedVars' => [],
                    'taintedVars' => [],
                    'taintedMasks' => [],
                    'requestVars' => [],
                    'stmtSnapshots' => [],
                ]);
                continue;
            }

            $snap = $this->snapshotForNode($closure, $outerScope);
            $snapTainted = $snap['tainted'];
            $snapMasks = $snap['masks'];

            $seedTainted = [];
            $seedMasks = [];
            $seedReqVars = $reqVars;

            if ($closure instanceof ArrowFunction) {
                $seedTainted = $snapTainted;
                $seedMasks = $snapMasks;
                $seedReqVars = $outerRequestVars;
                // Unset any outer variables (and their $param->prop DTO fields) shadowed by arrow params
                foreach ($params as $pName) {
                    unset($seedTainted[$pName], $seedMasks[$pName], $seedReqVars[$pName]);
                    $dtoPrefix = '$' . $pName . '->';
                    foreach (array_keys($seedTainted) as $k) {
                        if (str_starts_with($k, $dtoPrefix)) {
                            unset($seedTainted[$k], $seedMasks[$k]);
                        }
                    }
                }
                $seedReqVars = array_merge($seedReqVars, $reqVars);
            } else {
                // Non-static closures inherit $this->prop taint from enclosing scope
                if (!$closure->static) {
                    foreach ($snapTainted as $k => $src) {
                        if (str_starts_with($k, '$this->')) {
                            $seedTainted[$k] = $src;
                            $seedMasks[$k] = $snapMasks[$k] ?? TaintState::ALL;
                        }
                    }
                }
                foreach ($closure->uses as $useVar) {
                    if ($useVar->var instanceof Variable && is_string($useVar->var->name)) {
                        $uName = $useVar->var->name;
                        if (in_array($uName, $params, true)) {
                            continue;
                        }
                        if (isset($snapTainted[$uName])) {
                            $seedTainted[$uName] = $snapTainted[$uName];
                            $seedMasks[$uName] = $snapMasks[$uName] ?? TaintState::ALL;
                        }
                        $dtoPrefix = '$' . $uName . '->';
                        foreach ($snapTainted as $k => $src) {
                            if (str_starts_with($k, $dtoPrefix)) {
                                $seedTainted[$k] = $src;
                                $seedMasks[$k] = $snapMasks[$k] ?? TaintState::ALL;
                            }
                        }
                        if ($useVar->byRef) {
                            if (isset($outerEndTainted[$uName])) {
                                $seedTainted[$uName] = $seedTainted[$uName] ?? $outerEndTainted[$uName];
                                $seedMasks[$uName] = ($seedMasks[$uName] ?? TaintState::NONE) | ($outerEndMasks[$uName] ?? TaintState::ALL);
                            }
                            foreach ($outerEndTainted as $k => $src) {
                                if (str_starts_with($k, $dtoPrefix)) {
                                    $seedTainted[$k] = $seedTainted[$k] ?? $src;
                                    $seedMasks[$k] = ($seedMasks[$k] ?? TaintState::NONE) | ($outerEndMasks[$k] ?? TaintState::ALL);
                                }
                            }
                        }
                        if (isset($outerRequestVars[$uName])) {
                            $seedReqVars[$uName] = true;
                        }
                    }
                }
            }

            $closureScope = $this->buildScope(
                null,
                $className,
                $closure,
                $bodyStmts,
                $params,
                $seedReqVars,
                $seedTainted,
                $seedMasks
            );
            $scopes[] = $closureScope;

            // Recurse so doubly-nested closures inherit taint from their immediate enclosing closure
            $this->appendNestedClosures($scopes, $bodyStmts, $className, $closureScope);
        }
    }

    /**
     * Collects direct child Closure/ArrowFunction nodes without descending into nested closures,
     * anonymous classes, or nested functions (which are handled by their own scope recursion).
     *
     * @param list<Node> $nodes
     * @param list<Closure|ArrowFunction> $out
     */
    private function findDirectClosures(array $nodes, array &$out): void
    {
        foreach ($nodes as $node) {
            if ($node instanceof Closure || $node instanceof ArrowFunction) {
                $out[] = $node;
                continue;
            }
            if ($node instanceof ClassLike || $node instanceof Function_) {
                continue;
            }
            foreach ($node->getSubNodeNames() as $subName) {
                $sub = $node->$subName;
                if ($sub instanceof Node) {
                    $this->findDirectClosures([$sub], $out);
                } elseif (is_array($sub)) {
                    $subNodes = [];
                    foreach ($sub as $item) {
                        if ($item instanceof Node) {
                            $subNodes[] = $item;
                        }
                    }
                    if ($subNodes !== []) {
                        $this->findDirectClosures($subNodes, $out);
                    }
                }
            }
        }
    }

    /**
     * @param list<Node> $stmts
     */
    private function bodyUsesSuperglobalOrRequest(array $stmts, NodeFinder $finder): bool
    {
        return $finder->findFirst($stmts, static function (Node $n): bool {
            if ($n instanceof Variable && is_string($n->name)) {
                return in_array($n->name, self::SUPERGLOBALS, true)
                    || in_array(strtolower($n->name), ['request', 'req'], true);
            }
            if ($n instanceof FuncCall && $n->name instanceof Name) {
                $fn = strtolower($n->name->toString());

                return $fn === 'request' || $fn === 'file_get_contents';
            }
            if ($n instanceof StaticCall && $n->class instanceof Name) {
                return strtolower($n->class->getLast()) === 'request';
            }

            return false;
        }) !== null;
    }

    private function implementsMessageComponentInterface(ClassLike $classLike): bool
    {
        if (!$classLike instanceof Class_) {
            return false;
        }

        foreach ($classLike->implements as $iface) {
            $resolved = strtolower(PhpSymbolIndex::resolvedName($iface));
            $lastSlash = strrpos($resolved, '\\');
            $short = $lastSlash !== false ? substr($resolved, $lastSlash + 1) : $resolved;
            if ($short === 'messagecomponentinterface') {
                return true;
            }
        }

        return false;
    }

    private function isExecutableTopLevelStmt(Node $stmt): bool
    {
        if (
            $stmt instanceof ClassLike
            || $stmt instanceof Function_
            || $stmt instanceof Use_
            || $stmt instanceof GroupUse
            || $stmt instanceof Nop
        ) {
            return false;
        }
        if ($stmt instanceof Declare_ && $stmt->stmts === null) {
            return false;
        }

        return true;
    }

    /**
     * @param list<Node\Param> $paramNodes
     * @return array{0: list<string>, 1: array<string, bool>}
     */
    private function extractParamMetadata(array $paramNodes): array
    {
        $params = [];
        $requestVars = [];

        foreach ($paramNodes as $param) {
            if (!$param->var instanceof Variable || !is_string($param->var->name)) {
                continue;
            }
            $name = $param->var->name;
            $params[] = $name;

            $typeName = PhpSymbolIndex::extractTypeName($param->type);
            if ($typeName !== null) {
                $lastSlash = strrpos($typeName, '\\');
                $short = strtolower($lastSlash !== false ? substr($typeName, $lastSlash + 1) : $typeName);
                if (in_array($short, self::REQUEST_TYPE_HINTS, true) || str_ends_with($short, 'request')) {
                    $requestVars[$name] = true;
                }
            }
        }

        return [$params, $requestVars];
    }

    /**
     * Statement-sequential flow-sensitive scope analyzer: processes assignments, concats,
     * foreach bindings, branches, and allowlist guards in source order, recording pre-statement
     * taint snapshots so `taintSourceForScope()` reflects taint at each expression's exact location.
     *
     * @param list<Node> $stmts
     * @param list<string> $params
     * @param array<string, bool> $requestVars
     * @param array<string, string> $seedTainted
     * @param array<string, int> $seedMasks
     * @return array{
     *   name: ?string,
     *   className: ?string,
     *   node: ?Node,
     *   stmts: list<Node>,
     *   params: list<string>,
     *   requestVars: array<string, bool>,
     *   taintedVars: array<string, string>,
     *   allTaintedVars: array<string, string>,
     *   taintedMasks: array<string, int>,
     *   stmtSnapshots: list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}>,
     *   sqlVars: array<string, bool>,
     *   varExprs: array<string, Expr>
     * }
     */
    private function buildScope(
        ?string $name,
        ?string $className,
        ?Node $node,
        array $stmts,
        array $params,
        array $requestVars,
        array $seedTainted = [],
        array $seedMasks = []
    ): array {
        $tainted = $seedTainted;
        $masks = $seedMasks;
        $sqlVars = [];
        $varExprs = [];
        $snapshots = [];
        $snapshotIndex = [];
        $everTainted = $seedTainted !== [];

        $this->walkStatements(
            $stmts,
            $tainted,
            $masks,
            $sqlVars,
            $varExprs,
            $requestVars,
            $snapshots,
            $snapshotIndex,
            $everTainted
        );

        // `taintedVars` holds variables retaining ANY injection taint bit (so clearing HTML via
        // htmlspecialchars() preserves SQL/PATH/SHELL taint instead of dropping the variable).
        $injectionTainted = [];
        foreach ($tainted as $var => $src) {
            $m = $masks[$var] ?? TaintState::ALL;
            if (($m & TaintState::ALL_INJECTION) !== 0) {
                $injectionTainted[$var] = $src;
            }
        }

        return [
            'name' => $name,
            'className' => $className,
            'node' => $node,
            'stmts' => $stmts,
            'params' => $params,
            'requestVars' => $requestVars,
            'taintedVars' => $injectionTainted,
            'allTaintedVars' => $tainted,
            'taintedMasks' => $masks,
            'stmtSnapshots' => $everTainted ? $snapshots : [],
            'sqlVars' => $sqlVars,
            'varExprs' => $varExprs,
        ];
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $sqlVars
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $requestVars
     * @param list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}> $snapshots
     * @param array<string, int> $snapshotIndex
     */
    private function walkStatements(
        array $stmts,
        array &$tainted,
        array &$masks,
        array &$sqlVars,
        array &$varExprs,
        array $requestVars,
        array &$snapshots,
        array &$snapshotIndex,
        bool &$everTainted
    ): void {
        foreach ($stmts as $stmt) {
            if ($tainted !== []) {
                $everTainted = true;
            }
            $this->recordSnapshot($stmt, $tainted, $masks, $snapshots, $snapshotIndex);

            if ($stmt instanceof Expression) {
                $this->processExprStatement($stmt->expr, $tainted, $masks, $sqlVars, $varExprs, $requestVars);
                if ($tainted !== []) {
                    $everTainted = true;
                }
                continue;
            }

            if ($stmt instanceof Foreach_) {
                $baseTainted = $tainted;
                $baseMasks = $masks;
                $iterTaint = $this->evaluateTaint($stmt->expr, $baseTainted, $baseMasks, $requestVars);

                $loopTainted = $baseTainted;
                $loopMasks = $baseMasks;
                $this->bindForeachVars($stmt, $iterTaint, $loopTainted, $loopMasks);
                if ($loopTainted !== []) {
                    $everTainted = true;
                }

                $this->walkStatements($stmt->stmts, $loopTainted, $loopMasks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);

                $joinedTainted = $baseTainted;
                $joinedMasks = $baseMasks;
                $this->mergeScopeState($joinedTainted, $joinedMasks, $loopTainted, $loopMasks);

                // Second pass if loop body introduced new taint so back-edge snapshots see loop-carried taint
                if ($this->stateGrew($baseTainted, $baseMasks, $joinedTainted, $joinedMasks)) {
                    $pass2T = $joinedTainted;
                    $pass2M = $joinedMasks;
                    $iter2 = $this->evaluateTaint($stmt->expr, $pass2T, $pass2M, $requestVars);
                    $this->bindForeachVars($stmt, $iter2, $pass2T, $pass2M);
                    $this->walkStatements($stmt->stmts, $pass2T, $pass2M, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
                    $this->mergeScopeState($joinedTainted, $joinedMasks, $pass2T, $pass2M);
                }

                $tainted = $joinedTainted;
                $masks = $joinedMasks;
                continue;
            }

            if ($stmt instanceof If_) {
                // Process assignments inside `if ($x = $_GET['q'])` condition before branching
                $this->processConditionAssignments($stmt->cond, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, false);
                if ($tainted !== []) {
                    $everTainted = true;
                }

                $baseTainted = $tainted;
                $baseMasks = $masks;

                $negatedGuardedVar = $this->extractAllowlistGuardedVar($stmt, $baseTainted, $baseMasks, $requestVars);
                $positiveGuardedVar = $this->extractAllowlistCheckedVar($stmt->cond, false, $baseTainted, $baseMasks, $requestVars);

                $liveStates = [];

                // 1. Primary `if` branch (do NOT apply negated guard kill inside the terminating body!)
                $ifTainted = $baseTainted;
                $ifMasks = $baseMasks;
                if ($positiveGuardedVar !== null) {
                    unset($ifTainted[$positiveGuardedVar], $ifMasks[$positiveGuardedVar]);
                }
                $this->walkStatements($stmt->stmts, $ifTainted, $ifMasks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
                if (!$this->branchAlwaysTerminates($stmt->stmts)) {
                    $liveStates[] = [$ifTainted, $ifMasks];
                }

                // 2. Each `elseif` branch evaluates its condition sequentially if prior branches were false
                $condBaseT = $baseTainted;
                $condBaseM = $baseMasks;
                foreach ($stmt->elseifs as $elseif) {
                    if ($elseif instanceof ElseIf_) {
                        $this->recordSnapshot($elseif, $condBaseT, $condBaseM, $snapshots, $snapshotIndex);
                        $this->processConditionAssignments($elseif->cond, $condBaseT, $condBaseM, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, false);
                        if ($condBaseT !== []) {
                            $everTainted = true;
                        }
                        $eiTainted = $condBaseT;
                        $eiMasks = $condBaseM;
                        $eiPosGuard = $this->extractAllowlistCheckedVar($elseif->cond, false, $condBaseT, $condBaseM, $requestVars);
                        if ($eiPosGuard !== null) {
                            unset($eiTainted[$eiPosGuard], $eiMasks[$eiPosGuard]);
                        }
                        $this->walkStatements($elseif->stmts, $eiTainted, $eiMasks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
                        if (!$this->branchAlwaysTerminates($elseif->stmts)) {
                            $liveStates[] = [$eiTainted, $eiMasks];
                        }
                    }
                }

                // 3. `else` branch OR implicit fallthrough when no `else` exists
                if ($stmt->else instanceof Else_) {
                    $elseTainted = $condBaseT;
                    $elseMasks = $condBaseM;
                    if ($stmt->elseifs === []) {
                        $negIfCondVar = $this->extractAllowlistCheckedVar($stmt->cond, true, $baseTainted, $baseMasks, $requestVars);
                        if ($negIfCondVar !== null) {
                            unset($elseTainted[$negIfCondVar], $elseMasks[$negIfCondVar]);
                        }
                    }
                    $this->walkStatements($stmt->else->stmts, $elseTainted, $elseMasks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
                    if (!$this->branchAlwaysTerminates($stmt->else->stmts)) {
                        $liveStates[] = [$elseTainted, $elseMasks];
                    }
                } else {
                    $fallTainted = $condBaseT;
                    $fallMasks = $condBaseM;
                    if ($negatedGuardedVar !== null && $stmt->elseifs === []) {
                        unset($fallTainted[$negatedGuardedVar], $fallMasks[$negatedGuardedVar]);
                    }
                    $liveStates[] = [$fallTainted, $fallMasks];
                }

                // Exhaustive branch join: taint survives only if at least one live branch retains it
                if ($liveStates !== []) {
                    $joinedT = [];
                    $joinedM = [];
                    foreach ($liveStates as [$sT, $sM]) {
                        $this->mergeScopeState($joinedT, $joinedM, $sT, $sM);
                    }
                    $tainted = $joinedT;
                    $masks = $joinedM;
                } elseif ($negatedGuardedVar !== null) {
                    unset($tainted[$negatedGuardedVar], $masks[$negatedGuardedVar]);
                }

                if ($tainted !== []) {
                    $everTainted = true;
                }
                continue;
            }

            if ($stmt instanceof Switch_) {
                $this->processConditionAssignments($stmt->cond, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, false);
                $baseTainted = $tainted;
                $baseMasks = $masks;
                $hasDefault = false;
                $liveStates = [];
                $currT = $baseTainted;
                $currM = $baseMasks;
                $caseCount = count($stmt->cases);

                foreach ($stmt->cases as $idx => $case) {
                    if ($case->cond === null) {
                        $hasDefault = true;
                    }
                    if ($case->stmts === []) {
                        // Empty `default:` (at end or falling through) or empty final case MUST push live state!
                        if ($case->cond === null || $idx === $caseCount - 1) {
                            $liveStates[] = [$currT, $currM];
                        }
                        continue;
                    }
                    $this->walkStatements($case->stmts, $currT, $currM, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);

                    if ($this->branchAlwaysTerminates($case->stmts)) {
                        $currT = $baseTainted;
                        $currM = $baseMasks;
                    } elseif ($this->caseEndsWithBreak($case->stmts) || $idx === $caseCount - 1) {
                        $liveStates[] = [$currT, $currM];
                        $currT = $baseTainted;
                        $currM = $baseMasks;
                    } else {
                        // Non-breaking fallthrough into next case; next case may also be entered directly from $base
                        $this->mergeScopeState($currT, $currM, $baseTainted, $baseMasks);
                    }
                }

                if (!$hasDefault) {
                    $liveStates[] = [$baseTainted, $baseMasks];
                }

                if ($liveStates !== []) {
                    $joinedT = [];
                    $joinedM = [];
                    foreach ($liveStates as [$sT, $sM]) {
                        $this->mergeScopeState($joinedT, $joinedM, $sT, $sM);
                    }
                    $tainted = $joinedT;
                    $masks = $joinedM;
                }

                if ($tainted !== []) {
                    $everTainted = true;
                }
                continue;
            }

            if ($stmt instanceof TryCatch) {
                $baseTainted = $tainted;
                $baseMasks = $masks;

                $tryT = $baseTainted;
                $tryM = $baseMasks;
                $this->walkStatements($stmt->stmts, $tryT, $tryM, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);

                $liveStates = [];
                if (!$this->branchAlwaysTerminates($stmt->stmts)) {
                    $liveStates[] = [$tryT, $tryM];
                }

                // Accumulate ALL taint reachable upon exiting `try` OR any `catch` (INCLUDING terminating return/throw paths)
                // so `finally` always observes taint assigned before a `return` or `throw`!
                $allExitT = [];
                $allExitM = [];
                $this->mergeScopeState($allExitT, $allExitM, $tryT, $tryM);

                // Any catch block may run either before or after statements in try
                $catchEntryT = $baseTainted;
                $catchEntryM = $baseMasks;
                $this->mergeScopeState($catchEntryT, $catchEntryM, $tryT, $tryM);

                foreach ($stmt->catches as $catch) {
                    $cT = $catchEntryT;
                    $cM = $catchEntryM;
                    $this->walkStatements($catch->stmts, $cT, $cM, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
                    $this->mergeScopeState($allExitT, $allExitM, $cT, $cM);
                    if (!$this->branchAlwaysTerminates($catch->stmts)) {
                        $liveStates[] = [$cT, $cM];
                    }
                }

                if ($liveStates !== []) {
                    $normalT = [];
                    $normalM = [];
                    foreach ($liveStates as [$sT, $sM]) {
                        $this->mergeScopeState($normalT, $normalM, $sT, $sM);
                    }
                } else {
                    $normalT = $baseTainted;
                    $normalM = $baseMasks;
                }

                if ($stmt->finally !== null) {
                    $finallyT = $allExitT;
                    $finallyM = $allExitM;
                    if ($finallyT !== []) {
                        $everTainted = true;
                    }
                    $this->walkStatements($stmt->finally->stmts, $finallyT, $finallyM, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);

                    if ($liveStates !== [] && ($allExitT !== $normalT || $allExitM !== $normalM)) {
                        // Compute post-TryCatch continuation state from non-terminating paths only
                        $postT = $normalT;
                        $postM = $normalM;
                        $dummySnapshots = [];
                        $dummyIdx = [];
                        $dummyEver = false;
                        $this->walkStatements($stmt->finally->stmts, $postT, $postM, $sqlVars, $varExprs, $requestVars, $dummySnapshots, $dummyIdx, $dummyEver);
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

                if ($tainted !== []) {
                    $everTainted = true;
                }
                continue;
            }

            if ($stmt instanceof For_) {
                foreach ($stmt->init as $initExpr) {
                    $this->recordSnapshot($initExpr, $tainted, $masks, $snapshots, $snapshotIndex);
                    $this->processExprStatement($initExpr, $tainted, $masks, $sqlVars, $varExprs, $requestVars);
                }
                foreach ($stmt->cond as $condExpr) {
                    $this->processConditionAssignments($condExpr, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, false);
                }
                if ($tainted !== []) {
                    $everTainted = true;
                }

                $baseTainted = $tainted;
                $baseMasks = $masks;
                $loopT = $baseTainted;
                $loopM = $baseMasks;

                $this->walkStatements($stmt->stmts, $loopT, $loopM, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
                foreach ($stmt->loop as $loopExpr) {
                    $this->recordSnapshot($loopExpr, $loopT, $loopM, $snapshots, $snapshotIndex);
                    $this->processExprStatement($loopExpr, $loopT, $loopM, $sqlVars, $varExprs, $requestVars);
                }
                foreach ($stmt->cond as $condExpr) {
                    $this->processConditionAssignments($condExpr, $loopT, $loopM, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, false);
                }

                $joinedT = $baseTainted;
                $joinedM = $baseMasks;
                $this->mergeScopeState($joinedT, $joinedM, $loopT, $loopM);

                if ($this->stateGrew($baseTainted, $baseMasks, $joinedT, $joinedM)) {
                    $pass2T = $joinedT;
                    $pass2M = $joinedM;
                    $this->walkStatements($stmt->stmts, $pass2T, $pass2M, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
                    foreach ($stmt->loop as $loopExpr) {
                        $this->recordSnapshot($loopExpr, $pass2T, $pass2M, $snapshots, $snapshotIndex);
                        $this->processExprStatement($loopExpr, $pass2T, $pass2M, $sqlVars, $varExprs, $requestVars);
                    }
                    foreach ($stmt->cond as $condExpr) {
                        $this->processConditionAssignments($condExpr, $pass2T, $pass2M, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, false);
                    }
                    $this->mergeScopeState($joinedT, $joinedM, $pass2T, $pass2M);
                }

                $tainted = $joinedT;
                $masks = $joinedM;
                continue;
            }

            if ($stmt instanceof While_) {
                $this->processConditionAssignments($stmt->cond, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, false);
                if ($tainted !== []) {
                    $everTainted = true;
                }

                $baseTainted = $tainted;
                $baseMasks = $masks;
                $loopT = $baseTainted;
                $loopM = $baseMasks;

                $this->walkStatements($stmt->stmts, $loopT, $loopM, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
                $this->processConditionAssignments($stmt->cond, $loopT, $loopM, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, false);

                $joinedT = $baseTainted;
                $joinedM = $baseMasks;
                $this->mergeScopeState($joinedT, $joinedM, $loopT, $loopM);

                if ($this->stateGrew($baseTainted, $baseMasks, $joinedT, $joinedM)) {
                    $pass2T = $joinedT;
                    $pass2M = $joinedM;
                    $this->walkStatements($stmt->stmts, $pass2T, $pass2M, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
                    $this->processConditionAssignments($stmt->cond, $pass2T, $pass2M, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, false);
                    $this->mergeScopeState($joinedT, $joinedM, $pass2T, $pass2M);
                }

                $tainted = $joinedT;
                $masks = $joinedM;
                continue;
            }

            if ($stmt instanceof Do_) {
                $baseTainted = $tainted;
                $baseMasks = $masks;
                $loopT = $baseTainted;
                $loopM = $baseMasks;

                $this->walkStatements($stmt->stmts, $loopT, $loopM, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
                $this->processConditionAssignments($stmt->cond, $loopT, $loopM, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, false);

                if ($this->stateGrew($baseTainted, $baseMasks, $loopT, $loopM)) {
                    $pass2T = $baseTainted;
                    $pass2M = $baseMasks;
                    $this->mergeScopeState($pass2T, $pass2M, $loopT, $loopM);
                    $this->walkStatements($stmt->stmts, $pass2T, $pass2M, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
                    $this->processConditionAssignments($stmt->cond, $pass2T, $pass2M, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, false);
                    $this->mergeScopeState($loopT, $loopM, $pass2T, $pass2M);
                }

                $tainted = $loopT;
                $masks = $loopM;
                continue;
            }

            if ($stmt instanceof Declare_ && $stmt->stmts !== null) {
                $this->walkStatements($stmt->stmts, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $everTainted);
            }
        }
    }

    /**
     * @param array{source: ?string, mask: int} $iterTaint
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     */
    private function bindForeachVars(Foreach_ $stmt, array $iterTaint, array &$tainted, array &$masks): void
    {
        if ($iterTaint['source'] !== null && $iterTaint['mask'] !== TaintState::NONE) {
            if ($stmt->keyVar instanceof Variable && is_string($stmt->keyVar->name)) {
                $tainted[$stmt->keyVar->name] = $iterTaint['source'];
                $masks[$stmt->keyVar->name] = $iterTaint['mask'];
            }
            if ($stmt->valueVar instanceof Variable && is_string($stmt->valueVar->name)) {
                $tainted[$stmt->valueVar->name] = $iterTaint['source'];
                $masks[$stmt->valueVar->name] = $iterTaint['mask'];
            } elseif ($stmt->valueVar instanceof Array_ || $stmt->valueVar instanceof List_) {
                foreach ($stmt->valueVar->items as $item) {
                    if ($item !== null && $item->value instanceof Variable && is_string($item->value->name)) {
                        $tainted[$item->value->name] = $iterTaint['source'];
                        $masks[$item->value->name] = $iterTaint['mask'];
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
    private function recordSnapshot(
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
            $this->mergeScopeState($snapshots[$idx]['tainted'], $snapshots[$idx]['masks'], $tainted, $masks);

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
     * @param array<string, string> $baseTainted
     * @param array<string, int> $baseMasks
     * @param array<string, string> $nextTainted
     * @param array<string, int> $nextMasks
     */
    private function stateGrew(array $baseTainted, array $baseMasks, array $nextTainted, array $nextMasks): bool
    {
        foreach ($nextTainted as $var => $_src) {
            $nextM = $nextMasks[$var] ?? TaintState::ALL;
            $baseM = isset($baseTainted[$var]) ? ($baseMasks[$var] ?? TaintState::ALL) : TaintState::NONE;
            if (($nextM & ~$baseM) !== 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Walks a condition expression (e.g. `if ($x = $_GET['q'])`, `while ($row = ...)`, `elseif (...)`)
     * to apply side-effect assignments in evaluation order without descending into nested closures.
     *
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $sqlVars
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $requestVars
     * @param list<array{startPos: int, endPos: int, startLine: int, endLine: int, tainted: array<string, string>, masks: array<string, int>}> $snapshots
     * @param array<string, int> $snapshotIndex
     */
    private function processConditionAssignments(
        Node $node,
        array &$tainted,
        array &$masks,
        array &$sqlVars,
        array &$varExprs,
        array $requestVars,
        array &$snapshots,
        array &$snapshotIndex,
        bool $conditional
    ): void {
        if ($node instanceof Closure || $node instanceof ArrowFunction || $node instanceof ClassLike || $node instanceof Function_) {
            return;
        }

        if ($node instanceof ErrorSuppress) {
            $this->processConditionAssignments($node->expr, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $conditional);

            return;
        }

        if ($node instanceof Assign || $node instanceof AssignConcat || $node instanceof AssignCoalesce) {
            if ($conditional) {
                $tmpT = $tainted;
                $tmpM = $masks;
                $this->processExprStatement($node, $tmpT, $tmpM, $sqlVars, $varExprs, $requestVars);
                $this->mergeScopeState($tainted, $masks, $tmpT, $tmpM);
            } else {
                $this->processExprStatement($node, $tainted, $masks, $sqlVars, $varExprs, $requestVars);
            }

            return;
        }

        if ($node instanceof BooleanAnd || $node instanceof BooleanOr || $node instanceof LogicalAnd || $node instanceof LogicalOr || $node instanceof Coalesce) {
            $this->processConditionAssignments($node->left, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $conditional);
            $this->recordSnapshot($node->right, $tainted, $masks, $snapshots, $snapshotIndex);
            $this->processConditionAssignments($node->right, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, true);

            return;
        }

        if ($node instanceof Ternary) {
            $this->processConditionAssignments($node->cond, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $conditional);
            if ($node->if !== null) {
                $this->processConditionAssignments($node->if, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, true);
            }
            $this->processConditionAssignments($node->else, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, true);

            return;
        }

        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $this->processConditionAssignments($sub, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $conditional);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->processConditionAssignments($item, $tainted, $masks, $sqlVars, $varExprs, $requestVars, $snapshots, $snapshotIndex, $conditional);
                    }
                }
            }
        }
    }

    /**
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $sqlVars
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $requestVars
     */
    private function processExprStatement(
        Expr $expr,
        array &$tainted,
        array &$masks,
        array &$sqlVars,
        array &$varExprs,
        array $requestVars
    ): void {
        while ($expr instanceof ErrorSuppress) {
            $expr = $expr->expr;
        }

        // Standalone guard call: abort_unless(in_array($x, [...], true), 400);
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            $args = self::safeArgs($expr);
            if ($fn === 'abort_unless' && isset($args[0])) {
                $var = $this->extractAllowlistCheckedVar($args[0]->value, false, $tainted, $masks, $requestVars);
                if ($var !== null) {
                    unset($tainted[$var], $masks[$var]);
                }
            } elseif ($fn === 'abort_if' && isset($args[0])) {
                $var = $this->extractAllowlistCheckedVar($args[0]->value, true, $tainted, $masks, $requestVars);
                if ($var !== null) {
                    unset($tainted[$var], $masks[$var]);
                }
            }
        }

        // Accumulating assignments: `.=` and `??=` on Variable, PropertyFetch, or ArrayDimFetch
        if ($expr instanceof AssignConcat || $expr instanceof AssignCoalesce) {
            $unwrappedRhs = $expr->expr;
            while ($unwrappedRhs instanceof ErrorSuppress) {
                $unwrappedRhs = $unwrappedRhs->expr;
            }
            if ($unwrappedRhs instanceof Assign || $unwrappedRhs instanceof AssignConcat || $unwrappedRhs instanceof AssignCoalesce) {
                $this->processExprStatement($unwrappedRhs, $tainted, $masks, $sqlVars, $varExprs, $requestVars);
            }

            $rhs = $this->evaluateTaint($expr->expr, $tainted, $masks, $requestVars);
            if ($expr->var instanceof Variable && is_string($expr->var->name)) {
                $varName = $expr->var->name;
                if ($rhs['source'] !== null && $rhs['mask'] !== TaintState::NONE) {
                    $tainted[$varName] = $tainted[$varName] ?? $rhs['source'];
                    $masks[$varName] = ($masks[$varName] ?? TaintState::NONE) | $rhs['mask'];
                }
                if ($this->expressionLooksLikeSql($expr->expr, $sqlVars)) {
                    $sqlVars[$varName] = true;
                }
            } elseif ($expr->var instanceof PropertyFetch) {
                $propKey = $this->propertyKey($expr->var);
                if ($propKey !== null && $rhs['source'] !== null && $rhs['mask'] !== TaintState::NONE) {
                    $tainted[$propKey] = $tainted[$propKey] ?? $rhs['source'];
                    $masks[$propKey] = ($masks[$propKey] ?? TaintState::NONE) | $rhs['mask'];
                }
            } elseif ($expr->var instanceof ArrayDimFetch) {
                $root = $expr->var->var;
                while ($root instanceof ArrayDimFetch) {
                    $root = $root->var;
                }
                if ($root instanceof Variable && is_string($root->name)) {
                    if ($rhs['source'] !== null && $rhs['mask'] !== TaintState::NONE) {
                        $tainted[$root->name] = $tainted[$root->name] ?? $rhs['source'];
                        $masks[$root->name] = ($masks[$root->name] ?? TaintState::NONE) | $rhs['mask'];
                    }
                    if ($this->expressionLooksLikeSql($expr->expr, $sqlVars)) {
                        $sqlVars[$root->name] = true;
                    }
                } elseif ($root instanceof PropertyFetch) {
                    $propKey = $this->propertyKey($root);
                    if ($propKey !== null && $rhs['source'] !== null && $rhs['mask'] !== TaintState::NONE) {
                        $tainted[$propKey] = $tainted[$propKey] ?? $rhs['source'];
                        $masks[$propKey] = ($masks[$propKey] ?? TaintState::NONE) | $rhs['mask'];
                    }
                }
            }

            return;
        }

        if (!$expr instanceof Assign) {
            return;
        }

        // Handle chained assignments (`$b = $c = $_GET['y']` or `$b = @$c = $_GET['y']`) inner-first
        $unwrappedRhs = $expr->expr;
        while ($unwrappedRhs instanceof ErrorSuppress) {
            $unwrappedRhs = $unwrappedRhs->expr;
        }
        if ($unwrappedRhs instanceof Assign || $unwrappedRhs instanceof AssignConcat || $unwrappedRhs instanceof AssignCoalesce) {
            $this->processExprStatement($unwrappedRhs, $tainted, $masks, $sqlVars, $varExprs, $requestVars);
        }

        $rhs = $this->evaluateTaint($expr->expr, $tainted, $masks, $requestVars);

        // Simple variable assignment: $x = ... (reassignment OVERWRITES/KILLS previous taint!)
        if ($expr->var instanceof Variable && is_string($expr->var->name)) {
            $varName = $expr->var->name;
            $varExprs[$varName] = $expr->expr;

            if ($rhs['source'] !== null && $rhs['mask'] !== TaintState::NONE) {
                $tainted[$varName] = $rhs['source'];
                $masks[$varName] = $rhs['mask'];
            } else {
                unset($tainted[$varName], $masks[$varName]);
            }

            if ($this->expressionLooksLikeSql($expr->expr, $sqlVars)) {
                $sqlVars[$varName] = true;
            } else {
                unset($sqlVars[$varName]);
            }

            return;
        }

        // Array element write: $arr['k'] = $tainted; or $this->arr['k'] = $tainted;
        if ($expr->var instanceof ArrayDimFetch) {
            $root = $expr->var->var;
            while ($root instanceof ArrayDimFetch) {
                $root = $root->var;
            }
            if ($root instanceof Variable && is_string($root->name) && $rhs['source'] !== null && $rhs['mask'] !== TaintState::NONE) {
                $tainted[$root->name] = $tainted[$root->name] ?? $rhs['source'];
                $masks[$root->name] = ($masks[$root->name] ?? TaintState::NONE) | $rhs['mask'];
            } elseif ($root instanceof PropertyFetch && $rhs['source'] !== null && $rhs['mask'] !== TaintState::NONE) {
                $propKey = $this->propertyKey($root);
                if ($propKey !== null) {
                    $tainted[$propKey] = $tainted[$propKey] ?? $rhs['source'];
                    $masks[$propKey] = ($masks[$propKey] ?? TaintState::NONE) | $rhs['mask'];
                }
            }

            return;
        }

        // Destructuring: [$a, $b] = $tainted; or list($a, $b) = $tainted;
        if ($expr->var instanceof Array_ || $expr->var instanceof List_) {
            foreach ($expr->var->items as $item) {
                if ($item !== null && $item->value instanceof Variable && is_string($item->value->name)) {
                    if ($rhs['source'] !== null && $rhs['mask'] !== TaintState::NONE) {
                        $tainted[$item->value->name] = $rhs['source'];
                        $masks[$item->value->name] = $rhs['mask'];
                    } else {
                        unset($tainted[$item->value->name], $masks[$item->value->name]);
                    }
                }
            }

            return;
        }

        // Property write: $this->prop = $tainted; or $dto->prop = $tainted;
        if ($expr->var instanceof PropertyFetch) {
            $propKey = $this->propertyKey($expr->var);
            if ($propKey !== null) {
                if ($rhs['source'] !== null && $rhs['mask'] !== TaintState::NONE) {
                    $tainted[$propKey] = $rhs['source'];
                    $masks[$propKey] = $rhs['mask'];
                } else {
                    unset($tainted[$propKey], $masks[$propKey]);
                }
            }
        }
    }

    /**
     * Detects `if (!in_array($x, [...], true)) { return/throw/abort/exit; }` guard statements.
     *
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $requestVars
     */
    private function extractAllowlistGuardedVar(If_ $ifStmt, array $tainted, array $masks, array $requestVars): ?string
    {
        if (!$this->branchAlwaysTerminates($ifStmt->stmts)) {
            return null;
        }

        return $this->extractAllowlistCheckedVar($ifStmt->cond, true, $tainted, $masks, $requestVars);
    }

    /**
     * Extracts a variable validated against an untainted allowlist (`in_array`, `array_key_exists`, `isset($map[$k])`).
     * Requires haystack/map to be untainted, and requires `strict === true` for `in_array()` unless the haystack
     * is an inline literal array containing exclusively non-empty, non-numeric strings.
     *
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, bool> $requestVars
     */
    public function extractAllowlistCheckedVar(
        Expr $cond,
        bool $expectNegated,
        array $tainted = [],
        array $masks = [],
        array $requestVars = []
    ): ?string {
        $inner = $cond;
        if ($expectNegated) {
            if (!$cond instanceof Expr\BooleanNot) {
                return null;
            }
            $inner = $cond->expr;
        }

        if ($inner instanceof FuncCall && $inner->name instanceof Name && strtolower($inner->name->toString()) === 'in_array') {
            $args = self::safeArgs($inner);
            $needleArg = self::resolveNamedArg($args, 0, 'needle');
            $haystackArg = self::resolveNamedArg($args, 1, 'haystack');
            $strictArg = self::resolveNamedArg($args, 2, 'strict');

            if (
                $needleArg === null
                || $haystackArg === null
                || !$needleArg->value instanceof Variable
                || !is_string($needleArg->value->name)
            ) {
                return null;
            }

            // Haystack MUST be untainted (`in_array($x, $_POST['allowed'], true)` MUST NOT kill taint!)
            $hEval = $this->evaluateTaint($haystackArg->value, $tainted, $masks, $requestVars, false);
            if ($hEval['source'] !== null && $hEval['mask'] !== TaintState::NONE) {
                return null;
            }

            $isStrict = $strictArg !== null
                && $strictArg->value instanceof ConstFetch
                && strtolower($strictArg->value->name->toString()) === 'true';

            if (!$isStrict && !$this->isSafeNonStrictLiteralArray($haystackArg->value)) {
                return null;
            }

            return $needleArg->value->name;
        }

        if ($inner instanceof FuncCall && $inner->name instanceof Name && strtolower($inner->name->toString()) === 'array_key_exists') {
            $args = self::safeArgs($inner);
            $keyArg = self::resolveNamedArg($args, 0, 'key');
            $arrayArg = self::resolveNamedArg($args, 1, 'array');

            if (
                $keyArg === null
                || $arrayArg === null
                || !$keyArg->value instanceof Variable
                || !is_string($keyArg->value->name)
            ) {
                return null;
            }

            $arrEval = $this->evaluateTaint($arrayArg->value, $tainted, $masks, $requestVars, false);
            if ($arrEval['source'] !== null && $arrEval['mask'] !== TaintState::NONE) {
                return null;
            }

            return $keyArg->value->name;
        }

        if ($inner instanceof Expr\Isset_ && count($inner->vars) === 1 && $inner->vars[0] instanceof ArrayDimFetch) {
            $dimFetch = $inner->vars[0];
            $dim = $dimFetch->dim;
            if (!$dim instanceof Variable || !is_string($dim->name)) {
                return null;
            }
            // The map being indexed MUST be untainted (`isset($_POST[$key])` MUST NOT kill taint!)
            $mapEval = $this->evaluateTaint($dimFetch->var, $tainted, $masks, $requestVars, false);
            if ($mapEval['source'] !== null && $mapEval['mask'] !== TaintState::NONE) {
                return null;
            }

            return $dim->name;
        }

        return null;
    }

    private function isSafeNonStrictLiteralArray(Expr $expr): bool
    {
        if (!$expr instanceof Array_ || $expr->items === []) {
            return false;
        }
        foreach ($expr->items as $item) {
            if ($item === null || !$item->value instanceof String_) {
                return false;
            }
            $val = $item->value->value;
            if ($val === '' || is_numeric($val)) {
                return false;
            }
        }

        return true;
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
     * @param array<string, string> $tainted
     * @param array<string, int> $masks
     * @param array<string, string> $branchTainted
     * @param array<string, int> $branchMasks
     */
    private function mergeScopeState(array &$tainted, array &$masks, array $branchTainted, array $branchMasks): void
    {
        foreach ($branchTainted as $var => $src) {
            $bMask = $branchMasks[$var] ?? TaintState::ALL;
            if ($bMask === TaintState::NONE) {
                continue;
            }
            $tainted[$var] = $tainted[$var] ?? $src;
            $masks[$var] = ($masks[$var] ?? TaintState::NONE) | $bMask;
        }
    }

    /**
     * @param array{source: ?string, mask: int} $a
     * @param array{source: ?string, mask: int} $b
     * @return array{source: ?string, mask: int}
     */
    private function mergeTaints(array $a, array $b): array
    {
        $mask = $a['mask'] | $b['mask'];
        $source = $a['source'] ?? $b['source'];
        if ($mask === TaintState::NONE) {
            return ['source' => null, 'mask' => TaintState::NONE];
        }

        return ['source' => $source, 'mask' => $mask];
    }

    /**
     * @param list<Node\Arg> $args
     * @param array<string, string> $taintedVars
     * @param array<string, int> $taintedMasks
     * @param array<string, bool> $requestVars
     * @return array{source: ?string, mask: int}
     */
    private function mergeArgsTaint(
        array $args,
        array $taintedVars,
        array $taintedMasks,
        array $requestVars,
        bool $ignoreExternalSources = false
    ): array {
        $acc = ['source' => null, 'mask' => TaintState::NONE];
        foreach ($args as $arg) {
            $acc = $this->mergeTaints($acc, $this->evaluateTaint($arg->value, $taintedVars, $taintedMasks, $requestVars, $ignoreExternalSources));
        }

        return $acc;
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
            $m = strtolower($receiver->name->toString());
            if ($m !== '') {
                return $m;
            }
            if ($receiver->class instanceof Name) {
                return strtolower($receiver->class->getLast());
            }
        }
        if ($receiver instanceof FuncCall && $receiver->name instanceof Name) {
            return strtolower($receiver->name->toString());
        }

        return '';
    }

    private function looksLikeArrayOperand(Expr $expr): bool
    {
        if ($expr instanceof Array_) {
            return true;
        }
        if ($expr instanceof Variable && is_string($expr->name)) {
            return in_array($expr->name, self::SUPERGLOBALS, true);
        }
        if (($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall || $expr instanceof StaticCall) && $expr->name instanceof Identifier) {
            return in_array(strtolower($expr->name->toString()), ['all', 'only', 'except', 'validated', 'validate', 'getqueryparams', 'getparsedbody'], true);
        }

        return false;
    }

    private function exprReferencesConst(Expr $expr, string $constName): bool
    {
        if ($expr instanceof ConstFetch) {
            return strtoupper($expr->name->toString()) === $constName;
        }
        if ($expr instanceof Expr\BinaryOp\BitwiseOr) {
            return $this->exprReferencesConst($expr->left, $constName)
                || $this->exprReferencesConst($expr->right, $constName);
        }
        if ($expr instanceof Array_) {
            foreach ($expr->items as $item) {
                if ($item !== null && $this->exprReferencesConst($item->value, $constName)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function propertyKey(Node $propFetch): ?string
    {
        if (
            ($propFetch instanceof PropertyFetch || $propFetch instanceof NullsafePropertyFetch)
            && $propFetch->var instanceof Variable
            && is_string($propFetch->var->name)
            && $propFetch->name instanceof Identifier
        ) {
            return '$' . $propFetch->var->name . '->' . $propFetch->name->toString();
        }

        return null;
    }

    /**
     * @param array<string, bool> $requestVars
     */
    private function isTypedRequestVar(Expr $expr, array $requestVars): bool
    {
        return $expr instanceof Variable && is_string($expr->name) && isset($requestVars[$expr->name]);
    }

    /**
     * Matches HTTP Request receivers (`$request`, `$req`, `$input`, typed Request params, `request()`).
     * Intentionally excludes generic variable names like `$file` or `$document` so `$document->get('path')`
     * is never mistaken for HTTP request input.
     *
     * @param array<string, string> $taintedVars
     * @param array<string, bool> $requestVars
     */
    private function isRequestReceiver(Expr $expr, array $taintedVars, array $requestVars = []): bool
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            $lower = strtolower($expr->name);

            return isset($requestVars[$expr->name])
                || in_array($lower, ['request', 'req', 'input'], true);
        }

        if (($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) && $expr->name instanceof Identifier) {
            return in_array(strtolower($expr->name->toString()), ['request', 'req'], true);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'request') {
            return true;
        }

        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            if (!$expr->name instanceof Identifier) {
                return false;
            }
            $method = strtolower($expr->name->toString());
            if (!in_array($method, self::REQUEST_INPUT_BAG_METHODS, true)) {
                return false;
            }

            return $this->isRequestReceiver($expr->var, $taintedVars, $requestVars);
        }

        return false;
    }

    /**
     * Matches uploaded file receivers exclusively for Symfony/Laravel/PSR-7 `getClientOriginal*` methods.
     *
     * @param array<string, string> $taintedVars
     * @param array<string, bool> $requestVars
     */
    private function isUploadedFileReceiver(Expr $expr, array $taintedVars, array $requestVars = []): bool
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            $lower = strtolower($expr->name);

            return isset($requestVars[$expr->name])
                || isset($taintedVars[$expr->name])
                || in_array($lower, ['request', 'req', 'file', 'upload', 'uploadedfile', 'attachment'], true);
        }

        if (($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) && $expr->name instanceof Identifier) {
            return in_array(strtolower($expr->name->toString()), ['request', 'req'], true);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'request') {
            return true;
        }

        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            return $this->isUploadedFileReceiver($expr->var, $taintedVars, $requestVars)
                || $this->isRequestReceiver($expr->var, $taintedVars, $requestVars);
        }

        return false;
    }

    /**
     * Lightweight recursive literal collector (avoids spawning NodeFinder on every assignment).
     *
     * @param list<string> $texts
     */
    private function collectLiteralStrings(Node $node, array &$texts): void
    {
        if ($node instanceof String_) {
            $texts[] = $node->value;

            return;
        }
        if ($node instanceof Node\InterpolatedStringPart) {
            $texts[] = $node->value;

            return;
        }
        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $this->collectLiteralStrings($sub, $texts);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->collectLiteralStrings($item, $texts);
                    }
                }
            }
        }
    }
}
