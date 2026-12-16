<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BinaryOp\Coalesce;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\Cast;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PhpParser\NodeFinder;

/**
 * Lightweight intra-procedural AST taint and variable tracker for PHP & Laravel.
 * Tracks local variable assignments inside functions/methods (and top-level scripts)
 * so rules can accurately follow untrusted input across intermediate variables
 * without false-positiving on hardcoded literals or properly sanitized expressions.
 */
final class PhpTaintAnalyzer
{
    private const SUPERGLOBALS = ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER'];

    private const REQUEST_INPUT_METHODS = [
        'input', 'query', 'post', 'all', 'only', 'except', 'cookie', 'header',
        'string', 'str', 'file', 'getcontent', 'bearertoken', 'fullurl', 'get',
        'validated', 'safe',
    ];

    /**
     * Functions that preserve taint (or fail to adequately sanitize in dangerous sinks).
     */
    private const TAINT_PRESERVING_FUNCTIONS = [
        'trim', 'ltrim', 'rtrim', 'strtolower', 'strtoupper', 'substr', 'mb_substr',
        'urldecode', 'rawurldecode', 'base64_decode', 'json_decode', 'stripslashes',
        'addslashes', 'strip_tags', 'nl2br', 'str_replace', 'preg_replace',
        'escapeshellcmd', 'sprintf', 'implode', 'explode', 'dirname', 'realpath',
        'storage_path', 'public_path', 'base_path', 'resource_path', 'app_path',
        'array_keys', 'array_values', 'array_map', 'array_filter',
    ];

    /**
     * Functions that properly neutralize XSS / HTML injection.
     */
    private const HTML_SANITIZERS = [
        'htmlspecialchars', 'htmlentities', 'e', 'urlencode', 'rawurlencode', 'intval', 'floatval',
    ];

    /**
     * Extract all independent analysis scopes (each function/method body + top-level statements).
     *
     * @param list<Node> $ast
     * @return list<array{name: ?string, node: ?Node, stmts: list<Node>, params: list<string>, taintedVars: array<string, string>, sqlVars: array<string, bool>, varExprs: array<string, Expr>}>
     */
    public function analyzeScopes(array $ast): array
    {
        $finder = new NodeFinder();
        $scopes = [];

        // Function & method scopes
        $callables = $finder->find($ast, static fn (Node $n): bool => $n instanceof Function_ || $n instanceof ClassMethod);
        foreach ($callables as $fn) {
            if (!$fn instanceof Function_ && !$fn instanceof ClassMethod) {
                continue;
            }
            $stmts = $fn->getStmts() ?? [];
            if ($stmts === []) {
                continue;
            }
            $params = [];
            foreach ($fn->getParams() as $param) {
                if ($param->var instanceof Variable && is_string($param->var->name)) {
                    $params[] = $param->var->name;
                }
            }

            $scopes[] = $this->buildScope(
                $fn->name instanceof Identifier ? $fn->name->toString() : null,
                $fn,
                $stmts,
                $params
            );
        }

        // Top-level statements (outside classes/functions — common in legacy PHP scripts)
        $topStmts = array_values(array_filter(
            $ast,
            static fn (Node $n): bool => !$n instanceof Node\Stmt\ClassLike && !$n instanceof Function_
        ));
        if ($topStmts !== []) {
            $scopes[] = $this->buildScope(null, null, $topStmts, []);
        }

        return $scopes;
    }

    /**
     * @param list<Node> $stmts
     * @param list<string> $params
     * @return array{name: ?string, node: ?Node, stmts: list<Node>, params: list<string>, taintedVars: array<string, string>, sqlVars: array<string, bool>, varExprs: array<string, Expr>}
     */
    private function buildScope(?string $name, ?Node $node, array $stmts, array $params): array
    {
        $finder = new NodeFinder();
        $tainted = [];
        $sqlVars = [];
        $varExprs = [];

        // Two passes so assignments chained across statements propagate cleanly
        $assigns = $finder->findInstanceOf($stmts, Assign::class);
        for ($pass = 0; $pass < 3; $pass++) {
            foreach ($assigns as $assign) {
                if (!$assign->var instanceof Variable || !is_string($assign->var->name)) {
                    continue;
                }
                $varName = $assign->var->name;
                $varExprs[$varName] = $assign->expr;

                $source = $this->taintSource($assign->expr, $tainted);
                if ($source !== null) {
                    $tainted[$varName] = $source;
                }

                if ($this->expressionLooksLikeSql($assign->expr, $sqlVars)) {
                    $sqlVars[$varName] = true;
                }
            }
        }

        return [
            'name' => $name,
            'node' => $node,
            'stmts' => $stmts,
            'params' => $params,
            'taintedVars' => $tainted,
            'sqlVars' => $sqlVars,
            'varExprs' => $varExprs,
        ];
    }

    /**
     * Returns a short taint source label if the expression depends on untrusted client input,
     * or null if it appears static/safe.
     *
     * @param array<string, string> $taintedVars
     */
    public function taintSource(Expr $expr, array $taintedVars = []): ?string
    {
        if ($expr instanceof Cast\Int_ || $expr instanceof Cast\Double || $expr instanceof Cast\Bool_) {
            return null;
        }

        if ($expr instanceof Cast) {
            return $this->taintSource($expr->expr, $taintedVars);
        }

        if ($expr instanceof Coalesce) {
            return $this->taintSource($expr->left, $taintedVars) ?? $this->taintSource($expr->right, $taintedVars);
        }

        if ($expr instanceof Ternary) {
            return ($expr->if !== null ? $this->taintSource($expr->if, $taintedVars) : null)
                ?? $this->taintSource($expr->else, $taintedVars);
        }

        if ($expr instanceof Concat) {
            return $this->taintSource($expr->left, $taintedVars) ?? $this->taintSource($expr->right, $taintedVars);
        }

        if ($expr instanceof InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Expr) {
                    $src = $this->taintSource($part, $taintedVars);
                    if ($src !== null) {
                        return $src;
                    }
                }
            }

            return null;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            if (in_array($expr->name, self::SUPERGLOBALS, true)) {
                return '$' . $expr->name;
            }
            if (isset($taintedVars[$expr->name])) {
                return $taintedVars[$expr->name];
            }

            return null;
        }

        if ($expr instanceof ArrayDimFetch) {
            return $this->taintSource($expr->var, $taintedVars);
        }

        if ($expr instanceof PropertyFetch) {
            return $this->taintSource($expr->var, $taintedVars);
        }

        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            $method = $expr->name instanceof Identifier ? strtolower($expr->name->toString()) : '';

            // $request->input(...), $request->query(...), $request->string(...)->toString(), $file->getClientOriginalName()
            if (
                in_array($method, self::REQUEST_INPUT_METHODS, true)
                || in_array($method, ['getclientoriginalname', 'getclientoriginalextension', 'getclientmimetype'], true)
            ) {
                if ($this->isRequestOrFileVar($expr->var, $taintedVars)) {
                    return '$request->' . $method . '()';
                }
            }

            // Chained calls like $request->string('foo')->toString() or $pdo->query(...)->fetchColumn()
            $varTaint = $this->taintSource($expr->var, $taintedVars);
            if ($varTaint !== null && in_array($method, ['tostring', 'trim', 'lower', 'upper', 'value', 'replace', 'body'], true)) {
                return $varTaint;
            }

            return null;
        }

        if ($expr instanceof StaticCall) {
            if ($expr->class instanceof Name && strtolower($expr->class->getLast()) === 'request') {
                return 'Request::input';
            }

            return null;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());

            if ($fn === 'request') {
                return 'request()';
            }

            if ($fn === 'file_get_contents') {
                $args = $expr->getArgs();
                if (isset($args[0]) && $args[0]->value instanceof String_ && $args[0]->value->value === 'php://input') {
                    return 'php://input';
                }
            }

            if (in_array($fn, self::TAINT_PRESERVING_FUNCTIONS, true)) {
                foreach ($expr->getArgs() as $arg) {
                    $src = $this->taintSource($arg->value, $taintedVars);
                    if ($src !== null) {
                        return $src;
                    }
                }
            }
        }

        return null;
    }

    /**
     * Checks whether an expression is safe for HTML output (escaped via htmlspecialchars/e/intval).
     */
    public function isHtmlEscaped(Expr $expr): bool
    {
        if ($expr instanceof String_ || $expr instanceof Node\Scalar\Int_ || $expr instanceof Node\Scalar\Float_ || $expr instanceof Cast\Int_ || $expr instanceof Cast\Double) {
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

        $finder = new NodeFinder();
        $texts = [];
        foreach ($finder->findInstanceOf($expr, String_::class) as $str) {
            $texts[] = $str->value;
        }
        foreach ($finder->findInstanceOf($expr, Node\InterpolatedStringPart::class) as $part) {
            $texts[] = $part->value;
        }

        if ($texts === []) {
            return false;
        }

        return preg_match('/\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|FROM|WHERE|ORDER\s+BY)\b/i', implode(' ', $texts)) === 1;
    }

    /**
     * @param array<string, string> $taintedVars
     */
    private function isRequestOrFileVar(Expr $expr, array $taintedVars): bool
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            $lower = strtolower($expr->name);

            return in_array($lower, ['request', 'req', 'input', 'file', 'upload', 'attachment', 'document'], true)
                || isset($taintedVars[$expr->name]);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'request') {
            return true;
        }

        if ($expr instanceof MethodCall) {
            return $this->isRequestOrFileVar($expr->var, $taintedVars);
        }

        return false;
    }
}
