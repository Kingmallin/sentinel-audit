<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * AST + taint-based detector for dynamic DB table selection (e.g. DB::table($request->input('table'))),
 * raw SQL interpolation/concatenation, tainted local SQL query variables, and unsafe mysqli/PDO queries.
 */
final class PhpDynamicDbQueryRule extends AbstractRule
{
    private const RAW_DB_STATIC_METHODS = [
        'raw', 'select', 'selectone', 'insert', 'update', 'delete', 'statement', 'unprepared',
    ];

    private const RAW_BUILDER_METHODS = [
        'whereraw', 'orwhereraw', 'selectraw', 'orderbyraw', 'groupbyraw', 'havingraw', 'orhavingraw',
    ];

    private const RAW_PDO_METHODS = ['query', 'exec'];

    private const DOCTRINE_RAW_METHODS = [
        'createquery', 'createnativequery',
        'executequery', 'executestatement', 'executeupdate',
        'fetchallassociative', 'fetchassociative', 'fetchone', 'fetchfirstcolumn',
        'fetchnumeric', 'fetchallnumeric', 'fetchkeyvalue', 'fetchallkeyvalue',
    ];

    private const DOCTRINE_QB_CLAUSE_METHODS = [
        'where', 'andwhere', 'orwhere', 'having', 'andhaving', 'orhaving',
    ];

    private const RAW_SQL_FUNCTIONS = ['mysqli_query', 'mysql_query', 'pg_query', 'sqlite_query'];

    public function id(): string
    {
        return 'PHP_DYNAMIC_DB_QUERY';
    }

    public function title(): string
    {
        return 'Dynamic database table name or unsafe raw SQL query';
    }

    public function description(): string
    {
        return 'Uses PHP AST & taint analysis to detect dynamic DB::table($var) calls and raw SQL queries built via string interpolation, concatenation, or user input.';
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
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $tainted = $scope['taintedVars'];
            $sqlVars = $scope['sqlVars'];

            // 1. Static calls: DB::table($dynamic), DB::select("... $x"), DB::raw(...), Rule::unique(...)
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                $cls = strtolower($call->class->getLast());
                $method = strtolower($call->name->toString());

                // Rule::unique($dynamicTable)
                if ($cls === 'rule' && in_array($method, ['unique', 'exists'], true)) {
                    $args = $call->getArgs();
                    if ($args !== [] && !$args[0]->value instanceof String_ && $context->taintAnalyzer->taintSource($args[0]->value, $tainted) !== null) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Rule::%s() receives a dynamic/tainted table name (SQL injection risk).', $call->name->toString()),
                            remediation: 'Pass a hardcoded table name literal to Rule::unique()/Rule::exists().',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::High,
                        );
                    }
                    continue;
                }

                // Laravel-Doctrine facades: EntityManager::createQuery($dyn) / createNativeQuery($dyn)
                if (in_array($cls, ['entitymanager', 'dbal'], true) && in_array($method, self::DOCTRINE_RAW_METHODS, true)) {
                    $args = $call->getArgs();
                    if ($args !== [] && $this->isDynamicSqlExpr($args[0]->value)) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Doctrine %s::%s() executes dynamically constructed DQL/SQL without bound parameters (SQL/DQL injection risk, CWE-89).', $call->class->getLast(), $call->name->toString()),
                            remediation: 'Use named/positional placeholders (:param or ?) with ->setParameter() or a bindings array instead of interpolating or concatenating variables.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::Critical,
                        );
                    }
                    continue;
                }

                if ($cls !== 'db') {
                    continue;
                }
                $args = $call->getArgs();
                if ($args === []) {
                    continue;
                }

                $firstArg = $args[0]->value;

                if ($method === 'table' && !$firstArg instanceof String_) {
                    $line = $call->getStartLine();
                    $src = $context->taintAnalyzer->taintSource($firstArg, $tainted);
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'DB::table() is called with a dynamic expression instead of a hardcoded table name. If client-influenced, attackers can read, modify, or delete arbitrary tables.',
                        remediation: 'Use hardcoded table names or Eloquent models, or validate the table name against a strict server-side allowlist (in_array($table, [...], true)).',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: $src !== null ? Severity::Critical : Severity::High,
                    );
                    continue;
                }

                if (in_array($method, self::RAW_DB_STATIC_METHODS, true) && $this->isDynamicSqlExpr($firstArg)) {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('DB::%s() executes a raw SQL query built dynamically with interpolated or concatenated expressions (SQL injection risk).', $call->name->toString()),
                        remediation: 'Use parameterized bindings (e.g. DB::select("SELECT * FROM users WHERE id = ?", [$id])) or the query builder instead of interpolating variables into SQL.',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::Critical,
                    );
                }
            }

            // 2. Method calls: ->whereRaw("... $x"), ->orderByRaw($var), $pdo->query($query)
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                $args = $call->getArgs();
                if ($args === []) {
                    continue;
                }

                $firstArg = $args[0]->value;

                if (in_array($method, self::RAW_BUILDER_METHODS, true) && $this->isDynamicSqlExpr($firstArg)) {
                    // Use the actual line of the raw method call (not the root of a multiline chain)
                    $line = $call->name->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Query builder method ->%s() receives a dynamically constructed SQL string instead of bound parameters.', $call->name->toString()),
                        remediation: 'Pass placeholders (?) and an explicit bindings array as the second argument, or validate identifiers/directions against strict allowlists.',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::Critical,
                    );
                    continue;
                }

                if (in_array($method, self::RAW_PDO_METHODS, true) && $this->isDynamicSqlExpr($firstArg)) {
                    $isSql = $context->taintAnalyzer->expressionLooksLikeSql($firstArg, $sqlVars)
                        || $context->taintAnalyzer->taintSource($firstArg, $tainted) !== null;
                    if (!$isSql) {
                        continue;
                    }
                    $line = $call->name->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Database ->%s() executes dynamically constructed SQL (SQL injection risk).', $call->name->toString()),
                        remediation: 'Use prepared statements ($pdo->prepare(...) and ->execute([...])) with bound parameters and strict allowlists for ORDER BY / table names.',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::Critical,
                    );
                    continue;
                }

                // Doctrine ORM & DBAL sinks: createQuery, createNativeQuery, executeQuery, executeStatement, fetch*
                if (in_array($method, self::DOCTRINE_RAW_METHODS, true) && $this->isDynamicSqlExpr($firstArg)) {
                    $isSqlOrTainted = $context->taintAnalyzer->expressionLooksLikeSql($firstArg, $sqlVars)
                        || $context->taintAnalyzer->taintSource($firstArg, $tainted) !== null
                        || $firstArg instanceof InterpolatedString
                        || $firstArg instanceof Concat;
                    if ($isSqlOrTainted) {
                        $line = $call->name->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Doctrine ->%s() executes dynamically constructed DQL/SQL instead of a static query with bound parameters (SQL/DQL injection risk, CWE-89).', $call->name->toString()),
                            remediation: 'Use static DQL/SQL with parameter placeholders (:name or ?) and pass user input via ->setParameter() or DBAL parameter arrays.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::Critical,
                        );
                    }
                    continue;
                }

                // Doctrine QueryBuilder single-argument expression clauses: ->where("u.email = '$email'") / ->andWhere("u.id = " . $id)
                if (in_array($method, self::DOCTRINE_QB_CLAUSE_METHODS, true) && count($args) === 1) {
                    $isConcatOrInterp = $firstArg instanceof InterpolatedString || $firstArg instanceof Concat;
                    $taintSrc = $context->taintAnalyzer->taintSource($firstArg, $tainted);
                    if ($isConcatOrInterp || ($taintSrc !== null && $firstArg instanceof Node\Expr\Variable)) {
                        $line = $call->name->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('QueryBuilder ->%s() receives a dynamically interpolated/concatenated predicate string instead of bound parameters (DQL/SQL injection risk, CWE-89).', $call->name->toString()),
                            remediation: 'Pass a static expression with placeholders (e.g. ->where("u.email = :email")->setParameter("email", $email)) or use $qb->expr()->eq().',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::Critical,
                        );
                        continue;
                    }
                }

                // QueryBuilder ->orderBy($taintedCol, $taintedDir) / ->addOrderBy(...) without allowlist
                if (in_array($method, ['orderby', 'addorderby'], true)) {
                    $colTainted = $context->taintAnalyzer->taintSource($firstArg, $tainted) !== null;
                    $dirTainted = isset($args[1]) && $context->taintAnalyzer->taintSource($args[1]->value, $tainted) !== null;
                    if ($colTainted || $dirTainted) {
                        $scopeText = $this->scopeSlice($target, $scope['node']);
                        $hasAllowlist = preg_match('/\b(?:in_array|array_key_exists|match\s*\(|switch\s*\()/i', $scopeText) === 1
                            || preg_match('/\$\w+\s*\[\s*\$\w+\s*\]\s*\?\?/', $scopeText) === 1;
                        if (!$hasAllowlist) {
                            $line = $call->name->getStartLine();
                            $findings[] = $this->finding(
                                target: $target,
                                description: sprintf('QueryBuilder ->%s() receives untrusted input for sort column or direction without a strict allowlist (SQL/DQL injection risk, CWE-89).', $call->name->toString()),
                                remediation: 'Map user-provided sort columns and directions through an explicit allowlist (e.g. match($sort) { "name" => "u.name", default => "u.id" } and $dir === "DESC" ? "DESC" : "ASC").',
                                line: $line,
                                snippet: $target->lineAt($line),
                                severity: Severity::High,
                            );
                        }
                    }
                    continue;
                }

                // Prepared statement SQL injection via dynamic column names from array_keys($_POST / $tainted)
                if ($method === 'prepare' && $this->isDynamicSqlExpr($firstArg)) {
                    $scopeText = $this->scopeSlice($target, $scope['node']);
                    $usesDynamicArrayKeys = preg_match('/\barray_keys\s*\(/i', $scopeText) === 1
                        && $context->taintAnalyzer->taintSource($firstArg, $tainted) !== null;
                    $taintSrc = $context->taintAnalyzer->taintSource($firstArg, $tainted);
                    if ($usesDynamicArrayKeys || $taintSrc !== null) {
                        $line = $call->name->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: $usesDynamicArrayKeys
                                ? 'PDO/DB prepare() interpolates untrusted array keys (column names) into the SQL statement; binding only the values does NOT prevent SQL injection via column identifiers (CWE-89).'
                                : sprintf('prepare() builds its SQL string dynamically from untrusted input (%s) instead of using static SQL with placeholders (CWE-89).', (string) $taintSrc),
                            remediation: 'Validate all dynamic column names against a strict hardcoded allowlist (e.g. array_intersect_key($data, array_flip(ALLOWED_COLUMNS))) before building SQL.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::High,
                        );
                    }
                    continue;
                }

                // Laravel Rule::unique(...)->ignore($id, $dynamicColumn) or dynamic ignore() parameter SQLi
                if ($method === 'ignore') {
                    $line = $call->name->getStartLine();
                    $lineText = (string) $target->lineAt($line);
                    $scopeWindow = $this->scopeSlice($target, $scope['node']);
                    if (stripos($lineText, 'Rule::unique') !== false || stripos($scopeWindow, 'Rule::unique') !== false) {
                        $badColArg = isset($args[1]) && !$args[1]->value instanceof String_;
                        $badIdArg = isset($args[0]) && $context->taintAnalyzer->taintSource($args[0]->value, $tainted) !== null;
                        if ($badColArg || $badIdArg) {
                            $findings[] = $this->finding(
                                target: $target,
                                description: $badColArg
                                    ? 'Rule::unique()->ignore() passes a dynamic/tainted column name as its 2nd argument, enabling SQL injection in Laravel validation queries (CWE-89).'
                                    : 'Rule::unique()->ignore() passes unvalidated user-controlled input directly into the ignore clause (cast/validate as an integer or pass a trusted model instance to prevent SQL/column injection, CWE-89).',
                                remediation: 'Pass a trusted Eloquent model instance ($user) or strictly validated integer ID and a hardcoded column literal to Rule::unique()->ignore().',
                                line: $line,
                                snippet: $lineText,
                                severity: Severity::High,
                            );
                        }
                    }
                }
            }

            // 3. Procedural functions: mysqli_query($conn, $sql)
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                if (!in_array($fn, self::RAW_SQL_FUNCTIONS, true)) {
                    continue;
                }

                $args = $call->getArgs();
                $sqlArg = count($args) >= 2 ? $args[1]->value : ($args[0]->value ?? null);
                if ($sqlArg !== null && $this->isDynamicSqlExpr($sqlArg)) {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Procedural SQL call %s() receives a dynamically constructed query string (SQL injection risk).', $fn),
                        remediation: 'Switch to prepared statements (mysqli_prepare / PDO::prepare) with bound parameters and strict allowlists for table/column identifiers.',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::Critical,
                    );
                }
            }
        }

        return $findings;
    }

    private function isDynamicSqlExpr(Node\Expr $expr): bool
    {
        return $expr instanceof InterpolatedString
            || $expr instanceof Concat
            || $expr instanceof Node\Expr\Variable
            || $expr instanceof Node\Expr\ArrayDimFetch
            || $expr instanceof MethodCall
            || $expr instanceof FuncCall;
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
