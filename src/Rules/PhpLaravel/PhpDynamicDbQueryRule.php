<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\AssignOp\Concat as AssignConcat;
use PhpParser\Node\Expr\BinaryOp;
use PhpParser\Node\Expr\BinaryOp\Coalesce;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\BooleanNot;
use PhpParser\Node\Expr\Cast;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\ErrorSuppress;
use PhpParser\Node\Expr\Exit_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Match_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\PostDec;
use PhpParser\Node\Expr\PostInc;
use PhpParser\Node\Expr\PreDec;
use PhpParser\Node\Expr\PreInc;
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
use PhpParser\Node\Scalar;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Do_;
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
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\TaintState;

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

    private const DYNAMIC_COLUMN_METHODS = [
        'where', 'orwhere', 'wherein', 'wherenotin', 'wherebetween', 'wherenotbetween',
        'wherejsoncontains', 'orwherejsoncontains', 'select', 'addselect', 'pluck',
        'groupby', 'increment', 'decrement',
    ];

    private const NON_MODEL_STATIC_CLASSES = [
        'db', 'cache', 'config', 'log', 'route', 'session', 'storage', 'http', 'auth', 'gate',
        'event', 'bus', 'queue', 'mail', 'notification', 'view', 'redirect', 'response', 'request',
        'validator', 'rule', 'str', 'arr', 'carbon', 'collection', 'lazycollection', 'schema',
        'file', 'hash', 'crypt', 'url', 'cookie', 'blade', 'lang', 'app', 'artisan', 'broadcast',
        'redis', 'ratelimiter', 'process',
    ];

    private const RAW_SQL_FUNCTIONS = ['mysqli_query', 'mysql_query', 'pg_query', 'sqlite_query'];

    private const SAFE_SQL_VALUE_FUNCTIONS = [
        'intval', 'floatval', 'doubleval', 'abs', 'round', 'floor', 'ceil',
        'count', 'sizeof', 'strlen', 'mb_strlen', 'md5', 'sha1', 'crc32', 'hash', 'hash_hmac',
        'time', 'microtime', 'strtotime', 'mktime', 'rand', 'mt_rand', 'random_int',
        'mysqli_num_rows', 'mysql_num_rows', 'mysqli_insert_id', 'mysql_insert_id',
        'mysqli_affected_rows', 'pg_num_rows',
    ];

    private const NUMERIC_SQL_VALUE_FUNCTIONS = [
        'intval', 'floatval', 'doubleval', 'abs', 'round', 'floor', 'ceil',
        'count', 'sizeof', 'strlen', 'mb_strlen', 'crc32',
        'time', 'strtotime', 'mktime', 'rand', 'mt_rand', 'random_int',
        'mysqli_num_rows', 'mysql_num_rows', 'mysqli_insert_id', 'mysql_insert_id',
        'mysqli_affected_rows', 'pg_num_rows',
    ];

    private const SQL_ESCAPE_FUNCTIONS = [
        'mysqli_real_escape_string', 'mysql_real_escape_string', 'mysqli_escape_string',
        'pg_escape_string', 'sqlite_escape_string',
    ];

    private const DB_FETCH_FUNCTIONS = [
        'mysqli_fetch_array', 'mysqli_fetch_assoc', 'mysqli_fetch_row', 'mysqli_fetch_object',
        'mysql_fetch_array', 'mysql_fetch_assoc', 'mysql_fetch_row', 'mysql_fetch_object',
        'pg_fetch_array', 'pg_fetch_assoc', 'pg_fetch_row', 'pg_fetch_object',
        'sqlite_fetch_array', 'sqlite_fetch_object',
    ];

    private const DB_FETCH_METHODS = [
        'fetch', 'fetchall', 'fetchcolumn', 'fetchobject', 'fetch_array', 'fetch_assoc', 'fetch_row', 'fetch_object',
    ];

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
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];
        $seenKeys = [];

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $sqlVars = $scope['sqlVars'];
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            /** @var array<string, Expr> $sqlVarExprs */
            $sqlVarExprs = $this->enrichVarExprsWithConcat($stmts, $varExprs);
            $scopeText = $this->scopeSlice($target, $scope['node']);

            // 1. Static calls: DB::table($dynamic), DB::select("... $x"), DB::raw(...), Rule::unique(...), Model::where($taintedCol, ...)
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $cls = strtolower($call->class->getLast());
                $method = strtolower($call->name->toString());

                // Rule::unique($dynamicTable)
                if ($cls === 'rule' && in_array($method, ['unique', 'exists'], true)) {
                    $args = $call->getArgs();
                    if ($args !== [] && !$args[0]->value instanceof String_ && $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope, TaintState::SQL) !== null) {
                        $line = $call->getStartLine();
                        $key = 'rule_unique:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('Rule::%s() receives a dynamic/tainted table name (SQL injection risk).', $call->name->toString()),
                                'Pass a hardcoded table name literal to Rule::unique()/Rule::exists().',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
                    }
                    continue;
                }

                // Laravel-Doctrine facades: EntityManager::createQuery($dyn) / createNativeQuery($dyn)
                if (in_array($cls, ['entitymanager', 'dbal'], true) && in_array($method, self::DOCTRINE_RAW_METHODS, true)) {
                    $args = $call->getArgs();
                    if ($args !== [] && $this->isDynamicSqlExpr($args[0]->value)) {
                        if ($this->isSafeRawSqlExpr($args[0]->value, $call, $scope, $context, true)) {
                            continue;
                        }
                        $isTainted = $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope, TaintState::SQL) !== null;
                        $hasUnsafeInterp = $this->hasUnparameterizedSqlInterpolation($args[0]->value, $sqlVarExprs);
                        if ($isTainted || $hasUnsafeInterp) {
                            $line = $call->getStartLine();
                            $key = 'doctrine_static:' . $line;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    sprintf('Doctrine %s::%s() executes dynamically constructed DQL/SQL without bound parameters (SQL/DQL injection risk, CWE-89).', $call->class->getLast(), $call->name->toString()),
                                    'Use named/positional placeholders (:param or ?) with ->setParameter() or a bindings array instead of interpolating or concatenating variables.',
                                    $line,
                                    $target->lineAt($line),
                                    Severity::critical(),
                                );
                            }
                        }
                    }
                    continue;
                }

                // Eloquent static orderBy / orderByDesc: User::orderBy($taintedCol, $taintedDir)
                if (
                    !in_array($cls, self::NON_MODEL_STATIC_CLASSES, true)
                    && in_array($method, ['orderby', 'orderbydesc'], true)
                ) {
                    $args = $call->getArgs();
                    if ($args !== []) {
                        $colTainted = $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope, TaintState::SQL) !== null
                            && !$this->isExprAllowlistedInScope($args[0]->value, $scope, $context, $scopeText);
                        $dirTainted = $method === 'orderby'
                            && isset($args[1])
                            && $context->taintAnalyzer->taintSourceForScope($args[1]->value, $scope, TaintState::SQL) !== null
                            && !$this->isExprAllowlistedInScope($args[1]->value, $scope, $context, $scopeText);
                        if ($colTainted || $dirTainted) {
                            $line = $call->getStartLine();
                            $key = 'orderby:' . $line;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    sprintf('Query builder %s::%s() receives a user-controlled column or sort direction without an allowlist (SQL injection / orderBy injection risk).', $call->class->getLast(), $call->name->toString()),
                                    'Validate sort column and direction against explicit hardcoded allowlists (e.g. in_array($col, [...], true)) before passing to orderBy().',
                                    $line,
                                    $target->lineAt($line),
                                    Severity::high(),
                                );
                            }
                        }
                    }
                    continue;
                }

                // Eloquent static query builder calls with dynamic/tainted column names or associative keys:
                // e.g. User::where($taintedCol, $val), User::where($taintedArray), User::where([$taintedKey => $v]), User::select($taintedCol)
                if (
                    !in_array($cls, self::NON_MODEL_STATIC_CLASSES, true)
                    && in_array($method, self::DYNAMIC_COLUMN_METHODS, true)
                    && !in_array($method, ['increment', 'decrement'], true)
                ) {
                    $args = $call->getArgs();
                    $dynColSrc = $this->findTaintedColumnOrKeySource($method, $args, $scope, $context, $scopeText);
                    if ($dynColSrc !== null) {
                        $line = $call->getStartLine();
                        $key = 'dyn_col:' . $line . ':' . $method;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('Query builder %s::%s() receives a user-controlled column name or filter key (%s), enabling SQL column/JSON-path injection (CWE-89).', $call->class->getLast(), $call->name->toString(), $dynColSrc),
                                'Validate dynamic column names and filter keys against a strict hardcoded allowlist (in_array / array_key_exists / array_intersect_key) before passing them to query builder methods.',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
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
                    $key = 'db_table:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $src = $context->taintAnalyzer->taintSourceForScope($firstArg, $scope, TaintState::SQL);
                        $findings[] = $this->finding(
                            $target,
                            'DB::table() is called with a dynamic expression instead of a hardcoded table name. If client-influenced, attackers can read, modify, or delete arbitrary tables.',
                            'Use hardcoded table names or Eloquent models, or validate the table name against a strict server-side allowlist (in_array($table, [...], true)).',
                            $line,
                            $target->lineAt($line),
                            $src !== null ? Severity::critical() : Severity::high(),
                        );
                    }
                    continue;
                }

                if (in_array($method, self::RAW_DB_STATIC_METHODS, true) && $this->isDynamicSqlExpr($firstArg)) {
                    if ($this->isSafeRawSqlExpr($firstArg, $call, $scope, $context, true)) {
                        continue;
                    }
                    $line = $call->getStartLine();
                    $key = 'db_raw:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('DB::%s() executes a raw SQL query built dynamically with interpolated or concatenated expressions (SQL injection risk).', $call->name->toString()),
                            'Use parameterized bindings (e.g. DB::select("SELECT * FROM users WHERE id = ?", [$id])) or the query builder instead of interpolating variables into SQL.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                }
            }

            // 2. Method calls: ->whereRaw("... $x"), ->orderByRaw($var), $pdo->query($query), ->where($taintedCol, ...)
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                $args = $call->getArgs();
                if ($args === []) {
                    continue;
                }

                $firstArg = $args[0]->value;

                if (in_array($method, self::RAW_BUILDER_METHODS, true) && $this->isDynamicSqlExpr($firstArg)) {
                    if ($this->isSafeRawSqlExpr($firstArg, $call, $scope, $context, true)) {
                        continue;
                    }
                    $line = $call->name->getStartLine();
                    $key = 'raw_builder:' . $line . ':' . $method;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Query builder method ->%s() receives a dynamically constructed SQL string instead of bound parameters.', $call->name->toString()),
                            'Pass placeholders (?) and an explicit bindings array as the second argument, or validate identifiers/directions against strict allowlists.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                    continue;
                }

                if (in_array($method, self::RAW_PDO_METHODS, true) && $this->isDynamicSqlExpr($firstArg)) {
                    $isSql = $context->taintAnalyzer->expressionLooksLikeSql($firstArg, $sqlVars)
                        || $context->taintAnalyzer->taintSourceForScope($firstArg, $scope, TaintState::SQL) !== null;
                    if (!$isSql) {
                        continue;
                    }
                    if ($this->isSafeRawSqlExpr($firstArg, $call, $scope, $context)) {
                        continue;
                    }
                    $line = $call->name->getStartLine();
                    $key = 'raw_pdo:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Database ->%s() executes dynamically constructed SQL (SQL injection risk).', $call->name->toString()),
                            'Use prepared statements ($pdo->prepare(...) and ->execute([...])) with bound parameters and strict allowlists for ORDER BY / table names.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                    continue;
                }

                // Doctrine ORM & DBAL sinks: createQuery, createNativeQuery, executeQuery, executeStatement, fetch*
                if (in_array($method, self::DOCTRINE_RAW_METHODS, true) && $this->isDynamicSqlExpr($firstArg)) {
                    if ($this->isSafeRawSqlExpr($firstArg, $call, $scope, $context, true)) {
                        continue;
                    }
                    $isTainted = $context->taintAnalyzer->taintSourceForScope($firstArg, $scope, TaintState::SQL) !== null;
                    $hasUnsafeInterp = $this->hasUnparameterizedSqlInterpolation($firstArg, $sqlVarExprs);
                    if ($isTainted || $hasUnsafeInterp) {
                        $line = $call->name->getStartLine();
                        $key = 'doctrine_raw:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('Doctrine ->%s() executes dynamically constructed DQL/SQL instead of a static query with bound parameters (SQL/DQL injection risk, CWE-89).', $call->name->toString()),
                                'Use static DQL/SQL with parameter placeholders (:name or ?) and pass user input via ->setParameter() or DBAL parameter arrays.',
                                $line,
                                $target->lineAt($line),
                                Severity::critical(),
                            );
                        }
                    }
                    continue;
                }

                // Doctrine QueryBuilder single-argument interpolated/concatenated expression clauses: ->where("u.email = '$email'") / ->andWhere("u.id = " . $id)
                if (in_array($method, self::DOCTRINE_QB_CLAUSE_METHODS, true) && count($args) === 1) {
                    if ($this->isDynamicSqlExpr($firstArg) && $this->isSafeRawSqlExpr($firstArg, $call, $scope, $context, true)) {
                        continue;
                    }
                    $taintSrc = $context->taintAnalyzer->taintSourceForScope($firstArg, $scope, TaintState::SQL);
                    $isConcatOrInterp = $firstArg instanceof InterpolatedString || $firstArg instanceof Concat;
                    $hasUnsafeInterp = $this->hasUnparameterizedSqlInterpolation($firstArg, $sqlVarExprs);
                    $isTaintedPredicate = $taintSrc !== null
                        && ($isConcatOrInterp
                            || ($firstArg instanceof Variable
                                && ($context->taintAnalyzer->expressionLooksLikeSql($firstArg, $sqlVars)
                                    || !in_array($method, ['where', 'orwhere'], true))));
                    if ($hasUnsafeInterp || $isTaintedPredicate) {
                        $line = $call->name->getStartLine();
                        $key = 'doctrine_qb:' . $line . ':' . $method;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('QueryBuilder ->%s() receives a dynamically interpolated/concatenated predicate string instead of bound parameters (DQL/SQL injection risk, CWE-89).', $call->name->toString()),
                                'Pass a static expression with placeholders (e.g. ->where("u.email = :email")->setParameter("email", $email)) or use $qb->expr()->eq().',
                                $line,
                                $target->lineAt($line),
                                Severity::critical(),
                            );
                        }
                        continue;
                    }
                }

                // QueryBuilder dynamic/tainted column names & associative array keys:
                // ->where($col, ...), ->where($taintedArray), ->where([$taintedKey => $v]), ->orWhere, ->whereIn,
                // ->whereBetween, ->whereJsonContains, ->select, ->pluck, ->groupBy, ->increment, ->decrement
                if (in_array($method, self::DYNAMIC_COLUMN_METHODS, true)) {
                    if (
                        !$this->isCollectionReceiver($call->var, $varExprs, $method)
                        && $this->hasDbQueryContext($call->var, $varExprs, $scope, $scopeText, $method)
                    ) {
                        $dynColSrc = $this->findTaintedColumnOrKeySource($method, $args, $scope, $context, $scopeText);
                        if ($dynColSrc !== null) {
                            $line = $call->name->getStartLine();
                            $key = 'dyn_col:' . $line . ':' . $method;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    sprintf('Query builder ->%s() receives a user-controlled column name or filter key (%s), enabling SQL column/JSON-path injection (CWE-89).', $call->name->toString(), $dynColSrc),
                                    'Validate dynamic column names and filter keys against a strict hardcoded allowlist (in_array / array_key_exists / array_intersect_key) before passing them to query builder methods.',
                                    $line,
                                    $target->lineAt($line),
                                    Severity::high(),
                                );
                            }
                        }
                    }
                    continue;
                }

                // QueryBuilder ->orderBy($taintedCol, $taintedDir) / ->addOrderBy(...) without allowlist
                if (in_array($method, ['orderby', 'addorderby'], true)) {
                    $colTainted = $context->taintAnalyzer->taintSourceForScope($firstArg, $scope, TaintState::SQL) !== null
                        && !$this->isExprAllowlistedInScope($firstArg, $scope, $context, $scopeText);
                    $dirTainted = isset($args[1])
                        && $context->taintAnalyzer->taintSourceForScope($args[1]->value, $scope, TaintState::SQL) !== null
                        && !$this->isExprAllowlistedInScope($args[1]->value, $scope, $context, $scopeText);
                    if ($colTainted || $dirTainted) {
                        $line = $call->name->getStartLine();
                        $key = 'orderby:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('QueryBuilder ->%s() receives untrusted input for sort column or direction without a strict allowlist (SQL/DQL injection risk, CWE-89).', $call->name->toString()),
                                'Map user-provided sort columns and directions through an explicit allowlist (e.g. match($sort) { "name" => "u.name", default => "u.id" } and $dir === "DESC" ? "DESC" : "ASC").',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
                    }
                    continue;
                }

                // Prepared statement SQL injection via dynamic column names from array_keys($_POST / $tainted)
                if ($method === 'prepare' && $this->isDynamicSqlExpr($firstArg)) {
                    if ($this->isSafeRawSqlExpr($firstArg, $call, $scope, $context, true)) {
                        continue;
                    }
                    $taintSrc = $context->taintAnalyzer->taintSourceForScope($firstArg, $scope, TaintState::SQL);
                    $usesDynamicArrayKeys = preg_match('/\barray_keys\s*\(/i', $scopeText) === 1
                        && $taintSrc !== null;
                    if ($usesDynamicArrayKeys || $taintSrc !== null) {
                        $line = $call->name->getStartLine();
                        $key = 'prepare:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                $usesDynamicArrayKeys
                                    ? 'PDO/DB prepare() interpolates untrusted array keys (column names) into the SQL statement; binding only the values does NOT prevent SQL injection via column identifiers (CWE-89).'
                                    : sprintf('prepare() builds its SQL string dynamically from untrusted input (%s) instead of using static SQL with placeholders (CWE-89).', (string) $taintSrc),
                                'Validate all dynamic column names against a strict hardcoded allowlist (e.g. array_intersect_key($data, array_flip(ALLOWED_COLUMNS))) before building SQL.',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
                    }
                    continue;
                }

                // Laravel Rule::unique(...)->ignore($id, $dynamicColumn) or dynamic ignore() parameter SQLi
                if ($method === 'ignore') {
                    $line = $call->name->getStartLine();
                    $lineText = (string) $target->lineAt($line);
                    if (stripos($lineText, 'Rule::unique') !== false || stripos($scopeText, 'Rule::unique') !== false) {
                        $badColArg = isset($args[1]) && !$args[1]->value instanceof String_;
                        $badIdArg = isset($args[0]) && $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope, TaintState::SQL) !== null;
                        if ($badColArg || $badIdArg) {
                            $key = 'rule_ignore:' . $line;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    $badColArg
                                        ? 'Rule::unique()->ignore() passes a dynamic/tainted column name as its 2nd argument, enabling SQL injection in Laravel validation queries (CWE-89).'
                                        : 'Rule::unique()->ignore() passes unvalidated user-controlled input directly into the ignore clause (cast/validate as an integer or pass a trusted model instance to prevent SQL/column injection, CWE-89).',
                                    'Pass a trusted Eloquent model instance ($user) or strictly validated integer ID and a hardcoded column literal to Rule::unique()->ignore().',
                                    $line,
                                    $lineText,
                                    Severity::high(),
                                );
                            }
                        }
                    }
                }
            }

            // 3. Procedural functions: mysqli_query($conn, $sql)
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                if (!in_array($fn, self::RAW_SQL_FUNCTIONS, true)) {
                    continue;
                }

                $args = $call->getArgs();
                $sqlArg = count($args) >= 2 ? $args[1]->value : ($args[0]->value ?? null);
                if ($sqlArg !== null && $this->isDynamicSqlExpr($sqlArg)) {
                    if ($this->isSafeRawSqlExpr($sqlArg, $call, $scope, $context)) {
                        continue;
                    }
                    $line = $call->getStartLine();
                    $key = 'proc_sql:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Procedural SQL call %s() receives a dynamically constructed query string (SQL injection risk).', $fn),
                            'Switch to prepared statements (mysqli_prepare / PDO::prepare) with bound parameters and strict allowlists for table/column identifiers.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * Checks query builder arguments for tainted column names or associative filter array keys.
     * Skips string literals, closures/arrow functions, allowlisted request filters ($request->only([...]),
     * $request->validated() without bare 'array'), and associative arrays whose keys are all string literals.
     *
     * @param array<Node\Arg> $args
     * @param array<string, mixed> $scope
     */
    private function findTaintedColumnOrKeySource(
        string $method,
        array $args,
        array $scope,
        ScanContext $context,
        string $scopeText
    ): ?string {
        if ($args === []) {
            return null;
        }

        // Variadic column-list methods: ->select($col1, $col2) / ->select([$col1]) / ->groupBy($col)
        if (in_array($method, ['select', 'addselect', 'groupby'], true)) {
            foreach ($args as $arg) {
                $val = $arg->value;
                if ($val instanceof String_ || $val instanceof Closure || $val instanceof ArrowFunction) {
                    continue;
                }
                if ($val instanceof Array_) {
                    foreach ($val->items as $item) {
                        if ($item === null || $item->value instanceof String_) {
                            continue;
                        }
                        $src = $context->taintAnalyzer->taintSourceForScope($item->value, $scope, TaintState::SQL);
                        if ($src !== null && !$this->isExprAllowlistedInScope($item->value, $scope, $context, $scopeText)) {
                            return $src;
                        }
                    }
                    continue;
                }
                $src = $context->taintAnalyzer->taintSourceForScope($val, $scope, TaintState::SQL);
                if ($src !== null && !$this->isExprAllowlistedInScope($val, $scope, $context, $scopeText)) {
                    return $src;
                }
            }

            return null;
        }

        // Condition methods accepting either ($column, ...) OR ([$col => $val]) OR ($taintedArray)
        if (in_array($method, ['where', 'orwhere'], true)) {
            $first = $args[0]->value;
            if ($first instanceof String_ || $first instanceof Closure || $first instanceof ArrowFunction) {
                return null;
            }
            if ($this->isAllowlistedFilterArrayExpr($first, $scope, $scopeText)) {
                return null;
            }
            if ($first instanceof Array_) {
                foreach ($first->items as $item) {
                    if ($item === null) {
                        continue;
                    }
                    // Associative array: [$key => $val] — safe when ALL keys are String_ literals
                    if ($item->key !== null) {
                        if ($item->key instanceof String_) {
                            continue;
                        }
                        $src = $context->taintAnalyzer->taintSourceForScope($item->key, $scope, TaintState::SQL);
                        if ($src !== null && !$this->isExprAllowlistedInScope($item->key, $scope, $context, $scopeText)) {
                            return $src;
                        }
                        continue;
                    }
                    // 2D condition array: [[$col, '=', $val]] — check element 0
                    if ($item->value instanceof Array_ && isset($item->value->items[0]) && $item->value->items[0] !== null) {
                        $colExpr = $item->value->items[0]->value;
                        if ($colExpr instanceof String_) {
                            continue;
                        }
                        $src = $context->taintAnalyzer->taintSourceForScope($colExpr, $scope, TaintState::SQL);
                        if ($src !== null && !$this->isExprAllowlistedInScope($colExpr, $scope, $context, $scopeText)) {
                            return $src;
                        }
                    }
                }

                return null;
            }

            // Dynamic column ($q->where($col, $val)) or dynamic filter array ($q->where($taintedArray))
            $src = $context->taintAnalyzer->taintSourceForScope($first, $scope, TaintState::SQL);
            if ($src !== null && !$this->isExprAllowlistedInScope($first, $scope, $context, $scopeText)) {
                return $src;
            }

            return null;
        }

        // pluck($column, $key = null): both args are column identifiers
        if ($method === 'pluck') {
            foreach ([0, 1] as $idx) {
                if (!isset($args[$idx])) {
                    continue;
                }
                $val = $args[$idx]->value;
                if ($val instanceof String_ || $val instanceof Closure || $val instanceof ArrowFunction) {
                    continue;
                }
                $src = $context->taintAnalyzer->taintSourceForScope($val, $scope, TaintState::SQL);
                if ($src !== null && !$this->isExprAllowlistedInScope($val, $scope, $context, $scopeText)) {
                    return $src;
                }
            }

            return null;
        }

        // Single-column-first methods: whereIn, whereNotIn, whereBetween, whereNotBetween, whereJsonContains, orWhereJsonContains, increment, decrement
        $first = $args[0]->value;
        if ($first instanceof String_ || $first instanceof Closure || $first instanceof ArrowFunction || $first instanceof Array_) {
            return null;
        }

        $src = $context->taintAnalyzer->taintSourceForScope($first, $scope, TaintState::SQL);
        if ($src !== null && !$this->isExprAllowlistedInScope($first, $scope, $context, $scopeText)) {
            return $src;
        }

        return null;
    }

    /**
     * Checks whether a DQL/SQL expression contains unparameterized variable interpolation
     * inside SQL quotes (e.g. `"... = '$email'"` / `"'%" . $q . "%'"`) or immediately after
     * an SQL comparison operator (`=`, `!=`, `<>`, `<`, `>`, `<=`, `>=`, `LIKE`, `IN (`, etc.).
     * Static strings and alias-prefix concatenations (`$alias . '.status = :status'`) return false.
     *
     * @param array<string, Expr> $varExprs
     */
    private function hasUnparameterizedSqlInterpolation(Expr $expr, array $varExprs, int $depth = 0): bool
    {
        if ($depth > 5) {
            return false;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            if (isset($varExprs[$expr->name])) {
                return $this->hasUnparameterizedSqlInterpolation($varExprs[$expr->name], $varExprs, $depth + 1);
            }

            return false;
        }

        if (!$expr instanceof InterpolatedString && !$expr instanceof Concat) {
            return false;
        }

        $parts = $this->flattenSqlParts($expr);
        $accumulated = '';

        foreach ($parts as $part) {
            if (is_string($part)) {
                $accumulated .= $part;
                continue;
            }

            // Static constants or explicit numeric casts are not unparameterized string injections
            if ($this->isSafeStaticOrNumericPart($part)) {
                continue;
            }

            // Variable resolved to a static String_ literal
            if ($part instanceof Variable && is_string($part->name) && isset($varExprs[$part->name])) {
                if ($varExprs[$part->name] instanceof String_) {
                    $accumulated .= $varExprs[$part->name]->value;
                    continue;
                }
                if ($this->hasUnparameterizedSqlInterpolation($varExprs[$part->name], $varExprs, $depth + 1)) {
                    return true;
                }
            }

            // Inside single quotes (odd count of unescaped single quotes preceding this dynamic part)
            $unescapedQuotes = preg_replace("/\\\\'/", '', $accumulated) ?? $accumulated;
            if ((substr_count($unescapedQuotes, "'") % 2) === 1) {
                return true;
            }

            // Immediately after SQL comparison/value operator (=, !=, <>, <=, >=, <, >, LIKE, IN (, VALUES (, LIMIT, OFFSET)
            if (preg_match('/(?:[=!<>]|\b(?:LIKE|ILIKE|IN|BETWEEN|LIMIT|OFFSET|VALUES)\b)\s*\(?\s*[\'"]?\s*$/i', $accumulated) === 1) {
                return true;
            }
        }

        return false;
    }

    /**
     * Flattens Concat / InterpolatedString trees into a sequence of literal strings and dynamic Expr parts.
     *
     * @return list<string|Expr>
     */
    private function flattenSqlParts(Expr $expr): array
    {
        if ($expr instanceof String_) {
            return [$expr->value];
        }

        if ($expr instanceof InterpolatedString) {
            $out = [];
            foreach ($expr->parts as $part) {
                if ($part instanceof InterpolatedStringPart) {
                    $out[] = $part->value;
                } elseif ($part instanceof Expr) {
                    $out[] = $part;
                }
            }

            return $out;
        }

        if ($expr instanceof Concat) {
            return array_merge($this->flattenSqlParts($expr->left), $this->flattenSqlParts($expr->right));
        }

        return [$expr];
    }

    private function isSafeStaticOrNumericPart(Expr $expr): bool
    {
        if ($expr instanceof ClassConstFetch || $expr instanceof ConstFetch) {
            return true;
        }
        if ($expr instanceof Cast\Int_ || $expr instanceof Cast\Double || $expr instanceof Cast\Bool_) {
            return true;
        }
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return in_array(strtolower($expr->name->toString()), ['intval', 'floatval', 'doubleval', 'abs', 'count', 'strlen'], true);
        }

        return false;
    }

    /**
     * Exempts safe Laravel allowlisted filter arrays:
     * - `$request->only(['col1', 'col2'])` / `$request->only('col1', 'col2')` (literal keys only)
     * - `$request->validated()` / `$request->validate([...])` (unless validation rules contain a bare `'array'` rule)
     * - `Arr::only($data, ['col1', 'col2'])` / `array_intersect_key(...)`
     *
     * @param array<string, mixed> $scope
     */
    private function isAllowlistedFilterArrayExpr(Expr $expr, array $scope, string $scopeText, int $depth = 0): bool
    {
        if ($depth > 5) {
            return false;
        }

        /** @var array<string, Expr> $varExprs */
        $varExprs = $scope['varExprs'] ?? [];

        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name])) {
            return $this->isAllowlistedFilterArrayExpr($varExprs[$expr->name], $scope, $scopeText, $depth + 1);
        }

        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            $m = strtolower($expr->name->toString());
            $args = $expr->getArgs();

            if ($m === 'only' && $args !== []) {
                if (count($args) === 1 && $args[0]->value instanceof Array_) {
                    if ($this->isLiteralStringArray($args[0]->value)) {
                        return true;
                    }
                } else {
                    $allStrings = true;
                    foreach ($args as $arg) {
                        if (!$arg->value instanceof String_) {
                            $allStrings = false;
                            break;
                        }
                    }
                    if ($allStrings) {
                        return true;
                    }
                }
                if ($this->isSafeValidatedInputReceiver($expr->var, $varExprs)) {
                    return !$this->scopeHasBareArrayValidation($scope['stmts'] ?? [], $scopeText);
                }

                return false;
            }

            if (in_array($m, ['all', 'except'], true) && $this->isSafeValidatedInputReceiver($expr->var, $varExprs)) {
                return !$this->scopeHasBareArrayValidation($scope['stmts'] ?? [], $scopeText);
            }

            if ($m === 'safe' || $m === 'validated') {
                return !$this->scopeHasBareArrayValidation($scope['stmts'] ?? [], $scopeText);
            }

            if ($m === 'validate' && isset($args[0]) && $args[0]->value instanceof Array_) {
                return !$this->rulesArrayHasBareArray($args[0]->value);
            }
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            if (strtolower($expr->class->getLast()) === 'arr' && strtolower($expr->name->toString()) === 'only') {
                $args = $expr->getArgs();
                if (isset($args[1]) && $args[1]->value instanceof Array_) {
                    return $this->isLiteralStringArray($args[1]->value);
                }
            }
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return strtolower($expr->name->toString()) === 'array_intersect_key';
        }

        return false;
    }

    /**
     * Returns true when $expr resolves to a Laravel `$request->safe()` ValidatedInput receiver.
     *
     * @param array<string, Expr> $varExprs
     */
    private function isSafeValidatedInputReceiver(Expr $expr, array $varExprs, int $depth = 0): bool
    {
        if ($depth > 5) {
            return false;
        }
        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            if (in_array(strtolower($expr->name->toString()), ['safe', 'validated'], true)) {
                return true;
            }
        }
        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name])) {
            return $this->isSafeValidatedInputReceiver($varExprs[$expr->name], $varExprs, $depth + 1);
        }

        return false;
    }

    /**
     * Merges `$var .= ...` (AssignOp\Concat) statements into `$varExprs` so multi-step DQL/SQL
     * string building (`$dql = 'SELECT ...'; $dql .= " WHERE u.email = '$email'";`) is visible
     * to `hasUnparameterizedSqlInterpolation()`.
     *
     * @param list<Node> $stmts
     * @param array<string, Expr> $varExprs
     * @return array<string, Expr>
     */
    private function enrichVarExprsWithConcat(array $stmts, array $varExprs): array
    {
        $finder = new NodeFinder();
        $concats = $finder->findInstanceOf($stmts, AssignConcat::class);
        if ($concats === []) {
            return $varExprs;
        }

        $enriched = $varExprs;
        foreach ($concats as $ac) {
            if (!$ac->var instanceof Variable || !is_string($ac->var->name)) {
                continue;
            }
            $name = $ac->var->name;
            if (isset($enriched[$name])) {
                $enriched[$name] = new Concat($enriched[$name], $ac->expr);
            } else {
                $enriched[$name] = $ac->expr;
            }
        }

        return $enriched;
    }

    private function isLiteralStringArray(Array_ $arr): bool
    {
        if ($arr->items === []) {
            return false;
        }
        foreach ($arr->items as $item) {
            if ($item === null || !$item->value instanceof String_) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param list<Node> $stmts
     */
    private function scopeHasBareArrayValidation(array $stmts, string $scopeText): bool
    {
        $finder = new NodeFinder();
        $inspectedAst = false;

        foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
            if (!$call->name instanceof Identifier || strtolower($call->name->toString()) !== 'validate') {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            $args = $call->getArgs();
            $rulesArg = null;
            if (isset($args[0]) && $args[0]->value instanceof Array_) {
                $rulesArg = $args[0]->value;
            } elseif (isset($args[1]) && $args[1]->value instanceof Array_) {
                $rulesArg = $args[1]->value;
            }
            if ($rulesArg !== null) {
                $inspectedAst = true;
                if ($this->rulesArrayHasBareArray($rulesArg)) {
                    return true;
                }
            }
        }

        foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            if (strtolower($call->class->getLast()) === 'validator' && strtolower($call->name->toString()) === 'make') {
                $args = $call->getArgs();
                if (isset($args[1]) && $args[1]->value instanceof Array_) {
                    $inspectedAst = true;
                    if ($this->rulesArrayHasBareArray($args[1]->value)) {
                        return true;
                    }
                }
            }
        }

        if ($inspectedAst) {
            return false;
        }

        return preg_match('/=>\s*(?:\[[^\]]*)?[\'"](?:[^\'"]*\|)?array(?:\|[^\'"]*)?[\'"]/i', $scopeText) === 1;
    }

    private function rulesArrayHasBareArray(Array_ $rulesArr): bool
    {
        $allKeys = [];
        foreach ($rulesArr->items as $item) {
            if ($item !== null && $item->key instanceof String_) {
                $allKeys[] = $item->key->value;
            }
        }

        foreach ($rulesArr->items as $item) {
            if ($item === null) {
                continue;
            }
            $tokens = [];
            if ($item->value instanceof String_) {
                foreach (explode('|', $item->value->value) as $part) {
                    $tokens[] = strtolower(trim($part));
                }
            } elseif ($item->value instanceof Array_) {
                foreach ($item->value->items as $sub) {
                    if ($sub !== null && $sub->value instanceof String_) {
                        foreach (explode('|', $sub->value->value) as $part) {
                            $tokens[] = strtolower(trim($part));
                        }
                    }
                }
            }
            $hasBare = false;
            $hasSafe = false;
            foreach ($tokens as $tok) {
                if ($tok === 'list' || str_starts_with($tok, 'array:')) {
                    $hasSafe = true;
                } elseif ($tok === 'array') {
                    $hasBare = true;
                }
            }
            if ($hasBare && !$hasSafe && $item->key instanceof String_) {
                $wildcardPrefix = $item->key->value . '.*';
                foreach ($allKeys as $otherKey) {
                    if ($otherKey === $wildcardPrefix || str_starts_with($otherKey, $wildcardPrefix)) {
                        $hasSafe = true;
                        break;
                    }
                }
            }
            if ($hasBare && !$hasSafe) {
                return true;
            }
        }

        return false;
    }

    /**
     * Checks whether the SPECIFIC column/direction expression `$expr` is strictly allowlisted
     * (never suppressing unrelated variables when a method happens to contain an unrelated `in_array()`).
     *
     * @param array<string, mixed> $scope
     */
    private function isExprAllowlistedInScope(Expr $expr, array $scope, ScanContext $context, string $scopeText, int $depth = 0): bool
    {
        if ($depth > 4) {
            return false;
        }

        /** @var array<string, Expr> $varExprs */
        $varExprs = $scope['varExprs'] ?? [];
        /** @var list<Node> $stmts */
        $stmts = $scope['stmts'] ?? [];

        // 1. Inline allowlist expressions: match(...), $allowedMap[$k] ?? 'default', $allowedMap[$k], array_intersect_key
        if ($expr instanceof Match_) {
            return true;
        }

        if ($expr instanceof Ternary) {
            $ifSafe = $expr->if === null
                ? false
                : ($expr->if instanceof String_ || $context->taintAnalyzer->taintSourceForScope($expr->if, $scope, TaintState::SQL) === null);
            $elseSafe = $expr->else instanceof String_
                || $context->taintAnalyzer->taintSourceForScope($expr->else, $scope, TaintState::SQL) === null;
            if ($ifSafe && $elseSafe) {
                return true;
            }
            // e.g. in_array($col, ['name', 'id'], true) ? $col : 'id'
            if ($expr->if instanceof Variable && is_string($expr->if->name) && $elseSafe && $this->condAllowlistsVar($expr->cond, $expr->if->name)) {
                return true;
            }
        }

        if ($expr instanceof Coalesce && $expr->left instanceof ArrayDimFetch) {
            if ($this->isUntaintedAllowlistMap($expr->left->var, $scope, $context)
                && ($expr->right instanceof String_ || $context->taintAnalyzer->taintSourceForScope($expr->right, $scope, TaintState::SQL) === null)) {
                return true;
            }
        }

        if ($expr instanceof ArrayDimFetch && $this->isUntaintedAllowlistMap($expr->var, $scope, $context)) {
            return true;
        }

        if ($this->isAllowlistedFilterArrayExpr($expr, $scope, $scopeText)) {
            return true;
        }

        // 2. Direct request input validated by Rule::in / 'in:...' for that exact key
        $inputKey = $this->extractRequestInputKey($expr);
        if ($inputKey !== null && $this->isInputKeyValidatedWithInRule($inputKey, $stmts)) {
            return true;
        }

        // 3. Variable-specific allowlist checks in the enclosing scope
        if (!$expr instanceof Variable || !is_string($expr->name)) {
            return false;
        }

        $varName = $expr->name;

        // Check variable's assigned expression (e.g. $col = $allowedMap[$raw] ?? 'id' or $col = match($raw) {...})
        if (isset($varExprs[$varName])) {
            if ($this->isExprAllowlistedInScope($varExprs[$varName], $scope, $context, $scopeText, $depth + 1)) {
                return true;
            }
            $assignedKey = $this->extractRequestInputKey($varExprs[$varName]);
            if ($assignedKey !== null && $this->isInputKeyValidatedWithInRule($assignedKey, $stmts)) {
                return true;
            }
        }

        $finder = new NodeFinder();

        // Check `match ($var)` / `switch ($var)`
        foreach ($finder->findInstanceOf($stmts, Match_::class) as $matchNode) {
            if ($this->exprReferencesVar($matchNode->cond, $varName)) {
                return true;
            }
        }
        foreach ($finder->findInstanceOf($stmts, Switch_::class) as $switchNode) {
            if ($this->switchAllowlistsVar($switchNode, $varName, $scope, $context)) {
                return true;
            }
        }

        // Check `if (!in_array($var, $allowed, true))` / `if (in_array($var, $allowed, true))` / `array_key_exists($var, $allowed)` / `isset($allowed[$var])`
        foreach ($finder->findInstanceOf($stmts, If_::class) as $ifNode) {
            $cond = $ifNode->cond;
            if ($cond instanceof BooleanNot && $this->condAllowlistsVar($cond->expr, $varName)) {
                return true;
            }
            if ($this->condAllowlistsVar($cond, $varName)) {
                // Reject denylist guards like `if (in_array($col, $blocked)) { abort(403); }`
                if (!$this->isAbortOrThrowOnlyBlock($ifNode->stmts)) {
                    return true;
                }
            }
        }

        // Check ternary allowlist `in_array($var, $allowed, true) ? ...`
        foreach ($finder->findInstanceOf($stmts, Ternary::class) as $tern) {
            if ($this->condAllowlistsVar($tern->cond, $varName)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $scope
     */
    private function isUntaintedAllowlistMap(Expr $mapExpr, array $scope, ScanContext $context): bool
    {
        if ($mapExpr instanceof Array_ || $mapExpr instanceof ClassConstFetch || $mapExpr instanceof ConstFetch) {
            return true;
        }
        if ($mapExpr instanceof Variable && is_string($mapExpr->name)) {
            if (in_array($mapExpr->name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_SERVER', '_FILES'], true)) {
                return false;
            }
            if ($context->taintAnalyzer->taintSourceForScope($mapExpr, $scope, TaintState::SQL) !== null) {
                return false;
            }
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$mapExpr->name]) && $varExprs[$mapExpr->name] instanceof Array_) {
                return true;
            }

            return preg_match('/allow|map|valid|whitelist|column|col|sort|dir|field|order/i', $mapExpr->name) === 1;
        }

        return false;
    }

    private function condAllowlistsVar(Expr $cond, string $varName): bool
    {
        if ($cond instanceof FuncCall && $cond->name instanceof Name) {
            if (method_exists($cond, 'isFirstClassCallable') && $cond->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($cond->name->toString());
            if (!in_array($fn, ['in_array', 'array_key_exists'], true)) {
                return false;
            }
            $args = $cond->getArgs();
            if (count($args) < 2) {
                return false;
            }
            if (!$this->exprReferencesVar($args[0]->value, $varName)) {
                return false;
            }
            if ($args[1]->value instanceof Variable && is_string($args[1]->value->name)
                && preg_match('/block|deny|denied|forbid|black|ban|disallow|exclude|reject/i', $args[1]->value->name) === 1) {
                return false;
            }

            return true;
        }

        if ($cond instanceof Node\Expr\Isset_) {
            foreach ($cond->vars as $v) {
                if ($v instanceof ArrayDimFetch && $v->dim !== null && $this->exprReferencesVar($v->dim, $varName)) {
                    if ($v->var instanceof Variable && is_string($v->var->name)
                        && in_array($v->var->name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_SERVER'], true)) {
                        continue;
                    }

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
     * Verifies that `switch ($var)` actually enforces an allowlist on `$varName`:
     * it MUST have a `default:` branch that either rejects execution (throw/abort/exit/early error return)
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

        // Collect effective default statements (handling empty fallthrough `default: case 'id': $sort = 'id';`)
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

        if ($this->isAbortOrThrowOnlyBlock($effectiveStmts)) {
            return true;
        }

        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf($effectiveStmts, Assign::class) as $assign) {
            if ($assign->var instanceof Variable && $assign->var->name === $varName) {
                if (
                    $assign->expr instanceof String_
                    || $context->taintAnalyzer->taintSourceForScope($assign->expr, $scope, TaintState::SQL) === null
                ) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param list<Node\Stmt> $stmts
     */
    private function isAbortOrThrowOnlyBlock(array $stmts): bool
    {
        if ($stmts === []) {
            return false;
        }
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Expression) {
                if ($stmt->expr instanceof ThrowExpr || $stmt->expr instanceof Exit_) {
                    return true;
                }
                if ($stmt->expr instanceof FuncCall && $stmt->expr->name instanceof Name
                    && in_array(strtolower($stmt->expr->name->toString()), ['abort', 'abort_if', 'abort_unless'], true)) {
                    return true;
                }
            }
            if ($stmt instanceof Return_) {
                // Early error return without executing a DB query
                $finder = new NodeFinder();
                $calls = $finder->findInstanceOf([$stmt], MethodCall::class);
                foreach ($calls as $c) {
                    if ($c->name instanceof Identifier && in_array(strtolower($c->name->toString()), ['where', 'orderby', 'get', 'first', 'paginate'], true)) {
                        return false;
                    }
                }

                return true;
            }
        }

        return false;
    }

    private function extractRequestInputKey(Expr $expr): ?string
    {
        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return null;
            }
            $m = strtolower($expr->name->toString());
            if (in_array($m, ['input', 'query', 'post', 'get', 'string', 'str'], true)) {
                $args = $expr->getArgs();
                if (isset($args[0]) && $args[0]->value instanceof String_) {
                    return $args[0]->value->value;
                }
            }
        }
        if ($expr instanceof ArrayDimFetch && $expr->dim instanceof String_) {
            return $expr->dim->value;
        }

        return null;
    }

    /**
     * @param list<Node> $stmts
     */
    private function isInputKeyValidatedWithInRule(string $inputKey, array $stmts): bool
    {
        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
            if (!$call->name instanceof Identifier || strtolower($call->name->toString()) !== 'validate') {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            $args = $call->getArgs();
            if (!isset($args[0]) || !$args[0]->value instanceof Array_) {
                continue;
            }
            foreach ($args[0]->value->items as $item) {
                if ($item === null || !$item->key instanceof String_ || $item->key->value !== $inputKey) {
                    continue;
                }
                if ($this->ruleExprHasInConstraint($item->value)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function ruleExprHasInConstraint(Expr $ruleExpr): bool
    {
        if ($ruleExpr instanceof String_) {
            return preg_match('/(?:^|\|)\s*in\s*:/i', $ruleExpr->value) === 1;
        }
        if ($ruleExpr instanceof Array_) {
            foreach ($ruleExpr->items as $item) {
                if ($item !== null && $this->ruleExprHasInConstraint($item->value)) {
                    return true;
                }
            }
        }
        if ($ruleExpr instanceof StaticCall && $ruleExpr->class instanceof Name && $ruleExpr->name instanceof Identifier) {
            return strtolower($ruleExpr->class->getLast()) === 'rule' && strtolower($ruleExpr->name->toString()) === 'in';
        }

        return false;
    }

    /**
     * Excludes Collection / array / cache / redis receivers so Collection->where/pluck or Cache->increment never FP.
     *
     * @param array<string, Expr> $varExprs
     */
    private function isCollectionReceiver(Expr $expr, array $varExprs, string $method, int $depth = 0): bool
    {
        if ($depth > 10) {
            return false;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return strtolower($expr->name->toString()) === 'collect';
        }

        if ($expr instanceof New_ && $expr->class instanceof Name) {
            $cls = strtolower($expr->class->getLast());

            return str_contains($cls, 'collection')
                || (in_array($method, ['increment', 'decrement'], true) && preg_match('/cache|redis|limiter|counter|metric|session/i', $cls) === 1);
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name) {
            $cls = strtolower($expr->class->getLast());

            return in_array($cls, ['collection', 'lazycollection', 'arr', 'cache', 'redis', 'ratelimiter', 'session'], true);
        }

        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            $m = strtolower($expr->name->toString());
            // Terminal methods returning a Collection/array rather than a Query Builder
            if (in_array($m, ['get', 'all', 'tocollection', 'collect', 'values', 'map', 'filter', 'flatmap', 'chunk', 'slice'], true)) {
                return true;
            }

            return $this->isCollectionReceiver($expr->var, $varExprs, $method, $depth + 1);
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            $lower = strtolower($expr->name);
            if (
                str_contains($lower, 'collection')
                || in_array($lower, ['collect', 'items', 'rows', 'list', 'arr', 'array', 'records', 'results', 'entries', 'values', 'elements', 'members', 'options', 'fields', 'columns', 'keys', 'map'], true)
            ) {
                return true;
            }
            if (
                in_array($method, ['increment', 'decrement'], true)
                && preg_match('/cache|redis|limiter|counter|metric|statsd|session|store/i', $lower) === 1
            ) {
                return true;
            }
            if (isset($varExprs[$expr->name])) {
                return $this->isCollectionReceiver($varExprs[$expr->name], $varExprs, $method, $depth + 1);
            }
        }

        return false;
    }

    /**
     * Verifies DB / QueryBuilder / Eloquent Model context in either the receiver chain or enclosing scope.
     *
     * @param array<string, Expr> $varExprs
     * @param array<string, mixed> $scope
     */
    private function hasDbQueryContext(Expr $expr, array $varExprs, array $scope, string $scopeText, string $method, int $depth = 0): bool
    {
        if ($depth <= 10) {
            if ($expr instanceof StaticCall && $expr->class instanceof Name) {
                $cls = strtolower($expr->class->getLast());
                if ($cls === 'db') {
                    return true;
                }
                if (!in_array($cls, self::NON_MODEL_STATIC_CLASSES, true)) {
                    return true;
                }
            }

            if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
                $m = strtolower($expr->name->toString());
                if (in_array($m, ['table', 'newquery', 'createquerybuilder', 'where', 'orwhere', 'wherein', 'wherebetween', 'wherejsoncontains', 'select', 'groupby', 'orderby', 'with', 'join', 'leftjoin', 'rightjoin', 'query'], true)) {
                    if (!$this->isCollectionReceiver($expr->var, $varExprs, $method, $depth + 1)) {
                        return true;
                    }
                }
                if ($this->hasDbQueryContext($expr->var, $varExprs, $scope, $scopeText, $method, $depth + 1)) {
                    return true;
                }
            }

            if ($expr instanceof Variable && is_string($expr->name)) {
                $lower = strtolower($expr->name);
                if (in_array($lower, ['q', 'qb', 'query', 'builder', 'querybuilder', 'db', 'table', 'repo', 'repository', 'model'], true)) {
                    return true;
                }
                if (isset($varExprs[$expr->name]) && $this->hasDbQueryContext($varExprs[$expr->name], $varExprs, $scope, $scopeText, $method, $depth + 1)) {
                    return true;
                }

                // Check typed parameters (Builder, QueryBuilder, Relation, Model)
                $scopeNode = $scope['node'] ?? null;
                if ($scopeNode instanceof ClassMethod || $scopeNode instanceof Function_) {
                    foreach ($scopeNode->getParams() as $param) {
                        if ($param->var instanceof Variable && $param->var->name === $expr->name && $param->type instanceof Name) {
                            $typeShort = strtolower($param->type->getLast());
                            if (preg_match('/builder|relation|model|query|repository/i', $typeShort) === 1) {
                                return true;
                            }
                        }
                    }
                }
            }
        }

        // Scope-level DB/Query/Model signals (avoid counting increment/decrement alone as DB context)
        if (in_array($method, ['increment', 'decrement'], true)) {
            return preg_match('/\bDB::|::(?:query|where|find|findOrFail|first|firstOrFail)\s*\(|->newQuery\s*\(|->createQueryBuilder\s*\(|Illuminate\\\\Database|Eloquent|QueryBuilder|Builder\s+\$/i', $scopeText) === 1;
        }

        return preg_match('/\bDB::|::(?:query|where|select|find|findOrFail|first|firstOrFail)\s*\(|->newQuery\s*\(|->createQueryBuilder\s*\(|->(?:first|firstOrFail|paginate|simplePaginate|cursorPaginate|toSql|exists|doesntExist|delete|update|sum|avg)\s*\(|Illuminate\\\\Database|Eloquent|QueryBuilder|Builder\s+\$/i', $scopeText) === 1;
    }

    /**
     * Flow-sensitive check for procedural SQL calls (`mysqli_query`, `mysql_query`, `pg_query`, `sqlite_query`),
     * raw PDO calls (`$pdo->query`, `$pdo->exec`), and (when `$strictSessionOrRemoteAddrOnly` is true)
     * Laravel/Doctrine raw SQL sinks where EVERY interpolated/concatenated value resolves strictly to
     * server-side `$_SESSION[...]` or TCP peer `REMOTE_ADDR` (`$_SERVER['REMOTE_ADDR']` / `getenv('REMOTE_ADDR')`).
     * Never exempts queries that mix `$_SESSION`/`REMOTE_ADDR` with any untrusted input (`$_POST`, `$_GET`,
     * `$_COOKIE`, `$_SERVER['HTTP_X_FORWARDED_FOR']`, request inputs, or unresolved function parameters).
     *
     * @param array<string, mixed> $scope
     */
    private function isSafeRawSqlExpr(
        Expr $sqlArg,
        Node $callNode,
        array $scope,
        ScanContext $context,
        bool $strictSessionOrRemoteAddrOnly = false
    ): bool {
        /** @var list<Node> $stmts */
        $stmts = $scope['stmts'] ?? [];
        /** @var array<string, list<Expr>> $reachingExprs */
        $reachingExprs = [];
        /** @var list<string> $scopeParams */
        $scopeParams = $scope['params'] ?? [];
        foreach ($scopeParams as $paramName) {
            // Seed function/method parameters as opaque/untrusted unless unconditionally overwritten
            $reachingExprs[$paramName] = [new Variable($paramName)];
        }
        /** @var array<string, bool> $loopVars */
        $loopVars = [];
        /** @var array<string, bool> $dbRowVars */
        $dbRowVars = [];
        /** @var array<string, bool> $poisonedSessionKeys */
        $poisonedSessionKeys = [];
        $stopped = false;

        $this->collectReachingVarExprs(
            $stmts,
            $callNode->getStartFilePos(),
            $callNode->getEndFilePos(),
            $callNode->getStartLine(),
            $reachingExprs,
            $loopVars,
            $dbRowVars,
            $poisonedSessionKeys,
            $scope,
            $context,
            $stopped
        );

        $usedSessionOrRemoteAddr = false;
        $safe = $this->isSafeRawSqlPart(
            $sqlArg,
            false,
            $reachingExprs,
            $loopVars,
            $dbRowVars,
            $poisonedSessionKeys,
            $scope,
            $context,
            0,
            [],
            $strictSessionOrRemoteAddrOnly,
            $usedSessionOrRemoteAddr
        );

        return $strictSessionOrRemoteAddrOnly ? ($safe && $usedSessionOrRemoteAddr) : $safe;
    }

    /**
     * Walks statements in execution order up to `$callNode`, recording flow-sensitive reaching
     * expressions (handling sequential variable reuse, conditional branches, `$sql .= ...`,
     * `for` loop counters, `foreach` vars, poisoned `$_SESSION` writes, and `while ($row = mysqli_fetch_*(...))` bindings).
     *
     * @param list<Node> $stmts
     * @param array<string, list<Expr>> $varExprs
     * @param array<string, bool> $loopVars
     * @param array<string, bool> $dbRowVars
     * @param array<string, bool> $poisonedSessionKeys
     * @param array<string, mixed> $scope
     */
    private function collectReachingVarExprs(
        array $stmts,
        int $targetStartPos,
        int $targetEndPos,
        int $targetLine,
        array &$varExprs,
        array &$loopVars,
        array &$dbRowVars,
        array &$poisonedSessionKeys,
        array $scope,
        ScanContext $context,
        bool &$stopped
    ): void {
        foreach ($stmts as $stmt) {
            if ($stopped) {
                return;
            }

            if ($this->nodeIsAfterTarget($stmt, $targetStartPos, $targetLine)) {
                $stopped = true;

                return;
            }

            $containsTarget = $this->nodeContainsTarget($stmt, $targetStartPos, $targetEndPos, $targetLine);

            if ($stmt instanceof Expression) {
                if ($containsTarget) {
                    $stopped = true;

                    return;
                }
                $this->recordStmtExprAssignment($stmt->expr, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context);
                continue;
            }

            if ($stmt instanceof If_) {
                $this->recordConditionAssignments($stmt->cond, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context);
                if ($containsTarget) {
                    if ($this->stmtsContainTarget($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine)) {
                        $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                    } else {
                        $handled = false;
                        foreach ($stmt->elseifs as $elseif) {
                            $this->recordConditionAssignments($elseif->cond, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context);
                            if ($this->stmtsContainTarget($elseif->stmts, $targetStartPos, $targetEndPos, $targetLine)) {
                                $this->collectReachingVarExprs($elseif->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                                $handled = true;
                                break;
                            }
                        }
                        if (!$handled && $stmt->else !== null && $this->stmtsContainTarget($stmt->else->stmts, $targetStartPos, $targetEndPos, $targetLine)) {
                            $this->collectReachingVarExprs($stmt->else->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                        }
                    }
                    $stopped = true;

                    return;
                }

                $baseExprs = $varExprs;
                $baseLoops = $loopVars;
                $baseDbRows = $dbRowVars;
                $basePoisoned = $poisonedSessionKeys;
                $branchStates = [];

                $ifExprs = $baseExprs;
                $ifLoops = $baseLoops;
                $ifDbRows = $baseDbRows;
                $ifPoisoned = $basePoisoned;
                $dummyStop = false;
                $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $ifExprs, $ifLoops, $ifDbRows, $ifPoisoned, $scope, $context, $dummyStop);
                $branchStates[] = [$ifExprs, $ifLoops, $ifDbRows, $ifPoisoned];

                foreach ($stmt->elseifs as $elseif) {
                    $eiExprs = $baseExprs;
                    $eiLoops = $baseLoops;
                    $eiDbRows = $baseDbRows;
                    $eiPoisoned = $basePoisoned;
                    $this->recordConditionAssignments($elseif->cond, $eiExprs, $eiLoops, $eiDbRows, $eiPoisoned, $scope, $context);
                    $dummyStop = false;
                    $this->collectReachingVarExprs($elseif->stmts, $targetStartPos, $targetEndPos, $targetLine, $eiExprs, $eiLoops, $eiDbRows, $eiPoisoned, $scope, $context, $dummyStop);
                    $branchStates[] = [$eiExprs, $eiLoops, $eiDbRows, $eiPoisoned];
                }

                if ($stmt->else !== null) {
                    $elseExprs = $baseExprs;
                    $elseLoops = $baseLoops;
                    $elseDbRows = $baseDbRows;
                    $elsePoisoned = $basePoisoned;
                    $dummyStop = false;
                    $this->collectReachingVarExprs($stmt->else->stmts, $targetStartPos, $targetEndPos, $targetLine, $elseExprs, $elseLoops, $elseDbRows, $elsePoisoned, $scope, $context, $dummyStop);
                    $branchStates[] = [$elseExprs, $elseLoops, $elseDbRows, $elsePoisoned];
                } else {
                    $branchStates[] = [$baseExprs, $baseLoops, $baseDbRows, $basePoisoned];
                }

                $this->mergeBranchExprStates($branchStates, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys);
                continue;
            }

            if ($stmt instanceof For_) {
                foreach ($stmt->init as $initExpr) {
                    $this->recordStmtExprAssignment($initExpr, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context);
                    if ($initExpr instanceof Assign && $initExpr->var instanceof Variable && is_string($initExpr->var->name)) {
                        if ($this->isVerifiedNumericExpr($initExpr->expr, $varExprs, $loopVars, $scope, $context, 0, [])) {
                            $loopVars[$initExpr->var->name] = true;
                        }
                    }
                }
                foreach ($stmt->cond as $condExpr) {
                    $this->recordConditionAssignments($condExpr, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context);
                }
                foreach ($stmt->loop as $loopStepExpr) {
                    if ($loopStepExpr instanceof Assign && $loopStepExpr->var instanceof Variable && is_string($loopStepExpr->var->name)) {
                        if (!$this->isVerifiedNumericExpr($loopStepExpr->expr, $varExprs, $loopVars, $scope, $context, 0, [])) {
                            unset($loopVars[$loopStepExpr->var->name]);
                            $varExprs[$loopStepExpr->var->name][] = $loopStepExpr->expr;
                        }
                    }
                }
                if ($containsTarget) {
                    $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                    $stopped = true;

                    return;
                }
                $baseExprs = $varExprs;
                $baseLoops = $loopVars;
                $baseDbRows = $dbRowVars;
                $basePoisoned = $poisonedSessionKeys;
                $loopExprs = $baseExprs;
                $loopL = $baseLoops;
                $loopDb = $baseDbRows;
                $loopPoisoned = $basePoisoned;
                $dummyStop = false;
                $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $loopExprs, $loopL, $loopDb, $loopPoisoned, $scope, $context, $dummyStop);
                $this->mergeBranchExprStates([[$baseExprs, $baseLoops, $baseDbRows, $basePoisoned], [$loopExprs, $loopL, $loopDb, $loopPoisoned]], $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys);
                continue;
            }

            if ($stmt instanceof Foreach_) {
                $iterTainted = $context->taintAnalyzer->taintSourceForScope($stmt->expr, $scope, TaintState::SQL) !== null;
                $iterIsDb = !$iterTainted && $this->isDbFetchExpr($stmt->expr, $varExprs, $dbRowVars, 0);
                if ($stmt->keyVar instanceof Variable && is_string($stmt->keyVar->name)) {
                    $kName = $stmt->keyVar->name;
                    unset($loopVars[$kName], $dbRowVars[$kName]);
                    if (!$iterTainted) {
                        $loopVars[$kName] = true;
                    } else {
                        $varExprs[$kName] = [$stmt->expr];
                    }
                }
                if ($stmt->valueVar instanceof Variable && is_string($stmt->valueVar->name)) {
                    $vName = $stmt->valueVar->name;
                    unset($loopVars[$vName], $dbRowVars[$vName]);
                    if ($iterIsDb) {
                        $dbRowVars[$vName] = true;
                    } elseif ($iterTainted) {
                        $varExprs[$vName] = [$stmt->expr];
                    }
                }
                if ($containsTarget) {
                    $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                    $stopped = true;

                    return;
                }
                $baseExprs = $varExprs;
                $baseLoops = $loopVars;
                $baseDbRows = $dbRowVars;
                $basePoisoned = $poisonedSessionKeys;
                $loopExprs = $baseExprs;
                $loopL = $baseLoops;
                $loopDb = $baseDbRows;
                $loopPoisoned = $basePoisoned;
                $dummyStop = false;
                $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $loopExprs, $loopL, $loopDb, $loopPoisoned, $scope, $context, $dummyStop);
                $this->mergeBranchExprStates([[$baseExprs, $baseLoops, $baseDbRows, $basePoisoned], [$loopExprs, $loopL, $loopDb, $loopPoisoned]], $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys);
                continue;
            }

            if ($stmt instanceof While_) {
                $this->recordConditionAssignments($stmt->cond, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context);
                if ($containsTarget) {
                    $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                    $stopped = true;

                    return;
                }
                $baseExprs = $varExprs;
                $baseLoops = $loopVars;
                $baseDbRows = $dbRowVars;
                $basePoisoned = $poisonedSessionKeys;
                $loopExprs = $baseExprs;
                $loopL = $baseLoops;
                $loopDb = $baseDbRows;
                $loopPoisoned = $basePoisoned;
                $dummyStop = false;
                $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $loopExprs, $loopL, $loopDb, $loopPoisoned, $scope, $context, $dummyStop);
                $this->mergeBranchExprStates([[$baseExprs, $baseLoops, $baseDbRows, $basePoisoned], [$loopExprs, $loopL, $loopDb, $loopPoisoned]], $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys);
                continue;
            }

            if ($stmt instanceof Do_) {
                if ($containsTarget) {
                    $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                    $stopped = true;

                    return;
                }
                $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                $this->recordConditionAssignments($stmt->cond, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context);
                continue;
            }

            if ($stmt instanceof Switch_) {
                $this->recordConditionAssignments($stmt->cond, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context);
                if ($containsTarget) {
                    foreach ($stmt->cases as $case) {
                        if ($this->stmtsContainTarget($case->stmts, $targetStartPos, $targetEndPos, $targetLine)) {
                            $this->collectReachingVarExprs($case->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                            break;
                        }
                    }
                    $stopped = true;

                    return;
                }
                $baseExprs = $varExprs;
                $baseLoops = $loopVars;
                $baseDbRows = $dbRowVars;
                $basePoisoned = $poisonedSessionKeys;
                $branchStates = [[$baseExprs, $baseLoops, $baseDbRows, $basePoisoned]];
                foreach ($stmt->cases as $case) {
                    $cExprs = $baseExprs;
                    $cLoops = $baseLoops;
                    $cDbRows = $baseDbRows;
                    $cPoisoned = $basePoisoned;
                    $dummyStop = false;
                    $this->collectReachingVarExprs($case->stmts, $targetStartPos, $targetEndPos, $targetLine, $cExprs, $cLoops, $cDbRows, $cPoisoned, $scope, $context, $dummyStop);
                    $branchStates[] = [$cExprs, $cLoops, $cDbRows, $cPoisoned];
                }
                $this->mergeBranchExprStates($branchStates, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys);
                continue;
            }

            if ($stmt instanceof TryCatch) {
                if ($containsTarget) {
                    if ($this->stmtsContainTarget($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine)) {
                        $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                    } else {
                        foreach ($stmt->catches as $catch) {
                            if ($this->stmtsContainTarget($catch->stmts, $targetStartPos, $targetEndPos, $targetLine)) {
                                $this->collectReachingVarExprs($catch->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                                break;
                            }
                        }
                        if ($stmt->finally !== null && $this->stmtsContainTarget($stmt->finally->stmts, $targetStartPos, $targetEndPos, $targetLine)) {
                            $this->collectReachingVarExprs($stmt->finally->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                        }
                    }
                    $stopped = true;

                    return;
                }
                $this->collectReachingVarExprs($stmt->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                if ($stmt->finally !== null) {
                    $this->collectReachingVarExprs($stmt->finally->stmts, $targetStartPos, $targetEndPos, $targetLine, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $stopped);
                }
                continue;
            }

            if ($containsTarget) {
                $stopped = true;

                return;
            }
        }
    }

    /**
     * @param array<string, list<Expr>> $varExprs
     * @param array<string, bool> $loopVars
     * @param array<string, bool> $dbRowVars
     * @param array<string, bool> $poisonedSessionKeys
     * @param array<string, mixed> $scope
     */
    private function recordStmtExprAssignment(
        Expr $expr,
        array &$varExprs,
        array &$loopVars,
        array &$dbRowVars,
        array &$poisonedSessionKeys,
        array $scope,
        ScanContext $context
    ): void {
        while ($expr instanceof ErrorSuppress) {
            $expr = $expr->expr;
        }

        if ($expr instanceof Assign) {
            $sessionWrite = $this->extractSessionKeyInfo($expr->var);
            if ($sessionWrite !== null) {
                $isTainted = $this->isTaintedSessionWriteRhs($expr->expr, $varExprs, $poisonedSessionKeys, $scope, $context);
                if ($isTainted) {
                    if ($sessionWrite['isDynamic'] || $sessionWrite['key'] === null) {
                        $poisonedSessionKeys['*'] = true;
                    } else {
                        $poisonedSessionKeys[$sessionWrite['key']] = true;
                    }
                } elseif (!$sessionWrite['isDynamic'] && $sessionWrite['key'] !== null) {
                    unset($poisonedSessionKeys[$sessionWrite['key']]);
                }

                return;
            }

            if ($expr->var instanceof Variable && is_string($expr->var->name)) {
                $name = $expr->var->name;
                $isVerifiedNum = $this->isVerifiedNumericExpr($expr->expr, $varExprs, $loopVars, $scope, $context, 0, []);
                $varExprs[$name] = $isVerifiedNum ? [new Node\Scalar\Int_(0)] : [$expr->expr];
                unset($loopVars[$name]);
                if (!$isVerifiedNum && $this->isDbFetchExpr($expr->expr, $varExprs, $dbRowVars, 0)) {
                    $dbRowVars[$name] = true;
                } else {
                    unset($dbRowVars[$name]);
                }
            } elseif ($expr->var instanceof Node\Expr\List_ || $expr->var instanceof Array_) {
                $isDb = $this->isDbFetchExpr($expr->expr, $varExprs, $dbRowVars, 0);
                foreach ($expr->var->items as $item) {
                    if ($item !== null && $item->value instanceof Variable && is_string($item->value->name)) {
                        $vName = $item->value->name;
                        unset($loopVars[$vName]);
                        if ($isDb) {
                            $dbRowVars[$vName] = true;
                        } else {
                            unset($dbRowVars[$vName]);
                            $varExprs[$vName] = [$expr->expr];
                        }
                    }
                }
            }

            return;
        }

        if ($expr instanceof AssignConcat) {
            $sessionWrite = $this->extractSessionKeyInfo($expr->var);
            if ($sessionWrite !== null) {
                if ($this->isTaintedSessionWriteRhs($expr->expr, $varExprs, $poisonedSessionKeys, $scope, $context)) {
                    if ($sessionWrite['isDynamic'] || $sessionWrite['key'] === null) {
                        $poisonedSessionKeys['*'] = true;
                    } else {
                        $poisonedSessionKeys[$sessionWrite['key']] = true;
                    }
                }

                return;
            }

            if ($expr->var instanceof Variable && is_string($expr->var->name)) {
                $name = $expr->var->name;
                unset($loopVars[$name], $dbRowVars[$name]);
                if (isset($varExprs[$name]) && $varExprs[$name] !== []) {
                    $updated = [];
                    foreach ($varExprs[$name] as $prev) {
                        $updated[] = new Concat($prev, $expr->expr);
                    }
                    $varExprs[$name] = $updated;
                } else {
                    $varExprs[$name] = [$expr->expr];
                }
            }
        }
    }

    /**
     * @param array<string, list<Expr>> $varExprs
     * @param array<string, bool> $loopVars
     * @param array<string, bool> $dbRowVars
     * @param array<string, bool> $poisonedSessionKeys
     * @param array<string, mixed> $scope
     */
    private function recordConditionAssignments(
        Expr $cond,
        array &$varExprs,
        array &$loopVars,
        array &$dbRowVars,
        array &$poisonedSessionKeys,
        array $scope,
        ScanContext $context
    ): void {
        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf([$cond], Assign::class) as $assign) {
            $this->recordStmtExprAssignment($assign, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context);
        }
    }

    /**
     * @param list<array{0: array<string, list<Expr>>, 1: array<string, bool>, 2: array<string, bool>, 3: array<string, bool>}> $branches
     * @param array<string, list<Expr>> $varExprs
     * @param array<string, bool> $loopVars
     * @param array<string, bool> $dbRowVars
     * @param array<string, bool> $poisonedSessionKeys
     */
    private function mergeBranchExprStates(
        array $branches,
        array &$varExprs,
        array &$loopVars,
        array &$dbRowVars,
        array &$poisonedSessionKeys
    ): void {
        if ($branches === []) {
            return;
        }

        $mergedExprs = [];
        $mergedLoops = null;
        $mergedDbRows = null;
        $mergedPoisoned = $poisonedSessionKeys;

        foreach ($branches as $branch) {
            [$bExprs, $bLoops, $bDbRows, $bPoisoned] = $branch;
            foreach ($bExprs as $name => $exprList) {
                if (!isset($mergedExprs[$name])) {
                    $mergedExprs[$name] = [];
                }
                $seenIds = [];
                foreach ($mergedExprs[$name] as $existing) {
                    $seenIds[spl_object_id($existing)] = true;
                }
                foreach ($exprList as $e) {
                    $oid = spl_object_id($e);
                    if (!isset($seenIds[$oid]) && count($mergedExprs[$name]) < 16) {
                        $seenIds[$oid] = true;
                        $mergedExprs[$name][] = $e;
                    }
                }
            }
            if ($mergedLoops === null) {
                $mergedLoops = $bLoops;
            } else {
                $mergedLoops = array_intersect_key($mergedLoops, $bLoops);
            }
            if ($mergedDbRows === null) {
                $mergedDbRows = $bDbRows;
            } else {
                $mergedDbRows = array_intersect_key($mergedDbRows, $bDbRows);
            }
            foreach ($bPoisoned as $k => $v) {
                if ($v) {
                    $mergedPoisoned[$k] = true;
                }
            }
        }

        $varExprs = $mergedExprs;
        $loopVars = $mergedLoops ?? [];
        $dbRowVars = $mergedDbRows ?? [];
        $poisonedSessionKeys = $mergedPoisoned;
    }

    /**
     * @return array{key: ?string, segments: ?list<string>, isDynamic: bool}|null
     */
    private function extractSessionKeyInfo(Expr $expr): ?array
    {
        if ($expr instanceof Variable && $expr->name === '_SESSION') {
            return ['key' => null, 'segments' => null, 'isDynamic' => true];
        }

        if (!$expr instanceof ArrayDimFetch) {
            return null;
        }

        $dims = [];
        $curr = $expr;
        while ($curr instanceof ArrayDimFetch) {
            $dims[] = $curr->dim;
            $curr = $curr->var;
        }

        if (!$curr instanceof Variable || $curr->name !== '_SESSION') {
            return null;
        }

        $dims = array_reverse($dims);
        $segments = [];
        foreach ($dims as $dim) {
            if (!$dim instanceof String_) {
                return ['key' => null, 'segments' => null, 'isDynamic' => true];
            }
            $segments[] = $dim->value;
        }

        return [
            'key' => implode("\0", $segments),
            'segments' => $segments,
            'isDynamic' => false,
        ];
    }

    /**
     * @param list<string> $segments
     * @param array<string, bool> $poisonedSessionKeys
     */
    private function isSessionKeyPoisoned(array $segments, array $poisonedSessionKeys): bool
    {
        if ($poisonedSessionKeys === []) {
            return false;
        }
        if (isset($poisonedSessionKeys['*'])) {
            return true;
        }

        $prefix = '';
        foreach ($segments as $seg) {
            $prefix = $prefix === '' ? $seg : ($prefix . "\0" . $seg);
            if (isset($poisonedSessionKeys[$prefix])) {
                return true;
            }
        }

        $childPrefix = $prefix . "\0";
        foreach ($poisonedSessionKeys as $k => $v) {
            if ($v && str_starts_with($k, $childPrefix)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, list<Expr>> $varExprs
     * @param array<string, bool> $poisonedSessionKeys
     * @param array<string, mixed> $scope
     */
    private function isTaintedSessionWriteRhs(
        Expr $rhs,
        array $varExprs,
        array $poisonedSessionKeys,
        array $scope,
        ScanContext $context
    ): bool {
        if ($context->taintAnalyzer->taintSourceForScope($rhs, $scope, TaintState::SQL) !== null) {
            return true;
        }

        return $this->exprUsesPoisonedSession($rhs, $varExprs, $poisonedSessionKeys, 0, []);
    }

    /**
     * @param array<string, list<Expr>> $varExprs
     * @param array<string, bool> $poisonedSessionKeys
     * @param array<string, bool> $visitedVars
     */
    private function exprUsesPoisonedSession(
        Expr $expr,
        array $varExprs,
        array $poisonedSessionKeys,
        int $depth,
        array $visitedVars
    ): bool {
        if ($poisonedSessionKeys === [] || $depth > 6) {
            return false;
        }

        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf([$expr], ArrayDimFetch::class) as $fetch) {
            $info = $this->extractSessionKeyInfo($fetch);
            if ($info !== null) {
                if ($info['isDynamic'] || $info['segments'] === null || $this->isSessionKeyPoisoned($info['segments'], $poisonedSessionKeys)) {
                    return true;
                }
            }
        }

        foreach ($finder->findInstanceOf([$expr], Variable::class) as $var) {
            if (!is_string($var->name) || isset($visitedVars[$var->name]) || !isset($varExprs[$var->name])) {
                continue;
            }
            $nextVisited = $visitedVars;
            $nextVisited[$var->name] = true;
            foreach ($varExprs[$var->name] as $candidate) {
                if ($this->exprUsesPoisonedSession($candidate, $varExprs, $poisonedSessionKeys, $depth + 1, $nextVisited)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Returns true ONLY when `$expr` is guaranteed to hold a numeric (int/float) value so
     * PHP `++`/`--` cannot preserve an attacker-controlled string SQLi payload.
     *
     * @param array<string, list<Expr>> $varExprs
     * @param array<string, bool> $loopVars
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visitedVars
     */
    private function isVerifiedNumericExpr(
        Expr $expr,
        array $varExprs,
        array $loopVars,
        array $scope,
        ScanContext $context,
        int $depth,
        array $visitedVars
    ): bool {
        if ($depth > 6) {
            return false;
        }

        while ($expr instanceof ErrorSuppress) {
            $expr = $expr->expr;
        }

        if ($expr instanceof Scalar\Int_ || $expr instanceof Scalar\Float_) {
            return true;
        }

        if ($expr instanceof Cast\Int_ || $expr instanceof Cast\Double) {
            return true;
        }

        if (
            $expr instanceof BinaryOp\Minus
            || $expr instanceof BinaryOp\Mul
            || $expr instanceof BinaryOp\Div
            || $expr instanceof BinaryOp\Mod
            || $expr instanceof BinaryOp\Pow
            || $expr instanceof UnaryMinus
            || $expr instanceof UnaryPlus
        ) {
            return true;
        }

        if ($expr instanceof BinaryOp\Plus) {
            return $this->isVerifiedNumericExpr($expr->left, $varExprs, $loopVars, $scope, $context, $depth + 1, $visitedVars)
                && $this->isVerifiedNumericExpr($expr->right, $varExprs, $loopVars, $scope, $context, $depth + 1, $visitedVars);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            if (
                (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable())
                || (method_exists($expr, 'isPartialFunctionApplication') && $expr->isPartialFunctionApplication())
            ) {
                return false;
            }
            $fn = strtolower($expr->name->toString());
            if (in_array($fn, self::NUMERIC_SQL_VALUE_FUNCTIONS, true)) {
                return true;
            }
            if (in_array($fn, ['min', 'max'], true)) {
                $args = $expr->getArgs();
                if (count($args) < 2) {
                    return false;
                }
                foreach ($args as $arg) {
                    if ($arg->unpack) {
                        return false;
                    }
                    if (!$this->isVerifiedNumericExpr($arg->value, $varExprs, $loopVars, $scope, $context, $depth + 1, $visitedVars)) {
                        return false;
                    }
                }

                return true;
            }

            return false;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            $name = $expr->name;
            if (in_array($name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER', '_SESSION'], true)) {
                return false;
            }
            if (isset($loopVars[$name])) {
                return true;
            }
            if (isset($visitedVars[$name]) || !isset($varExprs[$name]) || $varExprs[$name] === []) {
                return false;
            }

            $nextVisited = $visitedVars;
            $nextVisited[$name] = true;
            foreach ($varExprs[$name] as $candidate) {
                if (!$this->isVerifiedNumericExpr($candidate, $varExprs, $loopVars, $scope, $context, $depth + 1, $nextVisited)) {
                    return false;
                }
            }

            return true;
        }

        return false;
    }

    private function nodeIsAfterTarget(Node $node, int $targetStartPos, int $targetLine): bool
    {
        $startPos = $node->getStartFilePos();
        if ($targetStartPos >= 0 && $startPos >= 0) {
            return $startPos > $targetStartPos;
        }

        return $targetLine > 0 && $node->getStartLine() > $targetLine;
    }

    private function nodeContainsTarget(Node $node, int $targetStartPos, int $targetEndPos, int $targetLine): bool
    {
        $startPos = $node->getStartFilePos();
        $endPos = $node->getEndFilePos();
        if ($targetStartPos >= 0 && $targetEndPos >= $targetStartPos && $startPos >= 0 && $endPos >= $startPos) {
            return $startPos <= $targetStartPos && $endPos >= $targetEndPos;
        }

        return $targetLine > 0 && $node->getStartLine() <= $targetLine && $node->getEndLine() >= $targetLine;
    }

    /**
     * @param list<Node> $stmts
     */
    private function stmtsContainTarget(array $stmts, int $targetStartPos, int $targetEndPos, int $targetLine): bool
    {
        foreach ($stmts as $stmt) {
            if ($this->nodeContainsTarget($stmt, $targetStartPos, $targetEndPos, $targetLine)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, list<Expr>> $varExprs
     * @param array<string, bool> $loopVars
     * @param array<string, bool> $dbRowVars
     * @param array<string, bool> $poisonedSessionKeys
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visitedVars
     */
    private function isSafeRawSqlPart(
        Expr $expr,
        bool $inQuotes,
        array $varExprs,
        array $loopVars,
        array $dbRowVars,
        array $poisonedSessionKeys,
        array $scope,
        ScanContext $context,
        int $depth,
        array $visitedVars,
        bool $strictSessionOrRemoteAddrOnly,
        bool &$usedSessionOrRemoteAddr
    ): bool {
        if ($depth > 8) {
            return false;
        }

        while ($expr instanceof ErrorSuppress) {
            $expr = $expr->expr;
        }

        if ($expr instanceof Assign) {
            return $this->isSafeRawSqlPart(
                $expr->expr,
                $inQuotes,
                $varExprs,
                $loopVars,
                $dbRowVars,
                $poisonedSessionKeys,
                $scope,
                $context,
                $depth + 1,
                $visitedVars,
                $strictSessionOrRemoteAddrOnly,
                $usedSessionOrRemoteAddr
            );
        }

        if ($expr instanceof Scalar && !$expr instanceof InterpolatedString) {
            return true;
        }

        if ($expr instanceof ConstFetch || $expr instanceof ClassConstFetch) {
            return true;
        }

        if ($expr instanceof Cast\Int_ || $expr instanceof Cast\Double || $expr instanceof Cast\Bool_) {
            if ($strictSessionOrRemoteAddrOnly) {
                $usedSessionOrRemoteAddr = true;
            }

            return true;
        }

        if ($expr instanceof Cast) {
            return $this->isSafeRawSqlPart(
                $expr->expr,
                $inQuotes,
                $varExprs,
                $loopVars,
                $dbRowVars,
                $poisonedSessionKeys,
                $scope,
                $context,
                $depth + 1,
                $visitedVars,
                $strictSessionOrRemoteAddrOnly,
                $usedSessionOrRemoteAddr
            );
        }

        if (
            $expr instanceof PreInc
            || $expr instanceof PostInc
            || $expr instanceof PreDec
            || $expr instanceof PostDec
        ) {
            if ($strictSessionOrRemoteAddrOnly) {
                return false;
            }

            return $this->isVerifiedNumericExpr($expr->var, $varExprs, $loopVars, $scope, $context, $depth + 1, $visitedVars);
        }

        if (
            $expr instanceof BinaryOp\Plus
            || $expr instanceof BinaryOp\Minus
            || $expr instanceof BinaryOp\Mul
            || $expr instanceof BinaryOp\Div
            || $expr instanceof BinaryOp\Mod
            || $expr instanceof BinaryOp\Pow
            || $expr instanceof UnaryMinus
            || $expr instanceof UnaryPlus
        ) {
            if ($strictSessionOrRemoteAddrOnly) {
                return false;
            }
            if ($expr instanceof BinaryOp\Plus && $context->taintAnalyzer->taintSourceForScope($expr, $scope, TaintState::SQL) !== null) {
                return false;
            }

            return true;
        }

        if ($expr instanceof Concat || $expr instanceof InterpolatedString) {
            $parts = $this->flattenSqlParts($expr);
            $accumulated = '';
            $singleOpen = $inQuotes;
            $doubleOpen = false;

            foreach ($parts as $part) {
                if (is_string($part)) {
                    $accumulated .= $part;
                    $cleanSingle = preg_replace("/\\\\'/", '', $accumulated) ?? $accumulated;
                    $cleanDouble = preg_replace('/\\\\"/', '', $accumulated) ?? $accumulated;
                    $singleOpen = $inQuotes
                        ? ((substr_count($cleanSingle, "'") % 2) === 0)
                        : ((substr_count($cleanSingle, "'") % 2) === 1);
                    $doubleOpen = !$singleOpen && ((substr_count($cleanDouble, '"') % 2) === 1);
                    continue;
                }

                $partInQuotes = $singleOpen || $doubleOpen;
                if (!$this->isSafeRawSqlPart(
                    $part,
                    $partInQuotes,
                    $varExprs,
                    $loopVars,
                    $dbRowVars,
                    $poisonedSessionKeys,
                    $scope,
                    $context,
                    $depth + 1,
                    $visitedVars,
                    $strictSessionOrRemoteAddrOnly,
                    $usedSessionOrRemoteAddr
                )) {
                    return false;
                }
            }

            return true;
        }

        if ($expr instanceof Coalesce) {
            return $this->isSafeRawSqlPart($expr->left, $inQuotes, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $depth + 1, $visitedVars, $strictSessionOrRemoteAddrOnly, $usedSessionOrRemoteAddr)
                && $this->isSafeRawSqlPart($expr->right, $inQuotes, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $depth + 1, $visitedVars, $strictSessionOrRemoteAddrOnly, $usedSessionOrRemoteAddr);
        }

        if ($expr instanceof Ternary) {
            $ifBranch = $expr->if ?? $expr->cond;

            return $this->isSafeRawSqlPart($ifBranch, $inQuotes, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $depth + 1, $visitedVars, $strictSessionOrRemoteAddrOnly, $usedSessionOrRemoteAddr)
                && $this->isSafeRawSqlPart($expr->else, $inQuotes, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $depth + 1, $visitedVars, $strictSessionOrRemoteAddrOnly, $usedSessionOrRemoteAddr);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($expr->name->toString());
            if ($fn === 'getenv') {
                $args = $expr->getArgs();
                if (isset($args[0]) && $args[0]->value instanceof String_ && strtoupper($args[0]->value->value) === 'REMOTE_ADDR') {
                    $usedSessionOrRemoteAddr = true;

                    return true;
                }

                return false;
            }
            if (in_array($fn, ['trim', 'ltrim', 'rtrim', 'strtolower', 'strtoupper', 'ucfirst', 'strval', 'strip_tags', 'htmlspecialchars'], true)) {
                $args = $expr->getArgs();
                if (isset($args[0])) {
                    return $this->isSafeRawSqlPart($args[0]->value, $inQuotes, $varExprs, $loopVars, $dbRowVars, $poisonedSessionKeys, $scope, $context, $depth + 1, $visitedVars, $strictSessionOrRemoteAddrOnly, $usedSessionOrRemoteAddr);
                }
            }
            if (in_array($fn, self::NUMERIC_SQL_VALUE_FUNCTIONS, true)) {
                $usedSessionOrRemoteAddr = true;

                return true;
            }
            if (in_array($fn, ['min', 'max'], true)) {
                if ($this->isVerifiedNumericExpr($expr, $varExprs, $loopVars, $scope, $context, $depth + 1, $visitedVars)) {
                    $usedSessionOrRemoteAddr = true;

                    return true;
                }

                return false;
            }
            if (!$strictSessionOrRemoteAddrOnly) {
                if (in_array($fn, self::SAFE_SQL_VALUE_FUNCTIONS, true)) {
                    return true;
                }
                if (in_array($fn, ['date', 'gmdate'], true)) {
                    $args = $expr->getArgs();

                    return isset($args[0]) && $args[0]->value instanceof String_;
                }
                if (in_array($fn, self::SQL_ESCAPE_FUNCTIONS, true)) {
                    return $inQuotes;
                }
            }

            return false;
        }

        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            if ($strictSessionOrRemoteAddrOnly) {
                return false;
            }
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            $m = strtolower($expr->name->toString());
            if ($m === 'quote') {
                return true;
            }
            if (in_array($m, ['real_escape_string', 'escape_string'], true)) {
                return $inQuotes;
            }

            return false;
        }

        if ($expr instanceof ArrayDimFetch) {
            $sessionInfo = $this->extractSessionKeyInfo($expr);
            if ($sessionInfo !== null) {
                if ($sessionInfo['isDynamic'] || $sessionInfo['segments'] === null) {
                    return false;
                }
                if ($this->isSessionKeyPoisoned($sessionInfo['segments'], $poisonedSessionKeys)) {
                    return false;
                }
                $usedSessionOrRemoteAddr = true;

                return true;
            }

            $root = $expr->var;
            while ($root instanceof ArrayDimFetch) {
                $root = $root->var;
            }
            if ($root instanceof Variable && is_string($root->name)) {
                if (
                    $expr->var instanceof Variable
                    && $expr->var->name === '_SERVER'
                    && $expr->dim instanceof String_
                    && strtoupper($expr->dim->value) === 'REMOTE_ADDR'
                ) {
                    $usedSessionOrRemoteAddr = true;

                    return true;
                }
                if (!$strictSessionOrRemoteAddrOnly && isset($dbRowVars[$root->name])) {
                    return true;
                }
            }
            if (!$strictSessionOrRemoteAddrOnly && $this->isDbFetchExpr($expr->var, $varExprs, $dbRowVars, $depth + 1)) {
                return true;
            }

            return false;
        }

        if ($expr instanceof PropertyFetch) {
            if ($strictSessionOrRemoteAddrOnly) {
                return false;
            }
            if ($context->taintAnalyzer->taintSourceForScope($expr, $scope, TaintState::SQL) !== null) {
                return false;
            }
            if ($expr->var instanceof Variable && is_string($expr->var->name) && isset($dbRowVars[$expr->var->name])) {
                return true;
            }
            if ($this->isDbFetchExpr($expr->var, $varExprs, $dbRowVars, $depth + 1)) {
                return true;
            }

            return false;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            $name = $expr->name;
            if (in_array($name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER', '_SESSION'], true)) {
                return false;
            }
            if (!$strictSessionOrRemoteAddrOnly && (isset($loopVars[$name]) || isset($dbRowVars[$name]))) {
                return true;
            }
            if (isset($visitedVars[$name]) || !isset($varExprs[$name]) || $varExprs[$name] === []) {
                return false;
            }

            $nextVisited = $visitedVars;
            $nextVisited[$name] = true;
            foreach ($varExprs[$name] as $candidateExpr) {
                if ($candidateExpr instanceof Scalar\Int_ || $candidateExpr instanceof Scalar\Float_) {
                    $usedSessionOrRemoteAddr = true;
                    continue;
                }
                if (!$this->isSafeRawSqlPart(
                    $candidateExpr,
                    $inQuotes,
                    $varExprs,
                    $loopVars,
                    $dbRowVars,
                    $poisonedSessionKeys,
                    $scope,
                    $context,
                    $depth + 1,
                    $nextVisited,
                    $strictSessionOrRemoteAddrOnly,
                    $usedSessionOrRemoteAddr
                )) {
                    return false;
                }
            }

            return true;
        }

        return false;
    }

    /**
     * @param array<string, list<Expr>> $varExprs
     * @param array<string, bool> $dbRowVars
     */
    private function isDbFetchExpr(Expr $expr, array $varExprs, array $dbRowVars, int $depth): bool
    {
        if ($depth > 5) {
            return false;
        }

        while ($expr instanceof ErrorSuppress) {
            $expr = $expr->expr;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return in_array(strtolower($expr->name->toString()), self::DB_FETCH_FUNCTIONS, true);
        }

        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            return in_array(strtolower($expr->name->toString()), self::DB_FETCH_METHODS, true);
        }

        if ($expr instanceof ArrayDimFetch) {
            return $this->isDbFetchExpr($expr->var, $varExprs, $dbRowVars, $depth + 1);
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            if (isset($dbRowVars[$expr->name])) {
                return true;
            }
            if (isset($varExprs[$expr->name]) && $varExprs[$expr->name] !== []) {
                foreach ($varExprs[$expr->name] as $e) {
                    if (!$this->isDbFetchExpr($e, $varExprs, $dbRowVars, $depth + 1)) {
                        return false;
                    }
                }

                return true;
            }
        }

        return false;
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

        return $target->sliceLines($node->getStartLine(), $node->getEndLine());
    }
}
