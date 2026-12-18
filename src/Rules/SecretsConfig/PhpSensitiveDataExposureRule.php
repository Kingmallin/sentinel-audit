<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\AssignOp\Concat as AssignConcat;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ErrorSuppress;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\InterpolatedStringPart;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\Declare_;
use PhpParser\Node\Stmt\Do_;
use PhpParser\Node\Stmt\Echo_;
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
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpSymbolIndex;
use SentinelAudit\Parsers\PhpTaintAnalyzer;

/**
 * Detects sensitive data exposure in PHP & Laravel:
 *  - Logging plaintext passwords, tokens, or secrets (CWE-532)
 *  - Returning password reset/verification tokens in HTTP responses (CWE-200)
 *  - Exposing hidden sensitive attributes via ->makeVisible(['password', 'remember_token']) (CWE-200)
 *  - Returning raw DB::table('users') rows directly in JSON responses (CWE-200)
 *  - Echoing exception stack traces / raw DB errors to clients (CWE-209)
 *  - Persisting raw credit-card PAN or CVV/CVC security codes in SQL INSERT/UPDATE statements (PCI-DSS, CWE-312)
 */
final class PhpSensitiveDataExposureRule extends AbstractRule
{
    private const LOG_METHODS = ['info', 'debug', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency', 'log'];
    private const SENSITIVE_LOG_REGEX = '/[\'"](?:password|passwd|secret|token|api_?key|authorization|credit_?card|cvv)[\'"]|\$(?:password|secret|token|resetToken|apiKey)\b/i';
    private const SENSITIVE_VISIBLE_FIELDS = ['password', 'password_hash', 'remember_token', 'two_factor_secret', 'api_token', 'secret'];
    private const PCI_CARD_COLUMN_REGEX = '/(?:^|[\s,(`"\.])(cvv2?|cvc2?|security_code|card_cvv|card_cvc|cardnumber|card_number|cc_number|cc_num|credit_card_number|credit_card_num)(?=$|[\s,)`"\.=])/i';
    private const PCI_SET_ASSIGN_REGEX = '/(?:^|[\s,(`"\.])(cvv2?|cvc2?|security_code|card_cvv|card_cvc|cardnumber|card_number|cc_number|cc_num|credit_card_number|credit_card_num)`?\s*=\s*([^,]+)/i';
    private const PCI_PAYMENT_CONTEXT_REGEX = '/(?:^|[^a-z])(?:card|credit|payment|order|billing|exp_?date|expiry|cardholder)|(?:^|[^a-z])pan(?=$|[^a-z])/i';

    public function id(): string
    {
        return 'PHP_SENSITIVE_DATA_EXPOSURE';
    }

    public function title(): string
    {
        return 'Sensitive credential/token logged, exposed in response, or stack trace echoed';
    }

    public function description(): string
    {
        return 'Flags logging passwords/tokens via Log::*, returning reset tokens or full raw user DB records in JSON responses, calling makeVisible() on password/remember_token, and echoing exception stack traces.';
    }

    public function category(): Category
    {
        return Category::secretsConfig();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-200';
    }

    public function owasp(): ?string
    {
        return 'A02:2021';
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

        $normPath = ltrim(str_replace('\\', '/', $target->relativePath), './');
        $isCliFile = preg_match('#(?:^|/)(?:bin|console/commands)/#i', $normPath) === 1
            || str_starts_with(ltrim($target->content), '#!');

        $cliClassNames = [];
        foreach ($finder->findInstanceOf($ast, Class_::class) as $classNode) {
            if ($classNode->name === null) {
                continue;
            }
            $isCliClass = false;
            if ($classNode->extends instanceof Name) {
                $extShort = strtolower($classNode->extends->getLast());
                if ($extShort === 'command' || $extShort === 'consolecommand') {
                    $isCliClass = true;
                }
            }
            if (!$isCliClass) {
                foreach ($classNode->implements as $iface) {
                    if (strtolower($iface->getLast()) === 'messagecomponentinterface') {
                        $isCliClass = true;
                        break;
                    }
                }
            }
            if ($isCliClass) {
                $short = strtolower($classNode->name->toString());
                $cliClassNames[$short] = true;
                $fqcn = strtolower(PhpSymbolIndex::resolvedNodeName($classNode, $classNode->name->toString()));
                $cliClassNames[$fqcn] = true;
            }
        }

        $seenPciKeys = [];

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $scopeText = $this->scopeSlice($target, $scope['node']);

            // 1. Log::info/error/debug(...) containing password/token/secret (CWE-532)
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (strtolower($call->class->getLast()) === 'log' && in_array(strtolower($call->name->toString()), self::LOG_METHODS, true)) {
                    $line = $call->getStartLine();
                    $lineText = (string) $target->lineAt($line);
                    if (preg_match(self::SENSITIVE_LOG_REGEX, $lineText) === 1) {
                        $findings[] = $this->finding(
                            $target,
                            'Log statement records sensitive credential/token data (password, secret, or auth token), risking credential exposure in log files (CWE-532).',
                            'Redact or exclude passwords, tokens, and full query strings containing secrets before writing to application logs.',
                            $line,
                            $lineText,
                            Severity::medium(),
                        );
                    }
                }
            }

            // 2. ->makeVisible(['password', 'remember_token']) & response()->json([...]) exposing reset token or raw users table record
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                $line = $call->name->getStartLine();
                $lineText = (string) $target->lineAt($line);

                if ($method === 'makevisible') {
                    $args = $call->getArgs();
                    $exposed = [];
                    if (isset($args[0]) && $args[0]->value instanceof Array_) {
                        foreach ($args[0]->value->items as $item) {
                            if ($item->value instanceof String_ && in_array(strtolower($item->value->value), self::SENSITIVE_VISIBLE_FIELDS, true)) {
                                $exposed[] = $item->value->value;
                            }
                        }
                    } elseif (isset($args[0]) && $args[0]->value instanceof String_ && in_array(strtolower($args[0]->value->value), self::SENSITIVE_VISIBLE_FIELDS, true)) {
                        $exposed[] = $args[0]->value->value;
                    }

                    if ($exposed !== []) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('makeVisible() exposes sensitive hidden model attribute(s) (%s) in API/JSON serialization (CWE-200).', implode(', ', $exposed)),
                            'Keep password hashes, remember_token, and secrets in $hidden and use explicit API Resource classes to control output fields.',
                            $line,
                            $lineText,
                            Severity::high(),
                        );
                    }
                    continue;
                }

                if ($method === 'json' && stripos($lineText, 'response(') !== false) {
                    // Returning password reset / confirmation token in HTTP response
                    if (
                        preg_match('/[\'"](?:reset_?token|token)[\'"]\s*=>/i', $lineText) === 1
                        && preg_match('/password_resets|reset/i', $scopeText) === 1
                    ) {
                        $findings[] = $this->finding(
                            $target,
                            'Password reset token is returned directly in the HTTP JSON response, allowing anyone to take over accounts without email access (CWE-200).',
                            'Deliver password reset tokens exclusively out-of-band (e.g. via email notification) and return only a generic acknowledgement message.',
                            $line,
                            $lineText,
                            Severity::critical(),
                        );
                    }

                    // Returning raw DB::table('users') record (bypasses Eloquent $hidden and leaks password hash + PII!)
                    if (
                        preg_match('/DB::table\s*\(\s*[\'"]users[\'"]\s*\)/i', $scopeText) === 1
                        && preg_match('/->select\s*\(/i', $scopeText) !== 1
                        && preg_match('/[\'"]user[\'"]\s*=>\s*\$user\b/i', $lineText) === 1
                    ) {
                        $findings[] = $this->finding(
                            $target,
                            'Raw DB::table("users") record is returned directly in JSON response without column selection (bypasses Eloquent $hidden and leaks password hashes and PII, CWE-200).',
                            'Select only safe non-sensitive columns explicitly or serialize through an API Resource, and require authentication.',
                            $line,
                            $lineText,
                            Severity::critical(),
                        );
                    }
                }
            }

            // 3. Echoing exception message / stack trace directly to client (CWE-209)
            // Skip CLI-only files/classes (bin/, Console/Commands/, Command, MessageComponentInterface) where echo writes to server stdout
            $scopeClassLower = isset($scope['className']) && is_string($scope['className'])
                ? strtolower($scope['className'])
                : '';
            $scopeClassShort = $scopeClassLower;
            $lastSlash = strrpos($scopeClassShort, '\\');
            if ($lastSlash !== false) {
                $scopeClassShort = substr($scopeClassShort, $lastSlash + 1);
            }
            $isCliEchoScope = $isCliFile
                || ($scopeClassLower !== '' && (isset($cliClassNames[$scopeClassLower]) || isset($cliClassNames[$scopeClassShort])));

            if (!$isCliEchoScope) {
                foreach ($finder->findInstanceOf($stmts, Echo_::class) as $echo) {
                    $line = $echo->getStartLine();
                    $lineText = (string) $target->lineAt($line);
                    if (preg_match('/->getTraceAsString\s*\(|->getMessage\s*\(/i', $lineText) === 1) {
                        $findings[] = $this->finding(
                            $target,
                            'Raw exception message or stack trace is echoed directly to the client, exposing internal paths, schema details, or SQL queries (CWE-209).',
                            'Log exception details server-side and return a generic error message to the user.',
                            $line,
                            $lineText,
                            Severity::low(),
                        );
                    }
                }
            }
            // 4. Plaintext payment card PAN / CVV persistence in SQL INSERT/UPDATE queries (PCI-DSS, CWE-312)
            $sqlBuilders = [];
            $reportedSqlVars = [];
            $this->walkStmtsForPciCardSql($stmts, $sqlBuilders, $reportedSqlVars, $target, $findings, $seenPciKeys);
        }

        return $findings;
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, Expr> $sqlBuilders
     * @param array<string, bool> $reportedSqlVars
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function walkStmtsForPciCardSql(
        array $stmts,
        array &$sqlBuilders,
        array &$reportedSqlVars,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys
    ): void {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof ClassLike || $stmt instanceof Function_) {
                continue;
            }

            if ($stmt instanceof Expression) {
                $expr = $stmt->expr;
                while ($expr instanceof ErrorSuppress) {
                    $expr = $expr->expr;
                }

                if ($expr instanceof Assign) {
                    $before = count($findings);
                    $this->inspectMaximalSqlStringsForPci($expr->expr, $target, $findings, $seenKeys);
                    if ($expr->var instanceof Variable && is_string($expr->var->name)) {
                        $varName = $expr->var->name;
                        if ($expr->expr instanceof String_ || $expr->expr instanceof InterpolatedString || $expr->expr instanceof Concat) {
                            $sqlBuilders[$varName] = $expr->expr;
                            if (count($findings) > $before) {
                                $reportedSqlVars[$varName] = true;
                            } else {
                                unset($reportedSqlVars[$varName]);
                            }
                        } else {
                            unset($sqlBuilders[$varName], $reportedSqlVars[$varName]);
                        }
                    }
                    continue;
                }

                if ($expr instanceof AssignConcat) {
                    if ($expr->var instanceof Variable && is_string($expr->var->name)) {
                        $varName = $expr->var->name;
                        $combined = isset($sqlBuilders[$varName])
                            ? new Concat($sqlBuilders[$varName], $expr->expr)
                            : $expr->expr;
                        $sqlBuilders[$varName] = $combined;
                        if (!isset($reportedSqlVars[$varName])) {
                            $before = count($findings);
                            $this->checkSqlExprForPciCardPersistence($combined, $expr->getStartLine(), $target, $findings, $seenKeys);
                            if (count($findings) > $before) {
                                $reportedSqlVars[$varName] = true;
                            }
                        }
                        continue;
                    }
                    $this->inspectMaximalSqlStringsForPci($expr->expr, $target, $findings, $seenKeys);
                    continue;
                }

                $this->inspectMaximalSqlStringsForPci($expr, $target, $findings, $seenKeys);
                continue;
            }

            if ($stmt instanceof Return_) {
                if ($stmt->expr !== null) {
                    $this->inspectMaximalSqlStringsForPci($stmt->expr, $target, $findings, $seenKeys);
                }
                continue;
            }

            if ($stmt instanceof If_) {
                $this->inspectMaximalSqlStringsForPci($stmt->cond, $target, $findings, $seenKeys);
                $baseSql = $sqlBuilders;
                $baseReported = $reportedSqlVars;
                $ifSql = $baseSql;
                $ifReported = $baseReported;
                $this->walkStmtsForPciCardSql($stmt->stmts, $ifSql, $ifReported, $target, $findings, $seenKeys);
                foreach ($stmt->elseifs as $elseif) {
                    if ($elseif instanceof ElseIf_) {
                        $this->inspectMaximalSqlStringsForPci($elseif->cond, $target, $findings, $seenKeys);
                        $eiSql = $baseSql;
                        $eiReported = $baseReported;
                        $this->walkStmtsForPciCardSql($elseif->stmts, $eiSql, $eiReported, $target, $findings, $seenKeys);
                    }
                }
                if ($stmt->else !== null) {
                    $elseSql = $baseSql;
                    $elseReported = $baseReported;
                    $this->walkStmtsForPciCardSql($stmt->else->stmts, $elseSql, $elseReported, $target, $findings, $seenKeys);
                }
                continue;
            }

            if ($stmt instanceof Foreach_ || $stmt instanceof While_ || $stmt instanceof For_ || $stmt instanceof Do_) {
                $loopSql = $sqlBuilders;
                $loopReported = $reportedSqlVars;
                $this->walkStmtsForPciCardSql($stmt->stmts, $loopSql, $loopReported, $target, $findings, $seenKeys);
                continue;
            }

            if ($stmt instanceof Switch_) {
                foreach ($stmt->cases as $case) {
                    $caseSql = $sqlBuilders;
                    $caseReported = $reportedSqlVars;
                    $this->walkStmtsForPciCardSql($case->stmts, $caseSql, $caseReported, $target, $findings, $seenKeys);
                }
                continue;
            }

            if ($stmt instanceof TryCatch) {
                $trySql = $sqlBuilders;
                $tryReported = $reportedSqlVars;
                $this->walkStmtsForPciCardSql($stmt->stmts, $trySql, $tryReported, $target, $findings, $seenKeys);
                foreach ($stmt->catches as $catch) {
                    $cSql = $sqlBuilders;
                    $cReported = $reportedSqlVars;
                    $this->walkStmtsForPciCardSql($catch->stmts, $cSql, $cReported, $target, $findings, $seenKeys);
                }
                if ($stmt->finally !== null) {
                    $finSql = $sqlBuilders;
                    $finReported = $reportedSqlVars;
                    $this->walkStmtsForPciCardSql($stmt->finally->stmts, $finSql, $finReported, $target, $findings, $seenKeys);
                }
                continue;
            }

            if ($stmt instanceof Declare_ && $stmt->stmts !== null) {
                $this->walkStmtsForPciCardSql($stmt->stmts, $sqlBuilders, $reportedSqlVars, $target, $findings, $seenKeys);
            }
        }
    }

    /**
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function inspectMaximalSqlStringsForPci(
        Node $node,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys
    ): void {
        if ($node instanceof Closure || $node instanceof ArrowFunction || $node instanceof ClassLike || $node instanceof Function_) {
            return;
        }

        if ($node instanceof String_ || $node instanceof InterpolatedString || $node instanceof Concat) {
            $this->checkSqlExprForPciCardPersistence($node, $node->getStartLine(), $target, $findings, $seenKeys);

            return;
        }

        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $this->inspectMaximalSqlStringsForPci($sub, $target, $findings, $seenKeys);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->inspectMaximalSqlStringsForPci($item, $target, $findings, $seenKeys);
                    }
                }
            }
        }
    }

    /**
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function checkSqlExprForPciCardPersistence(
        Expr $expr,
        int $line,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys
    ): void {
        $parts = PhpTaintAnalyzer::flattenConcatParts($expr);
        $skeleton = '';
        foreach ($parts as $part) {
            if ($part instanceof String_) {
                $skeleton .= $part->value;
            } elseif ($part instanceof InterpolatedStringPart) {
                $skeleton .= $part->value;
            } else {
                $skeleton .= '__DYN__';
            }
        }

        if (preg_match('/\b(?:INSERT\s+(?:IGNORE\s+)?INTO|UPDATE)\b/i', $skeleton) !== 1) {
            return;
        }

        $matchedCols = [];
        $paymentContextText = '';

        // Case 1: INSERT INTO table (col1, cardnumber, cvv) VALUES (...)
        if (preg_match('/\bINSERT\s+(?:IGNORE\s+)?INTO\s+([`\w."]+)\s*\(([^)]+)\)\s*VALUES\s*\((.+)\)/is', $skeleton, $m) === 1) {
            $tableName = $m[1];
            $colList = $m[2];
            $valuesClause = $m[3];
            $paymentContextText .= ' ' . $tableName . ' ' . $colList;
            $hasRuntimeValues = str_contains($valuesClause, '__DYN__')
                || preg_match('/\?|:[a-zA-Z_]\w*/', $valuesClause) === 1;

            if ($hasRuntimeValues && preg_match_all(self::PCI_CARD_COLUMN_REGEX, $colList, $colMatches)) {
                foreach ($colMatches[1] as $col) {
                    $matchedCols[strtolower($col)] = strtolower($col);
                }
            }
        }

        // Case 2: UPDATE table SET cardnumber = ..., cvv = ... (or INSERT INTO table SET ...)
        if (preg_match('/\b(?:UPDATE|INSERT\s+(?:IGNORE\s+)?INTO)\s+([`\w."]+)\s+SET\s+(.+?)(?:\bWHERE\b|\bORDER\s+BY\b|\bLIMIT\b|$)/is', $skeleton, $m) === 1) {
            $tableName = $m[1];
            $setClause = $m[2];
            $paymentContextText .= ' ' . $tableName . ' ' . $setClause;
            if (preg_match_all(self::PCI_SET_ASSIGN_REGEX, $setClause, $setMatches, PREG_SET_ORDER)) {
                foreach ($setMatches as $sm) {
                    $col = strtolower($sm[1]);
                    $rhs = trim($sm[2]);
                    if (
                        str_contains($rhs, '__DYN__')
                        || preg_match('/\?|:[a-zA-Z_]\w*/', $rhs) === 1
                    ) {
                        $matchedCols[$col] = $col;
                    }
                }
            }
        }

        // Generic `security_code` (e.g. 2FA / OTP / email verification tokens) requires payment/card context
        // (table name or sibling column) or another explicit PCI card/CVV column before flagging as PCI-DSS CVV storage.
        if (isset($matchedCols['security_code'])) {
            $hasExplicitPciCol = count($matchedCols) > 1;
            $hasPaymentContext = preg_match(self::PCI_PAYMENT_CONTEXT_REGEX, $paymentContextText) === 1;
            if (!$hasExplicitPciCol && !$hasPaymentContext) {
                unset($matchedCols['security_code']);
            }
        }

        if ($matchedCols === []) {
            return;
        }

        $key = 'pci_sql:' . $line;
        if (isset($seenKeys[$key])) {
            return;
        }
        $seenKeys[$key] = true;

        $colsLabel = implode(', ', array_values($matchedCols));
        $findings[] = $this->finding(
            $target,
            sprintf(
                'SQL INSERT/UPDATE statement persists raw payment card PAN or CVV/CVC security code column(s) (%s) to the database in violation of PCI-DSS (CWE-312).',
                $colsLabel
            ),
            'Never store CVV/CVC codes (strictly prohibited by PCI-DSS) or raw credit card numbers in your database. Tokenize payment methods via a PCI-compliant processor (e.g. Stripe PaymentMethods) and store only non-sensitive metadata (payment_method_id, card_last4, card_brand, expiry).',
            $line,
            $target->lineAt($line),
            Severity::critical(),
            null,
            [],
            'CWE-312'
        );
    }

    private function scopeSlice(ScanTarget $target, ?\PhpParser\Node $node): string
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
