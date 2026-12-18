<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\AssignOp\Concat as AssignConcat;
use PhpParser\Node\Expr\BinaryOp\Coalesce;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\BinaryOp\Equal;
use PhpParser\Node\Expr\BinaryOp\NotEqual;
use PhpParser\Node\Expr\Cast;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ErrorSuppress;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\NullsafePropertyFetch;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\InterpolatedStringPart;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\Declare_;
use PhpParser\Node\Stmt\Do_;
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
use SentinelAudit\Parsers\PhpTaintAnalyzer;

final class PhpWeakCryptoHashRule extends AbstractRule
{
    private const SENSITIVE_NAME_REGEX = '/password|passwd|(?<![a-z])(?:pass|pwd)(?![a-z])|(?-i:(?<=[a-z])(?:Pass|Pwd)(?![a-zA-Z]))|secret|token|auth|api_?key|signing_?key|encryption_?key|private_?key|\bcode\b|session|reset|otp|csrf|nonce|sig(?:nature)?|hmac|hash/i';
    private const WEAK_CIPHERS_REGEX = '/(?:ecb|des|rc4|rc2|bf-|cast5|idea|seed)/i';
    private const PASSWORD_NAME_REGEX = '/^(?:(?:user|admin|new|old|login|account|member|customer|staff|raw|plain|input|confirm|re|c)_?)?(?:password|passwd|pass|pwd)$/i';
    private const PASSWORD_HASH_FUNCTIONS = [
        'password_hash', 'password_verify', 'bcrypt', 'crypt', 'hash', 'hash_hmac',
        'hash_pbkdf2', 'md5', 'sha1', 'sodium_crypto_pwhash_str', 'sodium_crypto_pwhash',
    ];
    private const SQL_PASSWORD_COL_REGEX = '/(?:^|[\s,(`"\.])(?:(?:[a-z0-9_]+_)?(?:password|passwd|pass|pwd)|[a-z0-9_]+(?:password|passwd)|password_hash)(?=$|[\s,)`"\.=])/i';
    private const SQL_PASSWORD_EQ_TAIL_REGEX = '/(?:^|[\s,(\.`])(?:(?:[a-z0-9_]+_)?(?:password|passwd|pass|pwd)|[a-z0-9_]+(?:password|passwd)|password_hash)`?\s*=\s*[\'"]?\s*$/i';

    public function id(): string
    {
        return 'PHP_WEAK_CRYPTO_HASH';
    }

    public function title(): string
    {
        return 'Weak cryptography, predictable randomness, ECB cipher, or loose hash/HMAC comparison';
    }

    public function description(): string
    {
        return 'Flags md5()/sha1() on passwords/keys/tokens, rand()/mt_rand()/uniqid() for security values, insecure ECB/legacy ciphers or hardcoded keys in openssl_encrypt(), and loose == comparisons on hashes/signatures/OTPs.';
    }

    public function category(): Category
    {
        return Category::phpLaravel();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-328';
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

        // 1. md5() / sha1() / openssl_encrypt() weak cipher or hardcoded key
        foreach ($finder->findInstanceOf($ast, FuncCall::class) as $call) {
            if (!$call->name instanceof Name) {
                continue;
            }
            $fn = strtolower($call->name->toString());
            $line = $call->getStartLine();
            $lineText = $target->lineAt($line) ?? '';

            if (in_array($fn, ['md5', 'sha1'], true)) {
                if (preg_match(self::SENSITIVE_NAME_REGEX, $lineText) === 1 || preg_match('/microtime|time\s*\(|uniqid|rand\s*\(/i', $lineText) === 1) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Weak hash function %s() is used in a password, API key, reset token, or security-sensitive context.', $fn),
                        'Use password_hash() / Hash::make() (bcrypt/Argon2id) for passwords and bin2hex(random_bytes(32)) or hash_hmac("sha256", ...) for keys and tokens.',
                        $line,
                        $lineText,
                        Severity::high(),
                    );
                }
                continue;
            }

            if (in_array($fn, ['openssl_encrypt', 'openssl_decrypt'], true)) {
                $args = $call->getArgs();
                $cipher = isset($args[1]) && $args[1]->value instanceof String_ ? $args[1]->value->value : '';
                $hasWeakCipher = $cipher !== '' && preg_match(self::WEAK_CIPHERS_REGEX, $cipher) === 1;
                $hasHardcodedKey = isset($args[2]) && $args[2]->value instanceof String_ && $args[2]->value->value !== '';

                if ($hasWeakCipher || $hasHardcodedKey) {
                    $reasons = [];
                    if ($hasWeakCipher) {
                        $reasons[] = sprintf('weak cipher mode "%s"', $cipher);
                    }
                    if ($hasHardcodedKey) {
                        $reasons[] = 'a hardcoded encryption key literal';
                    }
                    $findings[] = $this->finding(
                        $target,
                        sprintf('%s() uses %s (CWE-327).', $fn, implode(' and ', $reasons)),
                        'Use authenticated encryption (e.g. Laravel Crypt::encryptString() or AES-256-GCM with a random IV) and load keys from secure environment configuration.',
                        $line,
                        $lineText,
                        Severity::high(),
                    );
                }
            }
        }

        // 2. Non-CSPRNG rand()/mt_rand()/uniqid() assigned to security/token/code variables
        foreach ($finder->findInstanceOf($ast, Assign::class) as $assign) {
            if (!$assign->var instanceof Variable || !is_string($assign->var->name)) {
                continue;
            }
            if (preg_match(self::SENSITIVE_NAME_REGEX, $assign->var->name) !== 1) {
                continue;
            }

            $weakRandCalls = $finder->find($assign->expr, static function ($node): bool {
                return $node instanceof FuncCall
                    && $node->name instanceof Name
                    && in_array(strtolower($node->name->toString()), ['rand', 'mt_rand', 'uniqid', 'str_shuffle'], true);
            });

            if ($weakRandCalls !== []) {
                $line = $assign->getStartLine();
                $findings[] = $this->finding(
                    $target,
                    sprintf('Security-sensitive variable "$%s" is generated using predictable non-cryptographic randomness (rand/mt_rand/uniqid).', $assign->var->name),
                    'Use random_int() for numeric OTP/reset codes or bin2hex(random_bytes(32)) / Str::random(40) for tokens.',
                    $line,
                    $target->lineAt($line),
                    Severity::high(),
                );
            }
        }

        // 3. Loose comparison (== / !=) on signatures, HMACs, OTP codes, or password hashes (timing attack + PHP type juggling null == null / 0e magic hashes)
        foreach ($finder->find($ast, static fn ($n): bool => $n instanceof Equal || $n instanceof NotEqual) as $cmp) {
            $line = $cmp->getStartLine();
            $lineText = $target->lineAt($line) ?? '';
            if (preg_match('/signature|hmac|expected|otp|\bcode\b|token|password_hash|hash|md5\s*\(|sha1\s*\(/i', $lineText) === 1) {
                $isOtpOrAuth = preg_match('/\bcode\b|otp|signature|hmac|password_hash/i', $lineText) === 1;
                $findings[] = $this->finding(
                    $target,
                    'Loose equality comparison (== / !=) used on a signature, hash, or verification code. Vulnerable to PHP type juggling (null == null, "0e..." magic hashes) and timing side-channels (CWE-208 / CWE-287).',
                    'Validate both values are non-empty strings and compare cryptographic secrets/MACs/OTPs using constant-time hash_equals($expected, $provided).',
                    $line,
                    $lineText,
                    $isOtpOrAuth ? Severity::high() : Severity::medium(),
                );
            }
        }

        // 4. Plaintext password persistence (INSERT/UPDATE) or plaintext password SQL comparison (SELECT ... WHERE password = '$password') (CWE-256 / CWE-257)
        $seenPlaintextKeys = [];
        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $plaintextVars = [];
            $sqlBuilders = [];
            $reportedSqlVars = [];
            $this->walkStmtsForPlaintextPasswordSql(
                $scope['stmts'],
                $plaintextVars,
                $sqlBuilders,
                $reportedSqlVars,
                $scope,
                $target,
                $context,
                $findings,
                $seenPlaintextKeys
            );
        }

        return $findings;
    }

    /**
     * Flow-sensitive statement walker that tracks variables holding unhashed password input
     * and flags raw interpolation/concatenation into SQL INSERT/UPDATE/SELECT password clauses.
     *
     * @param list<Node> $stmts
     * @param array<string, bool> $plaintextVars
     * @param array<string, Expr> $sqlBuilders
     * @param array<string, bool> $reportedSqlVars
     * @param array<string, mixed> $scope
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function walkStmtsForPlaintextPasswordSql(
        array $stmts,
        array &$plaintextVars,
        array &$sqlBuilders,
        array &$reportedSqlVars,
        array $scope,
        ScanTarget $target,
        ScanContext $context,
        array &$findings,
        array &$seenKeys
    ): void {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof ClassLike || $stmt instanceof Function_) {
                continue;
            }

            if ($stmt instanceof Expression) {
                $this->processExprForPlaintextPasswordSql(
                    $stmt->expr,
                    $plaintextVars,
                    $sqlBuilders,
                    $reportedSqlVars,
                    $scope,
                    $target,
                    $context,
                    $findings,
                    $seenKeys
                );
                continue;
            }

            if ($stmt instanceof Return_) {
                if ($stmt->expr !== null) {
                    $this->inspectMaximalSqlExprs($stmt->expr, $plaintextVars, $scope, $target, $context, $findings, $seenKeys);
                }
                continue;
            }

            if ($stmt instanceof If_) {
                $this->processConditionForPlaintextPasswordSql($stmt->cond, $plaintextVars, $sqlBuilders, $reportedSqlVars, $scope, $target, $context, $findings, $seenKeys);

                $baseVars = $plaintextVars;
                $baseSql = $sqlBuilders;
                $baseReported = $reportedSqlVars;
                $branchVars = [];

                $ifVars = $baseVars;
                $ifSql = $baseSql;
                $ifReported = $baseReported;
                $this->walkStmtsForPlaintextPasswordSql($stmt->stmts, $ifVars, $ifSql, $ifReported, $scope, $target, $context, $findings, $seenKeys);
                $branchVars[] = $ifVars;

                foreach ($stmt->elseifs as $elseif) {
                    if ($elseif instanceof ElseIf_) {
                        $eiVars = $baseVars;
                        $eiSql = $baseSql;
                        $eiReported = $baseReported;
                        $this->processConditionForPlaintextPasswordSql($elseif->cond, $eiVars, $eiSql, $eiReported, $scope, $target, $context, $findings, $seenKeys);
                        $this->walkStmtsForPlaintextPasswordSql($elseif->stmts, $eiVars, $eiSql, $eiReported, $scope, $target, $context, $findings, $seenKeys);
                        $branchVars[] = $eiVars;
                    }
                }

                if ($stmt->else !== null) {
                    $elseVars = $baseVars;
                    $elseSql = $baseSql;
                    $elseReported = $baseReported;
                    $this->walkStmtsForPlaintextPasswordSql($stmt->else->stmts, $elseVars, $elseSql, $elseReported, $scope, $target, $context, $findings, $seenKeys);
                    $branchVars[] = $elseVars;
                } else {
                    $branchVars[] = $baseVars;
                }

                $plaintextVars = $this->mergePlaintextVarBranches($branchVars);
                continue;
            }

            if ($stmt instanceof Foreach_ || $stmt instanceof While_ || $stmt instanceof For_ || $stmt instanceof Do_) {
                if ($stmt instanceof While_ || $stmt instanceof Do_) {
                    $this->processConditionForPlaintextPasswordSql($stmt->cond, $plaintextVars, $sqlBuilders, $reportedSqlVars, $scope, $target, $context, $findings, $seenKeys);
                }
                $baseVars = $plaintextVars;
                $loopVars = $baseVars;
                $loopSql = $sqlBuilders;
                $loopReported = $reportedSqlVars;
                $this->walkStmtsForPlaintextPasswordSql($stmt->stmts, $loopVars, $loopSql, $loopReported, $scope, $target, $context, $findings, $seenKeys);
                $plaintextVars = $this->mergePlaintextVarBranches([$baseVars, $loopVars]);
                continue;
            }

            if ($stmt instanceof Switch_) {
                $baseVars = $plaintextVars;
                $branchVars = [$baseVars];
                foreach ($stmt->cases as $case) {
                    $caseVars = $baseVars;
                    $caseSql = $sqlBuilders;
                    $caseReported = $reportedSqlVars;
                    $this->walkStmtsForPlaintextPasswordSql($case->stmts, $caseVars, $caseSql, $caseReported, $scope, $target, $context, $findings, $seenKeys);
                    $branchVars[] = $caseVars;
                }
                $plaintextVars = $this->mergePlaintextVarBranches($branchVars);
                continue;
            }

            if ($stmt instanceof TryCatch) {
                $baseVars = $plaintextVars;
                $tryVars = $baseVars;
                $trySql = $sqlBuilders;
                $tryReported = $reportedSqlVars;
                $this->walkStmtsForPlaintextPasswordSql($stmt->stmts, $tryVars, $trySql, $tryReported, $scope, $target, $context, $findings, $seenKeys);
                $branchVars = [$tryVars];
                foreach ($stmt->catches as $catch) {
                    $cVars = $baseVars;
                    $cSql = $sqlBuilders;
                    $cReported = $reportedSqlVars;
                    $this->walkStmtsForPlaintextPasswordSql($catch->stmts, $cVars, $cSql, $cReported, $scope, $target, $context, $findings, $seenKeys);
                    $branchVars[] = $cVars;
                }
                $plaintextVars = $this->mergePlaintextVarBranches($branchVars);
                if ($stmt->finally !== null) {
                    $this->walkStmtsForPlaintextPasswordSql($stmt->finally->stmts, $plaintextVars, $sqlBuilders, $reportedSqlVars, $scope, $target, $context, $findings, $seenKeys);
                }
                continue;
            }

            if ($stmt instanceof Declare_ && $stmt->stmts !== null) {
                $this->walkStmtsForPlaintextPasswordSql($stmt->stmts, $plaintextVars, $sqlBuilders, $reportedSqlVars, $scope, $target, $context, $findings, $seenKeys);
            }
        }
    }

    /**
     * @param list<array<string, bool>> $branches
     * @return array<string, bool>
     */
    private function mergePlaintextVarBranches(array $branches): array
    {
        $merged = [];
        foreach ($branches as $branch) {
            foreach ($branch as $k => $v) {
                if ($v) {
                    $merged[$k] = true;
                }
            }
        }

        return $merged;
    }

    /**
     * @param array<string, bool> $plaintextVars
     * @param array<string, Expr> $sqlBuilders
     * @param array<string, bool> $reportedSqlVars
     * @param array<string, mixed> $scope
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function processConditionForPlaintextPasswordSql(
        Expr $cond,
        array &$plaintextVars,
        array &$sqlBuilders,
        array &$reportedSqlVars,
        array $scope,
        ScanTarget $target,
        ScanContext $context,
        array &$findings,
        array &$seenKeys
    ): void {
        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf([$cond], Assign::class) as $assign) {
            $this->processExprForPlaintextPasswordSql($assign, $plaintextVars, $sqlBuilders, $reportedSqlVars, $scope, $target, $context, $findings, $seenKeys);
        }
        $this->inspectMaximalSqlExprs($cond, $plaintextVars, $scope, $target, $context, $findings, $seenKeys);
    }

    /**
     * @param array<string, bool> $plaintextVars
     * @param array<string, Expr> $sqlBuilders
     * @param array<string, bool> $reportedSqlVars
     * @param array<string, mixed> $scope
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function processExprForPlaintextPasswordSql(
        Expr $expr,
        array &$plaintextVars,
        array &$sqlBuilders,
        array &$reportedSqlVars,
        array $scope,
        ScanTarget $target,
        ScanContext $context,
        array &$findings,
        array &$seenKeys
    ): void {
        while ($expr instanceof ErrorSuppress) {
            $expr = $expr->expr;
        }

        if ($expr instanceof Assign) {
            $before = count($findings);
            $this->inspectMaximalSqlExprs($expr->expr, $plaintextVars, $scope, $target, $context, $findings, $seenKeys);

            if ($expr->var instanceof Variable && is_string($expr->var->name)) {
                $varName = $expr->var->name;
                if ($this->exprContainsPasswordHash($expr->expr)) {
                    unset($plaintextVars[$varName]);
                } elseif (
                    $this->isPlaintextPasswordExpr($expr->expr, $plaintextVars, $scope, $context)
                    || (
                        preg_match(self::PASSWORD_NAME_REGEX, $varName) === 1
                        && $this->isUntrustedInputExpr($expr->expr, $scope, $context)
                    )
                ) {
                    $plaintextVars[$varName] = true;
                } else {
                    unset($plaintextVars[$varName]);
                }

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

            return;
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
                    $this->checkSqlExprForPlaintextPassword($combined, $expr->getStartLine(), $plaintextVars, $scope, $target, $context, $findings, $seenKeys);
                    if (count($findings) > $before) {
                        $reportedSqlVars[$varName] = true;
                    }
                }

                return;
            }
            $this->inspectMaximalSqlExprs($expr->expr, $plaintextVars, $scope, $target, $context, $findings, $seenKeys);

            return;
        }

        $this->inspectMaximalSqlExprs($expr, $plaintextVars, $scope, $target, $context, $findings, $seenKeys);
    }

    /**
     * Walks an expression tree to inspect only maximal InterpolatedString/Concat nodes (skipping closures).
     *
     * @param array<string, bool> $plaintextVars
     * @param array<string, mixed> $scope
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function inspectMaximalSqlExprs(
        Node $node,
        array $plaintextVars,
        array $scope,
        ScanTarget $target,
        ScanContext $context,
        array &$findings,
        array &$seenKeys
    ): void {
        if ($node instanceof Closure || $node instanceof ArrowFunction || $node instanceof ClassLike || $node instanceof Function_) {
            return;
        }

        if ($node instanceof InterpolatedString || $node instanceof Concat) {
            $this->checkSqlExprForPlaintextPassword($node, $node->getStartLine(), $plaintextVars, $scope, $target, $context, $findings, $seenKeys);

            return;
        }

        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $this->inspectMaximalSqlExprs($sub, $plaintextVars, $scope, $target, $context, $findings, $seenKeys);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->inspectMaximalSqlExprs($item, $plaintextVars, $scope, $target, $context, $findings, $seenKeys);
                    }
                }
            }
        }
    }

    /**
     * @param array<string, bool> $plaintextVars
     * @param array<string, mixed> $scope
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function checkSqlExprForPlaintextPassword(
        Expr $expr,
        int $line,
        array $plaintextVars,
        array $scope,
        ScanTarget $target,
        ScanContext $context,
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

        $isInsertValues = preg_match('/\bINSERT\s+(?:IGNORE\s+)?INTO\b.+\bVALUES\s*\(/is', $skeleton) === 1;
        $isUpdateSet = preg_match('/\b(?:UPDATE|INSERT\s+(?:IGNORE\s+)?INTO)\b.+\bSET\b/is', $skeleton) === 1;
        $isSelectWhere = preg_match('/\bSELECT\b.+\bWHERE\b/is', $skeleton) === 1;

        if (!$isInsertValues && !$isUpdateSet && !$isSelectWhere) {
            return;
        }

        $insertHasPasswordColOrNoColList = false;
        if ($isInsertValues) {
            if (preg_match('/\bINSERT\s+(?:IGNORE\s+)?INTO\s+[`\w."]+\s*\(([^)]+)\)\s*VALUES\s*\(/is', $skeleton, $m) === 1) {
                $insertHasPasswordColOrNoColList = preg_match(self::SQL_PASSWORD_COL_REGEX, $m[1]) === 1;
            } else {
                // INSERT INTO table VALUES (...) without explicit column list
                $insertHasPasswordColOrNoColList = true;
            }
        }

        $accumulated = '';
        $matchedKind = null;

        foreach ($parts as $part) {
            if ($part instanceof String_) {
                $accumulated .= $part->value;
                continue;
            }
            if ($part instanceof InterpolatedStringPart) {
                $accumulated .= $part->value;
                continue;
            }
            if (!$part instanceof Expr) {
                continue;
            }

            if (
                !$this->exprContainsPasswordHash($part)
                && $this->isPlaintextPasswordExpr($part, $plaintextVars, $scope, $context)
            ) {
                if (
                    $isInsertValues
                    && $insertHasPasswordColOrNoColList
                    && preg_match('/\bVALUES\s*\(/i', $accumulated) === 1
                ) {
                    $matchedKind = 'persistence';
                    break;
                }

                if ($isUpdateSet && preg_match(self::SQL_PASSWORD_EQ_TAIL_REGEX, $accumulated) === 1) {
                    $matchedKind = 'persistence';
                    break;
                }

                if ($isSelectWhere && preg_match(self::SQL_PASSWORD_EQ_TAIL_REGEX, $accumulated) === 1) {
                    $matchedKind = 'comparison';
                    break;
                }
            }

            $accumulated .= '__DYN__';
        }

        if ($matchedKind === null) {
            return;
        }

        $key = 'plaintext_pwd_sql:' . $line;
        if (isset($seenKeys[$key])) {
            return;
        }
        $seenKeys[$key] = true;

        $desc = $matchedKind === 'persistence'
            ? 'Plaintext password input is persisted directly into a SQL INSERT/UPDATE statement without cryptographic password hashing (CWE-256 / CWE-257).'
            : 'Plaintext password input is compared directly inside a SQL SELECT WHERE clause instead of verifying a salted password hash (CWE-256 / CWE-257).';

        $findings[] = $this->finding(
            $target,
            $desc,
            'Hash passwords with password_hash($password, PASSWORD_DEFAULT) (or Hash::make() in Laravel) before storing via prepared statements, and verify logins using password_verify() (or Hash::check()).',
            $line,
            $target->lineAt($line),
            Severity::critical(),
            null,
            [],
            'CWE-256'
        );
    }

    private function exprContainsPasswordHash(Expr $expr, int $depth = 0): bool
    {
        if ($depth > 6) {
            return false;
        }

        while ($expr instanceof ErrorSuppress || $expr instanceof Cast) {
            $expr = $expr->expr;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            if (in_array($fn, self::PASSWORD_HASH_FUNCTIONS, true)) {
                return true;
            }
            if (in_array($fn, ['trim', 'ltrim', 'rtrim', 'strval', 'mysqli_real_escape_string', 'mysql_real_escape_string', 'pg_escape_string', 'sqlite_escape_string'], true)) {
                foreach (PhpTaintAnalyzer::safeArgs($expr) as $arg) {
                    if ($this->exprContainsPasswordHash($arg->value, $depth + 1)) {
                        return true;
                    }
                }
            }
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            $cls = strtolower($expr->class->getLast());
            $m = strtolower($expr->name->toString());
            if ($cls === 'hash' && in_array($m, ['make', 'check'], true)) {
                return true;
            }
        }

        if (($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) && $expr->name instanceof Identifier) {
            $m = strtolower($expr->name->toString());
            if (in_array($m, ['hashpassword', 'makepassword', 'encodepassword'], true)) {
                return true;
            }
            if (in_array($m, ['make', 'check'], true)) {
                $var = $expr->var;
                if ($var instanceof Variable && is_string($var->name) && preg_match('/hash|bcrypt|argon|crypt/i', $var->name) === 1) {
                    return true;
                }
                if ($var instanceof PropertyFetch && $var->name instanceof Identifier && preg_match('/hash|bcrypt|argon|crypt/i', $var->name->toString()) === 1) {
                    return true;
                }
            }
            if (in_array($m, ['real_escape_string', 'escape_string', 'quote'], true)) {
                foreach (PhpTaintAnalyzer::safeArgs($expr) as $arg) {
                    if ($this->exprContainsPasswordHash($arg->value, $depth + 1)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * @param array<string, bool> $plaintextVars
     * @param array<string, mixed> $scope
     */
    private function isPlaintextPasswordExpr(Expr $expr, array $plaintextVars, array $scope, ScanContext $context, int $depth = 0): bool
    {
        if ($depth > 6) {
            return false;
        }

        while ($expr instanceof ErrorSuppress || $expr instanceof Cast) {
            $expr = $expr->expr;
        }

        if ($this->exprContainsPasswordHash($expr)) {
            return false;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            return isset($plaintextVars[$expr->name]);
        }

        if ($expr instanceof ArrayDimFetch) {
            if (
                $expr->var instanceof Variable
                && is_string($expr->var->name)
                && in_array($expr->var->name, ['_POST', '_GET', '_REQUEST'], true)
                && $expr->dim instanceof String_
                && preg_match(self::PASSWORD_NAME_REGEX, $expr->dim->value) === 1
            ) {
                return true;
            }
        }

        if ($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) {
            if (
                $expr->name instanceof Identifier
                && preg_match(self::PASSWORD_NAME_REGEX, $expr->name->toString()) === 1
                && $this->isRequestObjectVar($expr->var, $scope)
            ) {
                return true;
            }
        }

        if ($expr instanceof Coalesce) {
            return $this->isPlaintextPasswordExpr($expr->left, $plaintextVars, $scope, $context, $depth + 1);
        }

        if ($expr instanceof Ternary) {
            $ifExpr = $expr->if ?? $expr->cond;

            return $this->isPlaintextPasswordExpr($ifExpr, $plaintextVars, $scope, $context, $depth + 1)
                || $this->isPlaintextPasswordExpr($expr->else, $plaintextVars, $scope, $context, $depth + 1);
        }

        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            if ($expr->name instanceof Identifier) {
                $m = strtolower($expr->name->toString());
                $args = PhpTaintAnalyzer::safeArgs($expr);
                if (
                    in_array($m, ['input', 'post', 'query', 'get', 'string', 'str'], true)
                    && isset($args[0])
                    && $args[0]->value instanceof String_
                    && preg_match(self::PASSWORD_NAME_REGEX, $args[0]->value->value) === 1
                    && ($this->isRequestObjectVar($expr->var, $scope) || $this->isRequestHelperCall($expr->var))
                ) {
                    return true;
                }
                if (in_array($m, ['real_escape_string', 'escape_string', 'quote'], true) && isset($args[0])) {
                    return $this->isPlaintextPasswordExpr($args[0]->value, $plaintextVars, $scope, $context, $depth + 1);
                }
                if (in_array($m, ['tostring', 'trim', 'ltrim', 'rtrim', 'value'], true)) {
                    return $this->isPlaintextPasswordExpr($expr->var, $plaintextVars, $scope, $context, $depth + 1);
                }
            }
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            $cls = strtolower($expr->class->getLast());
            $m = strtolower($expr->name->toString());
            $args = PhpTaintAnalyzer::safeArgs($expr);
            if (
                $cls === 'request'
                && in_array($m, ['input', 'post', 'query', 'get', 'string', 'str'], true)
                && isset($args[0])
                && $args[0]->value instanceof String_
                && preg_match(self::PASSWORD_NAME_REGEX, $args[0]->value->value) === 1
            ) {
                return true;
            }
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            $args = PhpTaintAnalyzer::safeArgs($expr);
            if (
                $fn === 'request'
                && isset($args[0])
                && $args[0]->value instanceof String_
                && preg_match(self::PASSWORD_NAME_REGEX, $args[0]->value->value) === 1
            ) {
                return true;
            }
            if (in_array($fn, ['mysqli_real_escape_string', 'mysql_real_escape_string', 'mysqli_escape_string', 'pg_escape_string', 'sqlite_escape_string'], true)) {
                $valArg = count($args) >= 2 ? $args[1]->value : ($args[0]->value ?? null);
                if ($valArg !== null) {
                    return $this->isPlaintextPasswordExpr($valArg, $plaintextVars, $scope, $context, $depth + 1);
                }
            }
            if (in_array($fn, ['trim', 'ltrim', 'rtrim', 'strval', 'strip_tags', 'addslashes', 'stripslashes', 'htmlspecialchars', 'htmlentities', 'rawurldecode', 'urldecode'], true) && isset($args[0])) {
                return $this->isPlaintextPasswordExpr($args[0]->value, $plaintextVars, $scope, $context, $depth + 1);
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $scope
     */
    private function isUntrustedInputExpr(Expr $expr, array $scope, ScanContext $context): bool
    {
        if ($context->taintAnalyzer->taintSourceForScope($expr, $scope) !== null) {
            return true;
        }

        $finder = new NodeFinder();

        return $finder->findFirst([$expr], static function (Node $n): bool {
            if ($n instanceof Variable && is_string($n->name)) {
                return in_array($n->name, ['_POST', '_GET', '_REQUEST'], true);
            }

            return false;
        }) !== null;
    }

    /**
     * @param array<string, mixed> $scope
     */
    private function isRequestObjectVar(Expr $expr, array $scope): bool
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            $requestVars = $scope['requestVars'] ?? [];
            if (isset($requestVars[$expr->name])) {
                return true;
            }

            return in_array(strtolower($expr->name), ['request', 'req'], true);
        }

        return false;
    }

    private function isRequestHelperCall(Expr $expr): bool
    {
        return $expr instanceof FuncCall
            && $expr->name instanceof Name
            && strtolower($expr->name->toString()) === 'request';
    }
}
