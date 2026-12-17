<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\Exit_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\InterpolatedStringPart;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\Int_;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Expression;
use PhpParser\Node\Stmt\Return_;
use PhpParser\Node\Stmt\Throw_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects unsafe filesystem permissions (world-writable modes like 0777/0666, decimal typos 777/666,
 * and umask(0) — CWE-732) and predictable /tmp symlink/TOCTOU races (hardcoded or weakly named files
 * in /tmp, /var/tmp, or sys_get_temp_dir(), and unlink() immediately after tempnam() — CWE-377).
 */
final class PhpUnsafeFsAndTmpRule extends AbstractRule
{
    /** @var array<string, int> */
    private const TMP_WRITE_SINK_ARG_INDEX = [
        'file_put_contents' => 0,
        'mkdir' => 0,
        'touch' => 0,
        'copy' => 1,
        'move_uploaded_file' => 1,
    ];

    public function id(): string
    {
        return 'PHP_UNSAFE_FS_PERMS';
    }

    public function title(): string
    {
        return 'World-writable filesystem permissions or predictable /tmp TOCTOU race';
    }

    public function description(): string
    {
        return 'Detects world-writable chmod/mkdir/File::makeDirectory modes (0777, 0666, decimal 777/666) and umask(0) (CWE-732), plus predictable temporary file paths in /tmp or unlink() after tempnam() (CWE-377).';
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
        return 'CWE-732';
    }

    public function owasp(): ?string
    {
        return 'A01:2021';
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

        $findings = [];
        $finder = new NodeFinder();

        // Analyze world-writable permissions (CWE-732) and predictable /tmp TOCTOU races (CWE-377) per scope
        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            if ($scope['node'] === null) {
                $scope['stmts'] = $this->extractTopLevelOnlyStmts($scope['stmts']);
                if ($scope['stmts'] === []) {
                    continue;
                }
            }
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            $this->analyzeWorldWritablePermissions($scope['stmts'], $varExprs, $target, $finder, $findings);
            $this->analyzeScopeTempFiles($scope, $target, $finder, $findings);
        }

        return $this->deduplicateFindings($findings);
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, Expr> $varExprs
     * @param list<Finding> $findings
     */
    private function analyzeWorldWritablePermissions(
        array $stmts,
        array $varExprs,
        ScanTarget $target,
        NodeFinder $finder,
        array &$findings
    ): void {
        foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
            if (!$call->name instanceof Name) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            $fn = strtolower($call->name->toString());
            $args = $call->getArgs();

            if ($fn === 'umask' && isset($args[0])) {
                $umaskExpr = $this->resolveExpr($args[0]->value, $varExprs);
                if ($umaskExpr instanceof Int_ && $umaskExpr->value === 0) {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        'umask(0) clears the process file-creation mask, causing newly created files and directories to default to world-writable permissions (0666/0777) (CWE-732).',
                        'Remove umask(0) or use a restrictive mask such as umask(0022) or umask(0027).',
                        $line,
                        $target->lineAt($line),
                        Severity::high()
                    );
                }
                continue;
            }

            if (in_array($fn, ['chmod', 'mkdir'], true) && isset($args[1])) {
                $this->checkPermissionModeArg($args[1]->value, $fn . '()', $call->getStartLine(), $target, $varExprs, $findings);
            }
        }

        // File::makeDirectory($path, $mode, ...)
        foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            if (strtolower($call->class->getLast()) === 'file' && strtolower($call->name->toString()) === 'makedirectory') {
                $args = $call->getArgs();
                if (isset($args[1])) {
                    $this->checkPermissionModeArg($args[1]->value, 'File::makeDirectory()', $call->getStartLine(), $target, $varExprs, $findings);
                }
            }
        }

        // $filesystem->makeDirectory($path, $mode, ...)
        foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
            if (!$call->name instanceof Identifier || strtolower($call->name->toString()) !== 'makedirectory') {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            $args = $call->getArgs();
            if (isset($args[1])) {
                $this->checkPermissionModeArg($args[1]->value, '->makeDirectory()', $call->name->getStartLine(), $target, $varExprs, $findings);
            }
        }
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param list<Finding> $findings
     */
    private function checkPermissionModeArg(
        Expr $modeExpr,
        string $sinkLabel,
        int $line,
        ScanTarget $target,
        array $varExprs,
        array &$findings,
        int $depth = 0
    ): void {
        if ($depth > 5) {
            return;
        }

        if ($modeExpr instanceof Variable && is_string($modeExpr->name) && isset($varExprs[$modeExpr->name])) {
            $this->checkPermissionModeArg($varExprs[$modeExpr->name], $sinkLabel, $line, $target, $varExprs, $findings, $depth + 1);

            return;
        }

        if ($modeExpr instanceof Int_) {
            $val = $modeExpr->value;
            $kind = $modeExpr->getAttribute('kind');

            // Explicit decimal typo like chmod($p, 777) or chmod($p, 666)
            if ($kind === Int_::KIND_DEC && in_array($val, [777, 666, 776], true)) {
                $findings[] = $this->finding(
                    $target,
                    sprintf('%s passes decimal integer %d instead of an octal mode, producing broken/world-writable filesystem permissions (CWE-732).', $sinkLabel, $val),
                    'Use a restrictive octal literal such as 0755/0750 for directories or 0644/0600 for files.',
                    $line,
                    $target->lineAt($line),
                    Severity::high()
                );

                return;
            }

            // World-writable bit (0002) set: 0777, 0666, 0776, 0o777, etc.
            if (($val & 0002) !== 0) {
                $octalStr = sprintf('0%o', $val);
                $findings[] = $this->finding(
                    $target,
                    sprintf('%s sets world-writable permissions (%s, world-write bit set), allowing any local user or compromised process to modify files (CWE-732).', $sinkLabel, $octalStr),
                    'Use least-privilege octal modes such as 0755/0750/0700 for directories and 0644/0600 for files.',
                    $line,
                    $target->lineAt($line),
                    Severity::high()
                );
            }

            return;
        }

        // octdec('0777') / octdec('666')
        if ($modeExpr instanceof FuncCall && $modeExpr->name instanceof Name && strtolower($modeExpr->name->toString()) === 'octdec') {
            if (method_exists($modeExpr, 'isFirstClassCallable') && $modeExpr->isFirstClassCallable()) {
                return;
            }
            $args = $modeExpr->getArgs();
            if (isset($args[0])) {
                $octArg = $this->resolveExpr($args[0]->value, $varExprs);
                if ($octArg instanceof String_) {
                    $decoded = (int) octdec($octArg->value);
                    if (($decoded & 0002) !== 0) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('%s sets world-writable permissions via octdec("%s") (CWE-732).', $sinkLabel, $octArg->value),
                            'Use restrictive permissions such as 0755/0750 or 0644/0600.',
                            $line,
                            $target->lineAt($line),
                            Severity::high()
                        );
                    }
                }
            }
        }
    }

    /**
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     */
    private function analyzeScopeTempFiles(
        array $scope,
        ScanTarget $target,
        NodeFinder $finder,
        array &$findings
    ): void {
        /** @var list<Node> $stmts */
        $stmts = $scope['stmts'];
        /** @var array<string, Expr> $varExprs */
        $varExprs = $scope['varExprs'] ?? [];

        // 1. Track `tempnam(...)` assignments (plus aliases like `$path = $tmp`) and detect immediate `unlink($tmp)` TOCTOU race
        // State per group ID: 'fresh' | 'used' | 'unlinked_fresh'
        $tempnamState = [];
        $aliasToGroup = [];
        $this->walkTempnamStatements($stmts, $tempnamState, $aliasToGroup, $target, $finder, $findings, false);

        // 2. Check write/create calls targeting hardcoded or predictable /tmp paths
        foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
            if (!$call->name instanceof Name) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            $fn = strtolower($call->name->toString());
            $args = $call->getArgs();

            $pathExpr = null;
            if ($fn === 'fopen') {
                if (!isset($args[0], $args[1]) || !$args[1]->value instanceof String_) {
                    continue;
                }
                if (!$this->isWriteFopenMode($args[1]->value->value)) {
                    continue;
                }
                $pathExpr = $args[0]->value;
            } elseif (isset(self::TMP_WRITE_SINK_ARG_INDEX[$fn])) {
                $argIdx = self::TMP_WRITE_SINK_ARG_INDEX[$fn];
                if (!isset($args[$argIdx])) {
                    continue;
                }
                $pathExpr = $args[$argIdx]->value;
            } else {
                continue;
            }

            // Skip safe tempnam() variables (and aliases) unless already unlinked immediately after tempnam
            if ($pathExpr instanceof Variable && is_string($pathExpr->name) && isset($aliasToGroup[$pathExpr->name])) {
                $gid = $aliasToGroup[$pathExpr->name];
                if (isset($tempnamState[$gid]) && $tempnamState[$gid] !== 'unlinked_fresh') {
                    continue;
                }
            }

            if ($this->isPredictableTempPath($pathExpr, $varExprs)) {
                $line = $call->getStartLine();
                $findings[] = $this->finding(
                    $target,
                    sprintf('%s() writes to a hardcoded or predictable path inside a shared temporary directory (/tmp, /var/tmp, or sys_get_temp_dir()), enabling symlink and TOCTOU race attacks (CWE-377).', $fn),
                    'Use tmpfile(), tempnam() (without unlinking first), or a unique filename generated with bin2hex(random_bytes(16)) / Str::uuid() inside an application-private directory.',
                    $line,
                    $target->lineAt($line),
                    Severity::high(),
                    null,
                    ['function' => $fn],
                    'CWE-377'
                );
            }
        }
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, string> $tempnamState
     * @param array<string, string> $aliasToGroup
     * @param list<Finding> $findings
     */
    private function walkTempnamStatements(
        array $stmts,
        array &$tempnamState,
        array &$aliasToGroup,
        ScanTarget $target,
        NodeFinder $finder,
        array &$findings,
        bool $inCleanupBlock = false
    ): void {
        $stmtCount = count($stmts);

        for ($idx = 0; $idx < $stmtCount; $idx++) {
            $stmt = $stmts[$idx];

            if ($stmt instanceof Node\Stmt\TryCatch) {
                $this->walkTempnamStatements($stmt->stmts, $tempnamState, $aliasToGroup, $target, $finder, $findings, $inCleanupBlock);
                foreach ($stmt->catches as $catch) {
                    $catchState = $tempnamState;
                    $catchAliases = $aliasToGroup;
                    $this->walkTempnamStatements($catch->stmts, $catchState, $catchAliases, $target, $finder, $findings, true);
                }
                if ($stmt->finally !== null) {
                    $finallyState = $tempnamState;
                    $finallyAliases = $aliasToGroup;
                    $this->walkTempnamStatements($stmt->finally->stmts, $finallyState, $finallyAliases, $target, $finder, $findings, true);
                }
                continue;
            }

            if ($stmt instanceof Node\Stmt\If_) {
                // Inspect $stmt->cond BEFORE walking $stmt->stmts so `if (file_put_contents($tmp, $data) === false) { unlink($tmp); throw ...; }` marks $tmp as used!
                $this->markReferencedTempVarsUsed($stmt->cond, $tempnamState, $aliasToGroup, $finder);

                $branchState = $tempnamState;
                $branchAliases = $aliasToGroup;
                $branchTerminates = $this->stmtsTerminate($stmt->stmts);
                $this->walkTempnamStatements($stmt->stmts, $branchState, $branchAliases, $target, $finder, $findings, $inCleanupBlock || $branchTerminates);
                if (!$branchTerminates) {
                    $this->mergeTempnamBranchState($tempnamState, $aliasToGroup, $branchState, $branchAliases);
                }

                foreach ($stmt->elseifs as $elseif) {
                    $this->markReferencedTempVarsUsed($elseif->cond, $tempnamState, $aliasToGroup, $finder);
                    $eiState = $tempnamState;
                    $eiAliases = $aliasToGroup;
                    $eiTerminates = $this->stmtsTerminate($elseif->stmts);
                    $this->walkTempnamStatements($elseif->stmts, $eiState, $eiAliases, $target, $finder, $findings, $inCleanupBlock || $eiTerminates);
                    if (!$eiTerminates) {
                        $this->mergeTempnamBranchState($tempnamState, $aliasToGroup, $eiState, $eiAliases);
                    }
                }

                if ($stmt->else !== null) {
                    $elseState = $tempnamState;
                    $elseAliases = $aliasToGroup;
                    $elseTerminates = $this->stmtsTerminate($stmt->else->stmts);
                    $this->walkTempnamStatements($stmt->else->stmts, $elseState, $elseAliases, $target, $finder, $findings, $inCleanupBlock || $elseTerminates);
                    if (!$elseTerminates) {
                        $this->mergeTempnamBranchState($tempnamState, $aliasToGroup, $elseState, $elseAliases);
                    }
                }
                continue;
            }

            if ($stmt instanceof Expression) {
                $innerExpr = $stmt->expr instanceof Expr\ErrorSuppress ? $stmt->expr->expr : $stmt->expr;

                // `$tmp = tempnam(...)`
                if (
                    $innerExpr instanceof Assign
                    && $innerExpr->var instanceof Variable
                    && is_string($innerExpr->var->name)
                    && $this->isTempnamCall($innerExpr->expr)
                ) {
                    $gid = $innerExpr->var->name;
                    $aliasToGroup[$gid] = $gid;
                    $tempnamState[$gid] = 'fresh';
                    continue;
                }

                // Variable alias: `$path = $tmp;` preserves the tempnam group without marking it 'used'
                if (
                    $innerExpr instanceof Assign
                    && $innerExpr->var instanceof Variable
                    && is_string($innerExpr->var->name)
                    && $innerExpr->expr instanceof Variable
                    && is_string($innerExpr->expr->name)
                    && isset($aliasToGroup[$innerExpr->expr->name])
                ) {
                    $aliasToGroup[$innerExpr->var->name] = $aliasToGroup[$innerExpr->expr->name];
                    continue;
                }

                // `unlink($tmp)` or `@unlink($tmp)` after `tempnam()`
                if (
                    $innerExpr instanceof FuncCall
                    && $innerExpr->name instanceof Name
                    && strtolower($innerExpr->name->toString()) === 'unlink'
                ) {
                    if (method_exists($innerExpr, 'isFirstClassCallable') && $innerExpr->isFirstClassCallable()) {
                        continue;
                    }
                    $uArgs = $innerExpr->getArgs();
                    if (isset($uArgs[0]) && $uArgs[0]->value instanceof Variable && is_string($uArgs[0]->value->name)) {
                        $vName = $uArgs[0]->value->name;
                        $gid = $aliasToGroup[$vName] ?? null;
                        if ($gid !== null && ($tempnamState[$gid] ?? null) === 'fresh') {
                            $remaining = array_slice($stmts, $idx + 1);
                            $usedAfterUnlink = $this->remainingStmtsUseGroup($remaining, $gid, $aliasToGroup, $finder);
                            $terminatesWithoutUse = !$usedAfterUnlink && ($inCleanupBlock || $this->stmtsTerminate($remaining));

                            if ($usedAfterUnlink || !$terminatesWithoutUse) {
                                $line = $innerExpr->getStartLine();
                                $tempnamState[$gid] = 'unlinked_fresh';
                                $findings[] = $this->finding(
                                    $target,
                                    sprintf('unlink($%s) immediately after tempnam() destroys atomic file creation and opens a /tmp symlink/TOCTOU race window (CWE-377).', $vName),
                                    'Use the file created atomically by tempnam() directly, use tmpfile(), or create a private directory with random_bytes() and 0700 permissions.',
                                    $line,
                                    $target->lineAt($line),
                                    Severity::high(),
                                    null,
                                    ['variable' => '$' . $vName],
                                    'CWE-377'
                                );
                            }
                            continue;
                        }
                    }
                }
            }

            // Mark any referenced fresh tempnam var (or alias) as 'used' so end-of-function cleanup unlink($tmp) is never flagged
            $this->markReferencedTempVarsUsed($stmt, $tempnamState, $aliasToGroup, $finder);
        }
    }

    /**
     * @param array<string, string> $tempnamState
     * @param array<string, string> $aliasToGroup
     */
    private function markReferencedTempVarsUsed(Node $node, array &$tempnamState, array $aliasToGroup, NodeFinder $finder): void
    {
        if ($tempnamState === []) {
            return;
        }
        foreach ($finder->findInstanceOf([$node], Variable::class) as $varNode) {
            if (is_string($varNode->name) && isset($aliasToGroup[$varNode->name])) {
                $gid = $aliasToGroup[$varNode->name];
                if (($tempnamState[$gid] ?? null) === 'fresh') {
                    $tempnamState[$gid] = 'used';
                }
            }
        }
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, string> $aliasToGroup
     */
    private function remainingStmtsUseGroup(array $stmts, string $gid, array $aliasToGroup, NodeFinder $finder): bool
    {
        if ($stmts === []) {
            return false;
        }
        foreach ($finder->findInstanceOf($stmts, Variable::class) as $varNode) {
            if (is_string($varNode->name) && ($aliasToGroup[$varNode->name] ?? null) === $gid) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<Node> $stmts
     */
    private function stmtsTerminate(array $stmts): bool
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Return_ || $stmt instanceof Throw_) {
                return true;
            }
            if ($stmt instanceof Expression && ($stmt->expr instanceof Exit_ || $stmt->expr instanceof Node\Expr\Throw_)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, string> $targetState
     * @param array<string, string> $targetAliases
     * @param array<string, string> $branchState
     * @param array<string, string> $branchAliases
     */
    private function mergeTempnamBranchState(
        array &$targetState,
        array &$targetAliases,
        array $branchState,
        array $branchAliases
    ): void {
        foreach ($branchAliases as $var => $gid) {
            if (!isset($targetAliases[$var])) {
                $targetAliases[$var] = $gid;
            }
        }
        foreach ($branchState as $gid => $st) {
            if (!isset($targetState[$gid])) {
                $targetState[$gid] = $st;
            } elseif ($st === 'unlinked_fresh') {
                $targetState[$gid] = 'unlinked_fresh';
            } elseif ($st === 'used' && $targetState[$gid] === 'fresh') {
                $targetState[$gid] = 'used';
            }
        }
    }

    private function isTempnamCall(Expr $expr): bool
    {
        return $expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'tempnam';
    }

    private function isWriteFopenMode(string $mode): bool
    {
        return preg_match('/[waxc+]/i', $mode) === 1;
    }

    /**
     * Returns true if $expr targets /tmp/, /var/tmp/, or sys_get_temp_dir() AND does NOT
     * use a cryptographically unpredictable identifier (tempnam, random_bytes, bin2hex, Str::uuid/ulid/random).
     *
     * @param array<string, Expr> $varExprs
     */
    private function isPredictableTempPath(Expr $expr, array $varExprs): bool
    {
        $resolved = $this->resolveExpr($expr, $varExprs);
        if (!$this->targetsSharedTempDir($resolved, $varExprs)) {
            return false;
        }

        if ($this->hasCryptoSafeTempName($resolved, $varExprs)) {
            return false;
        }

        return true;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visited
     */
    private function resolveExpr(Expr $expr, array $varExprs, array $visited = []): Expr
    {
        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name]) && !isset($visited[$expr->name])) {
            $visited[$expr->name] = true;

            return $this->resolveExpr($varExprs[$expr->name], $varExprs, $visited);
        }

        return $expr;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visited
     */
    private function targetsSharedTempDir(Expr $expr, array $varExprs, array $visited = []): bool
    {
        if ($expr instanceof String_) {
            return $this->stringStartsWithTempDir($expr->value);
        }

        if ($expr instanceof InterpolatedString) {
            $first = $expr->parts[0] ?? null;
            if ($first instanceof InterpolatedStringPart && $this->stringStartsWithTempDir($first->value)) {
                return true;
            }
            foreach ($expr->parts as $part) {
                if ($part instanceof Expr && $this->targetsSharedTempDir($part, $varExprs, $visited)) {
                    return true;
                }
            }

            return false;
        }

        if ($expr instanceof Concat) {
            return $this->targetsSharedTempDir($expr->left, $varExprs, $visited);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($expr->name->toString());
            if ($fn === 'sys_get_temp_dir') {
                return true;
            }
            if (in_array($fn, ['rtrim', 'trim', 'realpath'], true)) {
                $args = $expr->getArgs();
                if (isset($args[0]) && $this->targetsSharedTempDir($args[0]->value, $varExprs, $visited)) {
                    return true;
                }
            }
            if ($fn === 'sprintf') {
                $args = $expr->getArgs();
                if (isset($args[0]) && $args[0]->value instanceof String_ && $this->stringStartsWithTempDir($args[0]->value->value)) {
                    return true;
                }
                if (isset($args[1]) && $this->targetsSharedTempDir($args[1]->value, $varExprs, $visited)) {
                    return true;
                }
            }
        }

        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name]) && !isset($visited[$expr->name])) {
            $visited[$expr->name] = true;

            return $this->targetsSharedTempDir($varExprs[$expr->name], $varExprs, $visited);
        }

        return false;
    }

    private function stringStartsWithTempDir(string $value): bool
    {
        $trimmed = trim($value);

        return str_starts_with($trimmed, '/tmp/')
            || $trimmed === '/tmp'
            || str_starts_with($trimmed, '/var/tmp/')
            || $trimmed === '/var/tmp';
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visited
     */
    private function hasCryptoSafeTempName(Expr $expr, array $varExprs, array $visited = []): bool
    {
        $finder = new NodeFinder();
        $nodes = array_merge([$expr], $finder->find($expr, static fn (Node $n): bool => true));

        foreach ($nodes as $node) {
            if ($node instanceof FuncCall && $node->name instanceof Name) {
                $fn = strtolower($node->name->toString());
                if (in_array($fn, ['tempnam', 'tmpfile', 'random_bytes', 'openssl_random_pseudo_bytes', 'random_int'], true)) {
                    return true;
                }
                if ($fn === 'uniqid' && (!method_exists($node, 'isFirstClassCallable') || !$node->isFirstClassCallable())) {
                    $uArgs = $node->getArgs();
                    if (isset($uArgs[1]) && $uArgs[1]->value instanceof ConstFetch && strtolower($uArgs[1]->value->name->toString()) === 'true') {
                        return true;
                    }
                }
            }

            if ($node instanceof StaticCall && $node->class instanceof Name && $node->name instanceof Identifier) {
                $cls = strtolower($node->class->getLast());
                $m = strtolower($node->name->toString());
                if ($cls === 'str' && in_array($m, ['uuid', 'ulid', 'random', 'ordereduuid'], true)) {
                    return true;
                }
                if ($cls === 'uuid' && in_array($m, ['uuid4', 'uuid7', 'v4', 'v7'], true)) {
                    return true;
                }
            }

            if ($node instanceof Variable && is_string($node->name) && isset($varExprs[$node->name]) && !isset($visited[$node->name])) {
                $visited[$node->name] = true;
                if ($this->hasCryptoSafeTempName($varExprs[$node->name], $varExprs, $visited)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param list<Node> $stmts
     * @return list<Node>
     */
    private function extractTopLevelOnlyStmts(array $stmts): array
    {
        $out = [];
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Namespace_) {
                foreach ($stmt->stmts as $inner) {
                    if (!$inner instanceof Node\Stmt\ClassLike && !$inner instanceof Node\Stmt\Function_) {
                        $out[] = $inner;
                    }
                }
            } elseif (!$stmt instanceof Node\Stmt\ClassLike && !$stmt instanceof Node\Stmt\Function_) {
                $out[] = $stmt;
            }
        }

        return $out;
    }

    /**
     * @param list<Finding> $findings
     * @return list<Finding>
     */
    private function deduplicateFindings(array $findings): array
    {
        $seen = [];
        $unique = [];
        foreach ($findings as $finding) {
            $key = ($finding->line ?? 0) . '|' . $finding->description;
            if (!isset($seen[$key])) {
                $seen[$key] = true;
                $unique[] = $finding;
            }
        }

        return $unique;
    }
}
