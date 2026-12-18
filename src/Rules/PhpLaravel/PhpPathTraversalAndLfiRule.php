<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\AssignOp\Coalesce as AssignCoalesce;
use PhpParser\Node\Expr\AssignOp\Concat as AssignConcat;
use PhpParser\Node\Expr\BinaryOp;
use PhpParser\Node\Expr\BinaryOp\BooleanAnd;
use PhpParser\Node\Expr\BinaryOp\BooleanOr;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\BinaryOp\Equal;
use PhpParser\Node\Expr\BinaryOp\Identical;
use PhpParser\Node\Expr\BinaryOp\LogicalAnd;
use PhpParser\Node\Expr\BinaryOp\LogicalOr;
use PhpParser\Node\Expr\BinaryOp\NotEqual;
use PhpParser\Node\Expr\BinaryOp\NotIdentical;
use PhpParser\Node\Expr\BooleanNot;
use PhpParser\Node\Expr\Cast;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\ErrorSuppress;
use PhpParser\Node\Expr\Exit_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Include_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\Throw_ as ThrowExpr;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\InterpolatedStringPart;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\Int_;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\MagicConst\Dir as MagicDir;
use PhpParser\Node\Scalar\MagicConst\File as MagicFile;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ClassLike;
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
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpSymbolIndex;
use SentinelAudit\Parsers\TaintState;

/**
 * AST + taint detector for Local File Inclusion (include/require), Path Traversal
 * (readfile, fopen, file_get_contents on local paths, file, copy, rename, readgzfile,
 * parse_ini_file, highlight_file, show_source, SplFileObject, Laravel File::*,
 * response()->download/file), single-pass traversal filters, decode-after-check /
 * double-decode ordering bugs, unresolved prefix containment without realpath(),
 * Arbitrary File Delete (unlink), and Arbitrary File Write (file_put_contents).
 */
final class PhpPathTraversalAndLfiRule extends AbstractRule
{
    /** @var list<string> */
    private const LOCAL_PATH_HELPERS = [
        'storage_path',
        'base_path',
        'public_path',
        'resource_path',
        'app_path',
        'config_path',
        'dirname',
        'realpath',
        'sys_get_temp_dir',
    ];

    /** @var list<string> */
    private const READ_FILE_SINKS = [
        'readfile',
        'fopen',
        'file',
        'readgzfile',
        'parse_ini_file',
        'highlight_file',
        'show_source',
    ];

    /** @var list<string> */
    private const TWO_PATH_SINKS = [
        'copy',
        'rename',
    ];

    /** @var list<string> */
    private const DECODE_FUNCTIONS = [
        'urldecode',
        'rawurldecode',
    ];

    /** @var list<string> */
    private const DOTDOT_CHECK_FUNCTIONS = [
        'str_contains',
        'strpos',
        'stripos',
        'strstr',
        'substr_count',
    ];

    /** @var list<string> */
    private const MIME_PREFIXES = [
        'image/',
        'text/',
        'application/',
        'audio/',
        'video/',
        'font/',
        'multipart/',
        'model/',
        'message/',
    ];

    /** @var list<string> */
    private const NON_PATH_TOKENS = [
        'url',
        'uri',
        'redirect',
        'href',
        'slug',
        'route',
        'callback',
        'host',
        'domain',
        'origin',
        'endpoint',
        'referer',
        'referrer',
        'mime',
        'header',
        'token',
        'email',
        'phone',
        'auth',
        'bearer',
    ];

    /** @var list<string> */
    private const NON_PATH_CONTEXT_TOKENS = [
        'next',
        'back',
        'goto',
        'continue',
        'return',
    ];

    /** @var list<string> */
    private const PATH_HINT_TOKENS = [
        'path',
        'dir',
        'directory',
        'root',
        'base',
        'folder',
        'upload',
        'uploads',
        'storage',
        'file',
        'filename',
        'filepath',
        'doc',
        'document',
        'template',
        'view',
    ];

    /** @var list<string> */
    private const NON_PATH_METHODS = [
        'getclientmimetype',
        'getmimetype',
        'mimetype',
        'url',
        'fullurl',
        'getrequesturi',
        'geturi',
        'gethost',
        'gethttphost',
        'getschemeandhttphost',
        'header',
        'bearertoken',
        'getpathinfo',
        'routename',
    ];

    /** @var list<string> */
    private const REQUEST_INPUT_METHODS = [
        'input',
        'query',
        'get',
        'post',
        'string',
        'str',
        'cookie',
        'old',
        'route',
    ];

    public function id(): string
    {
        return 'PHP_PATH_TRAVERSAL_LFI';
    }

    public function title(): string
    {
        return 'Path traversal, local file inclusion (LFI), or arbitrary file write/delete';
    }

    public function description(): string
    {
        return 'Detects tainted user input flowing into include/require (LFI), local filesystem sinks (readfile, fopen, file_get_contents, file, copy, rename, readgzfile, parse_ini_file, highlight_file, show_source, SplFileObject, File::*, response()->download/file), unlink, file_put_contents, single-pass traversal filters, decode-after-check ordering bugs, and unresolved containment checks without realpath().';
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
        return 'CWE-22';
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
        $seenKeys = [];

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            /** @var list<Node> $stmts */
            $stmts = $scope['stmts'];
            $sinkVars = $this->collectFilesystemSinkVars($stmts);

            $state = [
                'realpathVars' => [],
                'safeRealpathVars' => [],
                'pathCheckedVars' => [],
                'decodedOnceVars' => [],
                'decodeBypassVars' => [],
                'localPathVars' => [],
                'nonLocalPathVars' => [],
                'strongLocalPathVars' => [],
                'nonStrongLocalPathVars' => [],
                'urlSchemeVars' => [],
                'networkUrlSchemeVars' => [],
                'varExprs' => [],
                'sinkVars' => $sinkVars,
            ];

            $this->walkStatements($stmts, $state, $scope, $target, $context, $findings, $seenKeys, false);
        }

        return $findings;
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function walkStatements(
        array $stmts,
        array &$state,
        array $scope,
        ScanTarget $target,
        ScanContext $context,
        array &$findings,
        array &$seenKeys,
        bool $inLoop
    ): void {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Expression) {
                $this->inspectExpr($stmt->expr, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                $this->applyGuardCallEffects($stmt->expr, $state, $scope, $context);
                continue;
            }

            if ($stmt instanceof Return_) {
                if ($stmt->expr !== null) {
                    $this->inspectExpr($stmt->expr, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                }
                continue;
            }

            if ($stmt instanceof Echo_) {
                foreach ($stmt->exprs as $echoExpr) {
                    $this->inspectExpr($echoExpr, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                }
                continue;
            }

            if ($stmt instanceof If_) {
                $this->inspectExpr($stmt->cond, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);

                $baseState = $state;
                $positiveVars = $this->extractSafeRealpathCheckedVars($stmt->cond, false, $baseState, $scope, $context);
                $negatedVars = $this->extractSafeRealpathCheckedVars($stmt->cond, true, $baseState, $scope, $context);

                $liveStates = [];

                // 1. Primary `if` branch
                $ifState = $baseState;
                foreach ($positiveVars as $v) {
                    $ifState['safeRealpathVars'][$v] = true;
                }
                $this->walkStatements($stmt->stmts, $ifState, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                if (!$this->branchAlwaysTerminates($stmt->stmts)) {
                    $liveStates[] = $ifState;
                }

                // 2. `elseif` branches
                $condState = $baseState;
                foreach ($stmt->elseifs as $elseif) {
                    if (!$elseif instanceof ElseIf_) {
                        continue;
                    }
                    $this->inspectExpr($elseif->cond, $condState, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                    $eiState = $condState;
                    foreach ($this->extractSafeRealpathCheckedVars($elseif->cond, false, $condState, $scope, $context) as $v) {
                        $eiState['safeRealpathVars'][$v] = true;
                    }
                    $this->walkStatements($elseif->stmts, $eiState, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                    if (!$this->branchAlwaysTerminates($elseif->stmts)) {
                        $liveStates[] = $eiState;
                    }
                }

                // 3. `else` or implicit fallthrough
                if ($stmt->else instanceof Else_) {
                    $elseState = $condState;
                    if ($stmt->elseifs === []) {
                        foreach ($negatedVars as $v) {
                            $elseState['safeRealpathVars'][$v] = true;
                        }
                    }
                    $this->walkStatements($stmt->else->stmts, $elseState, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                    if (!$this->branchAlwaysTerminates($stmt->else->stmts)) {
                        $liveStates[] = $elseState;
                    }
                } else {
                    $fallState = $condState;
                    if ($stmt->elseifs === [] && $this->branchAlwaysTerminates($stmt->stmts)) {
                        foreach ($negatedVars as $v) {
                            $fallState['safeRealpathVars'][$v] = true;
                        }
                    }
                    $liveStates[] = $fallState;
                }

                if ($liveStates !== []) {
                    $state = $this->joinBranchStates($liveStates, $baseState);
                }
                continue;
            }

            if ($stmt instanceof While_) {
                $this->inspectExpr($stmt->cond, $state, $scope, $target, $context, $findings, $seenKeys, true);
                $loopState = $state;
                $this->walkStatements($stmt->stmts, $loopState, $scope, $target, $context, $findings, $seenKeys, true);
                $state = $this->joinBranchStates([$state, $loopState], $state);
                continue;
            }

            if ($stmt instanceof Do_) {
                $loopState = $state;
                $this->walkStatements($stmt->stmts, $loopState, $scope, $target, $context, $findings, $seenKeys, true);
                $this->inspectExpr($stmt->cond, $loopState, $scope, $target, $context, $findings, $seenKeys, true);
                $state = $this->joinBranchStates([$state, $loopState], $state);
                continue;
            }

            if ($stmt instanceof For_) {
                foreach ($stmt->init as $e) {
                    $this->inspectExpr($e, $state, $scope, $target, $context, $findings, $seenKeys, true);
                }
                foreach ($stmt->cond as $e) {
                    $this->inspectExpr($e, $state, $scope, $target, $context, $findings, $seenKeys, true);
                }
                $loopState = $state;
                $this->walkStatements($stmt->stmts, $loopState, $scope, $target, $context, $findings, $seenKeys, true);
                foreach ($stmt->loop as $e) {
                    $this->inspectExpr($e, $loopState, $scope, $target, $context, $findings, $seenKeys, true);
                }
                $state = $this->joinBranchStates([$state, $loopState], $state);
                continue;
            }

            if ($stmt instanceof Foreach_) {
                $this->inspectExpr($stmt->expr, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                $loopState = $state;
                $this->walkStatements($stmt->stmts, $loopState, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                $state = $this->joinBranchStates([$state, $loopState], $state);
                continue;
            }

            if ($stmt instanceof Switch_) {
                $this->inspectExpr($stmt->cond, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                $baseState = $state;
                $liveStates = [];
                $hasDefault = false;
                foreach ($stmt->cases as $case) {
                    if ($case->cond === null) {
                        $hasDefault = true;
                    } else {
                        $this->inspectExpr($case->cond, $baseState, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                    }
                    $caseState = $baseState;
                    $this->walkStatements($case->stmts, $caseState, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                    if (!$this->branchAlwaysTerminates($case->stmts)) {
                        $liveStates[] = $caseState;
                    }
                }
                if (!$hasDefault) {
                    $liveStates[] = $baseState;
                }
                if ($liveStates !== []) {
                    $state = $this->joinBranchStates($liveStates, $baseState);
                }
                continue;
            }

            if ($stmt instanceof TryCatch) {
                $baseState = $state;
                $tryState = $baseState;
                $this->walkStatements($stmt->stmts, $tryState, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                $liveStates = [];
                if (!$this->branchAlwaysTerminates($stmt->stmts)) {
                    $liveStates[] = $tryState;
                }
                foreach ($stmt->catches as $catch) {
                    $catchState = $baseState;
                    $this->walkStatements($catch->stmts, $catchState, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                    if (!$this->branchAlwaysTerminates($catch->stmts)) {
                        $liveStates[] = $catchState;
                    }
                }
                if ($liveStates !== []) {
                    $state = $this->joinBranchStates($liveStates, $baseState);
                }
                if ($stmt->finally !== null) {
                    $this->walkStatements($stmt->finally->stmts, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                }
                continue;
            }

            if ($stmt instanceof Declare_ && $stmt->stmts !== null) {
                $this->walkStatements($stmt->stmts, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                continue;
            }

            if ($stmt instanceof Closure || $stmt instanceof ArrowFunction || $stmt instanceof ClassLike || $stmt instanceof Function_) {
                continue;
            }

            // Fallback: inspect any sub-expressions on other statement types (e.g. Unset_, Global_, etc.)
            $this->inspectSubNodes($stmt, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
        }
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function inspectExpr(
        Node $node,
        array &$state,
        array $scope,
        ScanTarget $target,
        ScanContext $context,
        array &$findings,
        array &$seenKeys,
        bool $inLoop
    ): void {
        if ($node instanceof Closure || $node instanceof ArrowFunction || $node instanceof ClassLike || $node instanceof Function_) {
            return;
        }

        // Assignment: inspect RHS first, then update flow-sensitive state for LHS variable
        if ($node instanceof Assign) {
            $this->inspectExpr($node->expr, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
            $this->recordAssignment($node, $state, $scope, $context);

            return;
        }

        if ($node instanceof AssignConcat || $node instanceof AssignCoalesce) {
            $this->inspectExpr($node->expr, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
            if ($node->var instanceof Variable && is_string($node->var->name)) {
                $vName = $node->var->name;
                unset($state['realpathVars'][$vName], $state['safeRealpathVars'][$vName]);
                if ($node instanceof AssignConcat) {
                    if (
                        empty($state['urlSchemeVars'][$vName])
                        && $this->containsDirectorySeparatorConst($node->expr)
                    ) {
                        $state['localPathVars'][$vName] = true;
                        unset($state['nonLocalPathVars'][$vName]);
                        $state['strongLocalPathVars'][$vName] = true;
                        unset($state['nonStrongLocalPathVars'][$vName]);
                    }
                } else {
                    if (
                        empty($state['nonLocalPathVars'][$vName])
                        && $this->looksLikeLocalFilePath($node->expr, $state['varExprs'], $state['localPathVars'], $state['urlSchemeVars'])
                    ) {
                        $state['localPathVars'][$vName] = true;
                    }
                    if (
                        empty($state['nonStrongLocalPathVars'][$vName])
                        && $this->looksLikeStrongFilesystemPath($node->expr, $state['varExprs'], $state['strongLocalPathVars'], $state['urlSchemeVars'])
                    ) {
                        $state['strongLocalPathVars'][$vName] = true;
                    }
                }
                $bypass = $this->findDecodeBypassInExpr($node->expr, $state, $scope, $context);
                if ($bypass !== null) {
                    $state['decodeBypassVars'][$vName] = $bypass;
                }
            }

            return;
        }

        // 1. LFI / RFI: include / require with tainted path
        if ($node instanceof Include_) {
            $this->inspectExpr($node->expr, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
            if (!$this->isSafeRealpathExpr($node->expr, $state['safeRealpathVars'])) {
                $line = $node->getStartLine();
                $this->reportDecodeBypassIfPresent($node->expr, 'include/require', $line, $state, $scope, $target, $context, $findings, $seenKeys);

                $src = $this->pathTaintSource($node->expr, $scope, $context, $state['varExprs']);
                if ($src !== null) {
                    $this->addFindingOnce(
                        $findings,
                        $seenKeys,
                        'include:' . $line,
                        $target,
                        sprintf('Dynamic include/require loads a path derived from untrusted input (%s), enabling Local File Inclusion (LFI) and remote code execution (CWE-98).', $src),
                        'Map page/template identifiers through a strict server-side allowlist rather than concatenating user input into include/require paths.',
                        $line,
                        $target->lineAt($line),
                        Severity::critical(),
                    );
                }
            }

            return;
        }

        // 2. Unresolved strpos($candidatePath, $baseDir) === 0 (or !== 0) containment check
        if ($node instanceof Identical || $node instanceof NotIdentical || $node instanceof Equal || $node instanceof NotEqual) {
            $strposCall = $this->extractStrposZeroComparison($node);
            if ($strposCall !== null) {
                $this->checkUnresolvedContainment($strposCall, 'strpos', $state, $scope, $target, $context, $findings, $seenKeys);
            }
            $this->inspectExpr($node->left, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
            $this->inspectExpr($node->right, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);

            return;
        }

        // 3. Procedural function calls (sinks, filters, path checks, str_starts_with containment)
        if ($node instanceof FuncCall) {
            if (method_exists($node, 'isFirstClassCallable') && $node->isFirstClassCallable()) {
                return;
            }

            $args = $node->getArgs();
            foreach ($args as $arg) {
                $this->inspectExpr($arg->value, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
            }

            if (!$node->name instanceof Name || $args === []) {
                return;
            }

            $fn = strtolower($node->name->toString());
            $line = $node->getStartLine();
            /** @var array<string, Expr> $varExprs */
            $varExprs = $state['varExprs'];

            // Record dot-dot path checks for decode-after-check ordering detection
            $this->recordPathCheckFromCall($fn, $args, $state, $scope, $context);

            // Unresolved containment check: str_starts_with($candidatePath, $baseDir) without realpath()
            if ($fn === 'str_starts_with' && count($args) >= 2) {
                $this->checkUnresolvedContainment($node, 'str_starts_with', $state, $scope, $target, $context, $findings, $seenKeys);

                return;
            }

            // Single-pass traversal filters: str_replace, str_ireplace, preg_replace (skip inside loops)
            if (in_array($fn, ['str_replace', 'str_ireplace'], true) && count($args) >= 3) {
                if (
                    !$inLoop
                    && $this->isSinglePassDotDotReplacement($args[0]->value, $args[1]->value, $varExprs)
                    && $context->taintAnalyzer->taintSourceForScope($args[2]->value, $scope, TaintState::PATH) !== null
                ) {
                    $this->addFindingOnce(
                        $findings,
                        $seenKeys,
                        'single_pass:' . $line . ':' . $fn,
                        $target,
                        sprintf('Single-pass %s() path traversal filter stripping ".." is trivially bypassed using nested sequences like "....//" or encoded variants.', $fn),
                        'Use basename() or validate realpath($path) starts with realpath($baseDir) . DIRECTORY_SEPARATOR.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                }

                return;
            }

            if ($fn === 'preg_replace' && count($args) >= 3) {
                if (
                    !$inLoop
                    && $this->argHasDotDotRegex($args[0]->value, $varExprs)
                    && $this->isEmptyReplacementArg($args[1]->value, $varExprs)
                    && $context->taintAnalyzer->taintSourceForScope($args[2]->value, $scope, TaintState::PATH) !== null
                ) {
                    $this->addFindingOnce(
                        $findings,
                        $seenKeys,
                        'single_pass:' . $line . ':preg_replace',
                        $target,
                        'Single-pass preg_replace() stripping dot-dot traversal sequences with an empty replacement is bypassed by nested payloads such as "....//".',
                        'Use basename() or validate realpath($path) starts with realpath($baseDir) . DIRECTORY_SEPARATOR instead of regex stripping.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                }

                return;
            }

            // Two-argument filesystem sinks: copy($src, $dst), rename($old, $new)
            if (in_array($fn, self::TWO_PATH_SINKS, true)) {
                $taintedRoles = [];
                $firstSrc = null;
                foreach ([0 => 'source', 1 => 'destination'] as $idx => $role) {
                    if (!isset($args[$idx])) {
                        continue;
                    }
                    $argExpr = $args[$idx]->value;
                    if ($this->isSafeRealpathExpr($argExpr, $state['safeRealpathVars'])) {
                        continue;
                    }
                    $this->reportDecodeBypassIfPresent($argExpr, $fn . '()', $line, $state, $scope, $target, $context, $findings, $seenKeys);
                    $src = $this->pathTaintSource($argExpr, $scope, $context, $varExprs);
                    if ($src !== null) {
                        $taintedRoles[] = $role;
                        if ($firstSrc === null) {
                            $firstSrc = $src;
                        }
                    }
                }
                if ($taintedRoles !== [] && $firstSrc !== null) {
                    $roleText = implode(' and ', $taintedRoles);
                    $this->addFindingOnce(
                        $findings,
                        $seenKeys,
                        'sink:' . $line . ':' . $fn,
                        $target,
                        sprintf('%s() uses a %s path derived from untrusted input (%s), enabling arbitrary file read/overwrite via path traversal.', $fn, $roleText, $firstSrc),
                        'Use server-generated filenames or basename() and verify realpath() containment inside the intended directory for both source and destination paths.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                }

                return;
            }

            // Local-path file_get_contents() — cleanly partitioned from PhpSsrfAndTlsRule (which owns URLs)
            if ($fn === 'file_get_contents') {
                $argExpr = $args[0]->value;
                if ($this->isSafeRealpathExpr($argExpr, $state['safeRealpathVars'])) {
                    return;
                }
                if ($this->hasExplicitUrlScheme($argExpr, $varExprs, $state['urlSchemeVars'])) {
                    return;
                }

                $isLocalPath = $this->looksLikeLocalFilePath($argExpr, $varExprs, $state['localPathVars'], $state['urlSchemeVars']);
                $bypass = $this->findDecodeBypassInExpr($argExpr, $state, $scope, $context);
                if ($isLocalPath || ($bypass !== null && $bypass['reason'] === 'after_check')) {
                    $this->reportDecodeBypassIfPresent($argExpr, 'file_get_contents()', $line, $state, $scope, $target, $context, $findings, $seenKeys);
                }

                if ($isLocalPath) {
                    $src = $this->pathTaintSource($argExpr, $scope, $context, $varExprs);
                    if ($src !== null) {
                        $this->addFindingOnce(
                            $findings,
                            $seenKeys,
                            'sink:' . $line . ':file_get_contents',
                            $target,
                            sprintf('file_get_contents() reads a local file path derived from untrusted input (%s), exposing arbitrary server files via path traversal.', $src),
                            'Use basename() plus realpath() prefix verification against the allowed directory, or look up files by opaque database ID.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                        );
                    }
                }

                return;
            }

            // Single-argument filesystem sinks: file_put_contents, unlink, readfile, fopen, file, readgzfile, parse_ini_file, highlight_file, show_source
            $argExpr = $args[0]->value;
            if (
                $fn === 'file_put_contents'
                || $fn === 'unlink'
                || in_array($fn, self::READ_FILE_SINKS, true)
            ) {
                if ($this->isSafeRealpathExpr($argExpr, $state['safeRealpathVars'])) {
                    return;
                }
                if (in_array($fn, ['file', 'fopen'], true) && $this->hasExplicitNetworkUrlScheme($argExpr, $varExprs, $state['networkUrlSchemeVars'])) {
                    return;
                }

                $this->reportDecodeBypassIfPresent($argExpr, $fn . '()', $line, $state, $scope, $target, $context, $findings, $seenKeys);

                $src = $this->pathTaintSource($argExpr, $scope, $context, $varExprs);
                if ($src === null) {
                    return;
                }

                if ($fn === 'file_put_contents') {
                    $this->addFindingOnce(
                        $findings,
                        $seenKeys,
                        'sink:' . $line . ':' . $fn,
                        $target,
                        sprintf('file_put_contents() writes to a path derived from untrusted input (%s), enabling arbitrary file write and potential RCE (CWE-94).', $src),
                        'Generate server-controlled filenames (e.g. UUIDs) in a non-executable directory outside webroot and verify realpath() containment.',
                        $line,
                        $target->lineAt($line),
                        Severity::critical(),
                    );
                } elseif ($fn === 'unlink') {
                    $this->addFindingOnce(
                        $findings,
                        $seenKeys,
                        'sink:' . $line . ':' . $fn,
                        $target,
                        sprintf('unlink() deletes a filesystem path derived from untrusted input (%s), enabling arbitrary file deletion via path traversal.', $src),
                        'Validate filenames against a strict allowlist/ID lookup and confirm realpath() remains inside the intended directory.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                } else {
                    $this->addFindingOnce(
                        $findings,
                        $seenKeys,
                        'sink:' . $line . ':' . $fn,
                        $target,
                        sprintf('%s() reads a file path derived from untrusted input (%s), exposing arbitrary server files via path traversal.', $fn, $src),
                        'Use basename() plus realpath() prefix verification against the allowed storage directory, or look up files by opaque database ID.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                }
            }

            return;
        }

        // 4. Object instantiation: new SplFileObject($tainted) / new \SplFileObject($tainted)
        if ($node instanceof New_) {
            if (method_exists($node, 'isFirstClassCallable') && $node->isFirstClassCallable()) {
                return;
            }
            $args = $node->getArgs();
            foreach ($args as $arg) {
                $this->inspectExpr($arg->value, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
            }
            if (!$node->class instanceof Name || !isset($args[0])) {
                return;
            }
            if (strtolower($node->class->getLast()) !== 'splfileobject') {
                return;
            }
            $argExpr = $args[0]->value;
            if ($this->isSafeRealpathExpr($argExpr, $state['safeRealpathVars'])) {
                return;
            }
            $line = $node->getStartLine();
            $this->reportDecodeBypassIfPresent($argExpr, 'new SplFileObject()', $line, $state, $scope, $target, $context, $findings, $seenKeys);

            $src = $this->pathTaintSource($argExpr, $scope, $context, $state['varExprs']);
            if ($src !== null) {
                $this->addFindingOnce(
                    $findings,
                    $seenKeys,
                    'sink:' . $line . ':splfileobject',
                    $target,
                    sprintf('new SplFileObject() opens a filesystem path derived from untrusted input (%s), exposing arbitrary server files via path traversal.', $src),
                    'Use basename() and verify realpath($fullPath) starts with realpath($baseDir) . DIRECTORY_SEPARATOR before opening SplFileObject.',
                    $line,
                    $target->lineAt($line),
                    Severity::high(),
                );
            }

            return;
        }

        // 5. Laravel File facade static calls (File::get, sharedGet, lines, delete, put, append, copy, move)
        if ($node instanceof StaticCall) {
            if (method_exists($node, 'isFirstClassCallable') && $node->isFirstClassCallable()) {
                return;
            }
            $args = $node->getArgs();
            foreach ($args as $arg) {
                $this->inspectExpr($arg->value, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
            }
            if (!$node->class instanceof Name || !$node->name instanceof Identifier || $args === []) {
                return;
            }
            if (!$this->isLaravelFileFacade($node->class)) {
                return;
            }

            $method = strtolower($node->name->toString());
            $line = $node->getStartLine();

            if (in_array($method, ['copy', 'move'], true)) {
                $taintedRoles = [];
                $firstSrc = null;
                foreach ([0 => 'source', 1 => 'destination'] as $idx => $role) {
                    if (!isset($args[$idx])) {
                        continue;
                    }
                    $argExpr = $args[$idx]->value;
                    if ($this->isSafeRealpathExpr($argExpr, $state['safeRealpathVars'])) {
                        continue;
                    }
                    $this->reportDecodeBypassIfPresent($argExpr, 'File::' . $node->name->toString() . '()', $line, $state, $scope, $target, $context, $findings, $seenKeys);
                    $src = $this->pathTaintSource($argExpr, $scope, $context, $state['varExprs']);
                    if ($src !== null) {
                        $taintedRoles[] = $role;
                        if ($firstSrc === null) {
                            $firstSrc = $src;
                        }
                    }
                }
                if ($taintedRoles !== [] && $firstSrc !== null) {
                    $this->addFindingOnce(
                        $findings,
                        $seenKeys,
                        'sink:' . $line . ':file_' . $method,
                        $target,
                        sprintf('File::%s() operates on a %s path derived from untrusted input (%s), enabling path traversal.', $node->name->toString(), implode(' and ', $taintedRoles), $firstSrc),
                        'Validate paths with basename() and verify realpath() containment inside the allowed directory.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                }

                return;
            }

            if (in_array($method, ['get', 'sharedget', 'lines', 'delete', 'put', 'append'], true)) {
                $argExpr = $args[0]->value;
                if ($this->isSafeRealpathExpr($argExpr, $state['safeRealpathVars'])) {
                    return;
                }
                $label = 'File::' . $node->name->toString() . '()';
                $this->reportDecodeBypassIfPresent($argExpr, $label, $line, $state, $scope, $target, $context, $findings, $seenKeys);

                $src = $this->pathTaintSource($argExpr, $scope, $context, $state['varExprs']);
                if ($src !== null) {
                    $isWrite = in_array($method, ['put', 'append'], true);
                    $action = $isWrite ? 'writes to' : ($method === 'delete' ? 'deletes' : 'reads');
                    $this->addFindingOnce(
                        $findings,
                        $seenKeys,
                        'sink:' . $line . ':file_' . $method,
                        $target,
                        sprintf('%s %s a filesystem path derived from untrusted input (%s), enabling path traversal.', $label, $action, $src),
                        $isWrite
                            ? 'Generate server-controlled filenames outside webroot and verify realpath() containment inside the allowed storage directory.'
                            : 'Use basename() plus realpath() prefix verification against the allowed directory, or look up files by opaque database ID.',
                        $line,
                        $target->lineAt($line),
                        $isWrite ? Severity::critical() : Severity::high(),
                    );
                }
            }

            return;
        }

        // 6. Laravel response()->download($path) / response()->file($path) (Storage::* is owned by CloudStorageSecurityRule)
        if ($node instanceof MethodCall) {
            if (method_exists($node, 'isFirstClassCallable') && $node->isFirstClassCallable()) {
                return;
            }
            $this->inspectExpr($node->var, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
            $args = $node->getArgs();
            foreach ($args as $arg) {
                $this->inspectExpr($arg->value, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
            }
            if (!$node->name instanceof Identifier || $args === []) {
                return;
            }
            $method = strtolower($node->name->toString());
            if (!in_array($method, ['download', 'file'], true)) {
                return;
            }
            /** @var array<string, Expr> $varExprs */
            $varExprs = $state['varExprs'];
            if (!$this->isResponseReceiver($node->var, $varExprs)) {
                return;
            }

            $argExpr = $args[0]->value;
            if ($this->isSafeRealpathExpr($argExpr, $state['safeRealpathVars'])) {
                return;
            }

            $line = $node->name->getStartLine();
            $lineText = (string) $target->lineAt($line);
            $this->reportDecodeBypassIfPresent($argExpr, 'response()->' . $node->name->toString() . '()', $line, $state, $scope, $target, $context, $findings, $seenKeys);

            $src = $this->pathTaintSource($argExpr, $scope, $context, $varExprs);
            if ($src !== null) {
                $this->addFindingOnce(
                    $findings,
                    $seenKeys,
                    'sink:' . $line . ':response_' . $method,
                    $target,
                    sprintf('response()->%s() serves a path built from untrusted input (%s) without verified realpath containment (path traversal).', $node->name->toString(), $src),
                    'Look up files by database ID or validate with basename() and verify realpath($fullPath) starts with realpath($baseDir) . DIRECTORY_SEPARATOR.',
                    $line,
                    $lineText,
                    Severity::high(),
                );
            }

            return;
        }

        $this->inspectSubNodes($node, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function inspectSubNodes(
        Node $node,
        array &$state,
        array $scope,
        ScanTarget $target,
        ScanContext $context,
        array &$findings,
        array &$seenKeys,
        bool $inLoop
    ): void {
        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $this->inspectExpr($sub, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->inspectExpr($item, $state, $scope, $target, $context, $findings, $seenKeys, $inLoop);
                    }
                }
            }
        }
    }

    /**
     * Updates flow-sensitive realpath, path-check, and decode tracking for a variable assignment.
     *
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     */
    private function recordAssignment(Assign $assign, array &$state, array $scope, ScanContext $context): void
    {
        if (!$assign->var instanceof Variable || !is_string($assign->var->name)) {
            return;
        }

        $vName = $assign->var->name;
        $rhs = $assign->expr;

        // Evaluate local-path and URL-scheme flags BEFORE overwriting $state['varExprs'][$vName]
        // so self-reassignments like `$path = $path . '/' . $_GET['file']` do not recurse infinitely.
        $isUrlScheme = $this->hasExplicitUrlScheme($rhs, $state['varExprs'], $state['urlSchemeVars']);
        $isNetworkUrlScheme = $this->hasExplicitNetworkUrlScheme($rhs, $state['varExprs'], $state['networkUrlSchemeVars']);
        $isLocalPath = !$isUrlScheme && $this->looksLikeLocalFilePath(
            $rhs,
            $state['varExprs'],
            $state['localPathVars'],
            $state['urlSchemeVars']
        );
        $isStrongLocalPath = !$isUrlScheme && $this->looksLikeStrongFilesystemPath(
            $rhs,
            $state['varExprs'],
            $state['strongLocalPathVars'],
            $state['urlSchemeVars']
        );

        $state['varExprs'][$vName] = $rhs;

        if ($isUrlScheme) {
            $state['urlSchemeVars'][$vName] = true;
        } else {
            unset($state['urlSchemeVars'][$vName]);
        }

        if ($isNetworkUrlScheme) {
            $state['networkUrlSchemeVars'][$vName] = true;
        } else {
            unset($state['networkUrlSchemeVars'][$vName]);
        }

        if ($isLocalPath) {
            $state['localPathVars'][$vName] = true;
            unset($state['nonLocalPathVars'][$vName]);
        } else {
            unset($state['localPathVars'][$vName]);
            $state['nonLocalPathVars'][$vName] = true;
        }

        if ($isStrongLocalPath) {
            $state['strongLocalPathVars'][$vName] = true;
            unset($state['nonStrongLocalPathVars'][$vName]);
        } else {
            unset($state['strongLocalPathVars'][$vName]);
            $state['nonStrongLocalPathVars'][$vName] = true;
        }

        $isRealpath = $this->isRealpathCanonicalized($rhs, $state['realpathVars']);
        $isSafeRealpath = $this->isSafeRealpathExpr($rhs, $state['safeRealpathVars']);

        $unwrapped = $this->unwrapTrivial($rhs);

        // 1. `$v = basename($inner)` — marks $v as basename-checked (and sanitizes any prior decode)
        if ($this->isBasenameCall($unwrapped)) {
            /** @var FuncCall $unwrapped */
            $bArgs = $unwrapped->getArgs();
            $innerTainted = isset($bArgs[0]) && $this->isExprPathTaintedOrTracked($bArgs[0]->value, $state, $scope, $context);
            unset($state['decodeBypassVars'][$vName], $state['decodedOnceVars'][$vName]);
            if ($innerTainted) {
                $state['pathCheckedVars'][$vName] = ['kind' => 'basename', 'tainted' => true];
            } else {
                unset($state['pathCheckedVars'][$vName]);
            }
        } elseif ($this->isDecodeCall($unwrapped)) {
            // 2. `$v = urldecode(...)` / `rawurldecode(...)`
            /** @var FuncCall $unwrapped */
            $dArgs = $unwrapped->getArgs();
            $bypass = $this->analyzeDecodeCall($unwrapped, $state, $scope, $context);
            if ($bypass !== null) {
                $state['decodeBypassVars'][$vName] = $bypass;
                unset($state['decodedOnceVars'][$vName], $state['pathCheckedVars'][$vName]);
            } elseif (isset($dArgs[0]) && $context->taintAnalyzer->taintSourceForScope($dArgs[0]->value, $scope, TaintState::PATH) !== null) {
                $state['decodedOnceVars'][$vName] = [
                    'fn' => strtolower($unwrapped->name instanceof Name ? $unwrapped->name->toString() : 'urldecode'),
                    'line' => $unwrapped->getStartLine(),
                ];
                unset($state['decodeBypassVars'][$vName], $state['pathCheckedVars'][$vName]);
            } else {
                unset($state['decodeBypassVars'][$vName], $state['decodedOnceVars'][$vName], $state['pathCheckedVars'][$vName]);
            }
        } else {
            // 3. Propagate decodeBypass / decodedOnce / pathChecked across derived expressions
            $bypass = $this->findDecodeBypassInExpr($rhs, $state, $scope, $context);
            if ($bypass !== null) {
                $state['decodeBypassVars'][$vName] = $bypass;
            } else {
                unset($state['decodeBypassVars'][$vName]);
            }

            $decodedOnce = $this->findDecodedOnceInExpr($rhs, $state, $scope, $context);
            if ($decodedOnce !== null) {
                $state['decodedOnceVars'][$vName] = $decodedOnce;
            } else {
                unset($state['decodedOnceVars'][$vName]);
            }

            $inheritedCheck = $this->inheritedPathCheck($rhs, $state['pathCheckedVars']);
            if ($inheritedCheck !== null) {
                $state['pathCheckedVars'][$vName] = $inheritedCheck;
            } else {
                unset($state['pathCheckedVars'][$vName]);
            }
        }

        if ($isRealpath) {
            $state['realpathVars'][$vName] = true;
        } else {
            unset($state['realpathVars'][$vName]);
        }

        if ($isSafeRealpath) {
            $state['safeRealpathVars'][$vName] = true;
        } else {
            unset($state['safeRealpathVars'][$vName]);
        }
    }

    /**
     * Records standalone guard calls like `abort_unless($real !== false && str_starts_with($real, $base . '/'), 403)`.
     *
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     */
    private function applyGuardCallEffects(Expr $expr, array &$state, array $scope, ScanContext $context): void
    {
        $unwrapped = $this->unwrapTrivial($expr);
        if (!$unwrapped instanceof FuncCall || !$unwrapped->name instanceof Name) {
            return;
        }
        if (method_exists($unwrapped, 'isFirstClassCallable') && $unwrapped->isFirstClassCallable()) {
            return;
        }

        $fn = strtolower($unwrapped->name->toString());
        $args = $unwrapped->getArgs();
        if (!isset($args[0])) {
            return;
        }

        if (in_array($fn, ['abort_unless', 'throw_unless'], true)) {
            foreach ($this->extractSafeRealpathCheckedVars($args[0]->value, false, $state, $scope, $context) as $v) {
                $state['safeRealpathVars'][$v] = true;
            }
        } elseif (in_array($fn, ['abort_if', 'throw_if'], true)) {
            foreach ($this->extractSafeRealpathCheckedVars($args[0]->value, true, $state, $scope, $context) as $v) {
                $state['safeRealpathVars'][$v] = true;
            }
        }
    }

    /**
     * Records variables undergoing dot-dot validation (`str_contains($v, '..')`, `strpos($v, '..')`,
     * or `preg_match('/\.\./', $v)`) so subsequent `urldecode()` / `rawurldecode()` calls are flagged.
     *
     * @param list<Node\Arg> $args
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     */
    private function recordPathCheckFromCall(string $fn, array $args, array &$state, array $scope, ScanContext $context): void
    {
        /** @var array<string, Expr> $varExprs */
        $varExprs = $state['varExprs'];

        if (in_array($fn, self::DOTDOT_CHECK_FUNCTIONS, true) && count($args) >= 2) {
            $needle = $this->resolveStringValue($args[1]->value, $varExprs);
            if ($needle !== null && $this->isDotDotTraversalNeedle($needle)) {
                foreach ($this->extractVariableNames($args[0]->value) as $vName) {
                    if ($this->isExprPathTaintedOrTracked($args[0]->value, $state, $scope, $context)) {
                        $state['pathCheckedVars'][$vName] = ['kind' => $fn, 'tainted' => true];
                    }
                }
            }

            return;
        }

        if ($fn === 'preg_match' && count($args) >= 2) {
            $pattern = $this->resolveStringValue($args[0]->value, $varExprs);
            if ($pattern !== null && $this->regexMatchesDotDot($pattern)) {
                foreach ($this->extractVariableNames($args[1]->value) as $vName) {
                    if ($this->isExprPathTaintedOrTracked($args[1]->value, $state, $scope, $context)) {
                        $state['pathCheckedVars'][$vName] = ['kind' => 'preg_match', 'tainted' => true];
                    }
                }
            }
        }
    }

    /**
     * Checks `str_starts_with($candidate, $baseDir)` or `strpos($candidate, $baseDir) === 0`
     * when `$candidate` is derived from untrusted PATH input without canonicalizing via `realpath()` first.
     *
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function checkUnresolvedContainment(
        FuncCall $call,
        string $fnLabel,
        array $state,
        array $scope,
        ScanTarget $target,
        ScanContext $context,
        array &$findings,
        array &$seenKeys
    ): void {
        if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
            return;
        }
        $args = $call->getArgs();
        if (count($args) < 2) {
            return;
        }

        $candidate = $args[0]->value;
        $baseDir = $args[1]->value;
        /** @var array<string, Expr> $varExprs */
        $varExprs = $state['varExprs'];

        // Safe if canonicalized via realpath()
        if ($this->isRealpathCanonicalized($candidate, $state['realpathVars'])) {
            return;
        }

        // Candidate must carry untrusted PATH taint
        $src = $this->pathTaintSource($candidate, $scope, $context, $varExprs);
        if ($src === null) {
            return;
        }

        if (
            !$this->looksLikeFilesystemContainment(
                $candidate,
                $baseDir,
                $varExprs,
                $state['strongLocalPathVars'],
                $state['urlSchemeVars'],
                $state['sinkVars']
            )
        ) {
            return;
        }

        $line = $call->getStartLine();
        $this->addFindingOnce(
            $findings,
            $seenKeys,
            'unresolved_containment:' . $line . ':' . $fnLabel,
            $target,
            sprintf(
                'Prefix containment check %s() validates an uncanonicalized path derived from untrusted input (%s) without calling realpath() first, allowing unresolved ".." segments to satisfy the prefix check while escaping the base directory.',
                $fnLabel,
                $src
            ),
            'Resolve both paths first: `$real = realpath($fullPath); $realBase = realpath($baseDir); if ($real !== false && $realBase !== false && str_starts_with($real, $realBase . DIRECTORY_SEPARATOR))`.',
            $line,
            $target->lineAt($line),
            Severity::high(),
        );
    }

    /**
     * Emits a High severity finding when a file sink receives input decoded after validation
     * or double-decoded from untrusted input.
     *
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function reportDecodeBypassIfPresent(
        Expr $sinkArg,
        string $sinkLabel,
        int $sinkLine,
        array $state,
        array $scope,
        ScanTarget $target,
        ScanContext $context,
        array &$findings,
        array &$seenKeys
    ): void {
        $bypass = $this->findDecodeBypassInExpr($sinkArg, $state, $scope, $context);
        if ($bypass === null) {
            return;
        }

        $reportLine = $bypass['line'] > 0 ? $bypass['line'] : $sinkLine;
        $key = 'decode_bypass:' . $bypass['reason'] . ':' . $reportLine;

        if ($bypass['reason'] === 'double_decode') {
            $detail = sprintf(
                'Double URL-decoding via %s() on untrusted input flowing to %s allows double-encoded traversal sequences (e.g. %%252e%%252e%%252f) to bypass path checks.',
                $bypass['fn'],
                $sinkLabel
            );
            $fix = 'Never double-decode user-supplied paths; decode at most once before validation and enforce realpath() containment inside the base directory (or use basename()).';
        } else {
            $checkDesc = $bypass['checkKind'] !== null ? ($bypass['checkKind'] . '()') : 'path';
            $detail = sprintf(
                '%s() decodes a path value AFTER %s validation before reaching %s, allowing percent-encoded or double-encoded sequences (e.g. %%2e%%2e%%2f) to bypass the check.',
                $bypass['fn'],
                $checkDesc,
                $sinkLabel
            );
            $fix = 'Decode input ONCE BEFORE validation, then canonicalize with realpath() and verify the resolved path starts with realpath($baseDir) . DIRECTORY_SEPARATOR.';
        }

        $this->addFindingOnce(
            $findings,
            $seenKeys,
            $key,
            $target,
            $detail,
            $fix,
            $reportLine,
            $target->lineAt($reportLine),
            Severity::high(),
        );
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     * @return array{reason: string, fn: string, line: int, checkKind: ?string}|null
     */
    private function analyzeDecodeCall(FuncCall $call, array $state, array $scope, ScanContext $context): ?array
    {
        if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
            return null;
        }
        $args = $call->getArgs();
        if (!isset($args[0])) {
            return null;
        }

        $fn = $call->name instanceof Name ? strtolower($call->name->toString()) : 'urldecode';
        $arg = $this->unwrapTrivial($args[0]->value);
        $line = $call->getStartLine();

        // Inline decode-after-basename: urldecode(basename($tainted))
        if ($this->isBasenameCall($arg)) {
            /** @var FuncCall $arg */
            $bArgs = $arg->getArgs();
            if (isset($bArgs[0]) && $this->isExprPathTaintedOrTracked($bArgs[0]->value, $state, $scope, $context)) {
                return [
                    'reason' => 'after_check',
                    'fn' => $fn,
                    'line' => $line,
                    'checkKind' => 'basename',
                ];
            }
        }

        // Inline double-decode: urldecode(urldecode($tainted)) / rawurldecode(urldecode($tainted))
        if ($this->isDecodeCall($arg)) {
            /** @var FuncCall $arg */
            $innerArgs = $arg->getArgs();
            if (isset($innerArgs[0]) && $this->isExprPathTaintedOrTracked($innerArgs[0]->value, $state, $scope, $context)) {
                return [
                    'reason' => 'double_decode',
                    'fn' => $fn,
                    'line' => $line,
                    'checkKind' => null,
                ];
            }
        }

        // Variable previously validated with str_contains/strpos/preg_match/basename
        foreach ($this->extractVariableNames($arg) as $vName) {
            if (isset($state['pathCheckedVars'][$vName]) && !empty($state['pathCheckedVars'][$vName]['tainted'])) {
                return [
                    'reason' => 'after_check',
                    'fn' => $fn,
                    'line' => $line,
                    'checkKind' => (string) $state['pathCheckedVars'][$vName]['kind'],
                ];
            }
            if (isset($state['decodeBypassVars'][$vName])) {
                return $state['decodeBypassVars'][$vName];
            }
            if (isset($state['decodedOnceVars'][$vName])) {
                return [
                    'reason' => 'double_decode',
                    'fn' => $fn,
                    'line' => $line,
                    'checkKind' => null,
                ];
            }
        }

        return null;
    }

    /**
     * Recursively inspects an expression for a decode-after-check or double-decode bypass,
     * stopping at any outer basename() sanitizer that happens AFTER decoding.
     *
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     * @return array{reason: string, fn: string, line: int, checkKind: ?string}|null
     */
    private function findDecodeBypassInExpr(Expr $expr, array $state, array $scope, ScanContext $context, int $depth = 0): ?array
    {
        if ($depth > 8) {
            return null;
        }

        $unwrapped = $this->unwrapTrivial($expr);

        // basename() applied AFTER decoding strips directory separators safely
        if ($this->isBasenameCall($unwrapped)) {
            return null;
        }

        if ($this->isDecodeCall($unwrapped)) {
            /** @var FuncCall $unwrapped */
            $direct = $this->analyzeDecodeCall($unwrapped, $state, $scope, $context);
            if ($direct !== null) {
                return $direct;
            }
        }

        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            if (isset($state['decodeBypassVars'][$unwrapped->name])) {
                return $state['decodeBypassVars'][$unwrapped->name];
            }

            return null;
        }

        if ($unwrapped instanceof Concat) {
            return $this->findDecodeBypassInExpr($unwrapped->left, $state, $scope, $context, $depth + 1)
                ?? $this->findDecodeBypassInExpr($unwrapped->right, $state, $scope, $context, $depth + 1);
        }

        if ($unwrapped instanceof InterpolatedString) {
            foreach ($unwrapped->parts as $part) {
                if ($part instanceof Expr) {
                    $found = $this->findDecodeBypassInExpr($part, $state, $scope, $context, $depth + 1);
                    if ($found !== null) {
                        return $found;
                    }
                }
            }

            return null;
        }

        if ($unwrapped instanceof FuncCall && (!method_exists($unwrapped, 'isFirstClassCallable') || !$unwrapped->isFirstClassCallable())) {
            foreach ($unwrapped->getArgs() as $arg) {
                $found = $this->findDecodeBypassInExpr($arg->value, $state, $scope, $context, $depth + 1);
                if ($found !== null) {
                    return $found;
                }
            }
        }

        if ($unwrapped instanceof Ternary) {
            if ($unwrapped->if !== null) {
                $found = $this->findDecodeBypassInExpr($unwrapped->if, $state, $scope, $context, $depth + 1);
                if ($found !== null) {
                    return $found;
                }
            }

            return $this->findDecodeBypassInExpr($unwrapped->else, $state, $scope, $context, $depth + 1);
        }

        if ($unwrapped instanceof Array_) {
            foreach ($unwrapped->items as $item) {
                if ($item !== null) {
                    $found = $this->findDecodeBypassInExpr($item->value, $state, $scope, $context, $depth + 1);
                    if ($found !== null) {
                        return $found;
                    }
                }
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     * @return array{fn: string, line: int}|null
     */
    private function findDecodedOnceInExpr(Expr $expr, array $state, array $scope, ScanContext $context, int $depth = 0): ?array
    {
        if ($depth > 6) {
            return null;
        }
        $unwrapped = $this->unwrapTrivial($expr);
        if ($this->isBasenameCall($unwrapped)) {
            return null;
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            return $state['decodedOnceVars'][$unwrapped->name] ?? null;
        }
        if ($this->isDecodeCall($unwrapped)) {
            /** @var FuncCall $unwrapped */
            $dArgs = $unwrapped->getArgs();
            if (isset($dArgs[0]) && $context->taintAnalyzer->taintSourceForScope($dArgs[0]->value, $scope, TaintState::PATH) !== null) {
                return [
                    'fn' => strtolower($unwrapped->name instanceof Name ? $unwrapped->name->toString() : 'urldecode'),
                    'line' => $unwrapped->getStartLine(),
                ];
            }
        }
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name) {
            $fn = strtolower($unwrapped->name->toString());
            if (in_array($fn, ['trim', 'ltrim', 'rtrim', 'strtolower', 'strtoupper'], true) && (!method_exists($unwrapped, 'isFirstClassCallable') || !$unwrapped->isFirstClassCallable())) {
                $args = $unwrapped->getArgs();
                if (isset($args[0])) {
                    return $this->findDecodedOnceInExpr($args[0]->value, $state, $scope, $context, $depth + 1);
                }
            }
        }

        return null;
    }

    /**
     * @param array<string, array{kind: string, tainted: bool}> $pathCheckedVars
     * @return array{kind: string, tainted: bool}|null
     */
    private function inheritedPathCheck(Expr $expr, array $pathCheckedVars, int $depth = 0): ?array
    {
        if ($depth > 4) {
            return null;
        }
        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            return $pathCheckedVars[$unwrapped->name] ?? null;
        }
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name) {
            $fn = strtolower($unwrapped->name->toString());
            if (in_array($fn, ['trim', 'ltrim', 'rtrim', 'strtolower', 'strtoupper'], true) && (!method_exists($unwrapped, 'isFirstClassCallable') || !$unwrapped->isFirstClassCallable())) {
                $args = $unwrapped->getArgs();
                if (isset($args[0])) {
                    return $this->inheritedPathCheck($args[0]->value, $pathCheckedVars, $depth + 1);
                }
            }
        }

        return null;
    }

    /**
     * Extracts variable names that are guaranteed to be realpath()-canonicalized AND
     * validated to start with an untainted trailing-separator base directory prefix.
     *
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     * @return list<string>
     */
    private function extractSafeRealpathCheckedVars(
        Expr $cond,
        bool $expectNegated,
        array $state,
        array $scope,
        ScanContext $context
    ): array {
        $vars = [];
        $this->collectSafeRealpathVarsFromCond($cond, $expectNegated, $state, $scope, $context, $vars);

        return array_values(array_unique($vars));
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     * @param list<string> $out
     */
    private function collectSafeRealpathVarsFromCond(
        Expr $cond,
        bool $expectNegated,
        array $state,
        array $scope,
        ScanContext $context,
        array &$out
    ): void {
        if (!$expectNegated) {
            if ($cond instanceof BooleanAnd || $cond instanceof LogicalAnd) {
                $this->collectSafeRealpathVarsFromCond($cond->left, false, $state, $scope, $context, $out);
                $this->collectSafeRealpathVarsFromCond($cond->right, false, $state, $scope, $context, $out);

                return;
            }
            $matched = $this->matchPositiveContainmentCheck($cond, $state, $scope, $context);
            if ($matched !== null) {
                $out[] = $matched;
            }

            return;
        }

        // Negated guard: `$real === false || !str_starts_with($real, $base . DIRECTORY_SEPARATOR)`
        if ($cond instanceof BooleanOr || $cond instanceof LogicalOr) {
            $this->collectSafeRealpathVarsFromCond($cond->left, true, $state, $scope, $context, $out);
            $this->collectSafeRealpathVarsFromCond($cond->right, true, $state, $scope, $context, $out);

            return;
        }

        if ($cond instanceof BooleanNot) {
            $this->collectSafeRealpathVarsFromCond($cond->expr, false, $state, $scope, $context, $out);

            return;
        }

        // `str_starts_with($real, $base . '/') === false` or `strpos($real, $base . '/') !== 0`
        if ($cond instanceof Identical || $cond instanceof Equal) {
            $call = $this->extractFalseComparisonCall($cond);
            if ($call !== null) {
                $matched = $this->matchPositiveContainmentCheck($call, $state, $scope, $context);
                if ($matched !== null) {
                    $out[] = $matched;
                }
            }

            return;
        }

        if ($cond instanceof NotIdentical || $cond instanceof NotEqual) {
            $strposCall = $this->extractStrposZeroComparison($cond);
            if ($strposCall !== null) {
                $matched = $this->matchContainmentArgs($strposCall, $state, $scope, $context);
                if ($matched !== null) {
                    $out[] = $matched;
                }
            }
        }
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     */
    private function matchPositiveContainmentCheck(Expr $expr, array $state, array $scope, ScanContext $context): ?string
    {
        if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'str_starts_with') {
            return $this->matchContainmentArgs($expr, $state, $scope, $context);
        }

        if ($expr instanceof Identical || $expr instanceof Equal) {
            $strposCall = $this->extractStrposZeroComparison($expr);
            if ($strposCall !== null) {
                return $this->matchContainmentArgs($strposCall, $state, $scope, $context);
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     */
    private function matchContainmentArgs(FuncCall $call, array $state, array $scope, ScanContext $context): ?string
    {
        if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
            return null;
        }
        $args = $call->getArgs();
        if (count($args) < 2) {
            return null;
        }

        $cand = $this->unwrapTrivial($args[0]->value);
        $base = $args[1]->value;
        /** @var array<string, Expr> $varExprs */
        $varExprs = $state['varExprs'];

        if (!$cand instanceof Variable || !is_string($cand->name)) {
            return null;
        }
        if (empty($state['realpathVars'][$cand->name])) {
            return null;
        }
        // Must have trailing "/" or DIRECTORY_SEPARATOR to prevent sibling-directory traversal
        if (!$this->endsWithPathSeparator($base, $varExprs)) {
            return null;
        }
        // Base directory prefix itself must be untainted
        if ($context->taintAnalyzer->taintSourceForScope($base, $scope, TaintState::PATH) !== null) {
            return null;
        }

        return $cand->name;
    }

    private function extractFalseComparisonCall(BinaryOp $op): ?FuncCall
    {
        if ($this->isFalseConst($op->right) && $op->left instanceof FuncCall) {
            return $op->left;
        }
        if ($this->isFalseConst($op->left) && $op->right instanceof FuncCall) {
            return $op->right;
        }

        return null;
    }

    private function isFalseConst(Expr $expr): bool
    {
        return $expr instanceof ConstFetch && strtolower($expr->name->toString()) === 'false';
    }

    private function extractStrposZeroComparison(BinaryOp $op): ?FuncCall
    {
        if ($op->left instanceof FuncCall && $op->left->name instanceof Name && strtolower($op->left->name->toString()) === 'strpos' && $op->right instanceof Int_ && $op->right->value === 0) {
            return $op->left;
        }
        if ($op->right instanceof FuncCall && $op->right->name instanceof Name && strtolower($op->right->name->toString()) === 'strpos' && $op->left instanceof Int_ && $op->left->value === 0) {
            return $op->right;
        }

        return null;
    }

    /**
     * @param array<string, bool> $realpathVars
     */
    private function isRealpathCanonicalized(Expr $expr, array $realpathVars, int $depth = 0): bool
    {
        if ($depth > 5) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);

        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            return !empty($realpathVars[$unwrapped->name]);
        }

        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name) {
            if (method_exists($unwrapped, 'isFirstClassCallable') && $unwrapped->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($unwrapped->name->toString());
            if ($fn === 'realpath') {
                return true;
            }
            $args = $unwrapped->getArgs();
            if (in_array($fn, ['rtrim', 'trim'], true) && isset($args[0])) {
                return $this->isRealpathCanonicalized($args[0]->value, $realpathVars, $depth + 1);
            }
            if ($fn === 'str_replace' && isset($args[2])) {
                return $this->isRealpathCanonicalized($args[2]->value, $realpathVars, $depth + 1);
            }
        }

        return false;
    }

    /**
     * @param array<string, bool> $safeRealpathVars
     */
    private function isSafeRealpathExpr(Expr $expr, array $safeRealpathVars, int $depth = 0): bool
    {
        if ($depth > 4) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            return !empty($safeRealpathVars[$unwrapped->name]);
        }
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name) {
            if (method_exists($unwrapped, 'isFirstClassCallable') && $unwrapped->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($unwrapped->name->toString());
            $args = $unwrapped->getArgs();
            if (in_array($fn, ['rtrim', 'trim'], true) && isset($args[0])) {
                return $this->isSafeRealpathExpr($args[0]->value, $safeRealpathVars, $depth + 1);
            }
            if ($fn === 'str_replace' && isset($args[2])) {
                return $this->isSafeRealpathExpr($args[2]->value, $safeRealpathVars, $depth + 1);
            }
        }

        return false;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function endsWithPathSeparator(Expr $expr, array $varExprs, int $depth = 0, array $visitedVars = []): bool
    {
        if ($depth > 5) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);

        if ($unwrapped instanceof String_) {
            return str_ends_with($unwrapped->value, '/') || str_ends_with($unwrapped->value, '\\');
        }
        if ($unwrapped instanceof ConstFetch && strtoupper($unwrapped->name->toString()) === 'DIRECTORY_SEPARATOR') {
            return true;
        }
        if ($unwrapped instanceof Concat) {
            return $this->endsWithPathSeparator($unwrapped->right, $varExprs, $depth + 1, $visitedVars);
        }
        if ($unwrapped instanceof InterpolatedString && $unwrapped->parts !== []) {
            $last = $unwrapped->parts[count($unwrapped->parts) - 1];
            if ($last instanceof InterpolatedStringPart) {
                return str_ends_with($last->value, '/') || str_ends_with($last->value, '\\');
            }
            if ($last instanceof Expr) {
                return $this->endsWithPathSeparator($last, $varExprs, $depth + 1, $visitedVars);
            }
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name) && isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
            $visitedVars[$unwrapped->name] = true;

            return $this->endsWithPathSeparator($varExprs[$unwrapped->name], $varExprs, $depth + 1, $visitedVars);
        }

        return false;
    }

    /**
     * Returns true when a file_get_contents() argument targets a local filesystem path
     * (e.g. `__DIR__`, `__FILE__`, `DIRECTORY_SEPARATOR`, `storage_path()`, `base_path()`, `public_path()`,
     * `resource_path()`, `app_path()`, `config_path()`, `dirname()`, `realpath()`, `sys_get_temp_dir()`,
     * or a local path string prefix like `'/'`, `'./'`, `'../'`, `'uploads/'`) and NOT an explicit URL scheme.
     *
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $localPathVars
     * @param array<string, bool> $urlSchemeVars
     * @param array<string, bool> $visitedVars
     */
    private function looksLikeLocalFilePath(
        Expr $expr,
        array $varExprs,
        array $localPathVars = [],
        array $urlSchemeVars = [],
        int $depth = 0,
        array $visitedVars = []
    ): bool {
        if ($depth > 6) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);

        if ($this->hasExplicitUrlScheme($unwrapped, $varExprs, $urlSchemeVars)) {
            return false;
        }

        if ($unwrapped instanceof MagicDir || $unwrapped instanceof MagicFile) {
            return true;
        }
        if ($unwrapped instanceof ConstFetch && strtoupper($unwrapped->name->toString()) === 'DIRECTORY_SEPARATOR') {
            return true;
        }
        if ($unwrapped instanceof String_) {
            return $this->stringPrefixLooksLikeLocalPath($unwrapped->value);
        }
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name) {
            if (method_exists($unwrapped, 'isFirstClassCallable') && $unwrapped->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($unwrapped->name->toString());
            if (in_array($fn, self::LOCAL_PATH_HELPERS, true)) {
                return true;
            }
            $args = $unwrapped->getArgs();
            if ($fn === 'sprintf' && isset($args[0]) && $args[0]->value instanceof String_) {
                $fmt = $args[0]->value->value;
                $pos = strpos($fmt, '%');
                $prefix = $pos === false ? $fmt : substr($fmt, 0, $pos);

                return $this->stringPrefixLooksLikeLocalPath($prefix);
            }
            if (in_array($fn, ['implode', 'join'], true) && isset($args[0])) {
                if ($args[0]->value instanceof ConstFetch && strtoupper($args[0]->value->name->toString()) === 'DIRECTORY_SEPARATOR') {
                    return true;
                }
            }
            if (in_array($fn, ['rtrim', 'ltrim', 'trim'], true) && isset($args[0])) {
                return $this->looksLikeLocalFilePath($args[0]->value, $varExprs, $localPathVars, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }
        if ($unwrapped instanceof Concat) {
            if ($this->looksLikeLocalFilePath($unwrapped->left, $varExprs, $localPathVars, $urlSchemeVars, $depth + 1, $visitedVars)) {
                return true;
            }
            if ($this->containsDirectorySeparatorConst($unwrapped->right)) {
                return true;
            }

            return false;
        }
        if ($unwrapped instanceof InterpolatedString && $unwrapped->parts !== []) {
            $first = $unwrapped->parts[0];
            if ($first instanceof InterpolatedStringPart) {
                return $this->stringPrefixLooksLikeLocalPath($first->value);
            }
            if ($first instanceof Expr) {
                return $this->looksLikeLocalFilePath($first, $varExprs, $localPathVars, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            if (!empty($localPathVars[$unwrapped->name])) {
                return true;
            }
            if (isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
                $visitedVars[$unwrapped->name] = true;

                return $this->looksLikeLocalFilePath($varExprs[$unwrapped->name], $varExprs, $localPathVars, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }

        return false;
    }

    /**
     * Returns true ONLY when an expression carries strong filesystem path evidence:
     * a path helper (`storage_path`, `base_path`, `public_path`, `resource_path`, `app_path`,
     * `config_path`, `dirname`, `realpath`, `sys_get_temp_dir`), `__DIR__`, `__FILE__`,
     * `DIRECTORY_SEPARATOR`, or an OS/filesystem directory prefix (`/var/...`, `/srv/...`,
     * `/tmp/...`, `/home/...`, `/etc/...`, `/opt/...`, `/data/...`, `/uploads/...`, `/storage/...`,
     * `./sub/`, `../sub/`, or Windows drive path). Excludes web route prefixes like `/dashboard/`,
     * `/app/`, `/admin/`, `blog/`.
     *
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $strongLocalPathVars
     * @param array<string, bool> $urlSchemeVars
     * @param array<string, bool> $visitedVars
     */
    private function looksLikeStrongFilesystemPath(
        Expr $expr,
        array $varExprs,
        array $strongLocalPathVars = [],
        array $urlSchemeVars = [],
        int $depth = 0,
        array $visitedVars = []
    ): bool {
        if ($depth > 6) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);

        if ($this->hasExplicitUrlScheme($unwrapped, $varExprs, $urlSchemeVars)) {
            return false;
        }

        if ($unwrapped instanceof MagicDir || $unwrapped instanceof MagicFile) {
            return true;
        }
        if ($unwrapped instanceof ConstFetch && strtoupper($unwrapped->name->toString()) === 'DIRECTORY_SEPARATOR') {
            return true;
        }
        if ($unwrapped instanceof String_) {
            return $this->stringLooksLikeStrongOsPath($unwrapped->value);
        }
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name) {
            if (method_exists($unwrapped, 'isFirstClassCallable') && $unwrapped->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($unwrapped->name->toString());
            if (in_array($fn, self::LOCAL_PATH_HELPERS, true)) {
                return true;
            }
            $args = $unwrapped->getArgs();
            if ($fn === 'sprintf' && isset($args[0]) && $args[0]->value instanceof String_) {
                $fmt = $args[0]->value->value;
                $pos = strpos($fmt, '%');
                $prefix = $pos === false ? $fmt : substr($fmt, 0, $pos);

                return $this->stringLooksLikeStrongOsPath($prefix);
            }
            if (in_array($fn, ['implode', 'join'], true) && isset($args[0])) {
                if ($args[0]->value instanceof ConstFetch && strtoupper($args[0]->value->name->toString()) === 'DIRECTORY_SEPARATOR') {
                    return true;
                }
            }
            if (in_array($fn, ['rtrim', 'ltrim', 'trim'], true) && isset($args[0])) {
                return $this->looksLikeStrongFilesystemPath($args[0]->value, $varExprs, $strongLocalPathVars, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }
        if ($unwrapped instanceof Concat) {
            if ($this->looksLikeStrongFilesystemPath($unwrapped->left, $varExprs, $strongLocalPathVars, $urlSchemeVars, $depth + 1, $visitedVars)) {
                return true;
            }
            if ($this->containsDirectorySeparatorConst($unwrapped->right)) {
                return true;
            }

            return false;
        }
        if ($unwrapped instanceof InterpolatedString && $unwrapped->parts !== []) {
            $first = $unwrapped->parts[0];
            if ($first instanceof InterpolatedStringPart) {
                return $this->stringLooksLikeStrongOsPath($first->value);
            }
            if ($first instanceof Expr) {
                return $this->looksLikeStrongFilesystemPath($first, $varExprs, $strongLocalPathVars, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            if (!empty($strongLocalPathVars[$unwrapped->name])) {
                return true;
            }
            if (isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
                $visitedVars[$unwrapped->name] = true;

                return $this->looksLikeStrongFilesystemPath($varExprs[$unwrapped->name], $varExprs, $strongLocalPathVars, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }

        return false;
    }

    private function stringLooksLikeStrongOsPath(string $raw): bool
    {
        $v = trim($raw);
        if ($v === '' || preg_match('/^(?:[a-z][a-z0-9+.\-]*:\/\/|\/\/)/i', $v) === 1) {
            return false;
        }
        // Windows drive letter path (e.g. C:\uploads\ or C:/data/)
        if (preg_match('/^[A-Za-z]:[\/\\\\]/', $v) === 1) {
            return true;
        }
        // Explicit relative dot-directory path with a subdirectory (e.g. ./uploads/, ../storage/)
        if (preg_match('/^\.\.?[\/\\\\][A-Za-z0-9._-]+/', $v) === 1) {
            return true;
        }

        // Well-known OS / filesystem directory prefixes
        return preg_match('/^\/(?:var|srv|tmp|home|etc|opt|usr|mnt|root|private|users|data|uploads|storage)\//i', $v) === 1;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $urlSchemeVars
     * @param array<string, bool> $visitedVars
     */
    private function hasExplicitUrlScheme(
        Expr $expr,
        array $varExprs,
        array $urlSchemeVars = [],
        int $depth = 0,
        array $visitedVars = []
    ): bool {
        if ($depth > 5) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);

        if ($unwrapped instanceof String_) {
            $v = ltrim($unwrapped->value);

            return preg_match('/^(?:[a-z][a-z0-9+.\-]*:\/\/|\/\/)/i', $v) === 1;
        }
        if ($unwrapped instanceof Concat) {
            return $this->hasExplicitUrlScheme($unwrapped->left, $varExprs, $urlSchemeVars, $depth + 1, $visitedVars);
        }
        if ($unwrapped instanceof InterpolatedString && $unwrapped->parts !== []) {
            $first = $unwrapped->parts[0];
            if ($first instanceof InterpolatedStringPart) {
                return preg_match('/^(?:[a-z][a-z0-9+.\-]*:\/\/|\/\/)/i', ltrim($first->value)) === 1;
            }
            if ($first instanceof Expr) {
                return $this->hasExplicitUrlScheme($first, $varExprs, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name && strtolower($unwrapped->name->toString()) === 'sprintf') {
            if (!method_exists($unwrapped, 'isFirstClassCallable') || !$unwrapped->isFirstClassCallable()) {
                $args = $unwrapped->getArgs();
                if (isset($args[0]) && $args[0]->value instanceof String_) {
                    return preg_match('/^(?:[a-z][a-z0-9+.\-]*:\/\/|\/\/)/i', ltrim($args[0]->value->value)) === 1;
                }
            }
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            if (!empty($urlSchemeVars[$unwrapped->name])) {
                return true;
            }
            if (isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
                $visitedVars[$unwrapped->name] = true;

                return $this->hasExplicitUrlScheme($varExprs[$unwrapped->name], $varExprs, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }

        return false;
    }

    /**
     * Returns true for explicit remote network URL schemes (`http://`, `https://`, `ftp://`, `ftps://`, `//`),
     * leaving local/stream wrappers like `file://` and `php://filter` subject to local traversal/LFI checks.
     *
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $networkUrlSchemeVars
     * @param array<string, bool> $visitedVars
     */
    private function hasExplicitNetworkUrlScheme(
        Expr $expr,
        array $varExprs,
        array $networkUrlSchemeVars = [],
        int $depth = 0,
        array $visitedVars = []
    ): bool {
        if ($depth > 5) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);

        if ($unwrapped instanceof String_) {
            return preg_match('/^(?:(?:https?|ftps?):\/\/|\/\/)/i', ltrim($unwrapped->value)) === 1;
        }
        if ($unwrapped instanceof Concat) {
            return $this->hasExplicitNetworkUrlScheme($unwrapped->left, $varExprs, $networkUrlSchemeVars, $depth + 1, $visitedVars);
        }
        if ($unwrapped instanceof InterpolatedString && $unwrapped->parts !== []) {
            $first = $unwrapped->parts[0];
            if ($first instanceof InterpolatedStringPart) {
                return preg_match('/^(?:(?:https?|ftps?):\/\/|\/\/)/i', ltrim($first->value)) === 1;
            }
            if ($first instanceof Expr) {
                return $this->hasExplicitNetworkUrlScheme($first, $varExprs, $networkUrlSchemeVars, $depth + 1, $visitedVars);
            }
        }
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name && strtolower($unwrapped->name->toString()) === 'sprintf') {
            if (!method_exists($unwrapped, 'isFirstClassCallable') || !$unwrapped->isFirstClassCallable()) {
                $args = $unwrapped->getArgs();
                if (isset($args[0]) && $args[0]->value instanceof String_) {
                    return preg_match('/^(?:(?:https?|ftps?):\/\/|\/\/)/i', ltrim($args[0]->value->value)) === 1;
                }
            }
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            if (!empty($networkUrlSchemeVars[$unwrapped->name])) {
                return true;
            }
            if (isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
                $visitedVars[$unwrapped->name] = true;

                return $this->hasExplicitNetworkUrlScheme($varExprs[$unwrapped->name], $varExprs, $networkUrlSchemeVars, $depth + 1, $visitedVars);
            }
        }

        return false;
    }

    private function stringPrefixLooksLikeLocalPath(string $raw): bool
    {
        $v = trim($raw);
        if ($v === '') {
            return false;
        }
        if (preg_match('/^(?:[a-z][a-z0-9+.\-]*:\/\/|\/\/)/i', $v) === 1) {
            return false;
        }
        if (preg_match('/^[A-Za-z]:[\/\\\\]/', $v) === 1) {
            return true;
        }
        if (
            str_starts_with($v, '/')
            || str_starts_with($v, './')
            || str_starts_with($v, '../')
            || str_starts_with($v, '.\\')
            || str_starts_with($v, '..\\')
        ) {
            return true;
        }

        // Relative local directory prefix like 'uploads/' or 'storage/docs/'
        return preg_match('/^[A-Za-z0-9._-]+(?:[\/\\\\][A-Za-z0-9._-]*)*[\/\\\\]/', $v) === 1;
    }

    private function containsDirectorySeparatorConst(Expr $expr, int $depth = 0): bool
    {
        if ($depth > 4) {
            return false;
        }
        if ($expr instanceof ConstFetch && strtoupper($expr->name->toString()) === 'DIRECTORY_SEPARATOR') {
            return true;
        }
        if ($expr instanceof Concat) {
            return $this->containsDirectorySeparatorConst($expr->left, $depth + 1)
                || $this->containsDirectorySeparatorConst($expr->right, $depth + 1);
        }

        return false;
    }

    /**
     * Determines whether `str_starts_with($candidate, $baseDir)` / `strpos($candidate, $baseDir) === 0`
     * is a filesystem directory containment check rather than a URL/route/redirect/slug/auth/MIME check.
     * Requires real filesystem context: strong filesystem path in candidate or baseDir, OR candidate
     * variable flowing into a filesystem sink in the same scope.
     *
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $strongLocalPathVars
     * @param array<string, bool> $urlSchemeVars
     * @param array<string, bool> $sinkVars
     */
    private function looksLikeFilesystemContainment(
        Expr $candidate,
        Expr $baseDir,
        array $varExprs,
        array $strongLocalPathVars = [],
        array $urlSchemeVars = [],
        array $sinkVars = []
    ): bool {
        if (
            $this->hasExplicitUrlScheme($candidate, $varExprs, $urlSchemeVars)
            || $this->hasExplicitUrlScheme($baseDir, $varExprs, $urlSchemeVars)
        ) {
            return false;
        }

        // Exclude MIME checks like str_starts_with($file->getClientMimeType(), 'image/')
        if ($this->looksLikeMimeExpr($candidate)) {
            return false;
        }

        $resolvedBase = $this->resolveStringValue($baseDir, $varExprs);
        if ($resolvedBase !== null) {
            $trimBase = trim($resolvedBase);
            // Bare '/', './', '..', '../', or MIME prefix like 'image/' are not base-directory containment checks
            if (in_array($trimBase, ['', '/', '\\', '.', '..', './', '../', '.\\', '..\\'], true)) {
                return false;
            }
            if (in_array(strtolower($trimBase), self::MIME_PREFIXES, true)) {
                return false;
            }
            if (preg_match('/^(?:https?:\/\/|\/\/|mailto:|bearer\s)/i', $trimBase) === 1) {
                return false;
            }
        }

        $candIsStrongFs = $this->looksLikeStrongFilesystemPath($candidate, $varExprs, $strongLocalPathVars, $urlSchemeVars);
        $baseIsStrongFs = $this->looksLikeStrongFilesystemPath($baseDir, $varExprs, $strongLocalPathVars, $urlSchemeVars);

        // 1. Candidate is built from a real filesystem path helper, __DIR__/__FILE__, DIRECTORY_SEPARATOR, or OS path
        if (
            $candIsStrongFs
            && (
                $baseIsStrongFs
                || ($resolvedBase === null && !$this->looksLikeNonPathExpr($baseDir, $varExprs))
                || ($resolvedBase !== null && (str_contains($resolvedBase, '/') || str_contains($resolvedBase, '\\')))
            )
        ) {
            return true;
        }

        // Exclude web redirect/URL/route/slug/callback/header candidates unless built from a strong filesystem prefix above
        if ($this->looksLikeNonPathExpr($candidate, $varExprs)) {
            return false;
        }

        // 2. Base directory is a real filesystem path helper, __DIR__/__FILE__, DIRECTORY_SEPARATOR, or OS path
        if ($baseIsStrongFs) {
            return true;
        }

        // 3. Candidate variable flows into a filesystem sink in the same scope and baseDir looks like a directory prefix
        if (
            $this->candidateFlowsToFilesystemSink($candidate, $sinkVars)
            && $this->looksLikeDirectoryPrefix($baseDir, $varExprs, $strongLocalPathVars, $urlSchemeVars, $resolvedBase)
        ) {
            return true;
        }

        return false;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $strongLocalPathVars
     * @param array<string, bool> $urlSchemeVars
     */
    private function looksLikeDirectoryPrefix(
        Expr $baseDir,
        array $varExprs,
        array $strongLocalPathVars,
        array $urlSchemeVars,
        ?string $resolvedBase
    ): bool {
        if ($this->looksLikeStrongFilesystemPath($baseDir, $varExprs, $strongLocalPathVars, $urlSchemeVars)) {
            return true;
        }
        if ($this->endsWithPathSeparator($baseDir, $varExprs) || $this->containsDirectorySeparatorConst($baseDir)) {
            return true;
        }
        if ($resolvedBase !== null && (str_contains($resolvedBase, '/') || str_contains($resolvedBase, '\\'))) {
            return true;
        }

        return $this->exprHasPathVarHint($baseDir);
    }

    /**
     * Pre-collects variable names that flow into a filesystem sink in the current scope
     * (including variables flowing transitively through assignments into a sink argument).
     *
     * @param list<Node> $stmts
     * @return array<string, bool>
     */
    private function collectFilesystemSinkVars(array $stmts): array
    {
        $directSinkVars = [];
        /** @var array<string, list<string>> $varDeps */
        $varDeps = [];
        /** @var array<string, Expr> $localVarExprs */
        $localVarExprs = [];

        foreach ($stmts as $stmt) {
            $this->collectSinkNodes($stmt, $directSinkVars, $varDeps, $localVarExprs);
        }

        $sinkVars = $directSinkVars;
        $queue = array_keys($directSinkVars);
        while ($queue !== []) {
            $curr = array_pop($queue);
            if (!isset($varDeps[$curr])) {
                continue;
            }
            foreach ($varDeps[$curr] as $dep) {
                if (!isset($sinkVars[$dep])) {
                    $sinkVars[$dep] = true;
                    $queue[] = $dep;
                }
            }
        }

        return $sinkVars;
    }

    /**
     * @param array<string, bool> $directSinkVars
     * @param array<string, list<string>> $varDeps
     * @param array<string, Expr> $localVarExprs
     */
    private function collectSinkNodes(Node $node, array &$directSinkVars, array &$varDeps, array &$localVarExprs): void
    {
        if ($node instanceof Closure || $node instanceof ArrowFunction || $node instanceof ClassLike || $node instanceof Function_) {
            return;
        }

        if ($node instanceof Assign && $node->var instanceof Variable && is_string($node->var->name)) {
            $vName = $node->var->name;
            $localVarExprs[$vName] = $node->expr;
            foreach ($this->extractVariableNames($node->expr) as $dep) {
                if ($dep !== $vName) {
                    $varDeps[$vName][] = $dep;
                }
            }
        } elseif (($node instanceof AssignConcat || $node instanceof AssignCoalesce) && $node->var instanceof Variable && is_string($node->var->name)) {
            $vName = $node->var->name;
            foreach ($this->extractVariableNames($node->expr) as $dep) {
                if ($dep !== $vName) {
                    $varDeps[$vName][] = $dep;
                }
            }
        } elseif ($node instanceof Include_) {
            foreach ($this->extractVariableNames($node->expr) as $vName) {
                $directSinkVars[$vName] = true;
            }
        } elseif ($node instanceof FuncCall && $node->name instanceof Name && (!method_exists($node, 'isFirstClassCallable') || !$node->isFirstClassCallable())) {
            $fn = strtolower($node->name->toString());
            $args = $node->getArgs();
            if ($fn === 'file_get_contents' && isset($args[0])) {
                if (!$this->hasExplicitUrlScheme($args[0]->value, $localVarExprs)) {
                    foreach ($this->extractVariableNames($args[0]->value) as $vName) {
                        $directSinkVars[$vName] = true;
                    }
                }
            } elseif (in_array($fn, ['file', 'fopen'], true) && isset($args[0])) {
                if (!$this->hasExplicitNetworkUrlScheme($args[0]->value, $localVarExprs)) {
                    foreach ($this->extractVariableNames($args[0]->value) as $vName) {
                        $directSinkVars[$vName] = true;
                    }
                }
            } elseif (in_array($fn, self::TWO_PATH_SINKS, true) || $fn === 'move_uploaded_file') {
                foreach ([0, 1] as $idx) {
                    if (isset($args[$idx])) {
                        foreach ($this->extractVariableNames($args[$idx]->value) as $vName) {
                            $directSinkVars[$vName] = true;
                        }
                    }
                }
            } elseif (
                ($fn === 'file_put_contents' || $fn === 'unlink' || in_array($fn, self::READ_FILE_SINKS, true))
                && isset($args[0])
            ) {
                foreach ($this->extractVariableNames($args[0]->value) as $vName) {
                    $directSinkVars[$vName] = true;
                }
            }
        } elseif ($node instanceof New_ && $node->class instanceof Name && (!method_exists($node, 'isFirstClassCallable') || !$node->isFirstClassCallable())) {
            $args = $node->getArgs();
            if (strtolower($node->class->getLast()) === 'splfileobject' && isset($args[0])) {
                foreach ($this->extractVariableNames($args[0]->value) as $vName) {
                    $directSinkVars[$vName] = true;
                }
            }
        } elseif ($node instanceof StaticCall && $node->class instanceof Name && $node->name instanceof Identifier && (!method_exists($node, 'isFirstClassCallable') || !$node->isFirstClassCallable())) {
            if ($this->isLaravelFileFacade($node->class)) {
                $method = strtolower($node->name->toString());
                $args = $node->getArgs();
                if (in_array($method, ['copy', 'move'], true)) {
                    foreach ([0, 1] as $idx) {
                        if (isset($args[$idx])) {
                            foreach ($this->extractVariableNames($args[$idx]->value) as $vName) {
                                $directSinkVars[$vName] = true;
                            }
                        }
                    }
                } elseif (in_array($method, ['get', 'sharedget', 'lines', 'delete', 'put', 'append'], true) && isset($args[0])) {
                    foreach ($this->extractVariableNames($args[0]->value) as $vName) {
                        $directSinkVars[$vName] = true;
                    }
                }
            }
        } elseif ($node instanceof MethodCall && $node->name instanceof Identifier && (!method_exists($node, 'isFirstClassCallable') || !$node->isFirstClassCallable())) {
            $method = strtolower($node->name->toString());
            $args = $node->getArgs();
            if (in_array($method, ['download', 'file'], true) && isset($args[0]) && $this->isResponseReceiver($node->var, $localVarExprs)) {
                foreach ($this->extractVariableNames($args[0]->value) as $vName) {
                    $directSinkVars[$vName] = true;
                }
            }
        }

        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $this->collectSinkNodes($sub, $directSinkVars, $varDeps, $localVarExprs);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->collectSinkNodes($item, $directSinkVars, $varDeps, $localVarExprs);
                    }
                }
            }
        }
    }

    /**
     * @param array<string, bool> $sinkVars
     */
    private function candidateFlowsToFilesystemSink(Expr $candidate, array $sinkVars): bool
    {
        if ($sinkVars === []) {
            return false;
        }
        foreach ($this->extractVariableNames($candidate) as $vName) {
            if (isset($sinkVars[$vName])) {
                return true;
            }
        }

        return false;
    }

    private function looksLikeMimeExpr(Expr $expr): bool
    {
        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof MethodCall && $unwrapped->name instanceof Identifier) {
            return str_contains(strtolower($unwrapped->name->toString()), 'mime');
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            return preg_match('/mime|content_?type/i', $unwrapped->name) === 1;
        }

        return false;
    }

    /**
     * Detects non-filesystem expressions such as URL/redirect/route/slug/callback/header variables,
     * request parameters (`$request->input('url')`, `$_GET['next']`, `$request->redirect`), or URL helpers.
     *
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function looksLikeNonPathExpr(Expr $expr, array $varExprs, int $depth = 0, array $visitedVars = []): bool
    {
        if ($depth > 5) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);

        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            if ($this->isNonPathIdentifier($unwrapped->name)) {
                return true;
            }
            if (isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
                $visitedVars[$unwrapped->name] = true;

                return $this->looksLikeNonPathExpr($varExprs[$unwrapped->name], $varExprs, $depth + 1, $visitedVars);
            }

            return false;
        }

        if ($unwrapped instanceof ArrayDimFetch && $unwrapped->dim !== null) {
            $key = $this->resolveStringValue($unwrapped->dim, $varExprs);
            if ($key !== null && $this->isNonPathIdentifier($key)) {
                return true;
            }

            return false;
        }

        if ($unwrapped instanceof PropertyFetch && $unwrapped->name instanceof Identifier) {
            return $this->isNonPathIdentifier($unwrapped->name->toString());
        }

        if ($unwrapped instanceof MethodCall && $unwrapped->name instanceof Identifier) {
            if (method_exists($unwrapped, 'isFirstClassCallable') && $unwrapped->isFirstClassCallable()) {
                return false;
            }
            $method = strtolower($unwrapped->name->toString());
            if (in_array($method, self::NON_PATH_METHODS, true)) {
                return true;
            }
            if (in_array($method, ['path', 'decodedpath'], true) && $this->isRequestLikeReceiver($unwrapped->var)) {
                return true;
            }
            if (in_array($method, self::REQUEST_INPUT_METHODS, true)) {
                $args = $unwrapped->getArgs();
                if (isset($args[0])) {
                    $key = $this->resolveStringValue($args[0]->value, $varExprs);
                    if ($key !== null && $this->isNonPathIdentifier($key)) {
                        return true;
                    }
                }
            }

            return false;
        }

        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name) {
            if (method_exists($unwrapped, 'isFirstClassCallable') && $unwrapped->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($unwrapped->name->toString());
            if ($fn === 'parse_url') {
                return true;
            }
            $args = $unwrapped->getArgs();
            if (in_array($fn, ['trim', 'ltrim', 'rtrim', 'strtolower', 'strtoupper', 'urldecode', 'rawurldecode'], true) && isset($args[0])) {
                return $this->looksLikeNonPathExpr($args[0]->value, $varExprs, $depth + 1, $visitedVars);
            }
        }

        return false;
    }

    private function isRequestLikeReceiver(Expr $expr): bool
    {
        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            return preg_match('/^(?:request|req)$/i', $unwrapped->name) === 1;
        }
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name) {
            return strtolower($unwrapped->name->toString()) === 'request';
        }
        if ($unwrapped instanceof PropertyFetch && $unwrapped->name instanceof Identifier) {
            return preg_match('/^(?:request|req)$/i', $unwrapped->name->toString()) === 1;
        }

        return false;
    }

    private function isNonPathIdentifier(string $name): bool
    {
        $tokens = $this->identifierTokens($name);
        if ($tokens === []) {
            return false;
        }

        foreach ($tokens as $tok) {
            if (in_array($tok, self::NON_PATH_TOKENS, true)) {
                return true;
            }
        }

        $joined = implode('_', $tokens);
        if (in_array($joined, ['content_type', 'contenttype', 'return_to', 'returnto'], true)) {
            return true;
        }

        $hasPathToken = false;
        foreach ($tokens as $tok) {
            if (in_array($tok, self::PATH_HINT_TOKENS, true)) {
                $hasPathToken = true;
                break;
            }
        }
        if (!$hasPathToken) {
            foreach ($tokens as $tok) {
                if (in_array($tok, self::NON_PATH_CONTEXT_TOKENS, true)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @return list<string>
     */
    private function identifierTokens(string $name): array
    {
        $spaced = (string) preg_replace('/([a-z0-9])([A-Z])/', '$1_$2', $name);
        $parts = preg_split('/[^a-zA-Z0-9]+/', strtolower($spaced));
        if (!is_array($parts)) {
            return [];
        }

        return array_values(array_filter($parts, static function (string $p): bool {
            return $p !== '';
        }));
    }

    private function exprHasPathVarHint(Expr $expr, int $depth = 0): bool
    {
        if ($depth > 4) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            if ($this->isNonPathIdentifier($unwrapped->name)) {
                return false;
            }
            foreach ($this->identifierTokens($unwrapped->name) as $tok) {
                if (in_array($tok, self::PATH_HINT_TOKENS, true)) {
                    return true;
                }
            }

            return false;
        }
        if ($unwrapped instanceof Concat) {
            return $this->exprHasPathVarHint($unwrapped->left, $depth + 1)
                || $this->containsDirectorySeparatorConst($unwrapped->right);
        }

        return false;
    }

    /**
     * Checks whether `str_replace($search, $replace, $subject)` / `str_ireplace(...)` strips
     * a dot-dot traversal needle (`..`, `../`, `..\`, `./../`, etc. — NOT `...` ellipsis)
     * using an empty replacement (`''`).
     *
     * @param array<string, Expr> $varExprs
     */
    private function isSinglePassDotDotReplacement(Expr $searchExpr, Expr $replaceExpr, array $varExprs): bool
    {
        $search = $this->resolveVarExpr($searchExpr, $varExprs);
        $replace = $this->resolveVarExpr($replaceExpr, $varExprs);

        if ($replace instanceof Array_) {
            if (!$search instanceof Array_) {
                return false;
            }
            foreach ($search->items as $idx => $sItem) {
                if ($sItem === null || !$this->argContainsDotDotNeedle($sItem->value, $varExprs)) {
                    continue;
                }
                if (!isset($replace->items[$idx]) || $replace->items[$idx] === null) {
                    return true;
                }
                if ($this->isEmptyReplacementArg($replace->items[$idx]->value, $varExprs)) {
                    return true;
                }
            }

            return false;
        }

        return $this->argContainsDotDotNeedle($search, $varExprs)
            && $this->isEmptyReplacementArg($replace, $varExprs);
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function resolveVarExpr(Expr $expr, array $varExprs, int $depth = 0, array $visitedVars = []): Expr
    {
        $unwrapped = $this->unwrapTrivial($expr);
        if (
            $depth <= 4
            && $unwrapped instanceof Variable
            && is_string($unwrapped->name)
            && isset($varExprs[$unwrapped->name])
            && !isset($visitedVars[$unwrapped->name])
        ) {
            $visitedVars[$unwrapped->name] = true;

            return $this->resolveVarExpr($varExprs[$unwrapped->name], $varExprs, $depth + 1, $visitedVars);
        }

        return $unwrapped;
    }

    /**
     * Matches literal parent-directory traversal needles (`..`, `../`, `..\`, `/../`, `./../`, etc.)
     * while excluding ellipses (`...`, `....`) and non-path strings containing dots.
     */
    private function isDotDotTraversalNeedle(string $needle): bool
    {
        if ($needle === '' || preg_match('/[^.\/\\\\]/', $needle) === 1) {
            return false;
        }

        return preg_match('/(?<!\.)\.\.(?!\.)/', $needle) === 1;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function argContainsDotDotNeedle(Expr $expr, array $varExprs, int $depth = 0, array $visitedVars = []): bool
    {
        if ($depth > 4) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof String_) {
            return $this->isDotDotTraversalNeedle($unwrapped->value);
        }
        if ($unwrapped instanceof Array_) {
            foreach ($unwrapped->items as $item) {
                if ($item !== null && $this->argContainsDotDotNeedle($item->value, $varExprs, $depth + 1, $visitedVars)) {
                    return true;
                }
            }

            return false;
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name) && isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
            $visitedVars[$unwrapped->name] = true;

            return $this->argContainsDotDotNeedle($varExprs[$unwrapped->name], $varExprs, $depth + 1, $visitedVars);
        }

        return false;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function argHasDotDotRegex(Expr $expr, array $varExprs, int $depth = 0, array $visitedVars = []): bool
    {
        if ($depth > 4) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof String_) {
            return $this->regexMatchesDotDot($unwrapped->value);
        }
        if ($unwrapped instanceof Array_) {
            foreach ($unwrapped->items as $item) {
                if ($item !== null && $this->argHasDotDotRegex($item->value, $varExprs, $depth + 1, $visitedVars)) {
                    return true;
                }
            }

            return false;
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name) && isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
            $visitedVars[$unwrapped->name] = true;

            return $this->argHasDotDotRegex($varExprs[$unwrapped->name], $varExprs, $depth + 1, $visitedVars);
        }

        return false;
    }

    private function regexMatchesDotDot(string $pattern): bool
    {
        return preg_match('/(?:\\\\\.|\[\.\])(?:\\\\\.|\[\.\])|(?:\\\\\.|\[\.\])\{\s*2/', $pattern) === 1;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function isEmptyReplacementArg(Expr $expr, array $varExprs, int $depth = 0, array $visitedVars = []): bool
    {
        if ($depth > 4) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof String_) {
            return $unwrapped->value === '';
        }
        if ($unwrapped instanceof Array_) {
            foreach ($unwrapped->items as $item) {
                if ($item !== null && $this->isEmptyReplacementArg($item->value, $varExprs, $depth + 1, $visitedVars)) {
                    return true;
                }
            }

            return false;
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name) && isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
            $visitedVars[$unwrapped->name] = true;

            return $this->isEmptyReplacementArg($varExprs[$unwrapped->name], $varExprs, $depth + 1, $visitedVars);
        }

        return false;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function resolveStringValue(Expr $expr, array $varExprs, int $depth = 0, array $visitedVars = []): ?string
    {
        if ($depth > 4) {
            return null;
        }
        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof String_) {
            return $unwrapped->value;
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name) && isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
            $visitedVars[$unwrapped->name] = true;

            return $this->resolveStringValue($varExprs[$unwrapped->name], $varExprs, $depth + 1, $visitedVars);
        }

        return null;
    }

    private function isLaravelFileFacade(Name $classNode): bool
    {
        $resolved = ltrim(PhpSymbolIndex::resolvedName($classNode), '\\');
        $lowerResolved = strtolower($resolved);

        return in_array($lowerResolved, [
            'file',
            'illuminate\\support\\facades\\file',
            'illuminate\\filesystem\\filesystem',
        ], true);
    }

    private function isBasenameCall(Expr $expr): bool
    {
        return $expr instanceof FuncCall
            && $expr->name instanceof Name
            && strtolower($expr->name->toString()) === 'basename'
            && (!method_exists($expr, 'isFirstClassCallable') || !$expr->isFirstClassCallable());
    }

    private function isDecodeCall(Expr $expr): bool
    {
        return $expr instanceof FuncCall
            && $expr->name instanceof Name
            && in_array(strtolower($expr->name->toString()), self::DECODE_FUNCTIONS, true)
            && (!method_exists($expr, 'isFirstClassCallable') || !$expr->isFirstClassCallable());
    }

    private function unwrapTrivial(Expr $expr): Expr
    {
        while ($expr instanceof ErrorSuppress || $expr instanceof Cast\String_) {
            $expr = $expr->expr;
        }

        return $expr;
    }

    /**
     * Evaluates PATH taint for an expression, also propagating taint through `config_path($tainted)`
     * which is not in PhpTaintAnalyzer::TAINT_PRESERVING_FUNCTIONS, while preserving flow-sensitive
     * allowlist kills for all other variables.
     *
     * @param array<string, mixed> $scope
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function pathTaintSource(Expr $expr, array $scope, ScanContext $context, array $varExprs, int $depth = 0, array $visitedVars = []): ?string
    {
        $direct = $context->taintAnalyzer->taintSourceForScope($expr, $scope, TaintState::PATH);
        if ($direct !== null) {
            return $direct;
        }
        if ($depth > 5) {
            return null;
        }

        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name) {
            if (!method_exists($unwrapped, 'isFirstClassCallable') || !$unwrapped->isFirstClassCallable()) {
                if (strtolower($unwrapped->name->toString()) === 'config_path') {
                    foreach ($unwrapped->getArgs() as $arg) {
                        $src = $this->pathTaintSource($arg->value, $scope, $context, $varExprs, $depth + 1, $visitedVars);
                        if ($src !== null) {
                            return $src;
                        }
                    }
                }
            }
        }
        if ($unwrapped instanceof Concat) {
            return $this->pathTaintSource($unwrapped->left, $scope, $context, $varExprs, $depth + 1, $visitedVars)
                ?? $this->pathTaintSource($unwrapped->right, $scope, $context, $varExprs, $depth + 1, $visitedVars);
        }
        if ($unwrapped instanceof InterpolatedString) {
            foreach ($unwrapped->parts as $part) {
                if ($part instanceof Expr) {
                    $src = $this->pathTaintSource($part, $scope, $context, $varExprs, $depth + 1, $visitedVars);
                    if ($src !== null) {
                        return $src;
                    }
                }
            }
        }
        if (
            $unwrapped instanceof Variable
            && is_string($unwrapped->name)
            && isset($varExprs[$unwrapped->name])
            && !isset($visitedVars[$unwrapped->name])
            && $this->exprContainsConfigPath($varExprs[$unwrapped->name])
        ) {
            $visitedVars[$unwrapped->name] = true;

            return $this->pathTaintSource($varExprs[$unwrapped->name], $scope, $context, $varExprs, $depth + 1, $visitedVars);
        }

        return null;
    }

    private function exprContainsConfigPath(Expr $expr, int $depth = 0): bool
    {
        if ($depth > 4) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name && strtolower($unwrapped->name->toString()) === 'config_path') {
            return true;
        }
        if ($unwrapped instanceof Concat) {
            return $this->exprContainsConfigPath($unwrapped->left, $depth + 1)
                || $this->exprContainsConfigPath($unwrapped->right, $depth + 1);
        }

        return false;
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $scope
     */
    private function isExprPathTaintedOrTracked(Expr $expr, array $state, array $scope, ScanContext $context): bool
    {
        if ($this->pathTaintSource($expr, $scope, $context, $state['varExprs']) !== null) {
            return true;
        }
        foreach ($this->extractVariableNames($expr) as $vName) {
            if (
                (isset($state['pathCheckedVars'][$vName]) && !empty($state['pathCheckedVars'][$vName]['tainted']))
                || isset($state['decodedOnceVars'][$vName])
                || isset($state['decodeBypassVars'][$vName])
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return list<string>
     */
    private function extractVariableNames(Expr $expr, int $depth = 0): array
    {
        if ($depth > 5) {
            return [];
        }
        $unwrapped = $this->unwrapTrivial($expr);
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            return [$unwrapped->name];
        }
        if ($unwrapped instanceof Concat) {
            return array_values(array_unique(array_merge(
                $this->extractVariableNames($unwrapped->left, $depth + 1),
                $this->extractVariableNames($unwrapped->right, $depth + 1)
            )));
        }
        if ($unwrapped instanceof InterpolatedString) {
            $names = [];
            foreach ($unwrapped->parts as $part) {
                if ($part instanceof Expr) {
                    $names = array_merge($names, $this->extractVariableNames($part, $depth + 1));
                }
            }

            return array_values(array_unique($names));
        }
        if ($unwrapped instanceof FuncCall && (!method_exists($unwrapped, 'isFirstClassCallable') || !$unwrapped->isFirstClassCallable())) {
            $names = [];
            foreach ($unwrapped->getArgs() as $arg) {
                $names = array_merge($names, $this->extractVariableNames($arg->value, $depth + 1));
            }

            return array_values(array_unique($names));
        }

        return [];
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
                $expr = $this->unwrapTrivial($stmt->expr);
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
     * Joins branch states conservatively:
     * - realpathVars, safeRealpathVars, urlSchemeVars, networkUrlSchemeVars: intersection across live branches
     * - localPathVars / strongLocalPathVars: union across live branches minus any branch assigning a non-local value
     * - pathCheckedVars, decodedOnceVars, decodeBypassVars: union across live branches
     *
     * @param list<array<string, mixed>> $liveStates
     * @param array<string, mixed> $baseState
     * @return array<string, mixed>
     */
    private function joinBranchStates(array $liveStates, array $baseState): array
    {
        if (count($liveStates) === 1) {
            return $liveStates[0];
        }

        $realpathVars = $liveStates[0]['realpathVars'];
        $safeRealpathVars = $liveStates[0]['safeRealpathVars'];
        $urlSchemeVars = $liveStates[0]['urlSchemeVars'];
        $networkUrlSchemeVars = $liveStates[0]['networkUrlSchemeVars'];
        $pathCheckedVars = [];
        $decodedOnceVars = [];
        $decodeBypassVars = [];
        $localPathVars = [];
        $nonLocalPathVars = [];
        $strongLocalPathVars = [];
        $nonStrongLocalPathVars = [];
        $varExprs = $baseState['varExprs'];

        foreach ($liveStates as $idx => $s) {
            if ($idx > 0) {
                $realpathVars = array_intersect_key($realpathVars, $s['realpathVars']);
                $safeRealpathVars = array_intersect_key($safeRealpathVars, $s['safeRealpathVars']);
                $urlSchemeVars = array_intersect_key($urlSchemeVars, $s['urlSchemeVars']);
                $networkUrlSchemeVars = array_intersect_key($networkUrlSchemeVars, $s['networkUrlSchemeVars']);
            }
            foreach ($s['pathCheckedVars'] as $k => $v) {
                $pathCheckedVars[$k] = $v;
            }
            foreach ($s['decodedOnceVars'] as $k => $v) {
                $decodedOnceVars[$k] = $v;
            }
            foreach ($s['decodeBypassVars'] as $k => $v) {
                $decodeBypassVars[$k] = $v;
            }
            foreach ($s['localPathVars'] as $k => $v) {
                $localPathVars[$k] = $v;
            }
            foreach ($s['nonLocalPathVars'] as $k => $v) {
                $nonLocalPathVars[$k] = $v;
            }
            foreach ($s['strongLocalPathVars'] as $k => $v) {
                $strongLocalPathVars[$k] = $v;
            }
            foreach ($s['nonStrongLocalPathVars'] as $k => $v) {
                $nonStrongLocalPathVars[$k] = $v;
            }
            foreach ($s['varExprs'] as $k => $v) {
                $varExprs[$k] = $v;
            }
        }

        $localPathVars = array_diff_key($localPathVars, $nonLocalPathVars);
        $strongLocalPathVars = array_diff_key($strongLocalPathVars, $nonStrongLocalPathVars);

        return [
            'realpathVars' => $realpathVars,
            'safeRealpathVars' => $safeRealpathVars,
            'pathCheckedVars' => $pathCheckedVars,
            'decodedOnceVars' => $decodedOnceVars,
            'decodeBypassVars' => $decodeBypassVars,
            'localPathVars' => $localPathVars,
            'nonLocalPathVars' => $nonLocalPathVars,
            'strongLocalPathVars' => $strongLocalPathVars,
            'nonStrongLocalPathVars' => $nonStrongLocalPathVars,
            'urlSchemeVars' => $urlSchemeVars,
            'networkUrlSchemeVars' => $networkUrlSchemeVars,
            'varExprs' => $varExprs,
            'sinkVars' => $baseState['sinkVars'],
        ];
    }

    /**
     * @param list<Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function addFindingOnce(
        array &$findings,
        array &$seenKeys,
        string $key,
        ScanTarget $target,
        string $description,
        string $remediation,
        int $line,
        ?string $snippet,
        Severity $severity
    ): void {
        if (isset($seenKeys[$key])) {
            return;
        }
        $seenKeys[$key] = true;
        $findings[] = $this->finding(
            $target,
            $description,
            $remediation,
            $line,
            $snippet,
            $severity,
        );
    }

    /**
     * Restricts ->download() / ->file() checks to Laravel response() / ResponseFactory receivers,
     * leaving Storage::disk(...)->download() exclusively to CloudStorageSecurityRule.
     *
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function isResponseReceiver(Expr $expr, array $varExprs, int $depth = 0, array $visitedVars = []): bool
    {
        if ($depth > 8) {
            return false;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return strtolower($expr->name->toString()) === 'response';
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name) {
            return strtolower($expr->class->getLast()) === 'response';
        }

        if ($expr instanceof MethodCall) {
            return $this->isResponseReceiver($expr->var, $varExprs, $depth + 1, $visitedVars);
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            if (isset($varExprs[$expr->name]) && !isset($visitedVars[$expr->name])) {
                $visitedVars[$expr->name] = true;

                return $this->isResponseReceiver($varExprs[$expr->name], $varExprs, $depth + 1, $visitedVars);
            }

            return preg_match('/^response(?:factory)?$/i', $expr->name) === 1;
        }

        if ($expr instanceof PropertyFetch && $expr->name instanceof Identifier) {
            return preg_match('/^response(?:factory)?$/i', $expr->name->toString()) === 1;
        }

        return false;
    }
}
