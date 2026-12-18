<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\AssignOp;
use PhpParser\Node\Expr\BinaryOp\BooleanAnd;
use PhpParser\Node\Expr\BinaryOp\BooleanOr;
use PhpParser\Node\Expr\BinaryOp\LogicalAnd;
use PhpParser\Node\Expr\BinaryOp\LogicalOr;
use PhpParser\Node\Expr\BooleanNot;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\ErrorSuppress;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\List_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\IntersectionType;
use PhpParser\Node\Name;
use PhpParser\Node\NullableType;
use PhpParser\Node\Scalar\Float_;
use PhpParser\Node\Scalar\Int_;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Declare_;
use PhpParser\Node\Stmt\Do_;
use PhpParser\Node\Stmt\ElseIf_;
use PhpParser\Node\Stmt\Expression;
use PhpParser\Node\Stmt\For_;
use PhpParser\Node\Stmt\Foreach_;
use PhpParser\Node\Stmt\Function_;
use PhpParser\Node\Stmt\Global_;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\Namespace_;
use PhpParser\Node\Stmt\Return_;
use PhpParser\Node\Stmt\Static_;
use PhpParser\Node\Stmt\Switch_;
use PhpParser\Node\Stmt\TryCatch;
use PhpParser\Node\Stmt\While_;
use PhpParser\Node\UnionType;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects accidental assignment (=) instead of equality comparison (=== / ==) inside:
 *  - if / elseif / ternary conditions (e.g. if ($role = 'admin'), if ($user->id = $post->user_id))
 *  - abort_if() / abort_unless() / assert() guards
 *  - Policy, Gate, or method return statements returning an assignment (return $user->id = $doc->user_id;)
 *  - Arrow function authorization callbacks (fn ($u, $p) => $u->id = $p->user_id)
 *
 * Carefully ignores safe idioms such as:
 *  - while ($row = fetch())
 *  - if (($row = fetch()) !== false) (explicit comparison wrapping an assignment)
 *  - fresh local assign-and-null-check idiom `if ($row = lookup())` outside Policies/auth gates
 *  - `return $this->prop = ...` in non-boolean-typed methods or non-policy getter/factory methods
 *  - return $this->cache ??= compute(); (AssignOp\Coalesce, not Assign)
 */
final class PhpAssignmentInConditionRule extends AbstractRule
{
    private const AUTH_METHOD_NAME_REGEX = '/^(?:can|cannot|is_?admin|is_?owner|is_?allowed|is_?authorized|authorize|authenticate|verify|check|has_?permission|has_?role|allow|deny)/i';

    private const NON_BOOLEAN_GETTER_REGEX = '/^(?:get|build|load|fetch|resolve|make|create)/i';

    /** @var list<string> Standard PHP parser/IO/fetch functions commonly used in intentional assign-and-check idioms */
    private const SAFE_ASSIGN_AND_CHECK_FUNCS = [
        'parse_url',
        'fgets',
        'fread',
        'readdir',
        'fgetcsv',
        'strpos',
        'stripos',
        'strrpos',
        'strripos',
        'preg_match',
        'preg_match_all',
        'json_decode',
        'realpath',
        'getenv',
        'filter_var',
    ];

    /** @var list<string> Functions safe for in-place parameter transformation (`if (! $url = parse_url($url))`) */
    private const IN_PLACE_TRANSFORM_FUNCS = [
        'parse_url',
        'realpath',
        'filter_var',
        'json_decode',
    ];

    /** @var list<string> PDOStatement / DB cursor fetch methods commonly used in assign-and-check idioms */
    private const SAFE_FETCH_METHODS = [
        'fetch',
        'fetchall',
        'fetchcolumn',
        'fetchobject',
        'fetchassoc',
        'fetcharray',
        'fetchrow',
        'fetchnumeric',
        'fetchone',
        'fetchbound',
    ];

    /** @var list<string> Variable name tokens indicating an auth/role/permission/admin/access/secret/credential variable */
    private const AUTH_VAR_TOKENS = [
        'auth', 'authorized', 'authenticated', 'authorize',
        'role', 'roles',
        'perm', 'perms', 'permission', 'permissions',
        'admin', 'admins', 'superadmin',
        'access', 'allowed', 'allow',
        'owner', 'ownership',
        'grant', 'granted',
        'privilege', 'privileges', 'privileged',
        'secret', 'token', 'key', 'apikey', 'api_key',
        'password', 'passwd', 'pwd',
        'hash', 'signature', 'sig', 'hmac', 'digest',
        'bearer', 'jwt', 'nonce', 'otp',
    ];

    /** @var list<string> Unambiguous security stems matched as substrings even without word separators (e.g. $webhooksecret) */
    private const AUTH_VAR_SUBSTRINGS = [
        'secret', 'token', 'apikey', 'api_key',
        'password', 'passwd', 'signature',
        'hmac', 'digest', 'bearer',
        'superadmin', 'permission', 'privilege',
    ];

    public function id(): string
    {
        return 'PHP_ASSIGNMENT_IN_CONDITION';
    }

    public function title(): string
    {
        return 'Accidental assignment (=) in condition or authorization/policy return';
    }

    public function description(): string
    {
        return 'Flags assignment (=) instead of comparison (===) inside if/elseif/ternary/abort_if/abort_unless conditions and return statements (such as Laravel Policies and Gates).';
    }

    public function category(): Category
    {
        return Category::authAccess();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::critical();
    }

    public function cwe(): ?string
    {
        return 'CWE-481';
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

        $normPath = str_replace('\\', '/', $target->relativePath);
        $inPoliciesFile = preg_match('#(?:^|/)policies/#i', $normPath) === 1;

        $findings = [];
        $flaggedLines = [];

        $rootCtx = [
            'inPoliciesFile' => $inPoliciesFile,
            'className' => null,
            'scopeName' => null,
            'returnType' => null,
            'inAuthGate' => false,
            'paramVars' => [],
        ];
        $definedVars = [];

        $this->walkStatements($ast, $rootCtx, $definedVars, $target, $findings, $flaggedLines);

        return $findings;
    }

    /**
     * @param list<Node> $stmts
     * @param array{inPoliciesFile: bool, className: ?string, scopeName: ?string, returnType: ?Node, inAuthGate: bool} $ctx
     * @param array<string, bool> $definedVars
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<int, bool> $flaggedLines
     */
    private function walkStatements(
        array $stmts,
        array $ctx,
        array &$definedVars,
        ScanTarget $target,
        array &$findings,
        array &$flaggedLines
    ): void {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Namespace_) {
                if ($stmt->stmts !== null) {
                    $this->walkStatements($stmt->stmts, $ctx, $definedVars, $target, $findings, $flaggedLines);
                }
                continue;
            }

            if ($stmt instanceof Declare_) {
                if ($stmt->stmts !== null) {
                    $this->walkStatements($stmt->stmts, $ctx, $definedVars, $target, $findings, $flaggedLines);
                }
                continue;
            }

            if ($stmt instanceof ClassLike) {
                $this->walkClassLike($stmt, $ctx, $target, $findings, $flaggedLines);
                continue;
            }

            if ($stmt instanceof Function_) {
                $fnParams = $this->extractParamNames($stmt->getParams());
                $fnCtx = [
                    'inPoliciesFile' => $ctx['inPoliciesFile'],
                    'className' => null,
                    'scopeName' => $stmt->name->toString(),
                    'returnType' => $stmt->returnType,
                    'inAuthGate' => false,
                    'paramVars' => $fnParams,
                ];
                $fnDefined = $fnParams;
                $this->walkStatements($stmt->stmts, $fnCtx, $fnDefined, $target, $findings, $flaggedLines);
                continue;
            }

            if ($stmt instanceof Expression) {
                $this->walkExpr($stmt->expr, $ctx, $definedVars, $target, $findings, $flaggedLines);
                $this->collectAssignedVarsInNode($stmt->expr, $definedVars);
                continue;
            }

            if ($stmt instanceof Return_) {
                if ($stmt->expr !== null) {
                    $this->checkReturnExpr($stmt->expr, $ctx, $target, $findings, $flaggedLines);
                    $this->walkExpr($stmt->expr, $ctx, $definedVars, $target, $findings, $flaggedLines);
                }
                continue;
            }

            if ($stmt instanceof If_) {
                $baseDefined = $definedVars;
                $this->checkConditionExpr($stmt->cond, $ctx, $baseDefined, $target, $findings, $flaggedLines);
                $this->walkExpr($stmt->cond, $ctx, $baseDefined, $target, $findings, $flaggedLines);

                $condAssigned = [];
                $this->collectAssignedVarsInNode($stmt->cond, $condAssigned);

                $ifDefined = array_merge($baseDefined, $condAssigned);
                $this->walkStatements($stmt->stmts, $ctx, $ifDefined, $target, $findings, $flaggedLines);

                $postDefined = array_merge($baseDefined, $ifDefined);

                foreach ($stmt->elseifs as $elseif) {
                    if ($elseif instanceof ElseIf_) {
                        $this->checkConditionExpr($elseif->cond, $ctx, $baseDefined, $target, $findings, $flaggedLines);
                        $this->walkExpr($elseif->cond, $ctx, $baseDefined, $target, $findings, $flaggedLines);

                        $eiCondAssigned = [];
                        $this->collectAssignedVarsInNode($elseif->cond, $eiCondAssigned);

                        $eiDefined = array_merge($baseDefined, $eiCondAssigned);
                        $this->walkStatements($elseif->stmts, $ctx, $eiDefined, $target, $findings, $flaggedLines);
                        $postDefined = array_merge($postDefined, $eiDefined);
                    }
                }

                if ($stmt->else !== null) {
                    $elseDefined = $baseDefined;
                    $this->walkStatements($stmt->else->stmts, $ctx, $elseDefined, $target, $findings, $flaggedLines);
                    $postDefined = array_merge($postDefined, $elseDefined);
                }

                $definedVars = $postDefined;
                continue;
            }

            if ($stmt instanceof Foreach_) {
                $this->walkExpr($stmt->expr, $ctx, $definedVars, $target, $findings, $flaggedLines);
                $this->collectAssignedVarsInNode($stmt->expr, $definedVars);
                if ($stmt->keyVar instanceof Variable && is_string($stmt->keyVar->name)) {
                    $definedVars[$stmt->keyVar->name] = true;
                }
                $this->collectTargetVarNames($stmt->valueVar, $definedVars);
                $this->walkStatements($stmt->stmts, $ctx, $definedVars, $target, $findings, $flaggedLines);
                continue;
            }

            if ($stmt instanceof While_) {
                // Intentionally do NOT flag idiomatic `while ($row = fetch())`, only audit nested exprs
                $this->walkExpr($stmt->cond, $ctx, $definedVars, $target, $findings, $flaggedLines);
                $this->collectAssignedVarsInNode($stmt->cond, $definedVars);
                $this->walkStatements($stmt->stmts, $ctx, $definedVars, $target, $findings, $flaggedLines);
                continue;
            }

            if ($stmt instanceof Do_) {
                $this->walkStatements($stmt->stmts, $ctx, $definedVars, $target, $findings, $flaggedLines);
                $this->walkExpr($stmt->cond, $ctx, $definedVars, $target, $findings, $flaggedLines);
                $this->collectAssignedVarsInNode($stmt->cond, $definedVars);
                continue;
            }

            if ($stmt instanceof For_) {
                foreach ($stmt->init as $initExpr) {
                    $this->walkExpr($initExpr, $ctx, $definedVars, $target, $findings, $flaggedLines);
                    $this->collectAssignedVarsInNode($initExpr, $definedVars);
                }
                foreach ($stmt->cond as $condExpr) {
                    $this->walkExpr($condExpr, $ctx, $definedVars, $target, $findings, $flaggedLines);
                    $this->collectAssignedVarsInNode($condExpr, $definedVars);
                }
                $this->walkStatements($stmt->stmts, $ctx, $definedVars, $target, $findings, $flaggedLines);
                foreach ($stmt->loop as $loopExpr) {
                    $this->walkExpr($loopExpr, $ctx, $definedVars, $target, $findings, $flaggedLines);
                    $this->collectAssignedVarsInNode($loopExpr, $definedVars);
                }
                continue;
            }

            if ($stmt instanceof Switch_) {
                $this->walkExpr($stmt->cond, $ctx, $definedVars, $target, $findings, $flaggedLines);
                $this->collectAssignedVarsInNode($stmt->cond, $definedVars);
                $baseDefined = $definedVars;
                $postDefined = $baseDefined;
                foreach ($stmt->cases as $case) {
                    if ($case->cond !== null) {
                        $this->walkExpr($case->cond, $ctx, $baseDefined, $target, $findings, $flaggedLines);
                    }
                    $caseDefined = $baseDefined;
                    $this->walkStatements($case->stmts, $ctx, $caseDefined, $target, $findings, $flaggedLines);
                    $postDefined = array_merge($postDefined, $caseDefined);
                }
                $definedVars = $postDefined;
                continue;
            }

            if ($stmt instanceof TryCatch) {
                $this->walkStatements($stmt->stmts, $ctx, $definedVars, $target, $findings, $flaggedLines);
                foreach ($stmt->catches as $catch) {
                    $catchDefined = $definedVars;
                    if ($catch->var instanceof Variable && is_string($catch->var->name)) {
                        $catchDefined[$catch->var->name] = true;
                    }
                    $this->walkStatements($catch->stmts, $ctx, $catchDefined, $target, $findings, $flaggedLines);
                    $definedVars = array_merge($definedVars, $catchDefined);
                }
                if ($stmt->finally !== null) {
                    $this->walkStatements($stmt->finally->stmts, $ctx, $definedVars, $target, $findings, $flaggedLines);
                }
                continue;
            }

            if ($stmt instanceof Static_) {
                foreach ($stmt->vars as $sv) {
                    if ($sv->var instanceof Variable && is_string($sv->var->name)) {
                        $definedVars[$sv->var->name] = true;
                    }
                    if ($sv->default !== null) {
                        $this->walkExpr($sv->default, $ctx, $definedVars, $target, $findings, $flaggedLines);
                    }
                }
                continue;
            }

            if ($stmt instanceof Global_) {
                foreach ($stmt->vars as $gv) {
                    if ($gv instanceof Variable && is_string($gv->name)) {
                        $definedVars[$gv->name] = true;
                    }
                }
                continue;
            }

            // Fallback: audit expressions inside Echo_, Unset_, Throw_ stmt, etc.
            $this->walkSubNodes($stmt, $ctx, $definedVars, $target, $findings, $flaggedLines);
        }
    }

    /**
     * @param array{inPoliciesFile: bool, className: ?string, scopeName: ?string, returnType: ?Node, inAuthGate: bool} $ctx
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<int, bool> $flaggedLines
     */
    private function walkClassLike(
        ClassLike $classLike,
        array $ctx,
        ScanTarget $target,
        array &$findings,
        array &$flaggedLines
    ): void {
        $className = $classLike->name !== null ? $classLike->name->toString() : $ctx['className'];
        foreach ($classLike->getMethods() as $method) {
            if (!$method instanceof ClassMethod) {
                continue;
            }
            $stmts = $method->getStmts();
            if ($stmts === null) {
                continue;
            }
            $methodParams = $this->extractParamNames($method->getParams());
            $methodCtx = [
                'inPoliciesFile' => $ctx['inPoliciesFile'],
                'className' => $className,
                'scopeName' => $method->name->toString(),
                'returnType' => $method->returnType,
                'inAuthGate' => false,
                'paramVars' => $methodParams,
            ];
            $methodDefined = $methodParams;
            $this->walkStatements($stmts, $methodCtx, $methodDefined, $target, $findings, $flaggedLines);
        }
    }

    /**
     * @param array{inPoliciesFile: bool, className: ?string, scopeName: ?string, returnType: ?Node, inAuthGate: bool} $ctx
     * @param array<string, bool> $definedVars
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<int, bool> $flaggedLines
     */
    private function walkExpr(
        Node $node,
        array $ctx,
        array $definedVars,
        ScanTarget $target,
        array &$findings,
        array &$flaggedLines
    ): void {
        if ($node instanceof ClassLike) {
            $this->walkClassLike($node, $ctx, $target, $findings, $flaggedLines);

            return;
        }

        if ($node instanceof Closure) {
            $closureParams = $this->extractParamNames($node->getParams());
            $closureDefined = $closureParams;
            foreach ($node->uses as $useVar) {
                if ($useVar->var instanceof Variable && is_string($useVar->var->name)) {
                    $closureDefined[$useVar->var->name] = true;
                    if (isset($ctx['paramVars'][$useVar->var->name])) {
                        $closureParams[$useVar->var->name] = true;
                    }
                }
            }
            $closureCtx = [
                'inPoliciesFile' => $ctx['inPoliciesFile'],
                'className' => $ctx['className'],
                'scopeName' => null,
                'returnType' => $node->returnType,
                'inAuthGate' => $ctx['inAuthGate'],
                'paramVars' => $closureParams,
            ];
            $this->walkStatements($node->stmts, $closureCtx, $closureDefined, $target, $findings, $flaggedLines);

            return;
        }

        if ($node instanceof ArrowFunction) {
            $arrowParams = array_merge($ctx['paramVars'], $this->extractParamNames($node->getParams()));
            $arrowCtx = [
                'inPoliciesFile' => $ctx['inPoliciesFile'],
                'className' => $ctx['className'],
                'scopeName' => null,
                'returnType' => $node->returnType,
                'inAuthGate' => $ctx['inAuthGate'],
                'paramVars' => $arrowParams,
            ];
            $this->checkArrowReturnExpr($node->expr, $arrowCtx, $target, $findings, $flaggedLines);
            $arrowDefined = array_merge($definedVars, $this->extractParamNames($node->getParams()));
            $this->walkExpr($node->expr, $arrowCtx, $arrowDefined, $target, $findings, $flaggedLines);

            return;
        }

        if ($node instanceof Ternary) {
            $this->checkConditionExpr($node->cond, $ctx, $definedVars, $target, $findings, $flaggedLines);
            $this->walkExpr($node->cond, $ctx, $definedVars, $target, $findings, $flaggedLines);
            $branchDefined = $definedVars;
            $this->collectAssignedVarsInNode($node->cond, $branchDefined);
            if ($node->if !== null) {
                $this->walkExpr($node->if, $ctx, $branchDefined, $target, $findings, $flaggedLines);
            }
            $this->walkExpr($node->else, $ctx, $definedVars, $target, $findings, $flaggedLines);

            return;
        }

        // abort_if($cond, ...) / abort_unless($cond, ...) / assert($cond)
        if ($node instanceof FuncCall && $node->name instanceof Name) {
            if (!(method_exists($node, 'isFirstClassCallable') && $node->isFirstClassCallable())) {
                $fn = strtolower($node->name->toString());
                $args = $node->getArgs();
                if (in_array($fn, ['abort_if', 'abort_unless', 'assert'], true) && $args !== []) {
                    foreach ($this->extractDirectAssignments($args[0]->value) as $assign) {
                        $line = $assign->getStartLine();
                        if (isset($flaggedLines[$line])) {
                            continue;
                        }
                        $flaggedLines[$line] = true;

                        $findings[] = $this->finding(
                            $target,
                            sprintf('%s() condition performs an assignment (=) instead of an equality comparison (===), silently bypassing the security guard (CWE-481).', $fn),
                            'Use strict equality "===" or "!==" inside guard checks.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                }
            }
        }

        // Gate::define(..., fn/closure) / Gate::before(...) / Gate::after(...) / $gate->define(...)
        $entersAuthGate = false;
        if ($node instanceof StaticCall && $node->class instanceof Name && $node->name instanceof Identifier) {
            if (strtolower($node->class->getLast()) === 'gate' && in_array(strtolower($node->name->toString()), ['define', 'before', 'after'], true)) {
                $entersAuthGate = true;
            }
        } elseif ($node instanceof MethodCall && $node->name instanceof Identifier) {
            if (
                $node->var instanceof Variable
                && is_string($node->var->name)
                && stripos($node->var->name, 'gate') !== false
                && in_array(strtolower($node->name->toString()), ['define', 'before', 'after'], true)
            ) {
                $entersAuthGate = true;
            }
        }

        $childCtx = $entersAuthGate ? array_merge($ctx, ['inAuthGate' => true]) : $ctx;
        $this->walkSubNodes($node, $childCtx, $definedVars, $target, $findings, $flaggedLines);
    }

    /**
     * @param array{inPoliciesFile: bool, className: ?string, scopeName: ?string, returnType: ?Node, inAuthGate: bool} $ctx
     * @param array<string, bool> $definedVars
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<int, bool> $flaggedLines
     */
    private function walkSubNodes(
        Node $node,
        array $ctx,
        array $definedVars,
        ScanTarget $target,
        array &$findings,
        array &$flaggedLines
    ): void {
        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $this->walkExpr($sub, $ctx, $definedVars, $target, $findings, $flaggedLines);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->walkExpr($item, $ctx, $definedVars, $target, $findings, $flaggedLines);
                    }
                }
            }
        }
    }

    /**
     * @param array{inPoliciesFile: bool, className: ?string, scopeName: ?string, returnType: ?Node, inAuthGate: bool} $ctx
     * @param array<string, bool> $definedVarsBefore
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<int, bool> $flaggedLines
     */
    private function checkConditionExpr(
        Expr $cond,
        array $ctx,
        array $definedVarsBefore,
        ScanTarget $target,
        array &$findings,
        array &$flaggedLines
    ): void {
        $isAuthContext = $this->isAuthOrPolicyContext($ctx);
        $paramVars = $ctx['paramVars'] ?? [];

        foreach ($this->extractDirectAssignments($cond) as $assign) {
            if ($this->isIdiomaticAssignAndCheck($assign, $isAuthContext, $definedVarsBefore, $paramVars)) {
                continue;
            }

            $line = $assign->getStartLine();
            if (isset($flaggedLines[$line])) {
                continue;
            }
            $flaggedLines[$line] = true;

            $isLiteral = $this->isScalarOrBoolLiteral($assign->expr);
            $findings[] = $this->finding(
                $target,
                $isLiteral
                    ? 'Condition performs an assignment (=) of a literal value instead of a comparison (===), causing the check to always evaluate to the assigned value and mutating state (CWE-481).'
                    : 'Condition performs a bare assignment (=) instead of a comparison (===), which can silently bypass authentication or authorization checks (CWE-481).',
                'Replace the single "=" assignment operator with strict comparison "===" (or wrap an intentional lookup assignment in an explicit comparison such as `if (($row = fetch()) !== null)`).',
                $line,
                $target->lineAt($line),
                $isLiteral ? Severity::critical() : Severity::high(),
            );
        }
    }

    /**
     * @param array{inPoliciesFile: bool, className: ?string, scopeName: ?string, returnType: ?Node, inAuthGate: bool} $ctx
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<int, bool> $flaggedLines
     */
    private function checkReturnExpr(
        Expr $expr,
        array $ctx,
        ScanTarget $target,
        array &$findings,
        array &$flaggedLines
    ): void {
        foreach ($this->extractDirectAssignments($expr) as $assign) {
            if ($this->isMemoizationCacheWrite($assign)) {
                continue;
            }
            if ($this->isSafeNonBooleanPropertyReturn($assign, $ctx)) {
                continue;
            }

            $line = $assign->getStartLine();
            if (isset($flaggedLines[$line])) {
                continue;
            }
            $flaggedLines[$line] = true;

            $findings[] = $this->finding(
                $target,
                'Return statement returns the result of an assignment (=) instead of a comparison (===). In authorization policies or predicates, this silently grants access whenever the assigned value is truthy (CWE-481).',
                'Replace "=" with strict equality "===" (e.g. `return $user->id === $model->user_id;`).',
                $line,
                $target->lineAt($line),
                Severity::critical(),
            );
        }
    }

    /**
     * @param array{inPoliciesFile: bool, className: ?string, scopeName: ?string, returnType: ?Node, inAuthGate: bool} $ctx
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<int, bool> $flaggedLines
     */
    private function checkArrowReturnExpr(
        Expr $expr,
        array $ctx,
        ScanTarget $target,
        array &$findings,
        array &$flaggedLines
    ): void {
        foreach ($this->extractDirectAssignments($expr) as $assign) {
            if ($this->isMemoizationCacheWrite($assign)) {
                continue;
            }
            if ($this->isSafeNonBooleanPropertyReturn($assign, $ctx)) {
                continue;
            }

            $line = $assign->getStartLine();
            if (isset($flaggedLines[$line])) {
                continue;
            }
            $flaggedLines[$line] = true;

            $findings[] = $this->finding(
                $target,
                'Arrow function returns an assignment (=) instead of a comparison (===), bypassing boolean authorization checks (CWE-481).',
                'Replace "=" with strict comparison "===" in the arrow function body.',
                $line,
                $target->lineAt($line),
                Severity::critical(),
            );
        }
    }

    /**
     * Recognizes idiomatic PHP assign-and-check expressions:
     *  - Standard PHP parser/IO/fetch functions (`if (!$url = parse_url($url))`, `if ($line = fgets($fh))`,
     *    `if ($row = $stmt->fetch())`, etc.) ONLY outside auth/verification/policy contexts and ONLY when
     *    the assigned variable is NOT an auth/secret/token/key/password/signature variable. When overwriting
     *    a function/method parameter, ONLY in-place transformations of that same parameter (e.g.
     *    `if (! $url = parse_url($url))`) are exempted — never `getenv(...)` parameter overwrites.
     *  - Fresh local assign-and-check (`if ($var = someFunc())`, `if ($var = Model::where(...)->first())`)
     *    outside Policies, authorization gates, and auth/verification methods.
     *
     * @param array<string, bool> $definedVarsBefore
     * @param array<string, bool> $paramVars
     */
    private function isIdiomaticAssignAndCheck(
        Assign $assign,
        bool $isAuthContext,
        array $definedVarsBefore,
        array $paramVars
    ): bool {
        if (!$assign->var instanceof Variable || !is_string($assign->var->name)) {
            return false;
        }

        $varName = $assign->var->name;

        if ($this->isAuthVariableName($varName)) {
            return false;
        }

        if ($isAuthContext) {
            return false;
        }

        $rhs = $assign->expr;
        while ($rhs instanceof ErrorSuppress) {
            $rhs = $rhs->expr;
        }

        if ($this->isSafeParserIoFetchCall($rhs)) {
            if (isset($paramVars[$varName])) {
                return $this->isInPlaceTransformOfVar($rhs, $varName);
            }

            return true;
        }

        if (isset($definedVarsBefore[$varName])) {
            return false;
        }

        return $rhs instanceof FuncCall
            || $rhs instanceof MethodCall
            || $rhs instanceof NullsafeMethodCall
            || $rhs instanceof StaticCall
            || $rhs instanceof New_;
    }

    private function isInPlaceTransformOfVar(Expr $rhs, string $varName): bool
    {
        if (!$rhs instanceof FuncCall || !$rhs->name instanceof Name) {
            return false;
        }
        if (method_exists($rhs, 'isFirstClassCallable') && $rhs->isFirstClassCallable()) {
            return false;
        }
        $fn = strtolower($rhs->name->getLast());
        if (!in_array($fn, self::IN_PLACE_TRANSFORM_FUNCS, true)) {
            return false;
        }

        $args = $rhs->getArgs();
        if (!isset($args[0])) {
            return false;
        }

        return $this->exprReferencesVar($args[0]->value, $varName);
    }

    private function exprReferencesVar(Node $node, string $varName): bool
    {
        if ($node instanceof Variable && is_string($node->name)) {
            return $node->name === $varName;
        }

        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node && $this->exprReferencesVar($sub, $varName)) {
                return true;
            }
            if (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node && $this->exprReferencesVar($item, $varName)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private function isSafeParserIoFetchCall(Expr $rhs): bool
    {
        if ($rhs instanceof FuncCall && $rhs->name instanceof Name) {
            $fn = strtolower($rhs->name->getLast());
            if (in_array($fn, self::SAFE_ASSIGN_AND_CHECK_FUNCS, true)) {
                return true;
            }
            if (str_starts_with($fn, 'mysqli_fetch_') || str_starts_with($fn, 'pg_fetch_')) {
                return true;
            }

            return false;
        }

        if (($rhs instanceof MethodCall || $rhs instanceof NullsafeMethodCall) && $rhs->name instanceof Identifier) {
            $method = strtolower($rhs->name->toString());

            return in_array($method, self::SAFE_FETCH_METHODS, true)
                || str_starts_with($method, 'fetch_');
        }

        return false;
    }

    private function isAuthVariableName(string $varName): bool
    {
        $normalized = (string) preg_replace('/([a-z0-9])([A-Z])/', '$1_$2', $varName);
        $normalized = strtolower((string) preg_replace('/([A-Z]+)([A-Z][a-z])/', '$1_$2', $normalized));

        if (in_array($normalized, self::AUTH_VAR_TOKENS, true)) {
            return true;
        }

        foreach (self::AUTH_VAR_SUBSTRINGS as $stem) {
            if (str_contains($normalized, $stem)) {
                return true;
            }
        }

        $tokens = array_values(array_filter(
            explode('_', $normalized),
            static function (string $t): bool {
                return $t !== '';
            }
        ));

        foreach ($tokens as $tok) {
            if (in_array($tok, self::AUTH_VAR_TOKENS, true)) {
                return true;
            }
        }

        if (count($tokens) >= 2 && in_array($tokens[0], ['can', 'cannot'], true)) {
            return true;
        }

        return false;
    }

    /**
     * Exempts `return $this->prop = ...` when the enclosing method declares a non-boolean
     * return type (`: array`, `: string`, `: int`, `: float`, `: object`, `: Collection`, `: ?Model`, etc.)
     * OR is outside `Policies/` inside a non-boolean getter/factory method (`get*`, `build*`, `load*`,
     * `fetch*`, `resolve*`, `make*`, `create*`).
     *
     * @param array{inPoliciesFile: bool, className: ?string, scopeName: ?string, returnType: ?Node, inAuthGate: bool} $ctx
     */
    private function isSafeNonBooleanPropertyReturn(Assign $assign, array $ctx): bool
    {
        if (!$this->isThisPropertyAssign($assign)) {
            return false;
        }

        if ($this->isNonBooleanReturnType($ctx['returnType'])) {
            return true;
        }

        if (!$this->isAuthOrPolicyContext($ctx) && $ctx['scopeName'] !== null) {
            if (preg_match(self::NON_BOOLEAN_GETTER_REGEX, $ctx['scopeName']) === 1) {
                $isBoolLiteral = $assign->expr instanceof ConstFetch
                    && in_array(strtolower($assign->expr->name->toString()), ['true', 'false'], true);
                if (!$isBoolLiteral) {
                    return true;
                }
            }
        }

        return false;
    }

    private function isThisPropertyAssign(Assign $assign): bool
    {
        $var = $assign->var;
        while ($var instanceof Expr\ArrayDimFetch) {
            $var = $var->var;
        }

        return $var instanceof PropertyFetch
            && $var->var instanceof Variable
            && $var->var->name === 'this'
            && $var->name instanceof Identifier;
    }

    private function isNonBooleanReturnType(?Node $returnType): bool
    {
        if ($returnType === null) {
            return false;
        }
        if ($returnType instanceof NullableType) {
            return $this->isNonBooleanReturnType($returnType->type);
        }
        if ($returnType instanceof Identifier) {
            $name = strtolower($returnType->toString());

            return !in_array($name, ['bool', 'boolean', 'true', 'false', 'mixed'], true);
        }
        if ($returnType instanceof Name) {
            return true;
        }
        if ($returnType instanceof IntersectionType) {
            return true;
        }
        if ($returnType instanceof UnionType) {
            $hasConcreteNonNull = false;
            foreach ($returnType->types as $member) {
                if ($member instanceof Identifier && strtolower($member->toString()) === 'null') {
                    continue;
                }
                if (!$this->isNonBooleanReturnType($member)) {
                    return false;
                }
                $hasConcreteNonNull = true;
            }

            return $hasConcreteNonNull;
        }

        return false;
    }

    /**
     * @param array{inPoliciesFile: bool, className: ?string, scopeName: ?string, returnType: ?Node, inAuthGate: bool} $ctx
     */
    private function isAuthOrPolicyContext(array $ctx): bool
    {
        if ($ctx['inPoliciesFile'] || $ctx['inAuthGate']) {
            return true;
        }
        if ($ctx['className'] !== null && str_ends_with(strtolower($ctx['className']), 'policy')) {
            return true;
        }
        if ($ctx['scopeName'] !== null && preg_match(self::AUTH_METHOD_NAME_REGEX, $ctx['scopeName']) === 1) {
            return true;
        }

        return false;
    }

    /**
     * @param list<Node\Param> $params
     * @return array<string, bool>
     */
    private function extractParamNames(array $params): array
    {
        $out = [];
        foreach ($params as $param) {
            if ($param->var instanceof Variable && is_string($param->var->name)) {
                $out[$param->var->name] = true;
            }
        }

        return $out;
    }

    /**
     * Collects simple local variables assigned anywhere within $node without descending into
     * nested closures, arrow functions, functions, or classes.
     *
     * @param array<string, bool> $definedVars
     */
    private function collectAssignedVarsInNode(Node $node, array &$definedVars): void
    {
        if ($node instanceof Closure || $node instanceof ArrowFunction || $node instanceof ClassLike || $node instanceof Function_) {
            return;
        }

        if ($node instanceof Assign || $node instanceof AssignOp) {
            $this->collectTargetVarNames($node->var, $definedVars);
            $this->collectAssignedVarsInNode($node->expr, $definedVars);

            return;
        }

        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $this->collectAssignedVarsInNode($sub, $definedVars);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->collectAssignedVarsInNode($item, $definedVars);
                    }
                }
            }
        }
    }

    /**
     * @param array<string, bool> $definedVars
     */
    private function collectTargetVarNames(Node $target, array &$definedVars): void
    {
        if ($target instanceof Variable && is_string($target->name)) {
            $definedVars[$target->name] = true;

            return;
        }
        if ($target instanceof Array_ || $target instanceof List_) {
            foreach ($target->items as $item) {
                if ($item !== null) {
                    $this->collectTargetVarNames($item->value, $definedVars);
                }
            }
        }
    }

    /**
     * Walks boolean expressions (&&, ||, !, and, or) to find bare Assign nodes
     * WITHOUT descending into explicit comparison ops (===, !==, ==, !=, <, >) so
     * idiomatic `if (($x = fn()) !== false)` is NEVER falsely flagged.
     *
     * @return list<Assign>
     */
    private function extractDirectAssignments(Expr $expr): array
    {
        if ($expr instanceof Assign) {
            return [$expr];
        }

        if ($expr instanceof Expr\Cast) {
            return $this->extractDirectAssignments($expr->expr);
        }

        if ($expr instanceof BooleanNot) {
            return $this->extractDirectAssignments($expr->expr);
        }

        if ($expr instanceof BooleanAnd || $expr instanceof BooleanOr || $expr instanceof LogicalAnd || $expr instanceof LogicalOr) {
            return array_merge(
                $this->extractDirectAssignments($expr->left),
                $this->extractDirectAssignments($expr->right)
            );
        }

        return [];
    }

    private function isMemoizationCacheWrite(Assign $assign): bool
    {
        $var = $assign->var;
        while ($var instanceof Expr\ArrayDimFetch) {
            $var = $var->var;
        }
        if (
            $var instanceof PropertyFetch
            && $var->var instanceof Variable && $var->var->name === 'this'
            && $var->name instanceof Identifier
        ) {
            $propName = $var->name->toString();
            if (preg_match('/cache|memo|resolved/i', $propName) === 1) {
                return true;
            }

            // Exempt lazy property getters: `return $this->prop = new ...` or `return $this->prop = $this->prop ?? ...`
            if ($assign->var instanceof PropertyFetch) {
                if ($assign->expr instanceof New_) {
                    return true;
                }
                if (
                    $assign->expr instanceof Expr\BinaryOp\Coalesce
                    && $assign->expr->left instanceof PropertyFetch
                    && $assign->expr->left->var instanceof Variable && $assign->expr->left->var->name === 'this'
                    && $assign->expr->left->name instanceof Identifier
                    && $assign->expr->left->name->toString() === $propName
                ) {
                    return true;
                }
            }
        }

        return false;
    }

    private function isScalarOrBoolLiteral(Expr $expr): bool
    {
        if ($expr instanceof String_ || $expr instanceof Int_ || $expr instanceof Float_) {
            return true;
        }

        return $expr instanceof ConstFetch
            && in_array(strtolower($expr->name->toString()), ['true', 'false', 'null'], true);
    }
}
