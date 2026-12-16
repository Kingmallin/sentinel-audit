<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BinaryOp\BooleanAnd;
use PhpParser\Node\Expr\BinaryOp\BooleanOr;
use PhpParser\Node\Expr\BinaryOp\LogicalAnd;
use PhpParser\Node\Expr\BinaryOp\LogicalOr;
use PhpParser\Node\Expr\BooleanNot;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\Float_;
use PhpParser\Node\Scalar\Int_;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ElseIf_;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\Return_;
use PhpParser\NodeFinder;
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
 *  - return $this->cache ??= compute(); (AssignOp\Coalesce, not Assign)
 */
final class PhpAssignmentInConditionRule extends AbstractRule
{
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
        return Category::AuthAccess;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Critical;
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

        $finder = new NodeFinder();
        $findings = [];
        $flaggedLines = [];

        // 1. if (...) / elseif (...) / ternary cond ? a : b
        foreach ($finder->find($ast, static fn (Node $n): bool => $n instanceof If_ || $n instanceof ElseIf_ || $n instanceof Ternary) as $condNode) {
            $cond = $condNode->cond;
            foreach ($this->extractDirectAssignments($cond) as $assign) {
                $line = $assign->getStartLine();
                if (isset($flaggedLines[$line])) {
                    continue;
                }
                $flaggedLines[$line] = true;

                $isLiteral = $this->isScalarOrBoolLiteral($assign->expr);
                $findings[] = $this->finding(
                    target: $target,
                    description: $isLiteral
                        ? 'Condition performs an assignment (=) of a literal value instead of a comparison (===), causing the check to always evaluate to the assigned value and mutating state (CWE-481).'
                        : 'Condition performs a bare assignment (=) instead of a comparison (===), which can silently bypass authentication or authorization checks (CWE-481).',
                    remediation: 'Replace the single "=" assignment operator with strict comparison "===" (or wrap an intentional lookup assignment in an explicit comparison such as `if (($row = fetch()) !== null)`).',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: $isLiteral ? Severity::Critical : Severity::High,
                );
            }
        }

        // 2. abort_if($cond, ...) / abort_unless($cond, ...) / assert($cond)
        foreach ($finder->findInstanceOf($ast, FuncCall::class) as $call) {
            if (!$call->name instanceof Name) {
                continue;
            }
            $fn = strtolower($call->name->toString());
            if (!in_array($fn, ['abort_if', 'abort_unless', 'assert'], true)) {
                continue;
            }
            $args = $call->getArgs();
            if ($args === []) {
                continue;
            }
            foreach ($this->extractDirectAssignments($args[0]->value) as $assign) {
                $line = $assign->getStartLine();
                if (isset($flaggedLines[$line])) {
                    continue;
                }
                $flaggedLines[$line] = true;

                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('%s() condition performs an assignment (=) instead of an equality comparison (===), silently bypassing the security guard (CWE-481).', $fn),
                    remediation: 'Use strict equality "===" or "!==" inside guard checks.',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: Severity::Critical,
                );
            }
        }

        // 3. return $user->id = $post->user_id; (Policies, Gates, helper predicates)
        foreach ($finder->findInstanceOf($ast, Return_::class) as $ret) {
            if ($ret->expr === null) {
                continue;
            }
            foreach ($this->extractDirectAssignments($ret->expr) as $assign) {
                if ($this->isMemoizationCacheWrite($assign)) {
                    continue;
                }
                $line = $assign->getStartLine();
                if (isset($flaggedLines[$line])) {
                    continue;
                }
                $flaggedLines[$line] = true;

                $findings[] = $this->finding(
                    target: $target,
                    description: 'Return statement returns the result of an assignment (=) instead of a comparison (===). In authorization policies or predicates, this silently grants access whenever the assigned value is truthy (CWE-481).',
                    remediation: 'Replace "=" with strict equality "===" (e.g. `return $user->id === $model->user_id;`).',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: Severity::Critical,
                );
            }
        }

        // 4. Arrow function predicates: fn ($user, $post) => $user->id = $post->user_id
        foreach ($finder->findInstanceOf($ast, ArrowFunction::class) as $arrow) {
            foreach ($this->extractDirectAssignments($arrow->expr) as $assign) {
                $line = $assign->getStartLine();
                if (isset($flaggedLines[$line])) {
                    continue;
                }
                $flaggedLines[$line] = true;

                $findings[] = $this->finding(
                    target: $target,
                    description: 'Arrow function returns an assignment (=) instead of a comparison (===), bypassing boolean authorization checks (CWE-481).',
                    remediation: 'Replace "=" with strict comparison "===" in the arrow function body.',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: Severity::Critical,
                );
            }
        }

        return $findings;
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
        if (!$var instanceof Expr\ArrayDimFetch) {
            return false;
        }
        while ($var instanceof Expr\ArrayDimFetch) {
            $var = $var->var;
        }
        if (
            $var instanceof Expr\PropertyFetch
            && $var->var instanceof Expr\Variable && $var->var->name === 'this'
            && $var->name instanceof Node\Identifier
        ) {
            return preg_match('/cache|memo|resolved/i', $var->name->toString()) === 1;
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
