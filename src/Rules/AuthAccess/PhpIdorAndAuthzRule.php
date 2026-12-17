<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpSymbolIndex;

/**
 * Detects Insecure Direct Object Reference (IDOR / CWE-639), Missing Authorization (CWE-862),
 * and non-atomic balance/credit check-then-update TOCTOU race conditions (CWE-362)
 * in PHP handlers and Laravel controllers.
 */
final class PhpIdorAndAuthzRule extends AbstractRule
{
    private const AUTHZ_SIGNAL_REGEX = '/->authorize\s*\(|Gate::(?:authorize|allows|denies)|->can\s*\(|->cannot\s*\(|abort_if\s*\(|abort_unless\s*\(|policy\s*\(|->where\s*\(\s*[\'"](?:user_id|owner_id|tenant_id|author_id|account_id)[\'"]|\$_SESSION\s*\[\s*[\'"]user_id[\'"]\s*\]|auth\(\)->id\(\)|->user\(\)->id\b|->user\(\)->tenant_id\b|->get(?:Tenant|User|Owner|Account|Customer)Id\s*\(|findOneBy\s*\(\s*\[[^\]]*[\'"](?:tenant|tenantId|user|userId|owner|ownerId|customer|customerId|account|accountId)[\'"]|AuthenticatedShopContext|TenantUnitOfWork|AccessDeniedException|AuthorizationException|->isOwnedBy\s*\(|->belongsTo\s*\(/i';

    private const MODEL_LOOKUP_METHODS = ['find', 'findorfail', 'destroy'];

    private const NON_CONTROLLER_PATH_REGEX = '#/(?:actions|jobs|repositories|services|http/requests|requests|console|listeners|notifications|mail|observers|policies|models)/#i';

    public function id(): string
    {
        return 'PHP_IDOR_MISSING_AUTHZ';
    }

    public function title(): string
    {
        return 'Potential IDOR / missing object-level authorization or balance TOCTOU race';
    }

    public function description(): string
    {
        return 'Flags controller/handler methods fetching, updating, or deleting records directly by ID without ownership/policy checks, and non-atomic balance check-then-update mutations.';
    }

    public function category(): Category
    {
        return Category::authAccess();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-639';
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

        $normPath = '/' . ltrim(str_replace('\\', '/', strtolower($target->relativePath)), '/');
        $isNonControllerPath = !str_contains($normPath, '/controllers/')
            && preg_match(self::NON_CONTROLLER_PATH_REGEX, $normPath) === 1;
        $isAdminControllerPath = preg_match('#/controllers/(?:[^/]+/)*admin/#i', $normPath) === 1;
        $queuedClasses = $this->collectQueuedClasses($ast, $context, $finder);
        $fileUsesDoctrine = stripos($target->content, 'Doctrine\\') !== false
            || preg_match('/\bEntityManager(?:Interface)?\b|\$em\s*->\s*(?:find|getRepository|remove|flush|persist)\b/i', $target->content) === 1;

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $node = $scope['node'];
            if (!$node instanceof ClassMethod && !$node instanceof Function_) {
                continue;
            }

            $stmts = $scope['stmts'];
            $tainted = $scope['taintedVars'];
            $scopeText = $this->scopeSlice($target, $node);
            $hasAuthz = preg_match(self::AUTHZ_SIGNAL_REGEX, $scopeText) === 1;

            // 1. Non-atomic balance/credit TOCTOU check-then-update (CWE-362)
            if (
                preg_match('/->balance\s*>=?\s*\$\w+/i', $scopeText) === 1
                && preg_match('/->update\s*\(\s*\[[^\]]*[\'"]balance[\'"]\s*=>/i', $scopeText) === 1
                && preg_match('/DB::transaction|lockForUpdate|sharedLock|->decrement\s*\(/i', $scopeText) !== 1
            ) {
                foreach ($finder->findInstanceOf($stmts, Node\Stmt\If_::class) as $ifStmt) {
                    $line = $ifStmt->getStartLine();
                    if (stripos((string) $target->lineAt($line), 'balance') !== false) {
                        $findings[] = $this->finding(
                            $target,
                            'Check-then-update on account balance runs without a database transaction, row lock (lockForUpdate), or positive-amount validation (TOCTOU race condition & negative-amount exploit, CWE-362).',
                            'Validate amount > 0 and perform balance changes atomically inside DB::transaction() with ->lockForUpdate() or a conditional atomic UPDATE WHERE balance >= ?.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                        );
                        break;
                    }
                }
            }

            if ($hasAuthz || $isNonControllerPath || $isAdminControllerPath) {
                continue;
            }

            $scopeClassLower = is_string($scope['className']) ? strtolower(ltrim($scope['className'], '\\')) : '';
            if ($scopeClassLower !== '') {
                if (isset($queuedClasses[$scopeClassLower]) || preg_match('/(?:^|\\\\)admin\\\\/', $scopeClassLower) === 1) {
                    continue;
                }
            }

            // 2. Direct Model::findOrFail($id) / Model::destroy($id) without ownership or Policy check
            $flaggedInScope = false;
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $cls = $call->class->getLast();
                $method = strtolower($call->name->toString());
                if (!in_array($method, self::MODEL_LOOKUP_METHODS, true)) {
                    continue;
                }
                if (in_array(strtolower($cls), ['db', 'cache', 'config', 'route', 'log', 'auth', 'http', 'blade', 'schema', 'redirect', 'process'], true)) {
                    continue;
                }
                $args = $call->getArgs();
                if ($args === []) {
                    continue;
                }

                $arg = $args[0]->value;
                $isUserIdOrRouteId = $context->taintAnalyzer->taintSource($arg, $tainted) !== null
                    || ($arg instanceof Variable && is_string($arg->name) && in_array($arg->name, $scope['params'], true));

                if ($isUserIdOrRouteId) {
                    $line = $call->getStartLine();
                    $isDestructive = $method === 'destroy' || preg_match('/->(?:update|delete|save|forceFill)\s*\(/i', $scopeText) === 1;
                    $findings[] = $this->finding(
                        $target,
                        sprintf(
                            '%s::%s() accesses or mutates a record directly by ID without verifying ownership or authorization policy (IDOR / CWE-639).',
                            $cls,
                            $call->name->toString()
                        ),
                        'Enforce object-level authorization using $this->authorize("view"|"update"|"delete", $model), Laravel Policies/Gates, or scope queries to the authenticated user/tenant.',
                        $line,
                        $target->lineAt($line),
                        $isDestructive ? Severity::critical() : Severity::high(),
                    );
                    $flaggedInScope = true;
                    break;
                }
            }

            if ($flaggedInScope) {
                continue;
            }

            // 3. Route-model-bound Eloquent mutation ($article->delete() / $comment->update(...)) without policy/ownership check (CWE-862 / CWE-639)
            $modelParamNames = [];
            foreach ($node->getParams() as $param) {
                if ($param->type instanceof Name && $param->var instanceof Variable && is_string($param->var->name)) {
                    $typeName = $param->type->getLast();
                    if (!in_array(strtolower($typeName), ['request', 'pdo', 'mysqli', 'closure', 'string', 'int', 'array', 'bool'], true)) {
                        $modelParamNames[] = $param->var->name;
                    }
                }
            }

            if ($modelParamNames !== []) {
                foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                    if (!$call->name instanceof Identifier || !$call->var instanceof Variable || !is_string($call->var->name)) {
                        continue;
                    }
                    $method = strtolower($call->name->toString());
                    if (in_array($call->var->name, $modelParamNames, true) && in_array($method, ['update', 'delete', 'forcedelete', 'save'], true)) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                'Route-bound model "$%s->%s()" modifies or deletes a record without an authorization or ownership check (CWE-639 / CWE-862).',
                                $call->var->name,
                                $call->name->toString()
                            ),
                            'Authorize the action with $this->authorize(...) / Gate::authorize(...) or route ->can(...) middleware before mutating or deleting the model.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                        );
                        $flaggedInScope = true;
                        break;
                    }
                }
            }

            if ($flaggedInScope) {
                continue;
            }

            // 4. Procedural PDO lookup by GET/POST ID without user/session scoping: SELECT * FROM invoices WHERE id = ? -> execute([$_GET['invoice_id']])
            if (
                preg_match('/SELECT\s+.*?\s+FROM\s+\w+\s+WHERE\s+id\s*=\s*\?/i', $scopeText) === 1
                && preg_match('/->execute\s*\(\s*\[[^\]]*\$_(?:GET|POST|REQUEST)\s*\[/i', $scopeText) === 1
            ) {
                foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                    if ($call->name instanceof Identifier && strtolower($call->name->toString()) === 'execute') {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            $target,
                            'Database query fetches a record solely by client-supplied ID without filtering by the authenticated user or tenant (IDOR, CWE-639).',
                            'Include an ownership predicate (e.g. WHERE id = ? AND user_id = ?) bound to the server-side authenticated session user ID.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                        );
                        break;
                    }
                }
            }
            // 5. Doctrine EntityManager / Repository ->find($id) without ownership/tenant/authorization check (IDOR, CWE-639)
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier || strtolower($call->name->toString()) !== 'find') {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $args = $call->getArgs();
                $idArg = null;
                $entityLabel = $fileUsesDoctrine ? 'Doctrine entity' : 'repository';
                $isDoctrineEmPattern = false;

                // Pattern A: $em->find(Order::class, $id)
                if (count($args) >= 2 && $args[0]->value instanceof Node\Expr\ClassConstFetch && $args[0]->value->class instanceof Name) {
                    $entityLabel = $args[0]->value->class->getLast();
                    $idArg = $args[1]->value;
                    $isDoctrineEmPattern = true;
                }
                // Pattern B: $em->getRepository(Order::class)->find($id)
                elseif (
                    count($args) === 1
                    && $call->var instanceof MethodCall
                    && $call->var->name instanceof Identifier
                    && strtolower($call->var->name->toString()) === 'getrepository'
                    && !(method_exists($call->var, 'isFirstClassCallable') && $call->var->isFirstClassCallable())
                ) {
                    $repoArgs = $call->var->getArgs();
                    if (isset($repoArgs[0]) && $repoArgs[0]->value instanceof Node\Expr\ClassConstFetch && $repoArgs[0]->value->class instanceof Name) {
                        $entityLabel = $repoArgs[0]->value->class->getLast();
                    }
                    $idArg = $args[0]->value;
                    $isDoctrineEmPattern = true;
                }
                // Pattern C: $orderRepository->find($id) / $this->orderRepo->find($id)
                elseif (count($args) === 1) {
                    $recvName = null;
                    if ($call->var instanceof Variable && is_string($call->var->name)) {
                        $recvName = $call->var->name;
                    } elseif ($call->var instanceof Node\Expr\PropertyFetch && $call->var->name instanceof Identifier) {
                        $recvName = $call->var->name->toString();
                    }
                    if ($recvName !== null && preg_match('/repo(?:sitory)?$/i', $recvName) === 1) {
                        $entityLabel = $recvName;
                        $idArg = $args[0]->value;
                    }
                }

                if ($idArg === null) {
                    continue;
                }

                $isUserIdOrRouteId = $context->taintAnalyzer->taintSource($idArg, $tainted) !== null
                    || ($idArg instanceof Variable && is_string($idArg->name) && in_array($idArg->name, $scope['params'], true));

                if ($isUserIdOrRouteId) {
                    $line = $call->name->getStartLine();
                    $isDestructive = preg_match('/->(?:remove|flush|delete|update|save|set\w+)\s*\(/i', $scopeText) === 1;
                    $useDoctrineWording = $fileUsesDoctrine || $isDoctrineEmPattern;
                    $findings[] = $this->finding(
                        $target,
                        sprintf(
                            '%s ->find() on "%s" loads a record solely by client/route ID without verifying ownership, tenant scope, or authorization policy (IDOR / CWE-639).',
                            $useDoctrineWording ? 'Doctrine' : 'Repository',
                            $entityLabel
                        ),
                        $useDoctrineWording
                            ? 'Scope the lookup with findOneBy(["id" => $id, "tenantId" => $tenantId]) / userId filter or verify ownership via an authorization policy/voter before returning or mutating the entity.'
                            : 'Scope the lookup to the authenticated user/tenant or verify ownership via $this->authorize(...) / an authorization policy before returning or mutating the record.',
                        $line,
                        $target->lineAt($line),
                        $isDestructive ? Severity::critical() : Severity::high(),
                    );
                    break;
                }
            }
        }

        return $findings;
    }

    /**
     * Collects lowercase FQCNs of classes in the AST implementing ShouldQueue (directly or transitively).
     *
     * @param list<Node> $ast
     * @return array<string, bool>
     */
    private function collectQueuedClasses(array $ast, ScanContext $context, NodeFinder $finder): array
    {
        $queued = [];
        $symbolIndex = $context->symbolIndex();

        foreach ($finder->findInstanceOf($ast, Class_::class) as $classNode) {
            if ($classNode->name === null) {
                continue;
            }
            $fqcn = PhpSymbolIndex::resolvedNodeName($classNode, $classNode->name->toString());
            $fqcnLower = strtolower(ltrim($fqcn, '\\'));

            foreach ($classNode->implements as $impl) {
                $implResolved = strtolower(PhpSymbolIndex::resolvedName($impl));
                $implShort = str_contains($implResolved, '\\') ? substr($implResolved, (int) strrpos($implResolved, '\\') + 1) : $implResolved;
                if ($implShort === 'shouldqueue') {
                    $queued[$fqcnLower] = true;
                    break;
                }
            }

            if (!isset($queued[$fqcnLower])) {
                foreach ($symbolIndex->allImplementedInterfaces($fqcn) as $iface) {
                    $ifaceLower = strtolower(ltrim($iface, '\\'));
                    $ifaceShort = str_contains($ifaceLower, '\\') ? substr($ifaceLower, (int) strrpos($ifaceLower, '\\') + 1) : $ifaceLower;
                    if ($ifaceShort === 'shouldqueue') {
                        $queued[$fqcnLower] = true;
                        break;
                    }
                }
            }
        }

        return $queued;
    }

    private function scopeSlice(ScanTarget $target, Node $node): string
    {
        $lines = $target->lines();
        $start = max(0, $node->getStartLine() - 1);
        $end = max($start, $node->getEndLine() - 1);

        return implode("\n", array_slice($lines, $start, $end - $start + 1));
    }
}
