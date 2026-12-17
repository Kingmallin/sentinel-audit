<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\BinaryOp;
use PhpParser\Node\Expr\BinaryOp\Coalesce;
use PhpParser\Node\Expr\BinaryOp\Div;
use PhpParser\Node\Expr\BinaryOp\Minus;
use PhpParser\Node\Expr\BinaryOp\Mod;
use PhpParser\Node\Expr\BinaryOp\Mul;
use PhpParser\Node\Expr\BinaryOp\Plus;
use PhpParser\Node\Expr\CallLike;
use PhpParser\Node\Expr\Cast;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\NullsafePropertyFetch;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\Float_;
use PhpParser\Node\Scalar\Int_;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpSymbolIndex;
use SentinelAudit\Parsers\PhpTaintAnalyzer;

/**
 * Detects critical payment & Stripe webhook vulnerabilities:
 *  - Unverified payment/Stripe webhooks (handling Stripe event types or calling
 *    Event::constructFrom() without signature verification)
 *  - Client-controlled payment amounts, unit_amounts, prices, or discounts passed to
 *    Stripe SDK or Laravel Cashier charge methods (preserving numeric casts via taint analysis)
 */
final class PaymentWebhookSecurityRule extends AbstractRule
{
    private const SUPPORTS_KEYWORDS = [
        'stripe', 'webhook', 'paymentintent', 'charge', 'checkout',
        'payment_intent', 'checkout.session', 'invoice.paid', 'singlecharge', '->charge(',
        'invoicefor', '->tab(', 'checkoutcharge',
    ];

    private const STRONG_SIGNATURE_VERIFY_REGEX = '/Webhook::constructEvent\s*\(|WebhookSignature::verifyHeader\s*\(|\bopenssl_verify\s*\(|\bsodium_crypto_auth_verify\s*\(|\bsodium_crypto_sign_verify_detached\s*\(|\bVerifyWebhookSignature\b/i';

    private const HTTP_INTAKE_REGEX = '/php:\/\/input|\$_(?:POST|GET|REQUEST)\b|\$_SERVER\s*\[\s*[\'"]HTTP_|->getContent\s*\(|->header\s*\(|->headers\b|->getHeader(?:Line)?\s*\(|->getBody\s*\(|\brequest\s*\(\s*\)|\bRequest::|\bgetallheaders\s*\(|\bapache_request_headers\s*\(|\$request\s*->/i';

    private const WEBHOOK_EVENT_REGEX = '/^(?:checkout\.session\.(?:completed|async_payment_succeeded|expired)|payment_intent\.(?:succeeded|payment_failed|amount_capturable_updated|canceled)|invoice\.(?:paid|payment_succeeded|payment_failed)|customer\.subscription\.(?:created|updated|deleted|trial_will_end)|charge\.(?:succeeded|failed|refunded|dispute\.created))$/i';

    private const PAYLOAD_OR_HANDLER_SIGNAL_REGEX = '/\$request\b|php:\/\/input|\bjson_decode\s*\(|\$_POST\b|\$payload\b|\$event\b|\bcase\s+[\'"]|\bswitch\s*\(|\bmatch\s*\(|===|==/i';

    /** @var list<string> */
    private const AMOUNT_ARRAY_KEYS = [
        'amount', 'unit_amount', 'unit_amount_decimal', 'price', 'discount', 'amount_off',
    ];

    /** @var list<string> */
    private const STRIPE_STATIC_CREATE_CLASSES = [
        'paymentintent', 'charge', 'session', 'invoiceitem', 'refund',
    ];

    /** @var list<string> */
    private const STRIPE_CLIENT_SERVICE_PROPS = [
        'paymentintents', 'charges', 'sessions', 'invoiceitems', 'refunds',
    ];

    /** @var array<string, int> */
    private const CASHIER_CHARGE_METHOD_AMOUNT_ARG = [
        'charge' => 0,
        'singlecharge' => 0,
        'pay' => 0,
        'checkoutcharge' => 0,
        'invoicefor' => 1,
        'tab' => 1,
    ];

    /** @var list<string> */
    private const BILLABLE_RECEIVER_NAMES = [
        'user', 'authuser', 'currentuser', 'customer', 'billable', 'account',
        'member', 'owner', 'team', 'tenant', 'org', 'organization', 'subscriber',
    ];

    private const ID_LIKE_NAME_REGEX = '/^(?:id|(?:order|invoice|booking|cart|payment|customer|user|account|subscription|plan|product|item|transaction|session|charge|checkout|intent|client|tenant|org|member|reference|ref)_?id)$/i';

    /** @var list<string> */
    private const NON_CONTROLLER_SUFFIXES = [
        'job', 'listener', 'service', 'action', 'handler', 'event', 'command',
        'middleware', 'repository', 'policy', 'resource', 'dto', 'model', 'mail', 'notification',
    ];

    /** @var list<string> */
    private const NUMERIC_MATH_FUNCTIONS = [
        'round', 'ceil', 'floor', 'abs', 'intval', 'floatval', 'doubleval', 'bcmul', 'bcadd', 'bcsub',
    ];

    private const QUANTITY_NAME_REGEX = '/\b(?:qty|quantity|count|seats|months|days|years|units|items|guests|tickets)\b/i';
    private const DONATION_NAME_REGEX = '/(?:donation|tip|deposit|gratuity|pledge|contribution)/i';
    private const POSITIVE_MIN_GUARD_REGEX = '/\bmin\s*:\s*[1-9]\d*|\bgt\s*:\s*0\b|>\s*0\b|>=\s*[1-9]\d*|\bmin_amount\b|\bmax\s*\(\s*[1-9]\d*\s*,/i';

    public function id(): string
    {
        return 'PAYMENT_WEBHOOK_SECURITY';
    }

    public function title(): string
    {
        return 'Unverified payment webhook or client-controlled payment amount';
    }

    public function description(): string
    {
        return 'Detects Stripe/payment webhook handlers missing cryptographic signature verification and payment charge/checkout calls accepting untrusted client-controlled amounts, prices, or discounts.';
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
        return 'CWE-345';
    }

    public function owasp(): ?string
    {
        return 'A08:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->language !== 'php') {
            return false;
        }

        $lower = strtolower($target->content);
        foreach (self::SUPPORTS_KEYWORDS as $kw) {
            if (str_contains($lower, $kw)) {
                return true;
            }
        }

        return false;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];

        $classMeta = $this->analyzeClassVerificationContext($ast, $target, $finder);
        $hasStripeContext = preg_match('/\b(?:stripe|cashier|billable|paymentintent|checkout|unit_amount|line_items|singlecharge|invoicefor|checkoutcharge)\b/i', $target->content) === 1;

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $node = $scope['node'];
            $stmts = $node === null ? $this->extractTopLevelOnlyStmts($scope['stmts']) : $scope['stmts'];
            if ($stmts === []) {
                continue;
            }
            $className = is_string($scope['className']) ? strtolower($scope['className']) : '';

            $scopeText = $this->scopeSlice($target, $node, $stmts);
            $strippedScopeText = $this->stripPhpComments($scopeText);

            // 1. Unverified payment/Stripe webhooks (CRITICAL) & fail-open signature fallback
            $classProtected = isset($classMeta['protectedClasses'][$className]);
            $isNestedClosure = $node instanceof \PhpParser\Node\Expr\Closure || $node instanceof \PhpParser\Node\Expr\ArrowFunction;
            $isNonPublicMethod = $node instanceof ClassMethod && ($node->isPrivate() || $node->isProtected());
            $enclosingClassVerifies = isset($classMeta['verifyHelpers'][$className]) && $classMeta['verifyHelpers'][$className] !== [];
            $isControllerClass = isset($classMeta['controllerClasses'][$className]);
            $isPublicControllerEntryPoint = $node instanceof ClassMethod && $node->isPublic() && $isControllerClass;

            if (!$classProtected) {
                $scopeHasSelfVerify = $this->hasSignatureVerification($strippedScopeText);
                $isVerified = $scopeHasSelfVerify
                    || $this->callsClassVerifyHelper($stmts, $classMeta['verifyHelpers'][$className] ?? [], $finder)
                    || ($isNestedClosure && $enclosingClassVerifies)
                    || ($isNonPublicMethod && $enclosingClassVerifies);

                if (!$isVerified) {
                    $hasHttpIntake = $this->hasHttpRequestIntakeSignals($scope, $strippedScopeText);
                    if ($hasHttpIntake || $isPublicControllerEntryPoint) {
                        $this->checkUnverifiedWebhookScope($stmts, $strippedScopeText, $target, $finder, $findings);
                    }
                } elseif (!$isNestedClosure && $scopeHasSelfVerify) {
                    $this->checkFailOpenWebhookFallback($stmts, $target, $finder, $findings);
                }
            }

            // 2. Client-controlled payment amounts/prices (CRITICAL)
            $this->checkClientControlledAmounts(
                $stmts,
                $scope,
                $scopeText,
                $hasStripeContext,
                $target,
                $context->taintAnalyzer,
                $finder,
                $findings
            );
        }

        return $this->deduplicateFindings($findings);
    }

    /**
     * @param list<Node> $ast
     * @return array{
     *   protectedClasses: array<string, bool>,
     *   verifyHelpers: array<string, array<string, bool>>,
     *   controllerClasses: array<string, bool>
     * }
     */
    private function analyzeClassVerificationContext(array $ast, ScanTarget $target, NodeFinder $finder): array
    {
        $protectedClasses = [];
        $verifyHelpers = [];
        $controllerClasses = [];
        $normPath = strtolower(str_replace('\\', '/', $target->relativePath));
        $inControllersDir = str_contains($normPath, '/controllers/') || str_starts_with($normPath, 'controllers/');

        foreach ($finder->findInstanceOf($ast, Class_::class) as $class) {
            if ($class->name === null) {
                continue;
            }
            $shortName = strtolower($class->name->toString());
            $fqcn = strtolower(PhpSymbolIndex::resolvedNodeName($class, $class->name->toString()));

            $isNonControllerSuffix = false;
            foreach (self::NON_CONTROLLER_SUFFIXES as $suffix) {
                if (str_ends_with($shortName, $suffix)) {
                    $isNonControllerSuffix = true;
                    break;
                }
            }

            // Detect HTTP controller classes (explicit *Controller name/parent, or under Controllers/ without a Job/Listener/Service/Action suffix)
            $extendsController = false;
            if ($class->extends !== null) {
                $extResolved = strtolower(ltrim(PhpSymbolIndex::resolvedName($class->extends), '\\'));
                $extShort = strtolower($class->extends->getLast());
                if (str_ends_with($extShort, 'controller')) {
                    $extendsController = true;
                }
                // Skip Laravel Cashier WebhookController subclasses (they enforce VerifyWebhookSignature)
                if (
                    str_contains($extResolved, 'cashier') && str_ends_with($extShort, 'webhookcontroller')
                    || ($extShort === 'webhookcontroller' && stripos($target->content, 'Cashier') !== false)
                ) {
                    $protectedClasses[$fqcn] = true;
                }
            }

            if (str_ends_with($shortName, 'controller') || $extendsController || ($inControllersDir && !$isNonControllerSuffix)) {
                $controllerClasses[$fqcn] = true;
            }

            foreach ($class->getMethods() as $method) {
                $mLower = strtolower($method->name->toString());
                $mText = $this->stripPhpComments($target->sliceLines($method->getStartLine(), $method->getEndLine()));

                if (in_array($mLower, ['__construct', 'middleware'], true) && stripos($mText, 'VerifyWebhookSignature') !== false) {
                    $protectedClasses[$fqcn] = true;
                }

                if ($this->hasSignatureVerification($mText)) {
                    $verifyHelpers[$fqcn][$mLower] = true;
                }
            }
        }

        return [
            'protectedClasses' => $protectedClasses,
            'verifyHelpers' => $verifyHelpers,
            'controllerClasses' => $controllerClasses,
        ];
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, bool> $classVerifyMethods
     */
    private function callsClassVerifyHelper(array $stmts, array $classVerifyMethods, NodeFinder $finder): bool
    {
        if ($classVerifyMethods === []) {
            return false;
        }

        foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
            if (
                $call->var instanceof Variable
                && $call->var->name === 'this'
                && $call->name instanceof Identifier
                && isset($classVerifyMethods[strtolower($call->name->toString())])
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Detects fail-open webhook verification where signature checking is wrapped in an `if ($secret !== '')`
     * or ternary (`$secret ? Webhook::constructEvent(...) : json_decode(...)`) whose fallback branch trusts
     * raw `json_decode($payload)` / `Event::constructFrom(...)` instead of rejecting the request.
     *
     * @param list<Node> $stmts
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function checkFailOpenWebhookFallback(array $stmts, ScanTarget $target, NodeFinder $finder, array &$findings): void
    {
        foreach ($finder->findInstanceOf($stmts, \PhpParser\Node\Stmt\If_::class) as $ifStmt) {
            if ($ifStmt->else === null && $ifStmt->elseifs === []) {
                continue;
            }

            $branchBodies = [];
            $branchBodies[] = $this->stripPhpComments($this->sliceStmtsBody($ifStmt->stmts, $target));
            foreach ($ifStmt->elseifs as $elseif) {
                $branchBodies[] = $this->stripPhpComments($this->sliceStmtsBody($elseif->stmts, $target));
            }
            if ($ifStmt->else !== null) {
                $branchBodies[] = $this->stripPhpComments($this->sliceStmtsBody($ifStmt->else->stmts, $target));
            }

            if ($this->branchesFailOpen($branchBodies)) {
                $line = $ifStmt->getStartLine();
                $findings[] = $this->finding(
                    $target,
                    'Payment webhook signature verification fails open: when the webhook secret is empty/unset, a fallback branch accepts raw unverified json_decode()/Event::constructFrom() payloads instead of rejecting the request (CWE-345).',
                    'Fail closed when the webhook secret is missing (abort(500) / return 500 or 401) and never fall back to raw json_decode() on webhook payloads.',
                    $line,
                    $target->lineAt($line),
                    Severity::critical()
                );
            }
        }

        // Also inspect ternary expressions:
        // `$secret ? Webhook::constructEvent(...) : json_decode(...)`
        // `!$secret ? json_decode(...) : Webhook::constructEvent(...)`
        foreach ($finder->findInstanceOf($stmts, Ternary::class) as $ternary) {
            $trueBranchExpr = $ternary->if !== null ? $ternary->if : $ternary->cond;
            $branchBodies = [
                $this->stripPhpComments($this->sliceExprCode($trueBranchExpr, $target)),
                $this->stripPhpComments($this->sliceExprCode($ternary->else, $target)),
            ];

            if ($this->branchesFailOpen($branchBodies)) {
                $line = $ternary->getStartLine();
                $findings[] = $this->finding(
                    $target,
                    'Payment webhook signature verification fails open: when the webhook secret is empty/unset, a ternary fallback branch accepts raw unverified json_decode()/Event::constructFrom() payloads instead of rejecting the request (CWE-345).',
                    'Fail closed when the webhook secret is missing (abort(500) / throw an exception) and never fall back to raw json_decode() on webhook payloads.',
                    $line,
                    $target->lineAt($line),
                    Severity::critical()
                );
            }
        }
    }

    /**
     * @param list<string> $branchBodies
     */
    private function branchesFailOpen(array $branchBodies): bool
    {
        $hasVerifyingBranch = false;
        $hasFailOpenJsonBranch = false;
        foreach ($branchBodies as $body) {
            if ($body === '') {
                continue;
            }
            if ($this->hasSignatureVerification($body)) {
                $hasVerifyingBranch = true;
            } elseif (
                preg_match('/\b(?:json_decode|Event::constructFrom)\s*\(/i', $body) === 1
                && preg_match('/\b(?:abort\s*\(|throw\s+new\b|,\s*(?:401|403|500|503)\b)/i', $body) !== 1
            ) {
                $hasFailOpenJsonBranch = true;
            }
        }

        return $hasVerifyingBranch && $hasFailOpenJsonBranch;
    }

    /**
     * @param list<Node\Stmt> $stmts
     */
    private function sliceStmtsBody(array $stmts, ScanTarget $target): string
    {
        if ($stmts === []) {
            return '';
        }
        $first = $stmts[0];
        $last = $stmts[count($stmts) - 1];
        $startPos = $first->getStartFilePos();
        $endPos = $last->getEndFilePos();
        if ($startPos >= 0 && $endPos >= $startPos && $endPos < strlen($target->content)) {
            return substr($target->content, $startPos, $endPos - $startPos + 1);
        }

        $start = $first->getStartLine();
        $end = $last->getEndLine();
        if ($start <= 0 || $end < $start) {
            return '';
        }

        return $target->sliceLines($start, $end);
    }

    private function sliceExprCode(Expr $expr, ScanTarget $target): string
    {
        $startPos = $expr->getStartFilePos();
        $endPos = $expr->getEndFilePos();
        if ($startPos >= 0 && $endPos >= $startPos && $endPos < strlen($target->content)) {
            return substr($target->content, $startPos, $endPos - $startPos + 1);
        }

        $start = $expr->getStartLine();
        $end = $expr->getEndLine();
        if ($start <= 0 || $end < $start) {
            return '';
        }

        return $target->sliceLines($start, $end);
    }

    /**
     * @param list<Node> $stmts
     * @param list<Finding> $findings
     */
    private function checkUnverifiedWebhookScope(
        array $stmts,
        string $scopeText,
        ScanTarget $target,
        NodeFinder $finder,
        array &$findings
    ): void {
        // 1A. Direct `Event::constructFrom(...)` without signature verification
        foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            if (strtolower($call->class->getLast()) === 'event' && strtolower($call->name->toString()) === 'constructfrom') {
                $line = $call->getStartLine();
                $findings[] = $this->finding(
                    $target,
                    'Stripe Event::constructFrom() parses a raw webhook payload without cryptographic signature verification (Webhook::constructEvent / WebhookSignature::verifyHeader), allowing forged payment events.',
                    'Verify the Stripe-Signature header using \\Stripe\\Webhook::constructEvent($payload, $sigHeader, $endpointSecret) instead of Event::constructFrom().',
                    $line,
                    $target->lineAt($line),
                    Severity::critical()
                );

                return;
            }
        }

        // 1B. Webhook event type literals handled without signature verification
        if (preg_match(self::PAYLOAD_OR_HANDLER_SIGNAL_REGEX, $scopeText) !== 1) {
            return;
        }

        // Avoid flagging WebhookEndpoint::create(['enabled_events' => ['invoice.paid']]) setup scripts
        if (stripos($scopeText, 'WebhookEndpoint::create') !== false || stripos($scopeText, 'webhookEndpoints->create') !== false) {
            if (preg_match('/\b(?:case|switch|match)\b|===|==/i', $scopeText) !== 1) {
                return;
            }
        }

        foreach ($finder->findInstanceOf($stmts, String_::class) as $strNode) {
            $val = trim($strNode->value);
            if (preg_match(self::WEBHOOK_EVENT_REGEX, $val) === 1) {
                $line = $strNode->getStartLine();
                $findings[] = $this->finding(
                    $target,
                    sprintf('Payment webhook handler processes event "%s" without verifying the webhook cryptographic signature (Webhook::constructEvent / hash_hmac + hash_equals / VerifyWebhookSignature), allowing attackers to spoof paid orders or subscriptions.', $val),
                    'Verify the webhook signature before processing events (e.g. \\Stripe\\Webhook::constructEvent($payload, $sigHeader, config(\'services.stripe.webhook_secret\')) or Laravel Cashier\'s VerifyWebhookSignature middleware).',
                    $line,
                    $target->lineAt($line),
                    Severity::critical(),
                    null,
                    ['event_type' => $val]
                );

                return;
            }
        }
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     */
    private function checkClientControlledAmounts(
        array $stmts,
        array $scope,
        string $scopeText,
        bool $hasStripeContext,
        ScanTarget $target,
        PhpTaintAnalyzer $taint,
        NodeFinder $finder,
        array &$findings
    ): void {
        // 2A. Static calls: PaymentIntent::create/update([...]), Charge::create/update([...]), Session::create([...])
        foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            $cls = strtolower($call->class->getLast());
            $method = strtolower($call->name->toString());
            if (!in_array($method, ['create', 'update'], true) || !in_array($cls, self::STRIPE_STATIC_CREATE_CLASSES, true)) {
                continue;
            }
            if (in_array($cls, ['session', 'invoiceitem', 'refund'], true) && !$hasStripeContext) {
                continue;
            }

            $args = $this->safeArgs($call);
            $paramsIndex = $method === 'update' ? 1 : 0;
            if (!isset($args[$paramsIndex])) {
                continue;
            }

            $paramsArray = $this->resolveArrayExpr($args[$paramsIndex]->value, $scope);
            if ($paramsArray !== null) {
                $this->inspectAmountArray($paramsArray, $call->class->getLast() . '::' . $call->name->toString() . '()', $scope, $scopeText, $target, $taint, $findings);
            }
        }

        // 2B. Method calls: $stripe->paymentIntents->create/update([...]) and Cashier ->charge / ->singleCharge / ->pay / ->invoiceFor / ->tab / ->checkoutCharge
        foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
            if (!$call->name instanceof Identifier) {
                continue;
            }
            $method = strtolower($call->name->toString());
            $args = $this->safeArgs($call);
            if ($args === []) {
                continue;
            }

            // Stripe SDK v7+ client: $stripe->paymentIntents->create/update([...]), $stripe->checkout->sessions->create([...])
            if (in_array($method, ['create', 'update'], true) && $this->isStripeClientServiceReceiver($call->var)) {
                $paramsIndex = $method === 'update' ? 1 : 0;
                if (isset($args[$paramsIndex])) {
                    $paramsArray = $this->resolveArrayExpr($args[$paramsIndex]->value, $scope);
                    if ($paramsArray !== null) {
                        $this->inspectAmountArray($paramsArray, 'Stripe->' . $call->name->toString() . '()', $scope, $scopeText, $target, $taint, $findings);
                    }
                }
                continue;
            }

            // Cashier / payment methods with per-method amount argument index
            if (isset(self::CASHIER_CHARGE_METHOD_AMOUNT_ARG[$method])) {
                $amountArgIdx = self::CASHIER_CHARGE_METHOD_AMOUNT_ARG[$method];
                if (!isset($args[$amountArgIdx])) {
                    continue;
                }
                if (in_array($method, ['pay', 'tab'], true) && !$hasStripeContext) {
                    continue;
                }
                if (!$hasStripeContext && !$this->isBillableReceiver($call->var)) {
                    continue;
                }

                $amountExpr = $args[$amountArgIdx]->value;
                if ($this->looksLikeIdAmountExpr($amountExpr, $scope)) {
                    continue;
                }

                $src = $this->taintSourceForAmount($amountExpr, $scope, $taint);
                if ($src === null) {
                    continue;
                }
                if ($this->isValidatedDonationOrTip($amountExpr, $src, $scope, $scopeText, $target)) {
                    continue;
                }

                $line = $call->name->getStartLine();
                $findings[] = $this->finding(
                    $target,
                    sprintf('Payment call ->%s() accepts a client-controlled amount derived from untrusted input (%s), allowing attackers to manipulate checkout prices or submit zero/negative charges (CWE-639 / CWE-840).', $call->name->toString(), $src),
                    'Compute payment totals exclusively server-side from authoritative catalog/product/plan prices stored in your database rather than trusting client-supplied amounts.',
                    $line,
                    $target->lineAt($line),
                    Severity::critical(),
                    null,
                    ['taint_source' => $src],
                    'CWE-840'
                );
            }
        }
    }

    /**
     * Recursively inspects Stripe parameter arrays for tainted amount/unit_amount/price/discount keys.
     *
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     */
    private function inspectAmountArray(
        Array_ $array,
        string $sinkLabel,
        array $scope,
        string $scopeText,
        ScanTarget $target,
        PhpTaintAnalyzer $taint,
        array &$findings
    ): void {
        foreach ($array->items as $item) {
            if ($item === null) {
                continue;
            }

            $keyName = $item->key instanceof String_ ? strtolower(trim($item->key->value)) : null;
            if ($keyName !== null && in_array($keyName, self::AMOUNT_ARRAY_KEYS, true)) {
                $src = $this->taintSourceForAmount($item->value, $scope, $taint);
                if ($src !== null && !$this->isValidatedDonationOrTip($item->value, $src, $scope, $scopeText, $target)) {
                    $line = $item->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        sprintf('%s sets payment field "%s" from untrusted client input (%s), enabling price tampering or arbitrary discount abuse (CWE-840).', $sinkLabel, $keyName, $src),
                        'Look up authoritative unit prices, plan amounts, and coupon discounts server-side from database/Stripe Price IDs instead of reading payment amounts from the request.',
                        $line,
                        $target->lineAt($line),
                        Severity::critical(),
                        null,
                        ['field' => $keyName, 'taint_source' => $src],
                        'CWE-840'
                    );
                }
                continue;
            }

            // Recurse into nested arrays such as `line_items => [['price_data' => ['unit_amount' => ...]]]`
            $nested = $this->resolveArrayExpr($item->value, $scope);
            if ($nested !== null) {
                $this->inspectAmountArray($nested, $sinkLabel, $scope, $scopeText, $target, $taint, $findings);
            }
        }
    }

    /**
     * Evaluates payment-amount taint while preserving numeric casts `(int)`/`(float)`/`intval()`
     * and traversing arithmetic scaling (`* 100`, `round(...)`), without false-positiving on
     * server-computed price * quantity formulas.
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function taintSourceForAmount(
        Expr $expr,
        array $scope,
        PhpTaintAnalyzer $taint,
        array $visited = []
    ): ?string {
        // Resolve local variable definitions first so server-price * quantity formulas aren't short-circuited
        if ($expr instanceof Variable && is_string($expr->name) && !isset($visited[$expr->name])) {
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$expr->name])) {
                $visited[$expr->name] = true;

                return $this->taintSourceForAmount($varExprs[$expr->name], $scope, $taint, $visited);
            }
        }

        if ($expr instanceof Mul) {
            // Avoid false positive on server-side `$product->price * $request->integer('quantity')` or `1999 * $qty`
            $leftIsQty = $this->looksLikeQuantityExpr($expr->left, $scope);
            $rightIsQty = $this->looksLikeQuantityExpr($expr->right, $scope);
            $leftSrc = $this->taintSourceForAmount($expr->left, $scope, $taint, $visited);
            $rightSrc = $this->taintSourceForAmount($expr->right, $scope, $taint, $visited);

            if ($leftSrc === null && $rightSrc !== null && $rightIsQty && $this->looksLikeServerPriceExpr($expr->left, $scope)) {
                return null;
            }
            if ($rightSrc === null && $leftSrc !== null && $leftIsQty && $this->looksLikeServerPriceExpr($expr->right, $scope)) {
                return null;
            }

            return $leftSrc ?? $rightSrc;
        }

        if ($expr instanceof Plus || $expr instanceof Minus || $expr instanceof Div || $expr instanceof Mod) {
            return $this->taintSourceForAmount($expr->left, $scope, $taint, $visited)
                ?? $this->taintSourceForAmount($expr->right, $scope, $taint, $visited);
        }

        if ($expr instanceof Coalesce) {
            return $this->taintSourceForAmount($expr->left, $scope, $taint, $visited)
                ?? $this->taintSourceForAmount($expr->right, $scope, $taint, $visited);
        }

        if ($expr instanceof Ternary) {
            $ifBranch = $expr->if !== null
                ? $this->taintSourceForAmount($expr->if, $scope, $taint, $visited)
                : $this->taintSourceForAmount($expr->cond, $scope, $taint, $visited);
            if ($ifBranch !== null) {
                return $ifBranch;
            }

            return $this->taintSourceForAmount($expr->else, $scope, $taint, $visited);
        }

        if ($expr instanceof Cast\Int_ || $expr instanceof Cast\Double || $expr instanceof Cast\String_) {
            return $this->taintSourceForAmount($expr->expr, $scope, $taint, $visited);
        }

        // Direct raw taint check (preserves numeric casts like `(int) $request->input('amount')`)
        $direct = $taint->taintSourceForScope($expr, $scope, null, true);
        if ($direct !== null) {
            return $direct;
        }

        // Laravel `$request->integer('amount')` / `$request->float('amount')` / `$request->json('amount')`
        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            $m = $expr->name instanceof Identifier ? strtolower($expr->name->toString()) : '';
            if (in_array($m, ['integer', 'float', 'input', 'post', 'query', 'get', 'json'], true)) {
                /** @var array<string, bool> $requestVars */
                $requestVars = $scope['requestVars'] ?? [];
                if (
                    ($expr->var instanceof Variable && is_string($expr->var->name) && (isset($requestVars[$expr->var->name]) || stripos($expr->var->name, 'request') !== false))
                    || ($expr->var instanceof FuncCall && $expr->var->name instanceof Name && strtolower($expr->var->name->toString()) === 'request')
                ) {
                    return '$request->' . $m . '()';
                }
            }
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            if (in_array($fn, self::NUMERIC_MATH_FUNCTIONS, true)) {
                foreach ($this->safeArgs($expr) as $arg) {
                    $argSrc = $this->taintSourceForAmount($arg->value, $scope, $taint, $visited);
                    if ($argSrc !== null) {
                        return $argSrc;
                    }
                }
            }
        }

        return null;
    }

    /**
     * Guardrail: allow user-chosen donation/tip/deposit amounts when the scope enforces a positive minimum.
     *
     * @param array<string, mixed> $scope
     */
    private function isValidatedDonationOrTip(
        Expr $amountExpr,
        string $taintSource,
        array $scope,
        string $scopeText,
        ScanTarget $target
    ): bool {
        if (preg_match(self::POSITIVE_MIN_GUARD_REGEX, $scopeText) !== 1) {
            return false;
        }

        $exprText = $target->sliceLines($amountExpr->getStartLine(), $amountExpr->getEndLine()) . ' ' . $taintSource;
        if ($amountExpr instanceof Variable && is_string($amountExpr->name)) {
            $exprText .= ' $' . $amountExpr->name;
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$amountExpr->name])) {
                $rhs = $varExprs[$amountExpr->name];
                $exprText .= ' ' . $target->sliceLines($rhs->getStartLine(), $rhs->getEndLine());
            }
        }

        return preg_match(self::DONATION_NAME_REGEX, $exprText) === 1;
    }

    /**
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function looksLikeQuantityExpr(Expr $expr, array $scope = [], array $visited = []): bool
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            if (preg_match(self::QUANTITY_NAME_REGEX, $expr->name) === 1) {
                return true;
            }
            if (!isset($visited[$expr->name])) {
                /** @var array<string, Expr> $varExprs */
                $varExprs = $scope['varExprs'] ?? [];
                if (isset($varExprs[$expr->name])) {
                    $visited[$expr->name] = true;

                    return $this->looksLikeQuantityExpr($varExprs[$expr->name], $scope, $visited);
                }
            }

            return false;
        }
        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            $args = $this->safeArgs($expr);
            if (isset($args[0]) && $args[0]->value instanceof String_) {
                return preg_match(self::QUANTITY_NAME_REGEX, $args[0]->value->value) === 1;
            }
        }
        if ($expr instanceof ArrayDimFetch && $expr->dim instanceof String_) {
            return preg_match(self::QUANTITY_NAME_REGEX, $expr->dim->value) === 1;
        }
        if ($expr instanceof Cast) {
            return $this->looksLikeQuantityExpr($expr->expr, $scope, $visited);
        }
        if ($expr instanceof Coalesce) {
            return $this->looksLikeQuantityExpr($expr->left, $scope, $visited);
        }
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            if (in_array($fn, ['max', 'min', 'abs', 'intval'], true)) {
                foreach ($this->safeArgs($expr) as $arg) {
                    if ($this->looksLikeQuantityExpr($arg->value, $scope, $visited)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function looksLikeServerPriceExpr(Expr $expr, array $scope = [], array $visited = []): bool
    {
        while ($expr instanceof Cast) {
            $expr = $expr->expr;
        }

        if (
            $expr instanceof Int_
            || $expr instanceof Float_
            || $expr instanceof ClassConstFetch
            || $expr instanceof PropertyFetch
            || $expr instanceof NullsafePropertyFetch
            || $expr instanceof MethodCall
            || $expr instanceof NullsafeMethodCall
            || $expr instanceof StaticCall
            || $expr instanceof FuncCall
            || $expr instanceof ArrayDimFetch
        ) {
            return true;
        }

        if ($expr instanceof ConstFetch) {
            $name = strtolower($expr->name->toString());

            return !in_array($name, ['true', 'false', 'null'], true);
        }

        if ($expr instanceof BinaryOp) {
            return $this->looksLikeServerPriceExpr($expr->left, $scope, $visited)
                && $this->looksLikeServerPriceExpr($expr->right, $scope, $visited);
        }

        // Untainted variable (caller already confirmed taintSourceForAmount === null):
        // resolve via $varExprs if assigned locally, or accept untainted server-side parameter/variable.
        if ($expr instanceof Variable && is_string($expr->name)) {
            if (!isset($visited[$expr->name])) {
                /** @var array<string, Expr> $varExprs */
                $varExprs = $scope['varExprs'] ?? [];
                if (isset($varExprs[$expr->name])) {
                    $visited[$expr->name] = true;

                    return $this->looksLikeServerPriceExpr($varExprs[$expr->name], $scope, $visited);
                }
            }

            return true;
        }

        return false;
    }

    /**
     * Checks whether comment-stripped PHP code performs real cryptographic webhook signature verification.
     * Bare `hash_hmac(` without comparison (`hash_equals` or `===`/`!==`) does NOT count.
     */
    private function hasSignatureVerification(string $strippedCode): bool
    {
        if (preg_match(self::STRONG_SIGNATURE_VERIFY_REGEX, $strippedCode) === 1) {
            return true;
        }

        if (preg_match('/\bhash_hmac\s*\(/i', $strippedCode) !== 1) {
            return false;
        }

        // hash_hmac + hash_equals together
        if (preg_match('/\bhash_equals\s*\(/i', $strippedCode) === 1) {
            return true;
        }

        // Direct comparison of hash_hmac(...) with === / !==
        if (
            preg_match('/\bhash_hmac\s*\([^;]*?\)\s*(?:===|!==)/i', $strippedCode) === 1
            || preg_match('/(?:===|!==)\s*[^;]*?\bhash_hmac\s*\(/i', $strippedCode) === 1
        ) {
            return true;
        }

        // Variable assigned from hash_hmac(...) later compared with === / !==
        if (preg_match_all('/\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[^;]*?\bhash_hmac\s*\(/i', $strippedCode, $assigns) > 0) {
            foreach ($assigns[1] as $varName) {
                $q = preg_quote($varName, '/');
                if (
                    preg_match('/\$' . $q . '\b\s*(?:===|!==)/', $strippedCode) === 1
                    || preg_match('/(?:===|!==)\s*\$' . $q . '\b/', $strippedCode) === 1
                ) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $scope
     */
    private function hasHttpRequestIntakeSignals(array $scope, string $strippedScopeText): bool
    {
        if (!empty($scope['requestVars'])) {
            return true;
        }

        return preg_match(self::HTTP_INTAKE_REGEX, $strippedScopeText) === 1;
    }

    private function isBillableReceiver(Expr $expr): bool
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            return in_array(strtolower($expr->name), self::BILLABLE_RECEIVER_NAMES, true);
        }

        if ($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) {
            if ($expr->name instanceof Identifier) {
                return in_array(strtolower($expr->name->toString()), self::BILLABLE_RECEIVER_NAMES, true);
            }
        }

        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall || $expr instanceof StaticCall) {
            if ($expr->name instanceof Identifier) {
                return in_array(strtolower($expr->name->toString()), ['user', 'customer', 'billable', 'owner'], true);
            }
        }

        return false;
    }

    /**
     * Skips non-amount identifier arguments such as `$billing->charge($orderId, ...)` or `$request->input('invoice_id')`.
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function looksLikeIdAmountExpr(Expr $expr, array $scope, array $visited = []): bool
    {
        while ($expr instanceof Cast) {
            $expr = $expr->expr;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            if (preg_match(self::ID_LIKE_NAME_REGEX, $expr->name) === 1) {
                return true;
            }
            if (!isset($visited[$expr->name])) {
                /** @var array<string, Expr> $varExprs */
                $varExprs = $scope['varExprs'] ?? [];
                if (isset($varExprs[$expr->name])) {
                    $visited[$expr->name] = true;

                    return $this->looksLikeIdAmountExpr($varExprs[$expr->name], $scope, $visited);
                }
            }

            return false;
        }

        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            $args = $this->safeArgs($expr);
            if (isset($args[0]) && $args[0]->value instanceof String_) {
                return preg_match(self::ID_LIKE_NAME_REGEX, trim($args[0]->value->value)) === 1;
            }
        }

        if ($expr instanceof ArrayDimFetch && $expr->dim instanceof String_) {
            return preg_match(self::ID_LIKE_NAME_REGEX, trim($expr->dim->value)) === 1;
        }

        if ($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) {
            if ($expr->name instanceof Identifier) {
                return preg_match(self::ID_LIKE_NAME_REGEX, $expr->name->toString()) === 1;
            }
        }

        return false;
    }

    /**
     * Strips PHP comments (line, hash, block, docblock) using PHP's tokenizer so comments
     * cannot spoof signature verification or HTTP intake signals.
     */
    private function stripPhpComments(string $code): string
    {
        $hasOpenTag = preg_match('/^\s*<\?(?:php\b|=)/i', $code) === 1;
        $source = $hasOpenTag ? $code : "<?php\n" . $code;
        $tokens = @token_get_all($source);
        if (!is_array($tokens)) {
            return $code;
        }

        $out = '';
        $skippedSyntheticTag = $hasOpenTag;
        foreach ($tokens as $tok) {
            if (is_string($tok)) {
                $out .= $tok;
                continue;
            }
            $id = $tok[0];
            $text = $tok[1];
            if (!$skippedSyntheticTag && $id === T_OPEN_TAG) {
                $skippedSyntheticTag = true;
                continue;
            }
            if ($id === T_COMMENT || $id === T_DOC_COMMENT) {
                $out .= str_repeat("\n", substr_count($text, "\n"));
                continue;
            }
            $out .= $text;
        }

        return $out;
    }

    /**
     * @return list<Node\Arg>
     */
    private function safeArgs(CallLike $call): array
    {
        if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
            return [];
        }

        $args = [];
        foreach ($call->getRawArgs() as $rawArg) {
            if ($rawArg instanceof Node\Arg) {
                $args[] = $rawArg;
            }
        }

        return $args;
    }

    private function isStripeClientServiceReceiver(Expr $expr): bool
    {
        if ($expr instanceof PropertyFetch || $expr instanceof NullsafePropertyFetch) {
            if ($expr->name instanceof Identifier) {
                return in_array(strtolower($expr->name->toString()), self::STRIPE_CLIENT_SERVICE_PROPS, true);
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $scope
     */
    private function resolveArrayExpr(Expr $expr, array $scope): ?Array_
    {
        if ($expr instanceof Array_) {
            return $expr;
        }
        if ($expr instanceof Variable && is_string($expr->name)) {
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            $resolved = $varExprs[$expr->name] ?? null;
            if ($resolved instanceof Array_) {
                return $resolved;
            }
        }

        return null;
    }

    /**
     * @param list<Node> $stmts
     */
    private function scopeSlice(ScanTarget $target, ?Node $node, array $stmts): string
    {
        if ($node !== null && $node->getStartLine() > 0 && $node->getEndLine() >= $node->getStartLine()) {
            return $target->sliceLines($node->getStartLine(), $node->getEndLine());
        }

        $chunks = [];
        foreach ($stmts as $stmt) {
            if ($stmt->getStartLine() > 0 && $stmt->getEndLine() >= $stmt->getStartLine()) {
                $chunks[] = $target->sliceLines($stmt->getStartLine(), $stmt->getEndLine());
            }
        }

        return implode("\n", $chunks);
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
                    if (!$inner instanceof Node\Stmt\ClassLike && !$inner instanceof Function_) {
                        $out[] = $inner;
                    }
                }
            } elseif (!$stmt instanceof Node\Stmt\ClassLike && !$stmt instanceof Function_) {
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
