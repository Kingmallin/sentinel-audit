<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\BinaryOp\Coalesce;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\BinaryOp\Div;
use PhpParser\Node\Expr\BinaryOp\Minus;
use PhpParser\Node\Expr\BinaryOp\Mul;
use PhpParser\Node\Expr\BinaryOp\Plus;
use PhpParser\Node\Expr\CallLike;
use PhpParser\Node\Expr\Cast;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\NullsafePropertyFetch;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\UnaryMinus;
use PhpParser\Node\Expr\UnaryPlus;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\Float_;
use PhpParser\Node\Scalar\Int_;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PhpParser\Node\Stmt\Return_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpTaintAnalyzer;
use SentinelAudit\Parsers\TaintState;

/**
 * Detects cloud object-storage security flaws across Laravel Storage/Flysystem and AWS S3 SDK:
 *  - Public visibility on cloud disks (s3, gcs, azure) in config/filesystems.php
 *  - User-controlled object keys (path traversal / cross-tenant overwrite)
 *  - Public ACLs (public-read-write always CRITICAL; public-read/storePublicly/setVisibility on sensitive paths)
 *  - Excessive presigned / temporary URL lifetimes (> 24 hours)
 */
final class CloudStorageSecurityRule extends AbstractRule
{
    /** @var list<string> */
    private const CLOUD_DRIVERS = ['s3', 'gcs', 'azure'];

    /** @var list<string> */
    private const STORAGE_KEY_METHODS = [
        'put', 'get', 'delete', 'download', 'putfileas', 'temporaryurl', 'temporaryuploadurl', 'url',
    ];

    /** @var list<string> */
    private const AWS_OBJECT_METHODS = [
        'putobject', 'getobject', 'deleteobject', 'copyobject', 'createmultipartupload',
    ];

    /** @var list<string> */
    private const AWS_ACL_METHODS = [
        'putobject', 'putobjectacl', 'createmultipartupload', 'copyobject',
    ];

    private const SENSITIVE_PATH_REGEX = '/(?<![a-z])(?:invoices?|kyc|passports?|contracts?|tax(?:es)?|medical|private|exports?|backups?|reports?|statements?|secrets?|payrolls?|ssns?)(?![a-z])/i';

    public function id(): string
    {
        return 'CLOUD_STORAGE_SECURITY';
    }

    public function title(): string
    {
        return 'Insecure cloud storage visibility, object key, ACL, or presigned URL lifetime';
    }

    public function description(): string
    {
        return 'Detects public visibility on cloud disks in config/filesystems.php, untrusted user-controlled S3/Flysystem object keys, public ACLs on sensitive documents or public-read-write ACLs, and presigned URLs exceeding 24 hours.';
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
        if ($target->language !== 'php') {
            return false;
        }

        $normPath = strtolower(str_replace('\\', '/', $target->relativePath));
        if (str_ends_with($normPath, 'config/filesystems.php')) {
            return true;
        }

        return stripos($target->content, 'Storage::') !== false
            || stripos($target->content, 'putObject') !== false
            || stripos($target->content, 'getObject') !== false
            || stripos($target->content, 'deleteObject') !== false
            || stripos($target->content, 'copyObject') !== false
            || stripos($target->content, 'createMultipartUpload') !== false
            || stripos($target->content, 'putObjectAcl') !== false
            || stripos($target->content, 'createPresignedRequest') !== false
            || stripos($target->content, 'storePublicly') !== false
            || stripos($target->content, 'temporaryUrl') !== false
            || stripos($target->content, 'temporaryUploadUrl') !== false
            || stripos($target->content, 'Filesystem') !== false;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $findings = [];
        $finder = new NodeFinder();
        $normPath = strtolower(str_replace('\\', '/', $target->relativePath));

        // 1. config/filesystems.php public cloud disk visibility
        if (str_ends_with($normPath, 'config/filesystems.php')) {
            $this->analyzeFilesystemsConfig($ast, $target, $finder, $findings);
        }

        // 2-4. Scoped AST & taint checks for Storage / AWS S3 SDK calls
        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['node'] === null ? $this->extractTopLevelOnlyStmts($scope['stmts']) : $scope['stmts'];
            if ($stmts === []) {
                continue;
            }

            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                $this->analyzeStaticStorageCall($call, $scope, $target, $context->taintAnalyzer, $findings);
            }

            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                $this->analyzeMethodStorageCall($call, $scope, $target, $context->taintAnalyzer, $findings);
            }
        }

        return $this->deduplicateFindings($findings);
    }

    /**
     * @param list<Node> $ast
     * @param list<Finding> $findings
     */
    private function analyzeFilesystemsConfig(
        array $ast,
        ScanTarget $target,
        NodeFinder $finder,
        array &$findings
    ): void {
        foreach ($finder->findInstanceOf($ast, Return_::class) as $ret) {
            if (!$ret->expr instanceof Array_) {
                continue;
            }
            $disksArray = $this->findArrayItemValue($ret->expr, 'disks');
            if (!$disksArray instanceof Array_) {
                continue;
            }

            foreach ($disksArray->items as $diskItem) {
                if ($diskItem === null || !$diskItem->value instanceof Array_) {
                    continue;
                }
                $diskName = $diskItem->key instanceof String_ ? $diskItem->key->value : 'cloud';
                $driverExpr = $this->findArrayItemValue($diskItem->value, 'driver');
                $visibilityItem = $this->findArrayItem($diskItem->value, 'visibility');

                if (!$driverExpr instanceof String_ || $visibilityItem === null || !$visibilityItem->value instanceof String_) {
                    continue;
                }

                $driver = strtolower(trim($driverExpr->value));
                $visibility = strtolower(trim($visibilityItem->value->value));

                // Never flag Laravel's local 'public' disk; only cloud drivers (s3, gcs, azure)
                if (in_array($driver, self::CLOUD_DRIVERS, true) && $visibility === 'public') {
                    $line = $visibilityItem->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        sprintf(
                            'Cloud filesystem disk "%s" (driver "%s") sets default visibility to "public", causing uploaded objects to become publicly readable by default.',
                            $diskName,
                            $driver
                        ),
                        'Set "visibility" => "private" on cloud storage disks and issue short-lived signed URLs for authorized downloads.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                        null,
                        ['disk' => $diskName, 'driver' => $driver]
                    );
                }
            }
        }
    }

    /**
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     */
    private function analyzeStaticStorageCall(
        StaticCall $call,
        array $scope,
        ScanTarget $target,
        PhpTaintAnalyzer $taint,
        array &$findings
    ): void {
        if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
            return;
        }
        if (strtolower($call->class->getLast()) !== 'storage') {
            return;
        }

        $method = strtolower($call->name->toString());
        $args = $this->safeArgs($call);
        $line = $call->getStartLine();

        $this->checkFlysystemCall($method, $args, $line, 'Storage::' . $call->name->toString() . '()', $scope, $target, $taint, $findings);
    }

    /**
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     */
    private function analyzeMethodStorageCall(
        MethodCall $call,
        array $scope,
        ScanTarget $target,
        PhpTaintAnalyzer $taint,
        array &$findings
    ): void {
        if (!$call->name instanceof Identifier) {
            return;
        }

        $method = strtolower($call->name->toString());
        $args = $this->safeArgs($call);
        $line = $call->name->getStartLine();

        // 1. UploadedFile ->storePublicly() / ->storePubliclyAs()
        if ($method === 'storepublicly' || $method === 'storepubliclyas') {
            $pathArgs = [];
            if (isset($args[0])) {
                $pathArgs[] = $args[0];
            }
            if ($method === 'storepubliclyas' && isset($args[1])) {
                $pathArgs[] = $args[1];
            }
            $pathText = $this->extractPathLiteralText($pathArgs, $scope);
            if (preg_match(self::SENSITIVE_PATH_REGEX, $pathText) === 1) {
                $findings[] = $this->finding(
                    $target,
                    sprintf('->%s() stores a sensitive document path with public visibility, exposing confidential files to unauthenticated access.', $call->name->toString()),
                    'Use ->store() or ->storeAs() on a private disk and serve files through authorized controllers or short-lived temporaryUrl() links.',
                    $line,
                    $target->lineAt($line),
                    Severity::high()
                );
            }

            return;
        }

        // 2. AWS S3 SDK ->putObject / ->getObject / ->deleteObject / ->putObjectAcl / ->createMultipartUpload / ->copyObject
        if (in_array($method, self::AWS_ACL_METHODS, true) || in_array($method, self::AWS_OBJECT_METHODS, true)) {
            $paramsExpr = isset($args[0]) ? $this->resolveArrayExpr($args[0]->value, $scope) : null;
            if ($paramsExpr instanceof Array_) {
                $keyExpr = $this->findArrayItemValue($paramsExpr, 'Key');
                $copySourceExpr = $method === 'copyobject' ? $this->findArrayItemValue($paramsExpr, 'CopySource') : null;
                $aclItem = $this->findArrayItem($paramsExpr, 'ACL');

                // User-controlled S3 object Key (and CopySource on copyObject)
                if (in_array($method, self::AWS_OBJECT_METHODS, true) && $keyExpr !== null) {
                    $this->checkStorageKeyTaint($keyExpr, $keyExpr->getStartLine(), '->' . $call->name->toString() . '([\'Key\' => ...])', $scope, $target, $taint, $findings);
                }
                if ($copySourceExpr !== null) {
                    $this->checkStorageKeyTaint($copySourceExpr, $copySourceExpr->getStartLine(), '->' . $call->name->toString() . '([\'CopySource\' => ...])', $scope, $target, $taint, $findings);
                }

                // Public S3 ACL checks
                if ($aclItem !== null && $aclItem->value instanceof String_) {
                    $acl = strtolower(trim($aclItem->value->value));
                    if ($acl === 'public-read-write') {
                        $aclLine = $aclItem->getStartLine();
                        $findings[] = $this->finding(
                            $target,
                            sprintf('AWS S3 ->%s() sets ACL "public-read-write", allowing any anonymous internet user to read, overwrite, or host malicious content.', $call->name->toString()),
                            'Remove "ACL" => "public-read-write" immediately; enforce Bucket Owner Enforced (ACLs disabled) and private bucket policies.',
                            $aclLine,
                            $target->lineAt($aclLine),
                            Severity::critical()
                        );
                    } elseif ($acl === 'public-read') {
                        $keyText = ($keyExpr !== null ? $this->exprToPathLiterals($keyExpr, $scope) : '')
                            . ' '
                            . ($copySourceExpr !== null ? $this->exprToPathLiterals($copySourceExpr, $scope) : '');
                        if (preg_match(self::SENSITIVE_PATH_REGEX, $keyText) === 1) {
                            $aclLine = $aclItem->getStartLine();
                            $findings[] = $this->finding(
                                $target,
                                sprintf('AWS S3 ->%s() sets ACL "public-read" on a sensitive object path, exposing private records publicly.', $call->name->toString()),
                                'Use private visibility (no public-read ACL) and grant temporary access via short-lived presigned URLs.',
                                $aclLine,
                                $target->lineAt($aclLine),
                                Severity::high()
                            );
                        }
                    }
                }
            }

            return;
        }

        // 3. AWS S3 SDK ->createPresignedRequest($cmd, $expires)
        if ($method === 'createpresignedrequest' && isset($args[1])) {
            $hours = $this->extractExpirationHours($args[1]->value, $scope);
            if ($hours !== null && $hours > 24.0) {
                $findings[] = $this->finding(
                    $target,
                    sprintf('createPresignedRequest() issues a presigned cloud URL valid for ~%.1f hours (exceeding the 24-hour threshold), expanding the exposure window if leaked.', $hours),
                    'Shorten presigned URL lifetimes to minutes (e.g. "+15 minutes") or at most 24 hours.',
                    $line,
                    $target->lineAt($line),
                    Severity::medium(),
                    null,
                    ['lifetime_hours' => round($hours, 2)]
                );
            }

            return;
        }

        // 4. Storage::disk(...)->put/get/delete/download/putFileAs/temporaryUrl/temporaryUploadUrl/url/setVisibility
        if ($this->isFlysystemReceiver($call->var, $scope)) {
            $this->checkFlysystemCall($method, $args, $line, 'Storage::disk()->' . $call->name->toString() . '()', $scope, $target, $taint, $findings);
        }
    }

    /**
     * @param list<Node\Arg> $args
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     */
    private function checkFlysystemCall(
        string $method,
        array $args,
        int $line,
        string $sinkLabel,
        array $scope,
        ScanTarget $target,
        PhpTaintAnalyzer $taint,
        array &$findings
    ): void {
        // User-controlled object key checks
        if (in_array($method, self::STORAGE_KEY_METHODS, true)) {
            if ($method === 'putfileas') {
                if (isset($args[0])) {
                    $this->checkStorageKeyTaint($args[0]->value, $line, $sinkLabel, $scope, $target, $taint, $findings);
                }
                if (isset($args[2])) {
                    $this->checkStorageKeyTaint($args[2]->value, $line, $sinkLabel, $scope, $target, $taint, $findings);
                }
            } elseif (isset($args[0])) {
                $this->checkStorageKeyTaint($args[0]->value, $line, $sinkLabel, $scope, $target, $taint, $findings);
            }
        }

        // Public visibility on sensitive paths: setVisibility($path, 'public') or put($path, $data, 'public' | ['visibility' => 'public'])
        if ($method === 'setvisibility' && isset($args[0], $args[1])) {
            if ($args[1]->value instanceof String_ && strtolower(trim($args[1]->value->value)) === 'public') {
                $pathText = $this->exprToPathLiterals($args[0]->value, $scope);
                if (preg_match(self::SENSITIVE_PATH_REGEX, $pathText) === 1) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('%s marks a sensitive cloud storage path as "public", exposing confidential documents without authentication.', $sinkLabel),
                        'Keep sensitive storage objects "private" and issue short-lived temporaryUrl() links after verifying authorization.',
                        $line,
                        $target->lineAt($line),
                        Severity::high()
                    );
                }
            }
        } elseif ($method === 'put' && isset($args[0], $args[2])) {
            $isPublicOpt = false;
            if ($args[2]->value instanceof String_ && strtolower(trim($args[2]->value->value)) === 'public') {
                $isPublicOpt = true;
            } elseif ($args[2]->value instanceof Array_) {
                $visVal = $this->findArrayItemValue($args[2]->value, 'visibility');
                if ($visVal instanceof String_ && strtolower(trim($visVal->value)) === 'public') {
                    $isPublicOpt = true;
                }
            }
            if ($isPublicOpt) {
                $pathText = $this->exprToPathLiterals($args[0]->value, $scope);
                if (preg_match(self::SENSITIVE_PATH_REGEX, $pathText) === 1) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('%s writes a sensitive path with "public" visibility, making private data publicly accessible.', $sinkLabel),
                        'Store sensitive files with "private" visibility and authorize downloads server-side.',
                        $line,
                        $target->lineAt($line),
                        Severity::high()
                    );
                }
            }
        }

        // Excessive temporaryUrl() / temporaryUploadUrl() lifetime (> 24 hours)
        if (($method === 'temporaryurl' || $method === 'temporaryuploadurl') && isset($args[1])) {
            $hours = $this->extractExpirationHours($args[1]->value, $scope);
            if ($hours !== null && $hours > 24.0) {
                $findings[] = $this->finding(
                    $target,
                    sprintf('%s generates a temporary signed URL valid for ~%.1f hours (> 24 hours), increasing the risk of unauthorized sharing or replay.', $sinkLabel, $hours),
                    'Limit temporaryUrl()/temporaryUploadUrl() expirations to short durations (typically 5-60 minutes, and no longer than 24 hours).',
                    $line,
                    $target->lineAt($line),
                    Severity::medium(),
                    null,
                    ['lifetime_hours' => round($hours, 2)]
                );
            }
        }
    }

    /**
     * @param array<string, mixed> $scope
     * @param list<Finding> $findings
     */
    private function checkStorageKeyTaint(
        Expr $keyExpr,
        int $line,
        string $sinkLabel,
        array $scope,
        ScanTarget $target,
        PhpTaintAnalyzer $taint,
        array &$findings
    ): void {
        $src = $taint->taintSourceForScope($keyExpr, $scope, TaintState::PATH);
        if ($src === null) {
            return;
        }

        if ($this->hasSafeKeyGuard($keyExpr, $scope, $taint)) {
            return;
        }

        $findings[] = $this->finding(
            $target,
            sprintf(
                '%s uses an untrusted user-controlled storage key derived from %s without basename(), UUID/ULID/hash generation, or per-segment sanitization (CWE-22).',
                $sinkLabel,
                $src
            ),
            'Generate server-side keys using Str::uuid()/Str::ulid() or hash(), sanitize every user-controlled segment with basename()/Str::slug(), and scope paths under an authenticated prefix such as `users/{auth()->id()}/`.',
            $line,
            $target->lineAt($line),
            Severity::high(),
            null,
            ['taint_source' => $src],
            'CWE-22'
        );
    }

    /**
     * Walks Concat / InterpolatedString / sprintf / Coalesce / Ternary sub-expressions and verifies
     * that EVERY tainted sub-expression itself is wrapped in a path-safe sanitizer (basename, hash,
     * sha1, md5, Str::slug, numeric cast, etc.) — so prefix/suffix mixes like
     * `$request->input('tenant') . '/' . Str::uuid()` or `'users/' . auth()->id() . '/' . $request->input('file')`
     * are NOT falsely treated as safe.
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function hasSafeKeyGuard(Expr $expr, array $scope, PhpTaintAnalyzer $taint, array $visited = []): bool
    {
        if ($expr instanceof Concat) {
            return $this->hasSafeKeyGuard($expr->left, $scope, $taint, $visited)
                && $this->hasSafeKeyGuard($expr->right, $scope, $taint, $visited);
        }

        if ($expr instanceof InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Expr && !$this->hasSafeKeyGuard($part, $scope, $taint, $visited)) {
                    return false;
                }
            }

            return true;
        }

        if ($expr instanceof Coalesce) {
            return $this->hasSafeKeyGuard($expr->left, $scope, $taint, $visited)
                && $this->hasSafeKeyGuard($expr->right, $scope, $taint, $visited);
        }

        if ($expr instanceof Ternary) {
            $trueBranch = $expr->if ?? $expr->cond;

            return $this->hasSafeKeyGuard($trueBranch, $scope, $taint, $visited)
                && $this->hasSafeKeyGuard($expr->else, $scope, $taint, $visited);
        }

        if ($expr instanceof Cast\Int_ || $expr instanceof Cast\Double || $expr instanceof Cast\Bool_) {
            return true;
        }

        if ($expr instanceof Cast) {
            return $this->hasSafeKeyGuard($expr->expr, $scope, $taint, $visited);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            if (in_array($fn, [
                'basename', 'hash', 'hash_hmac', 'md5', 'sha1', 'crc32',
                'bin2hex', 'random_bytes', 'intval', 'floatval', 'doubleval',
                'abs', 'boolval', 'uniqid',
            ], true)) {
                return true;
            }
            if ($fn === 'pathinfo') {
                $fnArgs = $this->safeArgs($expr);
                if (isset($fnArgs[1]) && $fnArgs[1]->value instanceof ConstFetch) {
                    $flag = strtoupper($fnArgs[1]->value->name->toString());
                    if ($flag === 'PATHINFO_BASENAME' || $flag === 'PATHINFO_FILENAME') {
                        return true;
                    }
                }
            }
            if ($fn === 'filter_var') {
                $fnArgs = $this->safeArgs($expr);
                if (isset($fnArgs[1]) && $fnArgs[1]->value instanceof ConstFetch) {
                    $flag = strtoupper($fnArgs[1]->value->name->toString());
                    if (in_array($flag, ['FILTER_VALIDATE_INT', 'FILTER_VALIDATE_FLOAT', 'FILTER_VALIDATE_BOOL', 'FILTER_VALIDATE_BOOLEAN'], true)) {
                        return true;
                    }
                }
            }
            if ($fn === 'sprintf') {
                $fnArgs = $this->safeArgs($expr);
                $count = count($fnArgs);
                for ($i = 1; $i < $count; $i++) {
                    if (!$this->hasSafeKeyGuard($fnArgs[$i]->value, $scope, $taint, $visited)) {
                        return false;
                    }
                }

                return true;
            }
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            $cls = strtolower($expr->class->getLast());
            $m = strtolower($expr->name->toString());
            if ($cls === 'str' && in_array($m, ['uuid', 'ulid', 'slug', 'ordereduuid', 'random'], true)) {
                return true;
            }
            if ($cls === 'uuid' && in_array($m, ['uuid4', 'uuid7', 'v4', 'v7'], true)) {
                return true;
            }
        }

        if ($expr instanceof Variable && is_string($expr->name) && !isset($visited[$expr->name])) {
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$expr->name])) {
                $visited[$expr->name] = true;

                return $this->hasSafeKeyGuard($varExprs[$expr->name], $scope, $taint, $visited);
            }
        }

        // Leaf expression is safe iff it carries no PATH taint
        return $taint->taintSourceForScope($expr, $scope, TaintState::PATH) === null;
    }

    /**
     * Extracts presigned URL lifetime in hours when determinable, or null otherwise.
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function extractExpirationHours(Expr $expr, array $scope, array $visited = []): ?float
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            if (isset($visited[$expr->name])) {
                return null;
            }
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$expr->name])) {
                $visited[$expr->name] = true;

                return $this->extractExpirationHours($varExprs[$expr->name], $scope, $visited);
            }

            return null;
        }

        // String literal: '+7 days', '+2 weeks', '+1 month', '+1 year', '+48 hours'
        if ($expr instanceof String_) {
            return $this->parseDurationStringHours($expr->value);
        }

        // `time() + 604800` or `time() + 60 * 60 * 24 * 30`
        if ($expr instanceof Plus) {
            $offsetSeconds = $this->extractOffsetSecondsFromTime($expr, $scope, $visited);
            if ($offsetSeconds !== null) {
                return $offsetSeconds / 3600.0;
            }
        }

        // Carbon / DateTime chain: now()->addDays(7), Carbon::now()->addWeeks(2), ->addMonth(), ->addYear()
        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            $totalHours = 0.0;
            $foundAny = false;
            $cur = $expr;

            while ($cur instanceof MethodCall || $cur instanceof NullsafeMethodCall) {
                $method = $cur->name instanceof Identifier ? strtolower($cur->name->toString()) : '';
                $args = $this->safeArgs($cur);
                $num = isset($args[0])
                    ? $this->evaluateConstNumericExpr($args[0]->value, $scope, $visited)
                    : 1.0;

                switch ($method) {
                    case 'addday':
                    case 'adddays':
                        if ($num !== null) {
                            $totalHours += $num * 24.0;
                            $foundAny = true;
                        }
                        break;
                    case 'addweek':
                    case 'addweeks':
                        if ($num !== null) {
                            $totalHours += $num * 168.0;
                            $foundAny = true;
                        }
                        break;
                    case 'addmonth':
                    case 'addmonths':
                    case 'addmonthnooverflow':
                    case 'addmonthsnooverflow':
                        if ($num !== null) {
                            $totalHours += $num * 720.0;
                            $foundAny = true;
                        }
                        break;
                    case 'addyear':
                    case 'addyears':
                        if ($num !== null) {
                            $totalHours += $num * 8760.0;
                            $foundAny = true;
                        }
                        break;
                    case 'addhour':
                    case 'addhours':
                        if ($num !== null) {
                            $totalHours += $num;
                            $foundAny = true;
                        }
                        break;
                    case 'addminute':
                    case 'addminutes':
                        if ($num !== null) {
                            $totalHours += $num / 60.0;
                            $foundAny = true;
                        }
                        break;
                    case 'addsecond':
                    case 'addseconds':
                        if ($num !== null) {
                            $totalHours += $num / 3600.0;
                            $foundAny = true;
                        }
                        break;
                    case 'modify':
                        if (isset($args[0]) && $args[0]->value instanceof String_) {
                            $parsed = $this->parseDurationStringHours($args[0]->value->value);
                            if ($parsed !== null) {
                                $totalHours += $parsed;
                                $foundAny = true;
                            }
                        }
                        break;
                }

                $cur = $cur->var;
            }

            return $foundAny ? $totalHours : null;
        }

        return null;
    }

    /**
     * Evaluates `time() + <const arithmetic tree>` (including nested Plus/Mul trees like `time() + 60 * 60 * 24 * 30`).
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function extractOffsetSecondsFromTime(Expr $expr, array $scope, array $visited = []): ?float
    {
        if (!$expr instanceof Plus) {
            return null;
        }

        if ($this->isTimeCall($expr->left)) {
            return $this->evaluateConstNumericExpr($expr->right, $scope, $visited);
        }
        if ($this->isTimeCall($expr->right)) {
            return $this->evaluateConstNumericExpr($expr->left, $scope, $visited);
        }

        $leftOffset = $this->extractOffsetSecondsFromTime($expr->left, $scope, $visited);
        if ($leftOffset !== null) {
            $rightConst = $this->evaluateConstNumericExpr($expr->right, $scope, $visited);

            return $rightConst !== null ? $leftOffset + $rightConst : null;
        }

        $rightOffset = $this->extractOffsetSecondsFromTime($expr->right, $scope, $visited);
        if ($rightOffset !== null) {
            $leftConst = $this->evaluateConstNumericExpr($expr->left, $scope, $visited);

            return $leftConst !== null ? $leftConst + $rightOffset : null;
        }

        return null;
    }

    /**
     * Evaluates constant numeric AST expressions (Int_, Float_, Plus, Minus, Mul, Div, unary ops, local vars).
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function evaluateConstNumericExpr(Expr $expr, array $scope, array $visited = []): ?float
    {
        if ($expr instanceof Int_) {
            return (float) $expr->value;
        }
        if ($expr instanceof Float_) {
            return $expr->value;
        }
        if ($expr instanceof UnaryPlus) {
            return $this->evaluateConstNumericExpr($expr->expr, $scope, $visited);
        }
        if ($expr instanceof UnaryMinus) {
            $inner = $this->evaluateConstNumericExpr($expr->expr, $scope, $visited);

            return $inner !== null ? -$inner : null;
        }
        if ($expr instanceof Cast\Int_ || $expr instanceof Cast\Double) {
            return $this->evaluateConstNumericExpr($expr->expr, $scope, $visited);
        }
        if ($expr instanceof Mul || $expr instanceof Plus || $expr instanceof Minus || $expr instanceof Div) {
            $left = $this->evaluateConstNumericExpr($expr->left, $scope, $visited);
            $right = $this->evaluateConstNumericExpr($expr->right, $scope, $visited);
            if ($left === null || $right === null) {
                return null;
            }
            if ($expr instanceof Mul) {
                return $left * $right;
            }
            if ($expr instanceof Plus) {
                return $left + $right;
            }
            if ($expr instanceof Minus) {
                return $left - $right;
            }

            return $right != 0.0 ? $left / $right : null;
        }
        if ($expr instanceof Variable && is_string($expr->name) && !isset($visited[$expr->name])) {
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$expr->name])) {
                $visited[$expr->name] = true;

                return $this->evaluateConstNumericExpr($varExprs[$expr->name], $scope, $visited);
            }
        }

        return null;
    }

    private function parseDurationStringHours(string $duration): ?float
    {
        if (preg_match('/^\+?\s*(\d+)\s*(day|days|week|weeks|month|months|year|years|hour|hours|minute|minutes|second|seconds)\b/i', trim($duration), $m) !== 1) {
            return null;
        }

        $value = (float) $m[1];
        $unit = strtolower($m[2]);

        if (str_starts_with($unit, 'day')) {
            return $value * 24.0;
        }
        if (str_starts_with($unit, 'week')) {
            return $value * 168.0;
        }
        if (str_starts_with($unit, 'month')) {
            return $value * 720.0;
        }
        if (str_starts_with($unit, 'year')) {
            return $value * 8760.0;
        }
        if (str_starts_with($unit, 'hour')) {
            return $value;
        }
        if (str_starts_with($unit, 'minute')) {
            return $value / 60.0;
        }

        return $value / 3600.0;
    }

    private function isTimeCall(Expr $expr): bool
    {
        return $expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'time';
    }

    /**
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function isFlysystemReceiver(Expr $expr, array $scope = [], array $visited = []): bool
    {
        $cur = $expr;
        while ($cur instanceof MethodCall || $cur instanceof NullsafeMethodCall) {
            $cur = $cur->var;
        }

        if ($cur instanceof StaticCall && $cur->class instanceof Name) {
            return strtolower($cur->class->getLast()) === 'storage';
        }

        if ($cur instanceof PropertyFetch || $cur instanceof NullsafePropertyFetch) {
            if ($cur->name instanceof Identifier) {
                $lower = strtolower($cur->name->toString());
                if (in_array($lower, ['storage', 'disk', 's3', 's3disk', 'filesystem', 'fs', 'bucket'], true)) {
                    return true;
                }
            }
        }

        if ($cur instanceof Variable && is_string($cur->name)) {
            $lower = strtolower($cur->name);
            if (in_array($lower, ['storage', 'disk', 's3', 's3disk', 'filesystem', 'fs', 'bucket'], true)) {
                return true;
            }

            // Resolve local variable assignments via $scope['varExprs'] (e.g. `$store = Storage::disk('s3'); $store->put(...)`)
            if (!isset($visited[$cur->name])) {
                /** @var array<string, Expr> $varExprs */
                $varExprs = $scope['varExprs'] ?? [];
                if (isset($varExprs[$cur->name])) {
                    $visited[$cur->name] = true;
                    if ($this->isFlysystemReceiver($varExprs[$cur->name], $scope, $visited)) {
                        return true;
                    }
                }
            }

            // Check enclosing function/method parameter type hints (e.g. `Filesystem $files`, `Cloud $store`)
            $scopeNode = $scope['node'] ?? null;
            if ($scopeNode instanceof ClassMethod || $scopeNode instanceof Function_) {
                foreach ($scopeNode->getParams() as $param) {
                    if ($param->var instanceof Variable && $param->var->name === $cur->name && $param->type !== null) {
                        $typeName = null;
                        if ($param->type instanceof Name) {
                            $typeName = strtolower($param->type->getLast());
                        } elseif ($param->type instanceof Node\NullableType && $param->type->type instanceof Name) {
                            $typeName = strtolower($param->type->type->getLast());
                        }
                        if ($typeName !== null && in_array($typeName, ['filesystem', 'filesystemadapter', 'filesystemoperator', 'cloud'], true)) {
                            return true;
                        }
                    }
                }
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

    private function findArrayItem(Array_ $array, string $key): ?Node\ArrayItem
    {
        foreach ($array->items as $item) {
            if ($item !== null && $item->key instanceof String_ && $item->key->value === $key) {
                return $item;
            }
        }

        return null;
    }

    private function findArrayItemValue(Array_ $array, string $key): ?Expr
    {
        $item = $this->findArrayItem($array, $key);

        return $item !== null ? $item->value : null;
    }

    /**
     * Extracts ONLY literal string fragments from path argument AST nodes (never raw source lines,
     * comments, or variable names) so expressions like `storePublicly("logos/{$businessName}", 's3')`
     * never false-positive on substrings in variable names or comments.
     *
     * @param list<Node\Arg> $pathArgs
     * @param array<string, mixed> $scope
     */
    private function extractPathLiteralText(array $pathArgs, array $scope): string
    {
        $parts = [];
        foreach ($pathArgs as $arg) {
            $parts[] = $this->exprToPathLiterals($arg->value, $scope);
        }

        return implode(' ', $parts);
    }

    /**
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function exprToPathLiterals(Expr $expr, array $scope, array $visited = []): string
    {
        if ($expr instanceof String_) {
            return $expr->value;
        }

        if ($expr instanceof InterpolatedString) {
            $buf = [];
            foreach ($expr->parts as $part) {
                if ($part instanceof Node\InterpolatedStringPart) {
                    $buf[] = $part->value;
                } elseif ($part instanceof Expr) {
                    $buf[] = $this->exprToPathLiterals($part, $scope, $visited);
                }
            }

            return implode('', $buf);
        }

        if ($expr instanceof Concat) {
            return $this->exprToPathLiterals($expr->left, $scope, $visited)
                . $this->exprToPathLiterals($expr->right, $scope, $visited);
        }

        if ($expr instanceof Coalesce) {
            return $this->exprToPathLiterals($expr->left, $scope, $visited)
                . ' '
                . $this->exprToPathLiterals($expr->right, $scope, $visited);
        }

        if ($expr instanceof Ternary) {
            $truePart = $expr->if !== null ? $this->exprToPathLiterals($expr->if, $scope, $visited) : ' ';

            return $truePart . ' ' . $this->exprToPathLiterals($expr->else, $scope, $visited);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'sprintf') {
            $parts = [];
            foreach ($this->safeArgs($expr) as $arg) {
                $parts[] = $this->exprToPathLiterals($arg->value, $scope, $visited);
            }

            return implode(' ', $parts);
        }

        if ($expr instanceof Variable && is_string($expr->name) && !isset($visited[$expr->name])) {
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$expr->name])) {
                $visited[$expr->name] = true;

                return $this->exprToPathLiterals($varExprs[$expr->name], $scope, $visited);
            }
        }

        // Dynamic/unresolved expression: emit a separator space (never variable name or raw source text)
        return ' ';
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
