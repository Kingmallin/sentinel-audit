<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BinaryOp\Equal;
use PhpParser\Node\Expr\BinaryOp\Identical;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PhpParser\Node\Stmt\Namespace_;
use PhpParser\Node\Stmt\Property;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects unsafe file upload handling (CWE-434 / CWE-22):
 *  - move_uploaded_file() / Laravel $file->move()/storeAs() preserving client filenames
 *  - Trusting spoofable $file->getClientMimeType()
 *  - Extension denylists (blocking ['php', 'phtml', 'exe'] instead of allowlisting safe types)
 *  - ZipArchive::extractTo() / PharData::extractTo() into public/ webroot or without Zip Slip entry validation
 */
final class PhpUnrestrictedUploadRule extends AbstractRule
{
    private const DANGEROUS_EXTENSIONS = [
        'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phar', 'pht',
        'exe', 'sh', 'bat', 'cmd', 'com', 'js', 'jsp', 'asp', 'aspx', 'cgi', 'pl', 'py',
    ];

    /** @var list<string> Filesystem / Storage methods that actually write file data to disk */
    private const PUBLIC_DISK_WRITE_METHODS = [
        'put',
        'putfile',
        'putfileas',
        'write',
        'writestream',
    ];

    public function id(): string
    {
        return 'PHP_UNRESTRICTED_UPLOAD';
    }

    public function title(): string
    {
        return 'Unrestricted file upload, extension denylist, unsafe ZIP extraction, or spoofable client MIME';
    }

    public function description(): string
    {
        return 'Flags move_uploaded_file()/$file->move()/storeAs() preserving client filenames, spoofable getClientMimeType(), extension denylists blocking php/exe instead of allowlisting, and ZipArchive::extractTo() into public/ or without Zip Slip checks.';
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
        return 'CWE-434';
    }

    public function owasp(): ?string
    {
        return 'A04:2021';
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

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $tainted = $scope['taintedVars'];
            $scopeText = $this->scopeSlice($target, $scope['node']);

            // 1. Procedural move_uploaded_file($tmp, $dest) where $dest uses $_FILES[...]['name']
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                $line = $call->getStartLine();

                if ($fn === 'move_uploaded_file' && count($args) >= 2) {
                    $destSrc = $context->taintAnalyzer->taintSource($args[1]->value, $tainted);
                    if ($destSrc !== null) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('move_uploaded_file() writes an uploaded file using an untrusted filename (%s). Uploading a .php file into webroot yields immediate remote code execution.', $destSrc),
                            'Verify MIME type server-side via finfo, enforce a strict extension allowlist, generate a random UUID filename, and store uploads outside public/ webroot.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                    continue;
                }

                // 2. File extension denylist: in_array($ext, ['php', 'phtml', 'exe'], ...) in an upload context
                if ($fn === 'in_array' && count($args) >= 2 && $args[1]->value instanceof Array_) {
                    $matchedDangerous = $this->dangerousExtensionsInArray($args[1]->value);
                    $isUploadScope = preg_match('/\$_FILES|->file\s*\(|UploadedFile|move_uploaded_file|storeAs|storePublicly|getClientOriginal|upload/i', $scopeText) === 1;
                    $lineText = (string) $target->lineAt($line);
                    $checksExtension = preg_match('/\$ext|\$extension|getClientOriginalExtension|pathinfo|PATHINFO_EXTENSION/i', $lineText) === 1;

                    if ($matchedDangerous !== [] && $isUploadScope && $checksExtension) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                'File upload validation uses an extension denylist (%s). Denylists are easily bypassed via alternate extensions (.phar, .phtml, .php5, .htaccess, .svg) or case/double-extension tricks (CWE-434).',
                                implode(', ', $matchedDangerous)
                            ),
                            'Replace extension denylists with a strict allowlist of safe non-executable extensions (e.g. ["jpg", "png", "webp", "pdf"]) plus server-side finfo MIME checks.',
                            $line,
                            $lineText,
                            Severity::high(),
                        );
                    }
                }
            }

            // 2b. Single-extension denylist comparison: if ($ext === 'php') / abort_if($ext === 'php', ...) in an upload context
            $isUploadScope = preg_match('/\$_FILES|->file\s*\(|UploadedFile|move_uploaded_file|storeAs|storePublicly|getClientOriginal|upload/i', $scopeText) === 1;
            if ($isUploadScope) {
                foreach ($finder->find($stmts, static fn (Node $n): bool => $n instanceof Identical || $n instanceof Equal) as $cmp) {
                    $line = $cmp->getStartLine();
                    $lineText = (string) $target->lineAt($line);
                    if (preg_match('/\$ext|\$extension|getClientOriginalExtension|PATHINFO_EXTENSION/i', $lineText) !== 1) {
                        continue;
                    }
                    $literal = $cmp->right instanceof String_ ? strtolower(ltrim($cmp->right->value, '.')) : ($cmp->left instanceof String_ ? strtolower(ltrim($cmp->left->value, '.')) : '');
                    if ($literal !== '' && in_array($literal, self::DANGEROUS_EXTENSIONS, true)) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('File upload check uses a denylist comparing against ".%s" instead of an explicit safe extension allowlist (CWE-434).', $literal),
                            'Use a strict allowlist of safe non-executable extensions and verify MIME types server-side.',
                            $line,
                            $lineText,
                            Severity::high(),
                        );
                    }
                }
            }

            // 3. Laravel $file->move()/storeAs()/getClientMimeType() AND ZipArchive::extractTo()
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                $line = $call->name->getStartLine();
                $lineText = (string) $target->lineAt($line);

                if ($method === 'getclientmimetype') {
                    $findings[] = $this->finding(
                        $target,
                        'Upload check relies on $file->getClientMimeType(), which is derived from the attacker-controlled Content-Type header and can be trivially spoofed.',
                        'Validate files with Laravel\'s "mimes:"/"image" rules or server-side $file->getMimeType() (finfo) and never keep the original client filename.',
                        $line,
                        $lineText,
                        Severity::high(),
                    );
                    continue;
                }

                if ($method === 'extractto') {
                    $args = $call->getArgs();
                    $destText = $lineText;
                    $inPublic = preg_match('/public_path|[\'"]public\/|\/public\b/i', $destText) === 1
                        || preg_match('/public_path|[\'"]public\//i', $scopeText) === 1;
                    $validatesEntries = preg_match('/getNameIndex|statIndex/i', $scopeText) === 1
                        && preg_match('/\.\.|realpath|str_contains/i', $scopeText) === 1;

                    if ($inPublic || !$validatesEntries) {
                        $findings[] = $this->finding(
                            $target,
                            $inPublic
                                ? 'Archive extractTo() unpacks uploaded archive files directly into a public webroot directory (enables arbitrary .php upload RCE and Zip Slip path traversal, CWE-434 / CWE-22).'
                                : 'Archive extractTo() extracts archive entries without inspecting getNameIndex() for Zip Slip ("../") paths or dangerous extensions (CWE-22).',
                            'Iterate every entry with getNameIndex(), reject paths containing ".." or leading "/", allowlist safe extensions, and extract strictly outside public/ webroot.',
                            $line,
                            $lineText,
                            $inPublic ? Severity::critical() : Severity::high(),
                        );
                    }
                    continue;
                }

                if (in_array($method, ['move', 'storeas', 'storepubliclyas'], true)) {
                    $args = $call->getArgs();
                    $usesOriginalName = false;
                    foreach ($args as $arg) {
                        $src = $context->taintAnalyzer->taintSource($arg->value, $tainted);
                        if ($src !== null && str_contains($src, 'getclientoriginalname')) {
                            $usesOriginalName = true;
                            break;
                        }
                    }

                    if ($usesOriginalName) {
                        $inPublic = stripos($lineText, 'public') !== false;
                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                'Uploaded file is saved via ->%s() using client-supplied getClientOriginalName()%s without safe filename generation (CWE-434).',
                                $call->name->toString(),
                                $inPublic ? ' into a public directory' : ''
                            ),
                            'Use $file->store("uploads") with a generated random filename, validate extensions/MIME server-side, and serve uploads via a controlled non-executable disk.',
                            $line,
                            $lineText,
                            $inPublic ? Severity::critical() : Severity::high(),
                        );
                    }
                }
            }
        }

        $this->analyzePublicSvgUploads($ast, $target, $finder, $findings);

        return $findings;
    }

    /**
     * Detects Laravel upload validation rules permitting `.svg` / `image/svg+xml`
     * when the same method (or helpers it calls, or methods invoking shared `rules()` / FormRequest rules)
     * actually writes uploads to a `public` disk or `public_path(...)` without SVG sanitization
     * (same-origin Stored XSS, CWE-434 / CWE-79).
     *
     * @param list<Node> $ast
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function analyzePublicSvgUploads(array $ast, ScanTarget $target, NodeFinder $finder, array &$findings): void
    {
        if (stripos($target->content, 'svg') === false) {
            return;
        }

        $flaggedLines = [];

        foreach ($finder->findInstanceOf($ast, Class_::class) as $classNode) {
            $this->analyzeClassPublicSvgUploads($classNode, $target, $finder, $findings, $flaggedLines);
        }

        $topLevel = $this->extractTopLevelNonClassStmts($ast);
        if ($topLevel !== []) {
            $callableScopes = [];
            $bareStmts = [];
            $this->partitionTopLevelSvgScopes($topLevel, $callableScopes, $bareStmts);

            foreach ($callableScopes as $scopeNode) {
                $svgHits = $this->findSvgValidationRules([$scopeNode], $finder);
                if ($svgHits === []) {
                    continue;
                }
                $publicWrite = $this->findPublicDiskWriteEvidence([$scopeNode], $finder);
                if ($publicWrite === null) {
                    continue;
                }
                $cleanCode = $this->stripPhpComments($target->sliceLines($scopeNode->getStartLine(), $scopeNode->getEndLine()));
                if ($this->codeSanitizesSvg($cleanCode)) {
                    continue;
                }
                $this->emitSvgUploadFindings($svgHits, $publicWrite, $target, $findings, $flaggedLines);
            }

            if ($bareStmts !== []) {
                $svgHits = $this->findSvgValidationRules($bareStmts, $finder);
                if ($svgHits !== []) {
                    $publicWrite = $this->findPublicDiskWriteEvidence($bareStmts, $finder);
                    if ($publicWrite !== null) {
                        $bareCode = '';
                        foreach ($bareStmts as $stmt) {
                            $bareCode .= $target->sliceLines($stmt->getStartLine(), $stmt->getEndLine()) . "\n";
                        }
                        if (!$this->codeSanitizesSvg($this->stripPhpComments($bareCode))) {
                            $this->emitSvgUploadFindings($svgHits, $publicWrite, $target, $findings, $flaggedLines);
                        }
                    }
                }
            }
        }
    }

    /**
     * Per-method SVG upload analysis inside a class:
     *  - Method-local SVG rules are checked ONLY against public disk writes in that method and helpers it calls
     *    (never unrelated sibling methods).
     *  - Shared `rules()` / helper rule methods and class-level `$rules` / `#[Validate]` properties are correlated
     *    with methods in the same class that invoke them (`$this->validate()`, `$this->rules()`, etc.) or,
     *    for `FormRequest` subclasses, write methods in that same class.
     *
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<int, bool> $flaggedLines
     */
    private function analyzeClassPublicSvgUploads(
        Class_ $classNode,
        ScanTarget $target,
        NodeFinder $finder,
        array &$findings,
        array &$flaggedLines
    ): void {
        /** @var array<string, ClassMethod> $methodsByLower */
        $methodsByLower = [];
        foreach ($classNode->getMethods() as $m) {
            $methodsByLower[strtolower($m->name->toString())] = $m;
        }

        $isFormRequestClass = $this->isFormRequestClass($classNode);
        [$callsByMethod, $callersByMethod] = $this->buildIntraClassCallGraph($classNode, $finder);

        /** @var array<string, bool> $sharedRulesCallers */
        $sharedRulesCallers = [];
        foreach ($methodsByLower as $mLower => $mNode) {
            if ($mLower === 'rules') {
                continue;
            }
            if ($isFormRequestClass || $this->methodInvokesSharedRules($mNode, $finder)) {
                $sharedRulesCallers[$mLower] = true;
            }
        }

        // 1. Class-level `$rules` property / `#[Validate]` / `#[Rule]` property attributes
        $classProps = [];
        foreach ($classNode->stmts as $stmt) {
            if ($stmt instanceof Property) {
                $classProps[] = $stmt;
            }
        }
        if ($classProps !== []) {
            $propSvgHits = $this->findSvgValidationRules($classProps, $finder);
            if ($propSvgHits !== []) {
                foreach (array_keys($sharedRulesCallers) as $callerLower) {
                    $reachable = $this->collectReachableMethods($callerLower, $methodsByLower, $callsByMethod);
                    $publicWrite = $this->findPublicDiskWriteEvidence($reachable, $finder);
                    if ($publicWrite === null) {
                        continue;
                    }
                    if ($this->codeSanitizesSvg($this->stripPhpComments($this->sliceNodesCode($reachable, $target)))) {
                        continue;
                    }
                    $this->emitSvgUploadFindings($propSvgHits, $publicWrite, $target, $findings, $flaggedLines);
                    break;
                }
            }
        }

        // 2. Method-scoped SVG validation rules & shared `rules()` / helper rule methods
        foreach ($methodsByLower as $mLower => $methodNode) {
            $stmts = $methodNode->getStmts();
            if ($stmts === null || $stmts === []) {
                continue;
            }

            $svgHits = $this->findSvgValidationRules($stmts, $finder);
            if ($svgHits === []) {
                continue;
            }

            // 2a. Direct check within this method + helper methods it calls
            $reachable = $this->collectReachableMethods($mLower, $methodsByLower, $callsByMethod);
            $publicWrite = $this->findPublicDiskWriteEvidence($reachable, $finder);
            if ($publicWrite !== null) {
                if (!$this->codeSanitizesSvg($this->stripPhpComments($this->sliceNodesCode($reachable, $target)))) {
                    $this->emitSvgUploadFindings($svgHits, $publicWrite, $target, $findings, $flaggedLines);
                }
                continue;
            }

            // 2b. Correlate shared `rules()` or helper rule-provider methods with callers in the same class
            $correlatedLowers = $this->collectTransitiveCallers($mLower, $callersByMethod);
            if ($mLower === 'rules') {
                foreach (array_keys($sharedRulesCallers) as $srcLower) {
                    $correlatedLowers[] = $srcLower;
                }
            }
            $correlatedLowers = array_values(array_unique($correlatedLowers));

            foreach ($correlatedLowers as $candLower) {
                if (!isset($methodsByLower[$candLower]) || $candLower === $mLower) {
                    continue;
                }
                $candReachable = $this->collectReachableMethods($candLower, $methodsByLower, $callsByMethod);
                $candWrite = $this->findPublicDiskWriteEvidence($candReachable, $finder);
                if ($candWrite === null) {
                    continue;
                }
                $combinedNodes = array_merge([$methodNode], $candReachable);
                if ($this->codeSanitizesSvg($this->stripPhpComments($this->sliceNodesCode($combinedNodes, $target)))) {
                    continue;
                }
                $this->emitSvgUploadFindings($svgHits, $candWrite, $target, $findings, $flaggedLines);
                break;
            }
        }
    }

    /**
     * @param list<array{line: int, rule: string}> $svgHits
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<int, bool> $flaggedLines
     */
    private function emitSvgUploadFindings(
        array $svgHits,
        string $publicWrite,
        ScanTarget $target,
        array &$findings,
        array &$flaggedLines
    ): void {
        foreach ($svgHits as $hit) {
            $line = $hit['line'];
            if (isset($flaggedLines[$line])) {
                continue;
            }
            $flaggedLines[$line] = true;

            $findings[] = $this->finding(
                $target,
                sprintf(
                    'Laravel upload validation permits SVG files (%s) while storing uploads on a public disk (%s) without SVG sanitization; serving unsanitized .svg files from the public disk enables same-origin Stored XSS (CWE-434 / CWE-79).',
                    $hit['rule'],
                    $publicWrite
                ),
                'Remove svg / image/svg+xml from upload validation rules, store SVG files on a private non-webroot disk served with Content-Disposition: attachment, or sanitize SVG markup with enshrined/svg-sanitize (Sanitizer::sanitize()) before saving.',
                $line,
                $target->lineAt($line),
                Severity::high(),
                'Unsanitized SVG file upload stored on public disk enables Stored XSS',
                [
                    'validation_rule' => $hit['rule'],
                    'storage' => $publicWrite,
                ],
                'CWE-434'
            );
        }
    }

    private function isFormRequestClass(Class_ $classNode): bool
    {
        if ($classNode->extends === null) {
            return false;
        }
        $parentShort = strtolower($classNode->extends->getLast());

        return str_ends_with($parentShort, 'formrequest') || $parentShort === 'request';
    }

    /**
     * Builds intra-class call graphs (`caller => callees` and `callee => callers`) for `$this->m()` / `self::m()` / `static::m()`.
     *
     * @return array{0: array<string, list<string>>, 1: array<string, list<string>>}
     */
    private function buildIntraClassCallGraph(Class_ $classNode, NodeFinder $finder): array
    {
        $callsByMethod = [];
        $callersByMethod = [];

        foreach ($classNode->getMethods() as $method) {
            $stmts = $method->getStmts();
            if ($stmts === null || $stmts === []) {
                continue;
            }
            $caller = strtolower($method->name->toString());
            $seenCallees = [];

            foreach ($finder->find($stmts, static function (Node $n): bool {
                return $n instanceof MethodCall || $n instanceof NullsafeMethodCall || $n instanceof StaticCall;
            }) as $call) {
                $callee = null;
                if (($call instanceof MethodCall || $call instanceof NullsafeMethodCall)
                    && $call->var instanceof Variable
                    && $call->var->name === 'this'
                    && $call->name instanceof Identifier
                ) {
                    $callee = strtolower($call->name->toString());
                } elseif (
                    $call instanceof StaticCall
                    && $call->class instanceof Name
                    && in_array(strtolower($call->class->toString()), ['self', 'static'], true)
                    && $call->name instanceof Identifier
                ) {
                    $callee = strtolower($call->name->toString());
                }

                if ($callee !== null && $callee !== $caller && !isset($seenCallees[$callee])) {
                    $seenCallees[$callee] = true;
                    $callsByMethod[$caller][] = $callee;
                    $callersByMethod[$callee][] = $caller;
                }
            }
        }

        return [$callsByMethod, $callersByMethod];
    }

    /**
     * @param array<string, ClassMethod> $methodsByLower
     * @param array<string, list<string>> $callsByMethod
     * @return list<ClassMethod>
     */
    private function collectReachableMethods(string $startLower, array $methodsByLower, array $callsByMethod): array
    {
        if (!isset($methodsByLower[$startLower])) {
            return [];
        }

        $result = [];
        $visited = [$startLower => true];
        $queue = [$startLower];
        $steps = 0;

        while ($queue !== [] && $steps < 24) {
            $curr = array_shift($queue);
            $steps++;
            if (isset($methodsByLower[$curr])) {
                $result[] = $methodsByLower[$curr];
            }
            foreach ($callsByMethod[$curr] ?? [] as $next) {
                if (!isset($visited[$next]) && isset($methodsByLower[$next])) {
                    $visited[$next] = true;
                    $queue[] = $next;
                }
            }
        }

        return $result;
    }

    /**
     * @param array<string, list<string>> $callersByMethod
     * @return list<string>
     */
    private function collectTransitiveCallers(string $calleeLower, array $callersByMethod): array
    {
        $visited = [$calleeLower => true];
        $queue = [$calleeLower];
        $callers = [];
        $steps = 0;

        while ($queue !== [] && $steps < 24) {
            $curr = array_shift($queue);
            $steps++;
            foreach ($callersByMethod[$curr] ?? [] as $caller) {
                if (!isset($visited[$caller])) {
                    $visited[$caller] = true;
                    $callers[] = $caller;
                    $queue[] = $caller;
                }
            }
        }

        return $callers;
    }

    /**
     * Checks whether a method invokes the class's shared validation rules (`$this->rules()`, `$this->rules`,
     * `$this->validate()` without inline rules array, `$this->validateOnly($field)`, or `$this->validated()`).
     */
    private function methodInvokesSharedRules(ClassMethod $method, NodeFinder $finder): bool
    {
        $stmts = $method->getStmts();
        if ($stmts === null || $stmts === []) {
            return false;
        }

        foreach ($finder->find($stmts, static function (Node $n): bool {
            return $n instanceof MethodCall
                || $n instanceof NullsafeMethodCall
                || $n instanceof StaticCall
                || $n instanceof PropertyFetch;
        }) as $node) {
            if ($node instanceof PropertyFetch
                && $node->var instanceof Variable
                && $node->var->name === 'this'
                && $node->name instanceof Identifier
                && strtolower($node->name->toString()) === 'rules'
            ) {
                return true;
            }

            if ($node instanceof StaticCall
                && $node->class instanceof Name
                && in_array(strtolower($node->class->toString()), ['self', 'static'], true)
                && $node->name instanceof Identifier
                && strtolower($node->name->toString()) === 'rules'
            ) {
                return true;
            }

            if (($node instanceof MethodCall || $node instanceof NullsafeMethodCall)
                && $node->var instanceof Variable
                && $node->var->name === 'this'
                && $node->name instanceof Identifier
            ) {
                $mName = strtolower($node->name->toString());
                if ($mName === 'rules' || $mName === 'validated') {
                    return true;
                }
                if (method_exists($node, 'isFirstClassCallable') && $node->isFirstClassCallable()) {
                    continue;
                }
                $args = $node->getArgs();
                if ($mName === 'validate' && $args === []) {
                    return true;
                }
                if ($mName === 'validateonly' && count($args) <= 1) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param list<Node> $nodes
     */
    private function sliceNodesCode(array $nodes, ScanTarget $target): string
    {
        $code = '';
        foreach ($nodes as $node) {
            $code .= $target->sliceLines($node->getStartLine(), $node->getEndLine()) . "\n";
        }

        return $code;
    }

    /**
     * Partitions top-level non-class statements into individual top-level `Function_` / `Closure`
     * scopes and remaining procedural statements so sibling route closures do not cross-contaminate.
     *
     * @param list<Node> $stmts
     * @param list<Node> $callableScopes
     * @param list<Node> $bareStmts
     */
    private function partitionTopLevelSvgScopes(array $stmts, array &$callableScopes, array &$bareStmts): void
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Function_) {
                $callableScopes[] = $stmt;
                continue;
            }

            $nestedClosures = [];
            $this->collectOutermostClosures($stmt, $nestedClosures);
            if ($nestedClosures !== []) {
                foreach ($nestedClosures as $cl) {
                    $callableScopes[] = $cl;
                }
            } else {
                $bareStmts[] = $stmt;
            }
        }
    }

    /**
     * @param list<Closure> $closures
     */
    private function collectOutermostClosures(Node $node, array &$closures): void
    {
        if ($node instanceof Closure) {
            $closures[] = $node;

            return;
        }

        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $this->collectOutermostClosures($sub, $closures);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->collectOutermostClosures($item, $closures);
                    }
                }
            }
        }
    }

    /**
     * @param list<Node> $ast
     * @return list<Node>
     */
    private function extractTopLevelNonClassStmts(array $ast): array
    {
        $out = [];
        foreach ($ast as $stmt) {
            if ($stmt instanceof Namespace_) {
                foreach ($stmt->stmts as $inner) {
                    if (!$inner instanceof ClassLike) {
                        $out[] = $inner;
                    }
                }
            } elseif (!$stmt instanceof ClassLike) {
                $out[] = $stmt;
            }
        }

        return $out;
    }

    /**
     * @param list<Node> $nodes
     * @return list<array{line: int, rule: string}>
     */
    private function findSvgValidationRules(array $nodes, NodeFinder $finder): array
    {
        $hits = [];

        foreach ($finder->findInstanceOf($nodes, String_::class) as $str) {
            $val = $str->value;
            if (stripos($val, 'svg') === false) {
                continue;
            }

            $matchedRule = $this->extractSvgRuleFromString($val);
            if ($matchedRule !== null) {
                $hits[] = [
                    'line' => $str->getStartLine(),
                    'rule' => $matchedRule,
                ];
            }
        }

        // Also support Laravel's fluent `File::types(['png', 'svg'])` and `File::image(allowSvg: true)`
        foreach ($finder->findInstanceOf($nodes, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            if (strtolower($call->class->getLast()) !== 'file') {
                continue;
            }

            $method = strtolower($call->name->toString());
            $args = $call->getArgs();

            if ($method === 'types' && isset($args[0])) {
                if ($this->exprContainsSvgType($args[0]->value)) {
                    $hits[] = [
                        'line' => $call->getStartLine(),
                        'rule' => 'File::types(...svg...)',
                    ];
                }
            } elseif ($method === 'image') {
                foreach ($args as $idx => $arg) {
                    $argName = $arg->name !== null ? strtolower($arg->name->toString()) : null;
                    if (
                        ($argName === 'allowsvg' || ($argName === null && $idx === 0))
                        && $arg->value instanceof ConstFetch
                        && strtolower($arg->value->name->toString()) === 'true'
                    ) {
                        $hits[] = [
                            'line' => $call->getStartLine(),
                            'rule' => 'File::image(allowSvg: true)',
                        ];
                        break;
                    }
                }
            }
        }

        return $hits;
    }

    private function extractSvgRuleFromString(string $value): ?string
    {
        foreach (explode('|', $value) as $segment) {
            $trimmed = trim($segment);
            if ($trimmed === '') {
                continue;
            }

            if (preg_match('/^(mimes|extensions)\s*:\s*(.+)$/i', $trimmed, $m) === 1) {
                $items = array_map(
                    static function (string $v): string {
                        return strtolower(ltrim(trim($v), '.'));
                    },
                    explode(',', $m[2])
                );
                if (in_array('svg', $items, true) || in_array('svgz', $items, true)) {
                    return $trimmed;
                }
            } elseif (preg_match('/^mimetypes\s*:\s*(.+)$/i', $trimmed, $m) === 1) {
                $items = array_map(
                    static function (string $v): string {
                        return strtolower(trim($v));
                    },
                    explode(',', $m[1])
                );
                if (in_array('image/svg+xml', $items, true) || in_array('image/svg', $items, true)) {
                    return $trimmed;
                }
            }
        }

        return null;
    }

    private function exprContainsSvgType(Expr $expr): bool
    {
        if ($expr instanceof String_) {
            $v = strtolower(ltrim(trim($expr->value), '.'));

            return in_array($v, ['svg', 'svgz', 'image/svg+xml', 'image/svg'], true);
        }

        if ($expr instanceof Array_) {
            foreach ($expr->items as $item) {
                if ($item !== null && $this->exprContainsSvgType($item->value)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Checks whether the given AST nodes actually perform a file-write operation onto a public
     * web-accessible disk or `public_path(...)`:
     *  - `->store(..., 'public')`, `->storeAs(..., 'public')`, `->storePublicly(...)`, `->storePubliclyAs(...)`
     *  - `Storage::disk('public')->put(...)` / `->putFile(...)` / `->putFileAs(...)` / `->write(...)` / `->writeStream(...)`
     *  - `->move(public_path(...), ...)`
     *  - `move_uploaded_file(..., public_path(...))`, `file_put_contents(public_path(...), ...)`, `copy/rename(..., public_path(...))`
     *  - `File::put(public_path(...), ...)` / `File::move(..., public_path(...))` / `File::copy(..., public_path(...))`
     *
     * Read/delete/URL-only calls (`Storage::disk('public')->delete/exists/url`, `response()->download(public_path(...))`)
     * are intentionally NOT treated as file writes.
     *
     * @param list<Node> $nodes
     */
    private function findPublicDiskWriteEvidence(array $nodes, NodeFinder $finder): ?string
    {
        $publicDiskVars = [];
        $publicPathVars = [];

        $assigns = $finder->findInstanceOf($nodes, Assign::class);
        for ($pass = 0; $pass < 2; $pass++) {
            foreach ($assigns as $assign) {
                if (!$assign->var instanceof Variable || !is_string($assign->var->name)) {
                    continue;
                }
                $varName = $assign->var->name;
                if ($this->isPublicDiskReceiver($assign->expr, $publicDiskVars)) {
                    $publicDiskVars[$varName] = true;
                }
                if ($this->exprUsesPublicPath($assign->expr, $publicPathVars, $finder)) {
                    $publicPathVars[$varName] = true;
                }
            }
        }

        foreach ($finder->find($nodes, static function (Node $n): bool {
            return $n instanceof MethodCall || $n instanceof NullsafeMethodCall;
        }) as $call) {
            if (!$call instanceof MethodCall && !$call instanceof NullsafeMethodCall) {
                continue;
            }
            if (!$call->name instanceof Identifier) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }

            $methodRaw = $call->name->toString();
            $method = strtolower($methodRaw);
            $args = $call->getArgs();

            if ($method === 'storepublicly' || $method === 'storepubliclyas') {
                return '->' . $methodRaw . '(...)';
            }

            if ($method === 'store') {
                foreach ($args as $idx => $arg) {
                    $argName = $arg->name !== null ? strtolower($arg->name->toString()) : null;
                    if (
                        ($argName === 'options' || $argName === 'disk' || ($argName === null && $idx === 1))
                        && $this->isPublicDiskArg($arg->value)
                    ) {
                        return "->store(..., 'public')";
                    }
                }
            }

            if ($method === 'storeas') {
                foreach ($args as $idx => $arg) {
                    $argName = $arg->name !== null ? strtolower($arg->name->toString()) : null;
                    if (
                        ($argName === 'options' || $argName === 'disk' || ($argName === null && $idx === 2))
                        && $this->isPublicDiskArg($arg->value)
                    ) {
                        return "->storeAs(..., 'public')";
                    }
                }
            }

            if (in_array($method, self::PUBLIC_DISK_WRITE_METHODS, true) && $this->isPublicDiskReceiver($call->var, $publicDiskVars)) {
                return "Storage::disk('public')->" . $methodRaw . '(...)';
            }

            if ($method === 'move' && isset($args[0]) && $this->exprUsesPublicPath($args[0]->value, $publicPathVars, $finder)) {
                return '->move(public_path(...), ...)';
            }
        }

        foreach ($finder->findInstanceOf($nodes, StaticCall::class) as $call) {
            if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            if (strtolower($call->class->getLast()) !== 'file') {
                continue;
            }
            $methodRaw = $call->name->toString();
            $method = strtolower($methodRaw);
            $args = $call->getArgs();
            if ($method === 'put' && isset($args[0]) && $this->exprUsesPublicPath($args[0]->value, $publicPathVars, $finder)) {
                return 'File::put(public_path(...), ...)';
            }
            if (($method === 'move' || $method === 'copy') && isset($args[1]) && $this->exprUsesPublicPath($args[1]->value, $publicPathVars, $finder)) {
                return 'File::' . $methodRaw . '(..., public_path(...))';
            }
        }

        foreach ($finder->findInstanceOf($nodes, FuncCall::class) as $call) {
            if (!$call->name instanceof Name) {
                continue;
            }
            if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                continue;
            }
            $fn = strtolower($call->name->getLast());
            $args = $call->getArgs();

            if ($fn === 'move_uploaded_file' && isset($args[1]) && $this->exprUsesPublicPath($args[1]->value, $publicPathVars, $finder)) {
                return 'move_uploaded_file(..., public_path(...))';
            }
            if ($fn === 'file_put_contents' && isset($args[0]) && $this->exprUsesPublicPath($args[0]->value, $publicPathVars, $finder)) {
                return 'file_put_contents(public_path(...), ...)';
            }
            if (($fn === 'copy' || $fn === 'rename') && isset($args[1]) && $this->exprUsesPublicPath($args[1]->value, $publicPathVars, $finder)) {
                return $fn . '(..., public_path(...))';
            }
        }

        return null;
    }

    /**
     * @param array<string, bool> $publicDiskVars
     */
    private function isPublicDiskReceiver(Expr $expr, array $publicDiskVars): bool
    {
        if ($expr instanceof Variable && is_string($expr->name)) {
            return isset($publicDiskVars[$expr->name]);
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name && $expr->name instanceof Identifier) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            if (strtolower($expr->class->getLast()) === 'storage' && strtolower($expr->name->toString()) === 'disk') {
                $args = $expr->getArgs();

                return isset($args[0]) && $this->isPublicDiskArg($args[0]->value);
            }
        }

        if (($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) && $expr->name instanceof Identifier) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            if (strtolower($expr->name->toString()) === 'disk') {
                $args = $expr->getArgs();

                return isset($args[0]) && $this->isPublicDiskArg($args[0]->value);
            }
        }

        return false;
    }

    /**
     * @param array<string, bool> $publicPathVars
     */
    private function exprUsesPublicPath(Expr $expr, array $publicPathVars, NodeFinder $finder): bool
    {
        foreach ($finder->findInstanceOf([$expr], FuncCall::class) as $fc) {
            if ($fc->name instanceof Name && strtolower($fc->name->getLast()) === 'public_path') {
                return true;
            }
        }

        if ($publicPathVars !== []) {
            foreach ($finder->findInstanceOf([$expr], Variable::class) as $var) {
                if (is_string($var->name) && isset($publicPathVars[$var->name])) {
                    return true;
                }
            }
        }

        return false;
    }

    private function isPublicDiskArg(Expr $expr): bool
    {
        if ($expr instanceof String_) {
            return strtolower(trim($expr->value)) === 'public';
        }

        if ($expr instanceof Array_) {
            foreach ($expr->items as $item) {
                if (
                    $item !== null
                    && $item->key instanceof String_
                    && strtolower($item->key->value) === 'disk'
                    && $item->value instanceof String_
                    && strtolower(trim($item->value->value)) === 'public'
                ) {
                    return true;
                }
            }
        }

        return false;
    }

    private function codeSanitizesSvg(string $cleanCode): bool
    {
        return preg_match('/svg-sanitize|\b(?:Svg)?Sanitizer\b|\bsanitize(?:Svg)?\s*\(/i', $cleanCode) === 1;
    }

    private function stripPhpComments(string $code): string
    {
        $hasOpenTag = preg_match('/^\s*<\?(?:php\b|=)/i', $code) === 1;
        $source = $hasOpenTag ? $code : "<?php\n" . $code;
        $tokens = @token_get_all($source);
        if (!is_array($tokens)) {
            return $code;
        }

        $out = '';
        $skippedTag = $hasOpenTag;
        foreach ($tokens as $tok) {
            if (is_string($tok)) {
                $out .= $tok;
                continue;
            }
            if (!$skippedTag && $tok[0] === T_OPEN_TAG) {
                $skippedTag = true;
                continue;
            }
            if (($tok[0] === T_COMMENT || $tok[0] === T_DOC_COMMENT) && !str_starts_with($tok[1], '#[')) {
                $out .= str_repeat("\n", substr_count($tok[1], "\n")) . ' ';
                continue;
            }
            $out .= $tok[1];
        }

        return $out;
    }

    /**
     * @return list<string>
     */
    private function dangerousExtensionsInArray(Array_ $array): array
    {
        $matched = [];
        foreach ($array->items as $item) {
            if ($item->value instanceof String_) {
                $ext = strtolower(ltrim(trim($item->value->value), '.'));
                if (in_array($ext, self::DANGEROUS_EXTENSIONS, true)) {
                    $matched[] = $ext;
                }
            }
        }

        return array_values(array_unique($matched));
    }

    private function scopeSlice(ScanTarget $target, ?Node $node): string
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
