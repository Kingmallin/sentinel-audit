<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\BinaryOp\Equal;
use PhpParser\Node\Expr\BinaryOp\Identical;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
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
        return Category::PhpLaravel;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Critical;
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
                            target: $target,
                            description: sprintf('move_uploaded_file() writes an uploaded file using an untrusted filename (%s). Uploading a .php file into webroot yields immediate remote code execution.', $destSrc),
                            remediation: 'Verify MIME type server-side via finfo, enforce a strict extension allowlist, generate a random UUID filename, and store uploads outside public/ webroot.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::Critical,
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
                            target: $target,
                            description: sprintf(
                                'File upload validation uses an extension denylist (%s). Denylists are easily bypassed via alternate extensions (.phar, .phtml, .php5, .htaccess, .svg) or case/double-extension tricks (CWE-434).',
                                implode(', ', $matchedDangerous)
                            ),
                            remediation: 'Replace extension denylists with a strict allowlist of safe non-executable extensions (e.g. ["jpg", "png", "webp", "pdf"]) plus server-side finfo MIME checks.',
                            line: $line,
                            snippet: $lineText,
                            severity: Severity::High,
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
                            target: $target,
                            description: sprintf('File upload check uses a denylist comparing against ".%s" instead of an explicit safe extension allowlist (CWE-434).', $literal),
                            remediation: 'Use a strict allowlist of safe non-executable extensions and verify MIME types server-side.',
                            line: $line,
                            snippet: $lineText,
                            severity: Severity::High,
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
                        target: $target,
                        description: 'Upload check relies on $file->getClientMimeType(), which is derived from the attacker-controlled Content-Type header and can be trivially spoofed.',
                        remediation: 'Validate files with Laravel\'s "mimes:"/"image" rules or server-side $file->getMimeType() (finfo) and never keep the original client filename.',
                        line: $line,
                        snippet: $lineText,
                        severity: Severity::High,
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
                            target: $target,
                            description: $inPublic
                                ? 'Archive extractTo() unpacks uploaded archive files directly into a public webroot directory (enables arbitrary .php upload RCE and Zip Slip path traversal, CWE-434 / CWE-22).'
                                : 'Archive extractTo() extracts archive entries without inspecting getNameIndex() for Zip Slip ("../") paths or dangerous extensions (CWE-22).',
                            remediation: 'Iterate every entry with getNameIndex(), reject paths containing ".." or leading "/", allowlist safe extensions, and extract strictly outside public/ webroot.',
                            line: $line,
                            snippet: $lineText,
                            severity: $inPublic ? Severity::Critical : Severity::High,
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
                            target: $target,
                            description: sprintf(
                                'Uploaded file is saved via ->%s() using client-supplied getClientOriginalName()%s without safe filename generation (CWE-434).',
                                $call->name->toString(),
                                $inPublic ? ' into a public directory' : ''
                            ),
                            remediation: 'Use $file->store("uploads") with a generated random filename, validate extensions/MIME server-side, and serve uploads via a controlled non-executable disk.',
                            line: $line,
                            snippet: $lineText,
                            severity: $inPublic ? Severity::Critical : Severity::High,
                        );
                    }
                }
            }
        }

        return $findings;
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
