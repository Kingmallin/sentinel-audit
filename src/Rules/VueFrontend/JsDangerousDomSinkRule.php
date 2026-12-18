<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;

final class JsDangerousDomSinkRule extends AbstractRule
{
    /** Unrolled possessive JS single/double/static-backtick string literal (avoids PCRE JIT stack exhaustion on 20KB+ literals) */
    private const STATIC_JS_STRING_FRAGMENT = '(?:\'[^\'\\\\]*+(?:\\\\.[^\'\\\\]*+)*+\'|"[^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+"|`[^`\\\\$]*+(?:(?:\\\\.|\$(?!\{))[^`\\\\$]*+)*+`)';

    /** @var array<string, array{regex: string, message: string, severity: string}> */
    private const SINKS = [
        'innerHTML' => [
            'regex' => '/\.(?:innerHTML|outerHTML)\s*(?:\+)?=(?!=)/',
            'message' => 'Direct assignment to innerHTML/outerHTML introduces DOM-based XSS risk if any part of the value is untrusted.',
            'severity' => Severity::HIGH,
        ],
        'srcdoc' => [
            'regex' => '/\.srcdoc\s*=(?!=)/',
            'message' => 'Direct assignment to iframe.srcdoc renders raw HTML in the iframe (DOM XSS risk).',
            'severity' => Severity::HIGH,
        ],
        'insertAdjacentHTML' => [
            'regex' => '/\.insertAdjacentHTML\s*\(/',
            'message' => 'insertAdjacentHTML() parses and injects raw HTML into the DOM (DOM XSS risk).',
            'severity' => Severity::HIGH,
        ],
        'createContextualFragment' => [
            'regex' => '/\.createContextualFragment\s*\(/',
            'message' => 'Range.createContextualFragment() parses and executes scripts from raw HTML strings (DOM XSS risk).',
            'severity' => Severity::HIGH,
        ],
        'document_write' => [
            'regex' => '/\bdocument\.write(?:ln)?\s*\(/',
            'message' => 'document.write() injects raw HTML directly into the document stream (DOM XSS risk).',
            'severity' => Severity::HIGH,
        ],
        'eval' => [
            'regex' => '/(?<![\w.$])eval\s*\(/',
            'message' => 'JavaScript eval() executes arbitrary code strings and breaks Content Security Policy.',
            'severity' => Severity::CRITICAL,
        ],
        'indirect_function_constructor' => [
            'regex' => '/\.constructor\s*(?:\.\s*constructor|\[\s*[\'"]constructor[\'"]\s*\])\s*\(/',
            'message' => 'Indirect Function access via .constructor.constructor() compiles and executes arbitrary JavaScript like eval() (CWE-95).',
            'severity' => Severity::CRITICAL,
        ],
        'new_function' => [
            'regex' => '/\bnew\s+Function\s*\(/',
            'message' => 'new Function() dynamically compiles strings into executable JavaScript (equivalent to eval).',
            'severity' => Severity::HIGH,
        ],
        'string_timer' => [
            'regex' => '/\b(?:setTimeout|setInterval)\s*\(\s*(?:[\'"`]|(?:[a-zA-Z_$][\w$]*\.(?:get|slice|substring|trim)\s*\()|(?:location|window\.location|window\.name|self\.name|route\.query|params))/i',
            'message' => 'setTimeout()/setInterval() called with a string or untrusted expression (location/window.name/query) instead of a function callback executes arbitrary JS like eval() (CWE-95).',
            'severity' => Severity::HIGH,
        ],
        'dynamic_script_src' => [
            'regex' => '/\bscript\.src\s*=\s*[^\n;]*(?:URLSearchParams|location\.search|location\.hash|route\.query|params\.get|q\.get)/i',
            'message' => 'Dynamically created <script> element sets src from a URL/query parameter, enabling arbitrary external script injection (CWE-829).',
            'severity' => Severity::CRITICAL,
        ],
        'dynamic_import' => [
            'regex' => '/(?<![\w.$])import\s*\(\s*(?![\'"][^\'"]+[\'"]\s*\))([^)\n]+)\)/',
            'message' => 'Dynamic import() loads a module path from a variable or template expression, allowing arbitrary module/code loading if user-controlled (CWE-829 / CWE-94).',
            'severity' => Severity::HIGH,
        ],
        'set_attribute_dangerous' => [
            'regex' => '/\.setAttribute\s*\(\s*[\'"](href|src|srcdoc|formaction|action|on[a-z]+)[\'"]\s*,\s*([^)\n]+)\)/i',
            'message' => 'setAttribute() assigns a dynamic value to a dangerous URL/HTML/event attribute (href/src/srcdoc/on*), enabling javascript: URI or XSS injection.',
            'severity' => Severity::HIGH,
        ],
        'unsafe_dompurify_config' => [
            'regex' => '/DOMPurify\.sanitize\s*\([^;]*(?:ADD_ATTR\s*:\s*\[[^\]]*(?:onclick|onerror|onload|onmouseover|srcdoc)|ADD_TAGS\s*:\s*\[[^\]]*(?:iframe|script|object|embed))/i',
            'message' => 'DOMPurify.sanitize() is configured to allow dangerous tags or event-handler attributes (iframe/script/onclick/srcdoc), neutralizing XSS protection.',
            'severity' => Severity::HIGH,
        ],
        'decode_after_sanitize' => [
            'regex' => '/\b(?:decodeURIComponent|unescape|he\.decode|decodeEntities)\s*\(\s*DOMPurify\.sanitize\s*\(/i',
            'message' => 'Decoding URI/HTML entities AFTER DOMPurify.sanitize() re-introduces stripped XSS payloads.',
            'severity' => Severity::HIGH,
        ],
    ];

    public function id(): string
    {
        return 'JS_DANGEROUS_DOM_SINK';
    }

    public function title(): string
    {
        return 'Dangerous JavaScript DOM sink, setAttribute, dynamic import(), or code execution';
    }

    public function description(): string
    {
        return 'Detects unsafe DOM XSS sinks (innerHTML, outerHTML, srcdoc, insertAdjacentHTML, createContextualFragment, document.write, jQuery .html()/.append()/.prepend()/.after()/.before()/.replaceWith() HTML injection, setAttribute on href/src/on*), dynamic import(var), string setTimeout/setInterval, dynamic script.src, eval/new Function, and unsafe DOMPurify usage.';
    }

    public function category(): Category
    {
        return Category::vueFrontend();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-79';
    }

    public function owasp(): ?string
    {
        return 'A03:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if (in_array($target->language, ['vue', 'javascript', 'typescript'], true)) {
            return true;
        }

        return (in_array($target->language, ['html', 'blade', 'php'], true) || $target->isLive())
            && stripos($target->content, '<script') !== false;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->type === TargetType::compiledAsset() && $this->looksMinified($target) && !(bool) $this->option($context, 'scan_minified', false)) {
            return [];
        }

        $blocks = $this->extractScriptBlocks($target, $context);
        $findings = [];

        foreach ($blocks as [$code, $lineOffset]) {
            $jsInfo = $context->jsAnalyzer->analyze($code, $lineOffset);

            // Dynamic / assembled bracket property DOM sinks: el['inner' + 'HTML'] = ... or el[prop] = ...
            if (preg_match_all('/[a-zA-Z_$][\w$.?]*\s*\[\s*([^\]]+)\s*\]\s*(?:\+)?=\s*([^;\n]+)/', $code, $brMatches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($brMatches as $bm) {
                    $propExpr = trim($bm[1][0]);
                    $folded = $context->jsAnalyzer->foldStringExpression($propExpr, $jsInfo['stringConstants']);
                    if ($folded !== null && in_array(strtolower($folded), ['innerhtml', 'outerhtml', 'srcdoc'], true)) {
                        $offset = (int) $bm[0][1];
                        $line = substr_count(substr($code, 0, $offset), "\n") + 1 + $lineOffset;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Assembled/bracket property access writes to dangerous DOM sink "%s" via [%s] (DOM XSS risk).', $folded, $propExpr),
                            'Use safe DOM APIs such as textContent / createElement instead of dynamically writing to innerHTML/outerHTML/srcdoc.',
                            $line,
                            $this->sliceAround($code, $offset),
                            Severity::high(),
                            null,
                            ['sink' => 'assembled_' . $folded],
                        );
                    }
                }
            }

            // Aliased eval / Function (including const F = ({}).constructor.constructor; F(...) or window.name into aliased/timer/Function sink)
            foreach ($jsInfo['aliases'] as $alias => $canonical) {
                if (!in_array($canonical, ['eval', 'Function'], true)) {
                    continue;
                }
                if (preg_match_all('/\b' . preg_quote($alias, '/') . '\s*\(/', $code, $aMatches, PREG_OFFSET_CAPTURE)) {
                    foreach ($aMatches[0] as $am) {
                        $offset = (int) $am[1];
                        $line = substr_count(substr($code, 0, $offset), "\n") + 1 + $lineOffset;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Aliased %s() invocation via "%s()" compiles and executes arbitrary JavaScript (CWE-95).', $canonical, $alias),
                            'Eliminate dynamic JS code evaluation via Function/eval aliases or .constructor.constructor.',
                            $line,
                            $this->sliceAround($code, $offset),
                            Severity::critical(),
                            null,
                            ['sink' => 'aliased_' . $canonical],
                        );
                    }
                }
            }

            // Tainted window.name / URL variable passed directly into setTimeout(var, ...) / setInterval(var, ...) / script.textContent
            foreach ($jsInfo['taintedVars'] as $tVar => $tSrc) {
                if (preg_match_all('/\b(?:setTimeout|setInterval)\s*\(\s*' . preg_quote($tVar, '/') . '\b/', $code, $tMatches, PREG_OFFSET_CAPTURE)) {
                    foreach ($tMatches[0] as $tm) {
                        $offset = (int) $tm[1];
                        $line = substr_count(substr($code, 0, $offset), "\n") + 1 + $lineOffset;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('setTimeout()/setInterval() executes tainted variable "%s" (sourced from %s) as code (CWE-95).', $tVar, $tSrc),
                            'Never pass user- or window.name-controlled strings to setTimeout/setInterval; pass a function callback instead.',
                            $line,
                            $this->sliceAround($code, $offset),
                            Severity::high(),
                            null,
                            ['sink' => 'tainted_timer'],
                        );
                    }
                }
            }

            // Direct window.name / self.name written into <script>.text / textContent / eval / Function
            if (preg_match_all('/(?:script\.(?:text|textContent|innerText)\s*=|\b(?:Function|eval)\s*\(\s*)[^\n;]*(?:window|self|top)\.name\b/i', $code, $wnMatches, PREG_OFFSET_CAPTURE)) {
                foreach ($wnMatches[0] as $wm) {
                    $offset = (int) $wm[1];
                    $line = substr_count(substr($code, 0, $offset), "\n") + 1 + $lineOffset;
                    $findings[] = $this->finding(
                        $target,
                        'Untrusted cross-origin window.name value is executed as JavaScript code (CWE-95).',
                        'Never evaluate or inject window.name as code or HTML; treat window.name as attacker-controlled data.',
                        $line,
                        $this->sliceAround($code, $offset),
                        Severity::high(),
                        null,
                        ['sink' => 'window_name_exec'],
                    );
                }
            }

            foreach ($this->analyzeJqueryHtmlSinks($code, $lineOffset, $jsInfo, $target) as $jqFinding) {
                $findings[] = $jqFinding;
            }

            foreach (self::SINKS as $sinkName => $spec) {
                if (!preg_match_all($spec['regex'], $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                    continue;
                }

                foreach ($matches as $match) {
                    $offset = (int) $match[0][1];
                    $matchEnd = $offset + strlen($match[0][0]);
                    $line = substr_count(substr($code, 0, $offset), "\n") + 1 + $lineOffset;
                    $snippet = $this->sliceAround($code, $offset);

                    // Skip pure constant string literals assigned to innerHTML/outerHTML (e.g. '', "", '<i class="..."></i>')
                    if ($sinkName === 'innerHTML' && $this->isPureConstantStringRhs(substr($code, $matchEnd))) {
                        continue;
                    }

                    // Skip empty-string reset on iframe.srcdoc = '' / ""
                    if ($sinkName === 'srcdoc' && preg_match('/^\s*(?:\'\'|""|``)\s*(?:;|,|\)|\}|\/\/|\/\*|\r?\n|$)/', substr($code, $matchEnd)) === 1) {
                        continue;
                    }

                    // Skip safe document.write(new Date().getFullYear()) or pure constant string literals
                    if ($sinkName === 'document_write') {
                        $writeArg = $this->extractCallArguments($code, $matchEnd);
                        if ($writeArg !== null && $this->isSafeDocumentWriteArgument($writeArg)) {
                            continue;
                        }
                    }

                    // Skip safe DOMPurify.sanitize(...) single call on innerHTML/srcdoc/createContextualFragment
                    if (
                        in_array($sinkName, ['innerHTML', 'srcdoc', 'createContextualFragment', 'insertAdjacentHTML'], true)
                        && preg_match('/DOMPurify\.sanitize\s*\([^)]+\)\s*\)?\s*;?\s*$/i', $snippet) === 1
                        && preg_match('/ADD_ATTR|ADD_TAGS/i', $snippet) !== 1
                    ) {
                        continue;
                    }

                    // For setAttribute('href'|'src', val): skip safe static literal URLs (https://... or /path) and verified safeUrl(...) calls
                    if ($sinkName === 'set_attribute_dangerous') {
                        $attrName = strtolower($match[1][0] ?? '');
                        $valArg = trim($match[2][0] ?? '');
                        if (
                            in_array($attrName, ['href', 'src', 'action', 'formaction'], true)
                            && (
                                preg_match('/^[\'"](?:https?:\/\/|\/(?!\/))[^\'"]*[\'"]$/i', $valArg) === 1
                                || preg_match('/^(?:safeUrl|sanitizeUrl|validateUrl)\s*\(/i', $valArg) === 1
                            )
                        ) {
                            continue;
                        }
                    }

                    // For dynamic import(): skip static template literals without interpolation (`./mod.js`) or vite magic glob comments
                    if ($sinkName === 'dynamic_import') {
                        $importArg = trim($match[1][0] ?? '');
                        if (preg_match('/^`[^`$]*`$/', $importArg) === 1) {
                            continue;
                        }
                    }

                    $findings[] = $this->finding(
                        $target,
                        $spec['message'],
                        'Use safe DOM APIs (textContent / createElement), validate URLs with new URL() + protocol allowlist before setAttribute("href"/"src"), use static import() paths, sanitize with default DOMPurify, and avoid eval()/new Function().',
                        $line,
                        $snippet,
                        Severity::from($spec['severity']),
                        null,
                        ['sink' => $sinkName],
                    );
                }
            }
        }

        return $findings;
    }

    /**
     * @return list<array{0: string, 1: int}>
     */
    private function extractScriptBlocks(ScanTarget $target, ScanContext $context): array
    {
        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);

            return $doc->script !== null ? [[$doc->script, $doc->scriptStartLine - 1]] : [];
        }

        if (in_array($target->language, ['javascript', 'typescript'], true)) {
            return [[$target->content, 0]];
        }

        $blocks = [];
        if (preg_match_all('/<script\b[^>]*>(.*?)<\/script>/is', $target->content, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[1] as $match) {
                if (trim($match[0]) === '') {
                    continue;
                }
                $lineOffset = substr_count(substr($target->content, 0, (int) $match[1]), "\n");
                $blocks[] = [$match[0], $lineOffset];
            }
        }

        return $blocks;
    }

    private function looksMinified(ScanTarget $target): bool
    {
        if (str_ends_with(strtolower($target->relativePath), '.min.js')) {
            return true;
        }

        $content = $target->content;
        $len = strlen($content);
        if ($len < 250) {
            return false;
        }
        $lineCount = substr_count(trim($content), "\n") + 1;

        return ($len / $lineCount) > 250;
    }

    private function sliceAround(string $code, int $offset): string
    {
        $lineStart = strrpos(substr($code, 0, $offset), "\n");
        $start = $lineStart === false ? 0 : $lineStart + 1;
        $lineEnd = strpos($code, "\n", $offset);
        $end = $lineEnd === false ? strlen($code) : $lineEnd;

        $line = substr($code, $start, $end - $start);
        if (strlen($line) > 180) {
            $sliceStart = max(0, $offset - 40);

            return substr($code, $sliceStart, 140);
        }

        return $line;
    }

    private function isPureConstantStringRhs(string $afterEquals): bool
    {
        $trimmed = ltrim($afterEquals);
        if ($trimmed === '') {
            return false;
        }

        if (preg_match('/^' . self::STATIC_JS_STRING_FRAGMENT . '/s', $trimmed, $m) !== 1) {
            return false;
        }

        $literal = $m[0];
        if ($this->containsServerTemplateInterpolation($literal)) {
            return false;
        }

        $rest = substr($trimmed, strlen($literal));
        $restNoHoriz = ltrim($rest, " \t");
        if ($restNoHoriz === '') {
            return true;
        }

        $first = $restNoHoriz[0];
        if ($first === ';' || $first === ',' || $first === ')' || $first === '}') {
            return true;
        }

        if (substr($restNoHoriz, 0, 2) === '//') {
            $nlPos = strpos($restNoHoriz, "\n");
            if ($nlPos === false) {
                return true;
            }

            return !$this->startsWithContinuationOperator(ltrim(substr($restNoHoriz, $nlPos + 1)));
        }

        if (substr($restNoHoriz, 0, 2) === '/*') {
            $endComment = strpos($restNoHoriz, '*/');
            if ($endComment === false) {
                return true;
            }
            $afterComment = ltrim(substr($restNoHoriz, $endComment + 2));
            if ($afterComment === '' || in_array($afterComment[0], [';', ',', ')', '}'], true)) {
                return true;
            }

            return !$this->startsWithContinuationOperator($afterComment);
        }

        if ($first === "\n" || $first === "\r") {
            return !$this->startsWithContinuationOperator(ltrim($restNoHoriz));
        }

        return false;
    }

    private function startsWithContinuationOperator(string $trimmed): bool
    {
        if ($trimmed === '') {
            return false;
        }

        return preg_match('/^(?:\+|\.(?!\.)|\?(?!\.)|\|\||&&|\?\?|\[|\()/', $trimmed) === 1;
    }

    private function extractCallArguments(string $code, int $openParenEndOffset): ?string
    {
        $len = strlen($code);
        if ($openParenEndOffset >= $len || strpos($code, ')', $openParenEndOffset) === false) {
            return null;
        }
        $limit = min($len, $openParenEndOffset + 65536);
        $depth = 1;
        $quote = null;

        for ($i = $openParenEndOffset; $i < $limit; $i++) {
            $ch = $code[$i];

            if ($quote !== null) {
                if ($ch === '\\') {
                    $i++;
                    continue;
                }
                if ($ch === $quote) {
                    $quote = null;
                }
                continue;
            }

            if ($ch === "'" || $ch === '"' || $ch === '`') {
                $quote = $ch;
                continue;
            }

            if ($ch === '(') {
                $depth++;
                continue;
            }

            if ($ch === ')') {
                $depth--;
                if ($depth === 0) {
                    return substr($code, $openParenEndOffset, $i - $openParenEndOffset);
                }
            }
        }

        return null;
    }

    private function isSafeDocumentWriteArgument(string $arg): bool
    {
        $trimmed = trim($arg);
        if ($trimmed === '') {
            return true;
        }

        // Pure copyright year pattern: document.write(new Date().getFullYear())
        if (preg_match('/^(?:\(\s*)?new\s+Date\s*\(\s*\)\s*(?:\)\s*)?\.\s*get(?:UTC)?FullYear\s*\(\s*\)$/i', $trimmed) === 1) {
            return true;
        }

        // Pure constant string literal (single/double/backtick without ${...}, no concatenation, no extra args)
        if (preg_match('/^' . self::STATIC_JS_STRING_FRAGMENT . '$/s', $trimmed) === 1) {
            return !$this->containsServerTemplateInterpolation($trimmed);
        }

        return false;
    }

    private function containsServerTemplateInterpolation(string $literal): bool
    {
        return strpos($literal, '{{') !== false
            || strpos($literal, '{!!') !== false
            || strpos($literal, '<?') !== false;
    }

    /**
     * Detects jQuery HTML-inserting calls (.html, .append, .prepend, .after, .before, .replaceWith)
     * that inject dynamic HTML templates, HTML string concatenations, or untrusted client/AJAX data.
     *
     * @param array{
     *   aliases: array<string, string>,
     *   stringConstants: array<string, string>,
     *   taintedVars: array<string, string>,
     *   decodedSecrets: list<array{line: int, decoded: string, raw: string}>
     * } $jsInfo
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeJqueryHtmlSinks(string $code, int $lineOffset, array $jsInfo, ScanTarget $target): array
    {
        if (preg_match('/\.(?:html|append|prepend|after|before|replaceWith)\s*\(/', $code) !== 1) {
            return [];
        }

        $masked = $this->stripJsCommentsAndFindLiteralRanges($code);
        $codeNoComments = $masked['code'];
        $literalRanges = $masked['literalRanges'];

        $nonDomReceivers = $this->collectNonDomReceivers($codeNoComments);
        $nativeDomVars = $this->collectNativeDomVars($codeNoComments);
        $jqueryVars = $this->collectJqueryVars($codeNoComments);
        $sanitizedVars = $this->collectSanitizedVars($codeNoComments, $jsInfo);
        $taintedVars = $this->collectTaintedVars($codeNoComments, $jsInfo['taintedVars'], $sanitizedVars);
        $ajaxVars = $this->collectAjaxVars($codeNoComments, $sanitizedVars);
        $dynamicHtmlVars = $this->collectDynamicHtmlVars($codeNoComments, $jsInfo, $sanitizedVars);

        // Variables mutated via `+=` or holding dynamic HTML / tainted / AJAX data are neither static nor sanitized
        foreach (array_keys($dynamicHtmlVars) as $dynVar) {
            unset($jsInfo['stringConstants'][$dynVar], $sanitizedVars[$dynVar]);
        }
        foreach (array_keys($taintedVars) as $tVar) {
            unset($jsInfo['stringConstants'][$tVar]);
        }
        foreach (array_keys($ajaxVars) as $aVar) {
            unset($jsInfo['stringConstants'][$aVar]);
        }
        if (preg_match_all('/(?:^|[;\n{]|=>)\s*([a-zA-Z_$][\w$]*+)\s*\+=/m', $codeNoComments, $mutMatches)) {
            foreach ($mutMatches[1] as $mVar) {
                unset($jsInfo['stringConstants'][$mVar], $sanitizedVars[$mVar]);
            }
        }

        if (!preg_match_all('/(?:\?\.|\.)(html|append|prepend|after|before|replaceWith)\s*\(/', $codeNoComments, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return [];
        }

        $findings = [];
        foreach ($matches as $m) {
            $matchOffset = (int) $m[0][1];
            if ($matchOffset > 0 && $codeNoComments[$matchOffset - 1] === '.') {
                continue;
            }
            if ($this->isOffsetInRanges($matchOffset, $literalRanges)) {
                continue;
            }

            $method = $m[1][0];
            $openParenEnd = $matchOffset + strlen($m[0][0]);
            $receiver = $this->extractReceiver($codeNoComments, $matchOffset);
            if ($receiver === '') {
                continue;
            }

            $argsRaw = $this->extractJsCallArguments($codeNoComments, $openParenEnd);
            if ($argsRaw === null) {
                continue;
            }

            $argsTrimmed = trim($argsRaw);
            if ($argsTrimmed === '') {
                continue;
            }

            $args = $this->splitTopLevelCommaArgs($argsTrimmed);
            if ($args === []) {
                continue;
            }

            $isJquery = $this->isJqueryReceiver($receiver, $jqueryVars);
            if (!$isJquery && $this->isNonDomCollectionReceiver($receiver, $method, $args, $nonDomReceivers)) {
                continue;
            }
            if (!$isJquery && $method !== 'html' && $this->isNativeDomReceiver($receiver, $nativeDomVars)) {
                continue;
            }

            $detectedReason = null;
            foreach ($args as $arg) {
                $argTrimmed = trim($arg);
                if ($argTrimmed === '' || $this->isSafeJqueryArg($argTrimmed, $jsInfo, $sanitizedVars)) {
                    continue;
                }

                $dynKind = $this->detectDynamicHtmlExpr($argTrimmed, $jsInfo, $sanitizedVars);
                if ($dynKind !== null) {
                    $detectedReason = $dynKind;
                    break;
                }

                if ($this->isBranch3Eligible($receiver, $method, $args, $isJquery, $nonDomReceivers)) {
                    $untrustedKind = $this->detectUntrustedJqueryArg(
                        $argTrimmed,
                        $method,
                        $isJquery,
                        $taintedVars,
                        $ajaxVars,
                        $dynamicHtmlVars,
                        $jsInfo,
                        $sanitizedVars
                    );
                    if ($untrustedKind !== null) {
                        $detectedReason = $untrustedKind;
                        break;
                    }
                }
            }

            if ($detectedReason === null) {
                continue;
            }

            $line = substr_count(substr($code, 0, $matchOffset), "\n") + 1 + $lineOffset;
            $reasonLabels = [
                'template_html' => 'a template literal with HTML markup and unescaped ${...} interpolation',
                'concat_html' => 'concatenated HTML markup with a dynamic expression',
                'untrusted_client_source' => 'untrusted client-side input (location/URLSearchParams/event.data/window.name)',
                'tainted_var' => 'a tainted client-controlled variable',
                'ajax_var' => 'untrusted AJAX/network response data',
                'dynamic_html_var' => 'a dynamically constructed HTML string variable',
                'jquery_html_prop' => 'a jQuery element builder with an unsanitized html: property',
                'jquery_dynamic_arg' => 'unverified dynamic/response data',
            ];
            $reasonText = $reasonLabels[$detectedReason] ?? 'dynamic or untrusted HTML';

            $findings[] = $this->finding(
                $target,
                sprintf(
                    'jQuery .%s() injects %s into the DOM, introducing DOM-based XSS risk (CWE-79).',
                    $method,
                    $reasonText
                ),
                'Use .text() or construct DOM nodes safely with document.createElement() and textContent, or sanitize HTML with DOMPurify.sanitize() before inserting into the DOM.',
                $line,
                $this->sliceAround($code, $matchOffset),
                Severity::high(),
                null,
                ['sink' => 'jquery_' . $method, 'reason' => $detectedReason]
            );
        }

        return $findings;
    }

    /**
     * Strips JS comments (preserving byte offsets and newlines) and records byte ranges of
     * string literals, static template-literal text chunks, regex literals, and comments so
     * regex scans never match method calls inside literals or comments.
     *
     * @return array{code: string, literalRanges: list<array{0: int, 1: int}>}
     */
    private function stripJsCommentsAndFindLiteralRanges(string $code): array
    {
        $len = strlen($code);
        $out = $code;
        $ranges = [];
        $stack = [];
        $i = 0;

        while ($i < $len) {
            $top = $stack !== [] ? $stack[count($stack) - 1] : null;

            if ($top === "'" || $top === '"') {
                $start = $i - 1;
                $scanChars = '\\' . $top . "\n\r";
                while ($i < $len) {
                    $span = strcspn($code, $scanChars, $i);
                    $i += $span;
                    if ($i >= $len) {
                        break;
                    }
                    $ch = $code[$i];
                    if ($ch === '\\') {
                        $i += 2;
                        continue;
                    }
                    if ($ch === $top) {
                        $i++;
                        array_pop($stack);
                        break;
                    }
                    // Unescaped newline terminates malformed single/double quoted string
                    array_pop($stack);
                    break;
                }
                $ranges[] = [$start, $i];
                continue;
            }

            if ($top === 'template') {
                $chunkStart = $i;
                while ($i < $len) {
                    $span = strcspn($code, '\\`$', $i);
                    $i += $span;
                    if ($i >= $len) {
                        break;
                    }
                    $ch = $code[$i];
                    if ($ch === '\\') {
                        $i += 2;
                        continue;
                    }
                    if ($ch === '$' && $i + 1 < $len && $code[$i + 1] === '{') {
                        if ($i > $chunkStart) {
                            $ranges[] = [$chunkStart, $i];
                        }
                        $stack[] = 'tpl_expr';
                        $i += 2;
                        break;
                    }
                    if ($ch === '`') {
                        if ($i > $chunkStart) {
                            $ranges[] = [$chunkStart, $i + 1];
                        }
                        array_pop($stack);
                        $i++;
                        break;
                    }
                    $i++;
                }
                if ($i >= $len && $i > $chunkStart) {
                    $ranges[] = [$chunkStart, $i];
                }
                continue;
            }

            // Code mode (top-level or inside ${...})
            $span = strcspn($code, "'\"`/{}", $i);
            $i += $span;
            if ($i >= $len) {
                break;
            }

            $ch = $code[$i];
            if ($ch === "'" || $ch === '"') {
                $stack[] = $ch;
                $i++;
                continue;
            }
            if ($ch === '`') {
                $stack[] = 'template';
                $i++;
                continue;
            }
            if ($ch === '{') {
                if ($top === 'tpl_expr' || $top === 'tpl_brace') {
                    $stack[] = 'tpl_brace';
                }
                $i++;
                continue;
            }
            if ($ch === '}') {
                if ($top === 'tpl_brace' || $top === 'tpl_expr') {
                    array_pop($stack);
                }
                $i++;
                continue;
            }
            if ($ch === '/') {
                if ($i + 1 < $len && $code[$i + 1] === '/') {
                    $start = $i;
                    $nlPos = strpos($code, "\n", $i + 2);
                    $end = $nlPos === false ? $len : $nlPos;
                    for ($k = $start; $k < $end; $k++) {
                        if ($out[$k] !== "\r") {
                            $out[$k] = ' ';
                        }
                    }
                    $ranges[] = [$start, $end];
                    $i = $end;
                    continue;
                }
                if ($i + 1 < $len && $code[$i + 1] === '*') {
                    $start = $i;
                    $closePos = strpos($code, '*/', $i + 2);
                    $end = $closePos === false ? $len : $closePos + 2;
                    for ($k = $start; $k < $end; $k++) {
                        if ($out[$k] !== "\n" && $out[$k] !== "\r") {
                            $out[$k] = ' ';
                        }
                    }
                    $ranges[] = [$start, $end];
                    $i = $end;
                    continue;
                }
                if ($this->canStartJsRegexLiteral($out, $i)) {
                    $start = $i;
                    $i++;
                    $inClass = false;
                    while ($i < $len) {
                        $rc = $code[$i];
                        if ($rc === '\\') {
                            $i += 2;
                            continue;
                        }
                        if ($rc === "\n" || $rc === "\r") {
                            break;
                        }
                        if ($rc === '[') {
                            $inClass = true;
                        } elseif ($rc === ']') {
                            $inClass = false;
                        } elseif ($rc === '/' && !$inClass) {
                            $i++;
                            while ($i < $len && ctype_alpha($code[$i])) {
                                $i++;
                            }
                            break;
                        }
                        $i++;
                    }
                    $ranges[] = [$start, $i];
                    continue;
                }
                $i++;
            }
        }

        return [
            'code' => $out,
            'literalRanges' => $ranges,
        ];
    }

    private function canStartJsRegexLiteral(string $code, int $slashPos): bool
    {
        $p = $slashPos - 1;
        while ($p >= 0 && ($code[$p] === ' ' || $code[$p] === "\t" || $code[$p] === "\r" || $code[$p] === "\n")) {
            $p--;
        }
        if ($p < 0) {
            return true;
        }

        $prev = $code[$p];
        if (strpos('=([{,:;!&|?+-*%^~<>}', $prev) !== false) {
            return true;
        }

        if (ctype_alnum($prev) || $prev === '_' || $prev === '$') {
            $wordEnd = $p;
            while ($p >= 0 && (ctype_alnum($code[$p]) || $code[$p] === '_' || $code[$p] === '$')) {
                $p--;
            }
            $word = substr($code, $p + 1, $wordEnd - $p);

            return in_array($word, ['return', 'typeof', 'case', 'in', 'of', 'throw', 'else', 'do', 'yield', 'await', 'delete', 'void', 'new'], true);
        }

        return false;
    }

    /**
     * @param list<array{0: int, 1: int}> $ranges
     */
    private function isOffsetInRanges(int $offset, array $ranges): bool
    {
        foreach ($ranges as $range) {
            if ($offset < $range[0]) {
                return false;
            }
            if ($offset >= $range[0] && $offset < $range[1]) {
                return true;
            }
        }

        return false;
    }

    /**
     * Template-literal-aware balanced argument extractor starting right after `(`.
     */
    private function extractJsCallArguments(string $code, int $openParenEndOffset, int $maxLen = 4096): ?string
    {
        $len = strlen($code);
        $rem = min($maxLen, $len - $openParenEndOffset);
        if ($rem <= 0 || strcspn($code, ')', $openParenEndOffset, $rem) === $rem) {
            return null;
        }
        $limit = $openParenEndOffset + $rem;
        $parenDepth = 1;
        $stack = [];
        $i = $openParenEndOffset;

        while ($i < $limit) {
            $top = $stack !== [] ? $stack[count($stack) - 1] : null;

            if ($top === "'" || $top === '"') {
                $i += strcspn($code, '\\' . $top, $i, $limit - $i);
                if ($i >= $limit) {
                    break;
                }
                if ($code[$i] === '\\') {
                    $i += 2;
                    continue;
                }
                array_pop($stack);
                $i++;
                continue;
            }

            if ($top === 'template') {
                $i += strcspn($code, '\\`$', $i, $limit - $i);
                if ($i >= $limit) {
                    break;
                }
                $ch = $code[$i];
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === '$' && $i + 1 < $limit && $code[$i + 1] === '{') {
                    $stack[] = 'tpl_expr';
                    $i += 2;
                    continue;
                }
                if ($ch === '`') {
                    array_pop($stack);
                }
                $i++;
                continue;
            }

            $i += strcspn($code, "'\"`{}()", $i, $limit - $i);
            if ($i >= $limit) {
                break;
            }
            $ch = $code[$i];

            if ($ch === "'" || $ch === '"') {
                $stack[] = $ch;
                $i++;
                continue;
            }
            if ($ch === '`') {
                $stack[] = 'template';
                $i++;
                continue;
            }
            if ($ch === '{') {
                if ($top === 'tpl_expr' || $top === 'tpl_brace') {
                    $stack[] = 'tpl_brace';
                }
                $i++;
                continue;
            }
            if ($ch === '}') {
                if ($top === 'tpl_brace' || $top === 'tpl_expr') {
                    array_pop($stack);
                }
                $i++;
                continue;
            }
            if ($ch === '(') {
                $parenDepth++;
                if ($parenDepth > 64) {
                    return null;
                }
                $i++;
                continue;
            }
            if ($ch === ')') {
                $parenDepth--;
                if ($parenDepth === 0 && $stack === []) {
                    return substr($code, $openParenEndOffset, $i - $openParenEndOffset);
                }
                $i++;
                continue;
            }

            $i++;
        }

        return null;
    }

    /**
     * Walks backward from a `.method(` dot offset to recover the receiver chain
     * (e.g., `$('#box')`, `$el`, `suggestions`, `$('#list').find('ul')`, `url.searchParams`).
     */
    private function extractReceiver(string $code, int $dotOffset): string
    {
        $i = $dotOffset - 1;
        while ($i >= 0 && ($code[$i] === ' ' || $code[$i] === "\t" || $code[$i] === "\r" || $code[$i] === "\n")) {
            $i--;
        }
        if ($i < 0) {
            return '';
        }

        $end = $i;
        $minPos = max(0, $end - 240);
        $parenDepth = 0;
        $bracketDepth = 0;

        while ($i >= $minPos) {
            $ch = $code[$i];

            if ($parenDepth > 0 || $bracketDepth > 0) {
                if ($ch === "'" || $ch === '"' || $ch === '`') {
                    $q = $ch;
                    $i--;
                    while ($i >= $minPos) {
                        if ($code[$i] === $q && ($i === 0 || $code[$i - 1] !== '\\')) {
                            break;
                        }
                        $i--;
                    }
                    $i--;
                    continue;
                }
                if ($ch === ')') {
                    $parenDepth++;
                } elseif ($ch === '(') {
                    $parenDepth--;
                } elseif ($ch === ']') {
                    $bracketDepth++;
                } elseif ($ch === '[') {
                    $bracketDepth--;
                }
                $i--;
                continue;
            }

            if ($ch === ')') {
                $parenDepth = 1;
                $i--;
                continue;
            }
            if ($ch === ']') {
                $bracketDepth = 1;
                $i--;
                continue;
            }
            if (ctype_alnum($ch) || $ch === '_' || $ch === '$' || $ch === '.') {
                $i--;
                continue;
            }
            if ($ch === '?' && $i + 1 <= $end && $code[$i + 1] === '.') {
                $i--;
                continue;
            }
            if ($ch === ' ' || $ch === "\t" || $ch === "\r" || $ch === "\n") {
                // Allow multiline fluent chaining like `$('#a')\n  .find('.b')\n  .append(...)`
                $nextNonSpace = $i + 1;
                while ($nextNonSpace <= $end && ($code[$nextNonSpace] === ' ' || $code[$nextNonSpace] === "\t" || $code[$nextNonSpace] === "\r" || $code[$nextNonSpace] === "\n")) {
                    $nextNonSpace++;
                }
                if ($nextNonSpace <= $end && ($code[$nextNonSpace] === '.' || ($code[$nextNonSpace] === '?' && $nextNonSpace + 1 <= $end && $code[$nextNonSpace + 1] === '.'))) {
                    $i--;
                    continue;
                }
                // Check for `new FormData(...)` / `new URLSearchParams(...)` / `new Headers(...)`
                $lookStart = max(0, $i - 6);
                $beforeSpace = rtrim(substr($code, $lookStart, $i - $lookStart));
                if (preg_match('/(?:^|[^a-zA-Z0-9_$])new$/', $beforeSpace) === 1) {
                    $i = $lookStart + strlen($beforeSpace) - 4;
                    break;
                }
                break;
            }

            break;
        }

        $raw = trim(substr($code, $i + 1, $end - $i));

        return (string) preg_replace('/\s*\.\s*/', '.', $raw);
    }

    /**
     * @return array<string, true>
     */
    private function collectNonDomReceivers(string $code): array
    {
        $vars = [];
        if (preg_match_all('/(?|\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*+)(?:\s*:\s*[^=\r\n;,{}:]{1,80}+)?|(?<![.\w$])([a-zA-Z_$][\w$]*+))\s*=(?!=)\s*(?:new\s+(?:FormData|URLSearchParams|Headers)\b|[a-zA-Z_$][\w$.]*\.(?:searchParams|headers)\b)/', $code, $matches)) {
            foreach ($matches[1] as $v) {
                $vars[$v] = true;
            }
        }

        return $vars;
    }

    /**
     * @return array<string, true>
     */
    private function collectNativeDomVars(string $code): array
    {
        $vars = [];
        if (preg_match_all('/(?|\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*+)(?:\s*:\s*[^=\r\n;,{}:]{1,80}+)?|(?<![.\w$])([a-zA-Z_$][\w$]*+))\s*=(?!=)\s*(?:window\.)?document\.(?:getElementById|querySelector|createElement|createElementNS|createDocumentFragment)\s*\(/', $code, $matches)) {
            foreach ($matches[1] as $v) {
                $vars[$v] = true;
            }
        }
        if (preg_match_all('/(?|\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*+)(?:\s*:\s*[^=\r\n;,{}:]{1,80}+)?|(?<![.\w$])([a-zA-Z_$][\w$]*+))\s*=(?!=)\s*(?:window\.)?document\.(?:body|head|documentElement)\b/', $code, $matches)) {
            foreach ($matches[1] as $v) {
                $vars[$v] = true;
            }
        }

        return $vars;
    }

    /**
     * @return array<string, true>
     */
    private function collectJqueryVars(string $code): array
    {
        $vars = [];
        if (preg_match_all('/(?|\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*+)(?:\s*:\s*[^=\r\n;,{}:]{1,80}+)?|(?<![.\w$])([a-zA-Z_$][\w$]*+))\s*=(?!=)\s*(?:window\.)?(?:\$|jQuery)\s*\(/', $code, $matches)) {
            foreach ($matches[1] as $v) {
                $vars[$v] = true;
            }
        }
        if (preg_match_all('/(?|\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*+)(?:\s*:\s*[^=\r\n;,{}:]{1,80}+)?|(?<![.\w$])([a-zA-Z_$][\w$]*+))\s*=(?!=)\s*(\$[a-zA-Z_][\w$]*+)\s*\.\s*(?:find|children|closest|parent|parents|siblings|next|prev|first|last|eq|filter)\s*\(/', $code, $matches)) {
            foreach ($matches[1] as $v) {
                $vars[$v] = true;
            }
        }

        return $vars;
    }

    /**
     * @param array<string, mixed> $jsInfo
     * @return array<string, true>
     */
    private function collectSanitizedVars(string $code, array $jsInfo): array
    {
        $vars = [];
        if (preg_match_all('/(?:^|[;\n{]|=>)\s*(?|\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*+)(?:\s*:\s*[^=\r\n;,{}:]{1,80}+)?|(?<![.\w$])([a-zA-Z_$][\w$]*+))\s*=(?!=)\s*/m', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            $len = strlen($code);
            foreach ($matches as $m) {
                $var = $m[1][0];
                $rhsStart = (int) $m[0][1] + strlen($m[0][0]);
                $rhs = $this->extractJsStatementRhs($code, $rhsStart, $len);
                if (
                    $this->isWholeSanitizerOrNumericCall($rhs)
                    || preg_match('/^document\.(?:createElement|createTextNode|createDocumentFragment)\s*\(/i', $rhs) === 1
                    || $this->isFullyEscapedHtmlExpr($rhs, $jsInfo, $vars)
                    || $this->isSafeJqueryNodeBuilder($rhs, $jsInfo, $vars)
                ) {
                    $vars[$var] = true;
                }
            }
        }

        return $vars;
    }

    /**
     * Returns true when `$rhs` is a template literal or `+` concatenation whose dynamic parts
     * are ALL safely escaped/sanitized (e.g. `` `<div>${escapeHtml(msg)}</div>` ``).
     *
     * @param array<string, mixed> $jsInfo
     * @param array<string, true> $sanitizedVars
     */
    private function isFullyEscapedHtmlExpr(string $rhs, array $jsInfo, array $sanitizedVars): bool
    {
        $trimmed = $this->stripOuterBalancedParens(trim($rhs));
        if ($trimmed === '') {
            return false;
        }

        if ($this->isSingleTemplateLiteral($trimmed)) {
            $parsed = $this->parseTemplateLiteral($trimmed);
            if ($parsed['interpolations'] === []) {
                return true;
            }
            foreach ($parsed['interpolations'] as $interp) {
                if (!$this->isSafeInterpolatedExpr($interp, $jsInfo, $sanitizedVars)) {
                    return false;
                }
            }

            return true;
        }

        $plusParts = $this->splitTopLevelPlus($trimmed);
        if (count($plusParts) >= 2) {
            foreach ($plusParts as $part) {
                if (!$this->isSafeInterpolatedExpr($part, $jsInfo, $sanitizedVars)) {
                    return false;
                }
            }

            return true;
        }

        return false;
    }

    /**
     * @param array<string, string> $initialTainted
     * @param array<string, true> $sanitizedVars
     * @return array<string, string>
     */
    private function collectTaintedVars(string $code, array $initialTainted, array $sanitizedVars): array
    {
        $tainted = $initialTainted;

        if (preg_match_all('/\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*+)(?:\s*:\s*[^=\r\n;,{}:]{1,80}+)?\s*=(?!=)\s*([^\r\n;]+)/', $code, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $var = $m[1];
                $rhs = trim($m[2]);
                if (isset($sanitizedVars[$var]) || $this->isWholeSanitizerOrNumericCall($rhs)) {
                    continue;
                }
                if (preg_match('/\b(?:URLSearchParams|location\.(?:search|hash|href)|document\.(?:URL|referrer)|(?:window|self|top|globalThis)\.name|route\.query|\$route\.query|event\.data|(?:localStorage|sessionStorage)\.getItem)\b/i', $rhs) === 1) {
                    $tainted[$var] = $rhs;
                }
            }

            // 2-pass intra-file taint propagation (e.g. `const params = new URLSearchParams(...); const q = params.get('q');`)
            for ($pass = 0; $pass < 2; $pass++) {
                foreach ($matches as $m) {
                    $var = $m[1];
                    if (isset($tainted[$var]) || isset($sanitizedVars[$var])) {
                        continue;
                    }
                    $rhs = trim($m[2]);
                    if ($this->isWholeSanitizerOrNumericCall($rhs)) {
                        continue;
                    }
                    foreach (array_keys($tainted) as $tVar) {
                        if (preg_match('/(?<![\w.$])' . preg_quote($tVar, '/') . '(?:\.(?:get|getAll|trim|slice|substring|toString|[a-zA-Z_$][\w$]*)\b|\[|\s*(?:\|\||\?\?|$))/', $rhs) === 1) {
                            $tainted[$var] = $tainted[$tVar];
                            break;
                        }
                    }
                }
            }
        }

        return $tainted;
    }

    /**
     * @param array<string, true> $sanitizedVars
     * @return array<string, true>
     */
    private function collectAjaxVars(string $code, array $sanitizedVars): array
    {
        $ajaxVars = [];
        $len = strlen($code);

        // 1. jQuery $.ajax({ success: function(data) { ... } / success(data) { ... } / success: (data) => ... })
        // Linear scanner: excludes method calls like `toast.success(node)` and avoids O(N^2) backtracking.
        if (preg_match_all('/(?<![.\w$])success\s*([:(])/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $delim = $m[1][0];
                $afterDelim = (int) $m[1][1] + 1;
                if ($delim === ':') {
                    $param = $this->extractFirstCallbackParamAt($code, $afterDelim);
                    if ($param !== null) {
                        $ajaxVars[$param] = true;
                    }
                    continue;
                }

                // Object method shorthand `success(data) { ... }` (must have `{` after balanced `)`, never `toast.success(node);`)
                $maxParamLen = 256;
                $rem = min($maxParamLen, $len - $afterDelim);
                if ($rem <= 0 || strcspn($code, ')', $afterDelim, $rem) === $rem) {
                    continue;
                }
                $paramsRaw = $this->extractJsCallArguments($code, $afterDelim, $maxParamLen);
                if ($paramsRaw === null) {
                    continue;
                }
                $afterClose = $afterDelim + strlen($paramsRaw) + 1;
                $tail = substr($code, $afterClose, 80);
                if (preg_match('/^\s*(?::\s*[^;={}\r\n]{1,64}+)?\s*\{/', $tail) !== 1) {
                    continue;
                }
                $param = $this->extractFirstParamFromList($paramsRaw);
                if ($param !== null) {
                    $ajaxVars[$param] = true;
                }
            }
        }

        // 2. jQuery $.get / $.post / $.getJSON callbacks
        if (preg_match_all('/(?:window\.)?(?:\$|jQuery)\.(?:get|post|getJSON)\s*\(/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $openEnd = (int) $m[0][1] + strlen($m[0][0]);
                $callArgs = $this->extractJsCallArguments($code, $openEnd);
                if ($callArgs === null) {
                    continue;
                }
                foreach ($this->splitTopLevelCommaArgs($callArgs) as $arg) {
                    $cbParam = $this->extractFirstCallbackParam(trim($arg));
                    if ($cbParam !== null) {
                        $ajaxVars[$cbParam] = true;
                    }
                }
            }
        }

        // 3. .done(...) / .then(...) callbacks when network AJAX API is present in block
        $hasNetworkApi = preg_match('/\b(?:fetch|axios|XMLHttpRequest)\b|(?:window\.)?(?:\$|jQuery)\.(?:ajax|get|post|getJSON)\s*\(|\.(?:json|text)\s*\(\s*\)/', $code) === 1;
        if ($hasNetworkApi && preg_match_all('/\.(?:done|then)\s*\(/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $openEnd = (int) $m[0][1] + strlen($m[0][0]);
                $cbParam = $this->extractFirstCallbackParamAt($code, $openEnd);
                if ($cbParam !== null) {
                    $ajaxVars[$cbParam] = true;
                }
            }
        }

        // 4. async/await fetch/axios/jQuery AJAX declarations & destructuring (`const { data } = await axios.get(...)`)
        if (preg_match_all('/\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*+)(?:\s*:\s*[^=\r\n;,{}:]{1,80}+)?\s*=(?!=)\s*await\s+(?:fetch\s*\(|axios\.[a-zA-Z]+\s*\(|(?:window\.)?(?:\$|jQuery)\.(?:ajax|get|post|getJSON)\s*\(|[a-zA-Z_$][\w$]*+\.(?:json|text)\s*\()/', $code, $matches)) {
            foreach ($matches[1] as $v) {
                $ajaxVars[$v] = true;
            }
        }
        if (preg_match_all('/\b(?:const|let|var)\s*\{\s*data(?:\s*:\s*([a-zA-Z_$][\w$]*+))?\s*\}\s*=\s*await\s+axios\b/', $code, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $ajaxVars[($m[1] ?? '') !== '' ? $m[1] : 'data'] = true;
            }
        }

        // 5. Propagate 1 hop (`const body = response.data`, `const html = await res.text()`)
        if ($ajaxVars !== [] && preg_match_all('/\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*+)(?:\s*:\s*[^=\r\n;,{}:]{1,80}+)?\s*=(?!=)\s*([^\r\n;]+)/', $code, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $var = $m[1];
                $rhs = trim($m[2]);
                if (isset($sanitizedVars[$var]) || $this->isWholeSanitizerOrNumericCall($rhs)) {
                    continue;
                }
                foreach (array_keys($ajaxVars) as $aVar) {
                    if (preg_match('/^(?:await\s+)?' . preg_quote($aVar, '/') . '(?:\.[a-zA-Z_$][\w$]*|\[[^\]]+\])/', $rhs) === 1) {
                        $ajaxVars[$var] = true;
                        break;
                    }
                }
            }
        }

        foreach (array_keys($sanitizedVars) as $sVar) {
            unset($ajaxVars[$sVar]);
        }

        return $ajaxVars;
    }

    private function extractFirstCallbackParam(string $cbExpr): ?string
    {
        return $this->extractFirstCallbackParamAt(trim($cbExpr), 0);
    }

    /**
     * Linearly parses a callback definition (`function(...)`, `(...) =>`, `ident =>`, with optional `async`)
     * starting at `$pos` and returns its first parameter identifier (or destructured `data` alias).
     */
    private function extractFirstCallbackParamAt(string $code, int $pos): ?string
    {
        $len = strlen($code);
        $pos += strspn($code, " \t\r\n", $pos);
        if ($pos >= $len) {
            return null;
        }

        if (substr($code, $pos, 5) === 'async' && $pos + 5 < $len && strpos(" \t\r\n", $code[$pos + 5]) !== false) {
            $pos += 5;
            $pos += strspn($code, " \t\r\n", $pos);
            if ($pos >= $len) {
                return null;
            }
        }

        // `function [name](params)`
        if (
            substr($code, $pos, 8) === 'function'
            && ($pos + 8 < $len)
            && !ctype_alnum($code[$pos + 8])
            && $code[$pos + 8] !== '_'
            && $code[$pos + 8] !== '$'
        ) {
            $p = $pos + 8;
            $p += strspn($code, " \t\r\n", $p);
            if ($p < $len && (ctype_alpha($code[$p]) || $code[$p] === '_' || $code[$p] === '$')) {
                while ($p < $len && (ctype_alnum($code[$p]) || $code[$p] === '_' || $code[$p] === '$')) {
                    $p++;
                }
                $p += strspn($code, " \t\r\n", $p);
            }
            if ($p >= $len || $code[$p] !== '(') {
                return null;
            }
            $openEnd = $p + 1;
            $maxParamLen = 256;
            $rem = min($maxParamLen, $len - $openEnd);
            if ($rem <= 0 || strcspn($code, ')', $openEnd, $rem) === $rem) {
                return null;
            }
            $paramsRaw = $this->extractJsCallArguments($code, $openEnd, $maxParamLen);
            if ($paramsRaw === null) {
                return null;
            }

            return $this->extractFirstParamFromList($paramsRaw);
        }

        // Parenthesized arrow function: `(params) => ...`
        if ($code[$pos] === '(') {
            $openEnd = $pos + 1;
            $maxParamLen = 256;
            $rem = min($maxParamLen, $len - $openEnd);
            if ($rem <= 0 || strcspn($code, ')', $openEnd, $rem) === $rem) {
                return null;
            }
            $paramsRaw = $this->extractJsCallArguments($code, $openEnd, $maxParamLen);
            if ($paramsRaw === null) {
                return null;
            }
            $afterClose = $openEnd + strlen($paramsRaw) + 1;
            $tail = substr($code, $afterClose, 80);
            if (preg_match('/^\s*(?::\s*[^;={}\r\n]{1,64}+)?\s*=>/', $tail) !== 1) {
                return null;
            }

            return $this->extractFirstParamFromList($paramsRaw);
        }

        // Single-parameter arrow function: `param => ...`
        $tail = substr($code, $pos, 80);
        if (preg_match('/^([a-zA-Z_$][\w$]*+)\s*=>/', $tail, $m) === 1) {
            return $m[1];
        }

        return null;
    }

    private function extractFirstParamFromList(string $paramsRaw): ?string
    {
        $trimmed = trim($paramsRaw);
        if ($trimmed === '') {
            return null;
        }
        if (preg_match('/^\{\s*data(?:\s*:\s*([a-zA-Z_$][\w$]*+))?\s*(?:,|\})/', $trimmed, $m) === 1) {
            return ($m[1] ?? '') !== '' ? $m[1] : 'data';
        }
        if (preg_match('/^(?:\.\.\.\s*)?([a-zA-Z_$][\w$]*+)/', $trimmed, $m) === 1) {
            return $m[1];
        }

        return null;
    }

    /**
     * Tracks variables assigned dynamic HTML templates or HTML concatenations (including `+=`).
     *
     * @param array<string, mixed> $jsInfo
     * @param array<string, true> $sanitizedVars
     * @return array<string, true>
     */
    private function collectDynamicHtmlVars(string $code, array $jsInfo, array $sanitizedVars): array
    {
        $dynVars = [];
        if (!preg_match_all('/(?:^|[;\n{]|=>)\s*(?|\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*+)(?:\s*:\s*[^=\r\n;,{}:]{1,80}+)?|(?<![.\w$])([a-zA-Z_$][\w$]*+))\s*(\+?=)(?!=)\s*/m', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return [];
        }

        $len = strlen($code);
        foreach ($matches as $m) {
            $var = $m[1][0];
            $rhsStart = (int) $m[0][1] + strlen($m[0][0]);
            $rhs = $this->extractJsStatementRhs($code, $rhsStart, $len);
            if ($rhs === '' || $this->isWholeSanitizerOrNumericCall($rhs)) {
                continue;
            }
            if ($this->detectDynamicHtmlExpr($rhs, $jsInfo, $sanitizedVars) !== null) {
                $dynVars[$var] = true;
            }
        }

        return $dynVars;
    }

    private function extractJsStatementRhs(string $code, int $start, int $len): string
    {
        $limit = min($len, $start + 2048);
        $paren = 0;
        $bracket = 0;
        $brace = 0;
        $stack = [];
        $i = $start;

        while ($i < $limit) {
            $top = $stack !== [] ? $stack[count($stack) - 1] : null;
            $ch = $code[$i];

            if ($top === "'" || $top === '"') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === $top) {
                    array_pop($stack);
                } elseif ($ch === "\n" || $ch === "\r") {
                    break;
                }
                $i++;
                continue;
            }
            if ($top === 'template') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === '$' && $i + 1 < $limit && $code[$i + 1] === '{') {
                    $stack[] = 'tpl_expr';
                    $i += 2;
                    continue;
                }
                if ($ch === '`') {
                    array_pop($stack);
                }
                $i++;
                continue;
            }

            if ($ch === "'" || $ch === '"') {
                $stack[] = $ch;
            } elseif ($ch === '`') {
                $stack[] = 'template';
            } elseif ($ch === '(') {
                $paren++;
            } elseif ($ch === ')') {
                if ($paren === 0) {
                    break;
                }
                $paren--;
            } elseif ($ch === '[') {
                $bracket++;
            } elseif ($ch === ']') {
                if ($bracket === 0) {
                    break;
                }
                $bracket--;
            } elseif ($ch === '{') {
                if ($top === 'tpl_expr' || $top === 'tpl_brace') {
                    $stack[] = 'tpl_brace';
                } else {
                    $brace++;
                }
            } elseif ($ch === '}') {
                if ($top === 'tpl_brace' || $top === 'tpl_expr') {
                    array_pop($stack);
                } elseif ($brace === 0) {
                    break;
                } else {
                    $brace--;
                }
            } elseif ($ch === ';' && $paren === 0 && $bracket === 0 && $brace === 0 && $stack === []) {
                break;
            } elseif (($ch === "\n" || $ch === "\r") && $paren === 0 && $bracket === 0 && $brace === 0 && $stack === []) {
                $prev = $i - 1;
                while ($prev >= $start && ($code[$prev] === ' ' || $code[$prev] === "\t")) {
                    $prev--;
                }
                $next = $i + 1;
                while ($next < $limit && ($code[$next] === ' ' || $code[$next] === "\t" || $code[$next] === "\r" || $code[$next] === "\n")) {
                    $next++;
                }
                if (
                    ($prev >= $start && $code[$prev] === '+')
                    || ($next < $limit && ($code[$next] === '+' || $code[$next] === '.' || ($code[$next] === '?' && $next + 1 < $limit && $code[$next + 1] === '.')))
                ) {
                    $i++;
                    continue;
                }
                break;
            }
            $i++;
        }

        return trim(substr($code, $start, $i - $start));
    }

    /**
     * @param array<string, true> $jqueryVars
     */
    private function isJqueryReceiver(string $receiver, array $jqueryVars): bool
    {
        if (preg_match('/^(?:window\.)?(?:\$|jQuery)\s*\(/', $receiver) === 1) {
            return true;
        }

        // Exclude Vue/framework `$refs`, `$router`, `$route`, `$emit`, `$store`, `$attrs`, `$slots`
        if (preg_match('/^(?:this\.)?\$(?:refs|router|route|emit|store|attrs|slots)\b/', $receiver) === 1) {
            return false;
        }

        if (preg_match('/^\$[a-zA-Z_][\w$]*/', $receiver) === 1) {
            return true;
        }

        if (preg_match('/^([a-zA-Z_$][\w$]*)/', $receiver, $m) === 1 && isset($jqueryVars[$m[1]])) {
            return true;
        }

        return false;
    }

    /**
     * @param list<string> $args
     * @param array<string, true> $nonDomReceivers
     */
    private function isNonDomCollectionReceiver(string $receiver, string $method, array $args, array $nonDomReceivers): bool
    {
        if (preg_match('/^new\s+(?:FormData|URLSearchParams|Headers)\b/', $receiver) === 1) {
            return true;
        }

        if (preg_match('/\.(?:searchParams|headers)$/i', $receiver) === 1) {
            return true;
        }

        if (preg_match('/^([a-zA-Z_$][\w$]*)$/', $receiver, $m) === 1 && isset($nonDomReceivers[$m[1]])) {
            return true;
        }

        if ($method === 'append') {
            if (preg_match('/(?:^|\.)(?:formData|form_data|fd|searchParams|urlParams|queryParams|params|headers|reqHeaders|requestHeaders|httpHeaders)$/i', $receiver) === 1) {
                return true;
            }

            // Key-value 2-argument `.append('key', value)` on non-jQuery receivers (FormData / URLSearchParams / Headers)
            if (
                count($args) >= 2
                && preg_match('/^[\'"][a-zA-Z0-9_.\-\[\]:\/ ]+[\'"]$/', trim($args[0])) === 1
                && strpos($args[0], '<') === false
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Native DOM receivers (`document.getElementById(...)`, `document.querySelector(...)`,
     * `document.createElement(...)`, `document.body`, `document.head`, `document.documentElement`,
     * or variables assigned from them) insert strings as literal Text nodes on
     * `.append()`/`.prepend()`/`.after()`/`.before()`/`.replaceWith()` with zero HTML parsing.
     *
     * @param array<string, true> $nativeDomVars
     */
    private function isNativeDomReceiver(string $receiver, array $nativeDomVars): bool
    {
        if (preg_match('/^(?:window\.)?document\.(?:(?:getElementById|querySelector|createElement|createElementNS|createDocumentFragment|getElementsByClassName|getElementsByTagName)\s*\(|(?:body|head|documentElement)\b)/', $receiver) === 1) {
            return true;
        }

        if (preg_match('/^([a-zA-Z_$][\w$]*+)$/', $receiver, $m) === 1 && isset($nativeDomVars[$m[1]])) {
            return true;
        }

        if (preg_match('/^([a-zA-Z_$][\w$]*+)\s*(?:\?\.|\.)(?:querySelector|firstElementChild|lastElementChild|parentElement|nextElementSibling|previousElementSibling)\b/', $receiver, $m) === 1 && isset($nativeDomVars[$m[1]])) {
            return true;
        }

        return false;
    }

    /**
     * @param list<string> $args
     * @param array<string, true> $nonDomReceivers
     */
    private function isBranch3Eligible(
        string $receiver,
        string $method,
        array $args,
        bool $isJquery,
        array $nonDomReceivers
    ): bool {
        if (!$isJquery && count($args) !== 1) {
            return false;
        }

        if ($this->isNonDomCollectionReceiver($receiver, $method, $args, $nonDomReceivers)) {
            return false;
        }

        if ($method === 'html') {
            // Skip server-side response / email builders (e.g. Hono `c.html(...)`, Express `res.html(...)`, `mailer.html(...)`)
            if (preg_match('/^(?:res|response|reply|ctx|c|mail|mailer|email|message)$/i', $receiver) === 1) {
                return false;
            }

            return true;
        }

        // For .append / .prepend / .after / .before / .replaceWith, require jQuery receiver
        // (unless the argument is a tracked dynamic HTML string variable, handled inside detectUntrustedJqueryArg)
        if ($isJquery) {
            return true;
        }

        // Allow non-$ variables ONLY for tracked dynamic HTML variables (never native DOM calls like document.getElementById)
        return preg_match('/^(?:document\.|window\.document\.)/', $receiver) !== 1;
    }

    /**
     * @param array<string, mixed> $jsInfo
     * @param array<string, true> $sanitizedVars
     */
    private function isSafeJqueryArg(string $arg, array $jsInfo, array $sanitizedVars, int $depth = 0): bool
    {
        if ($depth > 8) {
            return false;
        }

        $trimmed = $this->stripOuterBalancedParens(trim($arg));
        if ($trimmed === '') {
            return true;
        }

        // Pure constant string literal (single/double/backtick without ${...})
        if (preg_match('/^' . self::STATIC_JS_STRING_FRAGMENT . '$/s', $trimmed) === 1) {
            return true;
        }

        // Pure numeric / boolean / null literal
        if (preg_match('/^(?:-?\d+(?:\.\d+)?|true|false|null|undefined)$/', $trimmed) === 1) {
            return true;
        }

        // Whole-argument sanitizer/escaper call
        if ($this->isWholeSanitizerOrNumericCall($trimmed)) {
            return true;
        }

        // Tracked sanitized var or known string constant
        if (isset($sanitizedVars[$trimmed]) || isset($jsInfo['stringConstants'][$trimmed])) {
            return true;
        }

        // Native DOM node / fragment construction
        if (preg_match('/^document\.(?:createElement|createTextNode|createDocumentFragment)\s*\(/i', $trimmed) === 1) {
            return true;
        }

        // Safe jQuery node construction chain like `$('<li>').text(item.name)` or `$('<span/>', { text: name })`
        if ($this->isSafeJqueryNodeBuilder($trimmed, $jsInfo, $sanitizedVars, $depth + 1)) {
            return true;
        }

        return false;
    }

    /**
     * Returns true when `$expr` is a safe jQuery element builder chain starting with a static
     * tag/selector literal (e.g. `$('<li>').text(name)`, `$('<tr>').append($('<td>').text(name))`,
     * `$('<li/>', { text: name, class: 'item' })`) with no unsafe `html:` prop, no string-getter
     * terminal call, and no trailing `+`.
     *
     * @param array<string, mixed> $jsInfo
     * @param array<string, true> $sanitizedVars
     */
    private function isSafeJqueryNodeBuilder(string $expr, array $jsInfo, array $sanitizedVars, int $depth = 0): bool
    {
        if ($depth > 8) {
            return false;
        }

        if (preg_match('/^(?:window\.)?(?:\$|jQuery)\s*\(/', $expr, $m) !== 1) {
            return false;
        }

        $openEnd = strlen($m[0]);
        $inner = $this->extractJsCallArguments($expr, $openEnd);
        if ($inner === null) {
            return false;
        }

        $closePos = $openEnd + strlen($inner);
        $after = trim(substr($expr, $closePos + 1));

        // If followed by `+` concatenation, it's NOT a standalone jQuery node builder
        if ($after !== '' && !str_starts_with($after, '.') && !str_starts_with($after, '?.')) {
            return false;
        }

        // Check that after chaining calls we don't hit top-level `+`
        if ($after !== '' && count($this->splitTopLevelPlus($expr)) > 1) {
            return false;
        }

        $parts = $this->splitTopLevelCommaArgs(trim($inner));
        if ($parts !== []) {
            $firstArg = $this->stripOuterBalancedParens(trim($parts[0]));
            if (!$this->isStaticJqueryTargetArg($firstArg, $jsInfo)) {
                return false;
            }

            if (isset($parts[1]) && $this->extractUnsafeJqueryPropsHtmlValue($parts[1], $jsInfo, $sanitizedVars) !== null) {
                return false;
            }
        }

        if ($after === '') {
            return true;
        }

        return $this->isSafeJqueryBuilderChain($after, $jsInfo, $sanitizedVars, $depth + 1);
    }

    /**
     * @param array<string, mixed> $jsInfo
     */
    private function isStaticJqueryTargetArg(string $firstArg, array $jsInfo): bool
    {
        if ($firstArg === '') {
            return true;
        }

        if (
            preg_match('/^' . self::STATIC_JS_STRING_FRAGMENT . '$/s', $firstArg) === 1
            && !$this->containsServerTemplateInterpolation($firstArg)
        ) {
            return true;
        }

        if (isset($jsInfo['stringConstants'][$firstArg])) {
            return true;
        }

        return preg_match('/^document\.(?:createElement|createTextNode|createDocumentFragment)\s*\(/i', $firstArg) === 1;
    }

    /**
     * Inspects a jQuery attributes object (2nd arg to `$('<tag>', { ... })`) and returns the
     * unsafe `html:` property expression if present and non-static/unsanitized, or null when safe.
     *
     * @param array<string, mixed> $jsInfo
     * @param array<string, true> $sanitizedVars
     */
    private function extractUnsafeJqueryPropsHtmlValue(string $propsExpr, array $jsInfo, array $sanitizedVars): ?string
    {
        $trimmed = $this->stripOuterBalancedParens(trim($propsExpr));
        $len = strlen($trimmed);
        if ($len < 2 || $trimmed[0] !== '{' || $trimmed[$len - 1] !== '}') {
            return null;
        }

        $body = trim(substr($trimmed, 1, -1));
        if ($body === '') {
            return null;
        }

        foreach ($this->splitTopLevelCommaArgs($body) as $entry) {
            $entry = trim($entry);
            if ($entry === '') {
                continue;
            }

            $val = null;
            if (preg_match('/^(?:html|\'html\'|"html")\s*:\s*(.+)$/is', $entry, $pm) === 1) {
                $val = trim($pm[1]);
            } elseif (preg_match('/^html$/i', $entry) === 1) {
                $val = $entry;
            }

            if ($val === null || $val === '') {
                continue;
            }

            if (
                $this->isSafeJqueryArg($val, $jsInfo, $sanitizedVars)
                || $this->isFullyEscapedHtmlExpr($val, $jsInfo, $sanitizedVars)
            ) {
                continue;
            }

            return $val;
        }

        return null;
    }

    /**
     * @param array<string, mixed> $jsInfo
     * @param array<string, true> $sanitizedVars
     */
    private function isSafeJqueryBuilderChain(string $chain, array $jsInfo, array $sanitizedVars, int $depth): bool
    {
        if ($depth > 8) {
            return false;
        }

        $len = strlen($chain);
        $pos = 0;

        while ($pos < $len) {
            $pos += strspn($chain, " \t\r\n", $pos);
            if ($pos >= $len) {
                break;
            }

            if (substr($chain, $pos, 2) === '?.') {
                $pos += 2;
            } elseif ($chain[$pos] === '.') {
                $pos++;
            } else {
                return false;
            }

            $pos += strspn($chain, " \t\r\n", $pos);
            if (preg_match('/^([a-zA-Z_$][\w$]*+)\s*\(/', substr($chain, $pos), $m) !== 1) {
                return false;
            }

            $methodName = $m[1];
            $openEnd = $pos + strlen($m[0]);
            $argsRaw = $this->extractJsCallArguments($chain, $openEnd);
            if ($argsRaw === null) {
                return false;
            }
            $pos = $openEnd + strlen($argsRaw) + 1;

            $argsTrimmed = trim($argsRaw);
            $args = $argsTrimmed === '' ? [] : $this->splitTopLevelCommaArgs($argsTrimmed);

            // String/value getter calls do NOT return a safe jQuery DOM node
            if (in_array($methodName, ['val', 'html', 'text'], true) && $args === []) {
                return false;
            }
            if (in_array($methodName, ['attr', 'prop', 'data', 'css'], true)) {
                if ($args === []) {
                    return false;
                }
                if (count($args) === 1) {
                    $arg0 = trim($args[0]);
                    if ($arg0 === '' || $arg0[0] !== '{') {
                        return false;
                    }
                }
            }
            if (in_array($methodName, ['serialize', 'serializeArray', 'toString', 'toArray', 'get', 'index'], true)) {
                return false;
            }

            // HTML-inserting methods in the chain must only receive safe arguments
            if (in_array($methodName, ['html', 'append', 'prepend', 'after', 'before', 'replaceWith'], true)) {
                foreach ($args as $arg) {
                    $argT = trim($arg);
                    if ($argT === '') {
                        continue;
                    }
                    if (
                        !$this->isSafeJqueryArg($argT, $jsInfo, $sanitizedVars, $depth + 1)
                        && !$this->isFullyEscapedHtmlExpr($argT, $jsInfo, $sanitizedVars)
                    ) {
                        return false;
                    }
                }
            }
        }

        return true;
    }

    /**
     * Detects Branch 1 (template literal with HTML markup + unsanitized ${...})
     * and Branch 2 (string concatenation mixing HTML tag string with dynamic unsanitized expression).
     *
     * @param array<string, mixed> $jsInfo
     * @param array<string, true> $sanitizedVars
     */
    private function detectDynamicHtmlExpr(string $expr, array $jsInfo, array $sanitizedVars, int $depth = 0): ?string
    {
        if ($depth > 8) {
            return null;
        }

        $expr = $this->stripOuterBalancedParens(trim($expr));
        if ($expr === '') {
            return null;
        }

        if ($this->isWholeSanitizerOrNumericCall($expr)) {
            return null;
        }

        if ($this->isSafeJqueryNodeBuilder($expr, $jsInfo, $sanitizedVars)) {
            return null;
        }

        // Ternary `cond ? a : b`
        $ternary = $this->splitTopLevelTernary($expr);
        if ($ternary !== null) {
            $left = $this->detectDynamicHtmlExpr($ternary[1], $jsInfo, $sanitizedVars, $depth + 1);
            if ($left !== null) {
                return $left;
            }

            return $this->detectDynamicHtmlExpr($ternary[2], $jsInfo, $sanitizedVars, $depth + 1);
        }

        // Logical fallback `a || b` / `a ?? b` / `a && b`
        $logicalParts = $this->splitTopLevelLogical($expr);
        if (count($logicalParts) >= 2) {
            foreach ($logicalParts as $lp) {
                $res = $this->detectDynamicHtmlExpr($lp, $jsInfo, $sanitizedVars, $depth + 1);
                if ($res !== null) {
                    return $res;
                }
            }

            return null;
        }

        // Branch 2: top-level `+` concatenation
        $plusParts = $this->splitTopLevelPlus($expr);
        if (count($plusParts) >= 2) {
            $hasHtmlLiteral = false;
            $hasUnsafeDynamic = false;

            foreach ($plusParts as $part) {
                $p = $this->stripOuterBalancedParens(trim($part));
                if ($p === '') {
                    continue;
                }

                $subDyn = $this->detectDynamicHtmlExpr($p, $jsInfo, $sanitizedVars, $depth + 1);
                if ($subDyn !== null) {
                    return $subDyn;
                }

                if ($this->isStringLiteralContainingHtml($p)) {
                    $hasHtmlLiteral = true;
                    continue;
                }

                if ($this->isSafeInterpolatedExpr($p, $jsInfo, $sanitizedVars, $depth + 1)) {
                    continue;
                }

                $hasUnsafeDynamic = true;
            }

            if ($hasHtmlLiteral && $hasUnsafeDynamic) {
                return 'concat_html';
            }

            return null;
        }

        // Branch 1: standalone template literal `` `...` ``
        if ($this->isSingleTemplateLiteral($expr)) {
            $parsed = $this->parseTemplateLiteral($expr);
            if ($parsed['interpolations'] === []) {
                return null;
            }

            $staticJoined = implode(' ', $parsed['staticChunks']);
            if (!$this->containsHtmlTag($staticJoined)) {
                return null;
            }

            foreach ($parsed['interpolations'] as $interpExpr) {
                if (!$this->isSafeInterpolatedExpr($interpExpr, $jsInfo, $sanitizedVars, $depth + 1)) {
                    return 'template_html';
                }
            }

            return null;
        }

        // `$(<dynamicHtml>)` / `jQuery(<dynamicHtml>)` / `$('<li>', { html: unsafe })`
        if (preg_match('/^(?:window\.)?(?:\$|jQuery)\s*\(/', $expr, $m) === 1) {
            $inner = $this->extractJsCallArguments($expr, strlen($m[0]));
            if ($inner !== null) {
                $parts = $this->splitTopLevelCommaArgs(trim($inner));
                if ($parts !== []) {
                    $firstDyn = $this->detectDynamicHtmlExpr($parts[0], $jsInfo, $sanitizedVars, $depth + 1);
                    if ($firstDyn !== null) {
                        return $firstDyn;
                    }
                    if (isset($parts[1])) {
                        $unsafeHtmlProp = $this->extractUnsafeJqueryPropsHtmlValue($parts[1], $jsInfo, $sanitizedVars);
                        if ($unsafeHtmlProp !== null) {
                            $propDyn = $this->detectDynamicHtmlExpr($unsafeHtmlProp, $jsInfo, $sanitizedVars, $depth + 1);

                            return $propDyn ?? 'jquery_html_prop';
                        }
                    }
                }
            }

            return null;
        }

        // `.map(<callback>).join(...)` or direct callback `function() { return ...; }`
        if (preg_match('/\.map\s*\(/', $expr, $m, PREG_OFFSET_CAPTURE) === 1) {
            $cbRaw = $this->extractJsCallArguments($expr, (int) $m[0][1] + strlen($m[0][0]));
            if ($cbRaw !== null) {
                foreach ($this->extractCallbackReturnExprs(trim($cbRaw)) as $cbBody) {
                    $cbDyn = $this->detectDynamicHtmlExpr($cbBody, $jsInfo, $sanitizedVars, $depth + 1);
                    if ($cbDyn !== null) {
                        return $cbDyn;
                    }
                }
            }
        }

        if (preg_match('/^(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::\s*[^;={}\r\n]{1,64}+)?\s*=>|[a-zA-Z_$][\w$]*+\s*=>)/', $expr) === 1) {
            foreach ($this->extractCallbackReturnExprs($expr) as $cbBody) {
                $cbDyn = $this->detectDynamicHtmlExpr($cbBody, $jsInfo, $sanitizedVars, $depth + 1);
                if ($cbDyn !== null) {
                    return $cbDyn;
                }
            }
        }

        return null;
    }

    /**
     * Detects Branch 3: untrusted client/AJAX/dynamic HTML variable passed directly into jQuery sink.
     *
     * @param array<string, string> $taintedVars
     * @param array<string, true> $ajaxVars
     * @param array<string, true> $dynamicHtmlVars
     * @param array<string, mixed> $jsInfo
     * @param array<string, true> $sanitizedVars
     */
    private function detectUntrustedJqueryArg(
        string $arg,
        string $method,
        bool $isJquery,
        array $taintedVars,
        array $ajaxVars,
        array $dynamicHtmlVars,
        array $jsInfo,
        array $sanitizedVars,
        int $depth = 0
    ): ?string {
        if ($depth > 8) {
            return null;
        }

        $expr = $this->stripOuterBalancedParens(trim($arg));
        if ($expr === '' || $this->isSafeJqueryArg($expr, $jsInfo, $sanitizedVars)) {
            return null;
        }

        // Unwrap `$(expr)` / `jQuery(expr)` so `$('#box').append($(event.data))`, `$(data)`, `$(rows)` are inspected
        if (preg_match('/^(?:window\.)?(?:\$|jQuery)\s*\(/', $expr, $jqm) === 1) {
            $jqInner = $this->extractJsCallArguments($expr, strlen($jqm[0]));
            if ($jqInner !== null) {
                $jqParts = $this->splitTopLevelCommaArgs(trim($jqInner));
                if ($jqParts !== []) {
                    $firstInner = $this->stripOuterBalancedParens(trim($jqParts[0]));
                    if (!$this->isStaticJqueryTargetArg($firstInner, $jsInfo)) {
                        $innerReason = $this->detectUntrustedJqueryArg(
                            $firstInner,
                            'html',
                            true,
                            $taintedVars,
                            $ajaxVars,
                            $dynamicHtmlVars,
                            $jsInfo,
                            $sanitizedVars,
                            $depth + 1
                        );
                        if ($innerReason !== null) {
                            return $innerReason;
                        }
                    }
                }
            }

            return null;
        }

        // Skip `$`-prefixed jQuery node variables like `$child`, `$item`
        if (preg_match('/^\$[a-zA-Z_][\w$]*$/', $expr) === 1) {
            return null;
        }

        $baseVar = null;
        if (preg_match('/^([a-zA-Z_$][\w$]*)/', $expr, $m) === 1) {
            $baseVar = $m[1];
        }

        // Tracked variable holding dynamically constructed HTML (`let html = '<li>' + x + '</li>'; el.append(html)`)
        if ($baseVar !== null && $expr === $baseVar && isset($dynamicHtmlVars[$baseVar])) {
            return 'dynamic_html_var';
        }

        // For non-jQuery receivers on .append/.prepend/.after/.before/.replaceWith, stop here to never FP on ParentNode.append(node)
        if (!$isJquery && $method !== 'html') {
            return null;
        }

        // Direct untrusted client/AJAX expressions
        if (preg_match('/\b(?:URLSearchParams|location\.(?:search|hash|href)|document\.(?:URL|referrer)|(?:window|self|top|globalThis)\.name|route\.query|\$route\.query|(?:event|evt|e)\.data|responseText)\b/i', $expr) === 1) {
            return 'untrusted_client_source';
        }

        // Tracked tainted variable (e.g. from location.search / URLSearchParams / event.data / window.name)
        if ($baseVar !== null && isset($taintedVars[$baseVar])) {
            return 'tainted_var';
        }

        // Tracked AJAX response variable (e.g. $.get / $.ajax / fetch / axios callback param)
        if ($baseVar !== null && isset($ajaxVars[$baseVar])) {
            return 'ajax_var';
        }

        // Explicit jQuery receiver with standalone AJAX/HTML variable or property (e.g. `$(...).html(data)` / `$el.append(response)`)
        if ($isJquery) {
            if (preg_match('/^[a-zA-Z_$][\w$.]*\.(?:html|rawHtml|innerHtml|markup|responseText|response|data|body|content)$/i', $expr) === 1) {
                return 'jquery_dynamic_arg';
            }

            if ($method === 'html' && preg_match('/^(?:data|response|res|html|rawHtml|markup|payload|body|content|msg|message|userInput|input|result)$/i', $expr) === 1) {
                return 'jquery_dynamic_arg';
            }

            if (preg_match('/^(?:response|responseText|xhrResponse|rawHtml|html|markup)$/i', $expr) === 1) {
                return 'jquery_dynamic_arg';
            }
        }

        return null;
    }

    /**
     * Checks if an interpolated `${...}` or `+` operand is guaranteed safe (escaped, sanitized, numeric, or static).
     *
     * @param array<string, mixed> $jsInfo
     * @param array<string, true> $sanitizedVars
     */
    private function isSafeInterpolatedExpr(string $expr, array $jsInfo, array $sanitizedVars, int $depth = 0): bool
    {
        if ($depth > 8) {
            return false;
        }

        $trimmed = $this->stripOuterBalancedParens(trim($expr));
        if ($trimmed === '') {
            return true;
        }

        // Pure string / template (without ${...}) / number / boolean / null literal
        if (preg_match('/^(?:' . self::STATIC_JS_STRING_FRAGMENT . '|-?\d+(?:\.\d+)?|true|false|null|undefined)$/s', $trimmed) === 1) {
            return true;
        }

        if (isset($sanitizedVars[$trimmed]) || isset($jsInfo['stringConstants'][$trimmed])) {
            return true;
        }

        if ($this->isWholeSanitizerOrNumericCall($trimmed)) {
            return true;
        }

        // Numeric formatting like `price.toFixed(2)`
        if (preg_match('/\.toFixed\s*\(\s*\d*\s*\)$/', $trimmed) === 1) {
            return true;
        }

        // Ternary `cond ? safeA : safeB`
        $ternary = $this->splitTopLevelTernary($trimmed);
        if ($ternary !== null) {
            return $this->isSafeInterpolatedExpr($ternary[1], $jsInfo, $sanitizedVars, $depth + 1)
                && $this->isSafeInterpolatedExpr($ternary[2], $jsInfo, $sanitizedVars, $depth + 1);
        }

        // Logical `a || b`, `a ?? b` (both sides safe), `a && b` (right side safe)
        $logicalOp = $this->splitTopLevelLogicalWithOp($trimmed);
        if ($logicalOp !== null) {
            if ($logicalOp['op'] === '&&') {
                return $this->isSafeInterpolatedExpr($logicalOp['right'], $jsInfo, $sanitizedVars, $depth + 1);
            }

            return $this->isSafeInterpolatedExpr($logicalOp['left'], $jsInfo, $sanitizedVars, $depth + 1)
                && $this->isSafeInterpolatedExpr($logicalOp['right'], $jsInfo, $sanitizedVars, $depth + 1);
        }

        // Concatenation where every operand is safe
        $plusParts = $this->splitTopLevelPlus($trimmed);
        if (count($plusParts) >= 2) {
            foreach ($plusParts as $p) {
                if (!$this->isSafeInterpolatedExpr($p, $jsInfo, $sanitizedVars, $depth + 1)) {
                    return false;
                }
            }

            return true;
        }

        // `.map(x => <safeTemplate>).join(<staticSep>)`
        if (preg_match('/\.map\s*\(/', $trimmed, $m, PREG_OFFSET_CAPTURE) === 1 && preg_match('/\.join\s*\(\s*(?:\'[^\']*\'|"[^"]*")?\s*\)$/', $trimmed) === 1) {
            $cbRaw = $this->extractJsCallArguments($trimmed, (int) $m[0][1] + strlen($m[0][0]));
            if ($cbRaw !== null) {
                $cbReturns = $this->extractCallbackReturnExprs(trim($cbRaw));
                if ($cbReturns !== []) {
                    foreach ($cbReturns as $cbBody) {
                        $cbTrimmed = $this->stripOuterBalancedParens(trim($cbBody));
                        if ($this->isSingleTemplateLiteral($cbTrimmed)) {
                            if ($this->detectDynamicHtmlExpr($cbTrimmed, $jsInfo, $sanitizedVars, $depth + 1) !== null) {
                                return false;
                            }
                        } elseif (!$this->isSafeInterpolatedExpr($cbTrimmed, $jsInfo, $sanitizedVars, $depth + 1)) {
                            return false;
                        }
                    }

                    return true;
                }
            }
        }

        return false;
    }

    private function isWholeSanitizerOrNumericCall(string $expr): bool
    {
        $trimmed = $this->stripOuterBalancedParens(trim($expr));
        if (preg_match('/^(?:(?:window\.)?DOMPurify\.sanitize|sanitizeHtml|sanitizeHTML|sanitize|purifyHtml|purify|escapeHtml|escapeHTML|htmlEscape|escHtml|escapeAttr|escape|_\.escape|he\.encode|encodeURIComponent|Number|parseInt|parseFloat|Math\.(?:floor|ceil|round|abs|min|max|trunc))\s*\(/i', $trimmed, $m) !== 1) {
            return false;
        }

        $openEnd = strlen($m[0]);
        $inner = $this->extractJsCallArguments($trimmed, $openEnd);
        if ($inner === null) {
            return false;
        }

        // Must wrap the ENTIRE expression (nothing trailing after the closing paren)
        if ($openEnd + strlen($inner) + 1 !== strlen($trimmed)) {
            return false;
        }

        // Unsafe DOMPurify config (ADD_ATTR / ADD_TAGS) is NOT safe
        if (stripos($m[0], 'DOMPurify.sanitize') !== false && preg_match('/\b(?:ADD_ATTR|ADD_TAGS)\b/i', $inner) === 1) {
            return false;
        }

        return true;
    }

    private function isStringLiteralContainingHtml(string $expr): bool
    {
        $trimmed = trim($expr);
        if (preg_match('/^(?:\'([^\'\\\\]*+(?:\\\\.[^\'\\\\]*+)*+)\'|"([^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+)")$/s', $trimmed, $m) === 1) {
            $inner = $m[1] !== '' ? $m[1] : ($m[2] ?? '');

            return $this->containsHtmlTag($inner);
        }
        if ($this->isSingleTemplateLiteral($trimmed)) {
            $parsed = $this->parseTemplateLiteral($trimmed);

            return $this->containsHtmlTag(implode(' ', $parsed['staticChunks']));
        }

        return false;
    }

    private function containsHtmlTag(string $text): bool
    {
        return preg_match('/<[a-zA-Z][a-zA-Z0-9-]*(?:[\s\/>]|$)/', $text) === 1
            || preg_match('/<\/[a-zA-Z][a-zA-Z0-9-]*\s*>/', $text) === 1;
    }

    private function isSingleTemplateLiteral(string $expr): bool
    {
        $len = strlen($expr);
        if ($len < 2 || $expr[0] !== '`' || $expr[$len - 1] !== '`') {
            return false;
        }

        $stack = ['template'];
        $i = 1;
        while ($i < $len) {
            $top = $stack[count($stack) - 1];
            $ch = $expr[$i];

            if ($top === "'" || $top === '"') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === $top) {
                    array_pop($stack);
                }
                $i++;
                continue;
            }
            if ($top === 'template') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === '$' && $i + 1 < $len && $expr[$i + 1] === '{') {
                    $stack[] = 'tpl_expr';
                    $i += 2;
                    continue;
                }
                if ($ch === '`') {
                    array_pop($stack);
                    if ($stack === []) {
                        return $i === $len - 1;
                    }
                }
                $i++;
                continue;
            }

            if ($ch === "'" || $ch === '"') {
                $stack[] = $ch;
            } elseif ($ch === '`') {
                $stack[] = 'template';
            } elseif ($ch === '{') {
                $stack[] = 'tpl_brace';
            } elseif ($ch === '}') {
                array_pop($stack);
            }
            $i++;
        }

        return false;
    }

    /**
     * @return array{staticChunks: list<string>, interpolations: list<string>}
     */
    private function parseTemplateLiteral(string $tpl): array
    {
        $inner = substr($tpl, 1, -1);
        $len = strlen($inner);
        $staticChunks = [];
        $interpolations = [];
        $chunkStart = 0;
        $i = 0;

        while ($i < $len) {
            $ch = $inner[$i];
            if ($ch === '\\') {
                $i += 2;
                continue;
            }
            if ($ch === '$' && $i + 1 < $len && $inner[$i + 1] === '{') {
                $staticChunks[] = substr($inner, $chunkStart, $i - $chunkStart);
                $exprStart = $i + 2;
                $i = $exprStart;
                $stack = ['tpl_expr'];

                while ($i < $len && $stack !== []) {
                    $top = $stack[count($stack) - 1];
                    $c = $inner[$i];

                    if ($top === "'" || $top === '"') {
                        if ($c === '\\') {
                            $i += 2;
                            continue;
                        }
                        if ($c === $top) {
                            array_pop($stack);
                        }
                        $i++;
                        continue;
                    }
                    if ($top === 'template') {
                        if ($c === '\\') {
                            $i += 2;
                            continue;
                        }
                        if ($c === '$' && $i + 1 < $len && $inner[$i + 1] === '{') {
                            $stack[] = 'tpl_expr';
                            $i += 2;
                            continue;
                        }
                        if ($c === '`') {
                            array_pop($stack);
                        }
                        $i++;
                        continue;
                    }

                    if ($c === "'" || $c === '"') {
                        $stack[] = $c;
                    } elseif ($c === '`') {
                        $stack[] = 'template';
                    } elseif ($c === '{') {
                        $stack[] = 'tpl_brace';
                    } elseif ($c === '}') {
                        array_pop($stack);
                        if ($stack === []) {
                            $interpolations[] = substr($inner, $exprStart, $i - $exprStart);
                            $i++;
                            $chunkStart = $i;
                            break;
                        }
                    }
                    $i++;
                }
                continue;
            }
            $i++;
        }

        if ($chunkStart <= $len) {
            $staticChunks[] = substr($inner, $chunkStart);
        }

        return [
            'staticChunks' => $staticChunks,
            'interpolations' => $interpolations,
        ];
    }

    /**
     * Extracts all returned expressions from a JS arrow or standard function callback,
     * so early guard clauses (`if (!p.visible) return '';`) cannot hide a subsequent HTML return.
     *
     * @return list<string>
     */
    private function extractCallbackReturnExprs(string $cb): array
    {
        $cb = trim($cb);
        if ($cb === '') {
            return [];
        }

        $len = strlen($cb);
        $pos = 0;

        if (substr($cb, 0, 5) === 'async' && $len > 5 && strpos(" \t\r\n", $cb[5]) !== false) {
            $pos = 5 + strspn($cb, " \t\r\n", 5);
        }

        $body = null;
        $isBlock = false;

        // Standard function: `function [name](...) { ... }`
        if (
            substr($cb, $pos, 8) === 'function'
            && ($pos + 8 < $len)
            && !ctype_alnum($cb[$pos + 8])
            && $cb[$pos + 8] !== '_'
            && $cb[$pos + 8] !== '$'
        ) {
            $p = $pos + 8;
            $p += strspn($cb, " \t\r\n", $p);
            if ($p < $len && (ctype_alpha($cb[$p]) || $cb[$p] === '_' || $cb[$p] === '$')) {
                while ($p < $len && (ctype_alnum($cb[$p]) || $cb[$p] === '_' || $cb[$p] === '$')) {
                    $p++;
                }
                $p += strspn($cb, " \t\r\n", $p);
            }
            if ($p < $len && $cb[$p] === '(') {
                $params = $this->extractJsCallArguments($cb, $p + 1, 512);
                if ($params !== null) {
                    $p = $p + 1 + strlen($params) + 1;
                    $bracePos = strpos($cb, '{', $p);
                    if ($bracePos !== false && $bracePos - $p <= 80) {
                        $between = substr($cb, $p, $bracePos - $p);
                        if (preg_match('/^\s*(?::\s*[^;={}\r\n]{1,64}+)?\s*$/', $between) === 1) {
                            $body = trim(substr($cb, $bracePos));
                            $isBlock = true;
                        }
                    }
                }
            }
        } elseif ($pos < $len && $cb[$pos] === '(') {
            // Arrow function with parenthesized params: `(...) => ...`
            $params = $this->extractJsCallArguments($cb, $pos + 1, 512);
            if ($params !== null) {
                $p = $pos + 1 + strlen($params) + 1;
                if (preg_match('/^\s*(?::\s*[^;={}\r\n]{1,64}+)?\s*=>\s*/', substr($cb, $p, 96), $am) === 1) {
                    $body = trim(substr($cb, $p + strlen($am[0])));
                    $isBlock = str_starts_with($body, '{');
                }
            }
        } elseif (preg_match('/^[a-zA-Z_$][\w$]*+\s*=>\s*/', substr($cb, $pos, 96), $am) === 1) {
            // Arrow function with single param: `p => ...`
            $body = trim(substr($cb, $pos + strlen($am[0])));
            $isBlock = str_starts_with($body, '{');
        }

        if ($body === null || $body === '') {
            return [];
        }

        if (!$isBlock) {
            return [$body];
        }

        $bodyLen = strlen($body);
        $inner = $bodyLen >= 2 && $body[0] === '{' && $body[$bodyLen - 1] === '}'
            ? substr($body, 1, -1)
            : substr($body, 1);

        return $this->extractAllReturnExprsFromBlock($inner);
    }

    /**
     * Scans a JS function block linearly (skipping string/template literal text) and
     * collects every non-empty `return <expr>` expression.
     *
     * @return list<string>
     */
    private function extractAllReturnExprsFromBlock(string $block): array
    {
        $returns = [];
        $len = strlen($block);
        $stack = [];
        $i = 0;

        while ($i < $len) {
            $top = $stack !== [] ? $stack[count($stack) - 1] : null;
            $ch = $block[$i];

            if ($top === "'" || $top === '"') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === $top) {
                    array_pop($stack);
                }
                $i++;
                continue;
            }
            if ($top === 'template') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === '$' && $i + 1 < $len && $block[$i + 1] === '{') {
                    $stack[] = 'tpl_expr';
                    $i += 2;
                    continue;
                }
                if ($ch === '`') {
                    array_pop($stack);
                }
                $i++;
                continue;
            }

            if ($ch === "'" || $ch === '"') {
                $stack[] = $ch;
                $i++;
                continue;
            }
            if ($ch === '`') {
                $stack[] = 'template';
                $i++;
                continue;
            }
            if ($ch === '{') {
                if ($top === 'tpl_expr' || $top === 'tpl_brace') {
                    $stack[] = 'tpl_brace';
                }
                $i++;
                continue;
            }
            if ($ch === '}') {
                if ($top === 'tpl_brace' || $top === 'tpl_expr') {
                    array_pop($stack);
                }
                $i++;
                continue;
            }

            if (
                $ch === 'r'
                && substr($block, $i, 6) === 'return'
                && ($i === 0 || (!ctype_alnum($block[$i - 1]) && $block[$i - 1] !== '_' && $block[$i - 1] !== '$' && $block[$i - 1] !== '.'))
                && ($i + 6 >= $len || (!ctype_alnum($block[$i + 6]) && $block[$i + 6] !== '_' && $block[$i + 6] !== '$'))
            ) {
                $after = $i + 6;
                $after += strspn($block, " \t", $after);
                if ($after < $len && $block[$after] !== ';' && $block[$after] !== '}' && $block[$after] !== "\n" && $block[$after] !== "\r") {
                    $rhs = $this->extractJsStatementRhs($block, $after, $len);
                    if ($rhs !== '') {
                        $returns[] = $rhs;
                        $i = $after + strlen($rhs);
                        continue;
                    }
                }
                $i = $after;
                continue;
            }

            $i++;
        }

        return $returns;
    }

    private function stripOuterBalancedParens(string $expr): string
    {
        while (strlen($expr) >= 2 && $expr[0] === '(' && $expr[strlen($expr) - 1] === ')') {
            $inner = $this->extractJsCallArguments($expr, 1);
            if ($inner === null || strlen($inner) + 2 !== strlen($expr)) {
                break;
            }
            $expr = trim($inner);
        }

        return $expr;
    }

    /**
     * @return list<string>
     */
    private function splitTopLevelCommaArgs(string $str): array
    {
        return $this->splitTopLevelByDelimiter($str, ',');
    }

    /**
     * @return list<string>
     */
    private function splitTopLevelPlus(string $str): array
    {
        return $this->splitTopLevelByDelimiter($str, '+');
    }

    /**
     * @return list<string>
     */
    private function splitTopLevelByDelimiter(string $str, string $delim): array
    {
        $parts = [];
        $len = strlen($str);
        $paren = 0;
        $bracket = 0;
        $brace = 0;
        $stack = [];
        $start = 0;
        $i = 0;

        while ($i < $len) {
            $top = $stack !== [] ? $stack[count($stack) - 1] : null;
            $ch = $str[$i];

            if ($top === "'" || $top === '"') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === $top) {
                    array_pop($stack);
                }
                $i++;
                continue;
            }
            if ($top === 'template') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === '$' && $i + 1 < $len && $str[$i + 1] === '{') {
                    $stack[] = 'tpl_expr';
                    $i += 2;
                    continue;
                }
                if ($ch === '`') {
                    array_pop($stack);
                }
                $i++;
                continue;
            }

            if ($ch === "'" || $ch === '"') {
                $stack[] = $ch;
            } elseif ($ch === '`') {
                $stack[] = 'template';
            } elseif ($ch === '(') {
                $paren++;
            } elseif ($ch === ')') {
                $paren = max(0, $paren - 1);
            } elseif ($ch === '[') {
                $bracket++;
            } elseif ($ch === ']') {
                $bracket = max(0, $bracket - 1);
            } elseif ($ch === '{') {
                if ($top === 'tpl_expr' || $top === 'tpl_brace') {
                    $stack[] = 'tpl_brace';
                } else {
                    $brace++;
                }
            } elseif ($ch === '}') {
                if ($top === 'tpl_brace' || $top === 'tpl_expr') {
                    array_pop($stack);
                } else {
                    $brace = max(0, $brace - 1);
                }
            } elseif ($ch === $delim && $paren === 0 && $bracket === 0 && $brace === 0 && $stack === []) {
                // Skip `++` when splitting on `+`
                if ($delim === '+' && (($i + 1 < $len && $str[$i + 1] === '+') || ($i > 0 && $str[$i - 1] === '+'))) {
                    $i++;
                    continue;
                }
                $parts[] = trim(substr($str, $start, $i - $start));
                $start = $i + 1;
            }
            $i++;
        }

        $tail = trim(substr($str, $start));
        if ($tail !== '' || $parts !== []) {
            $parts[] = $tail;
        }

        return $parts;
    }

    /**
     * @return array{0: string, 1: string, 2: string}|null
     */
    private function splitTopLevelTernary(string $expr): ?array
    {
        $len = strlen($expr);
        $paren = 0;
        $bracket = 0;
        $brace = 0;
        $stack = [];
        $qPos = null;
        $ternaryDepth = 0;
        $i = 0;

        while ($i < $len) {
            $top = $stack !== [] ? $stack[count($stack) - 1] : null;
            $ch = $expr[$i];

            if ($top === "'" || $top === '"') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === $top) {
                    array_pop($stack);
                }
                $i++;
                continue;
            }
            if ($top === 'template') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === '$' && $i + 1 < $len && $expr[$i + 1] === '{') {
                    $stack[] = 'tpl_expr';
                    $i += 2;
                    continue;
                }
                if ($ch === '`') {
                    array_pop($stack);
                }
                $i++;
                continue;
            }

            if ($ch === "'" || $ch === '"') {
                $stack[] = $ch;
            } elseif ($ch === '`') {
                $stack[] = 'template';
            } elseif ($ch === '(') {
                $paren++;
            } elseif ($ch === ')') {
                $paren = max(0, $paren - 1);
            } elseif ($ch === '[') {
                $bracket++;
            } elseif ($ch === ']') {
                $bracket = max(0, $bracket - 1);
            } elseif ($ch === '{') {
                if ($top === 'tpl_expr' || $top === 'tpl_brace') {
                    $stack[] = 'tpl_brace';
                } else {
                    $brace++;
                }
            } elseif ($ch === '}') {
                if ($top === 'tpl_brace' || $top === 'tpl_expr') {
                    array_pop($stack);
                } else {
                    $brace = max(0, $brace - 1);
                }
            } elseif ($paren === 0 && $bracket === 0 && $brace === 0 && $stack === []) {
                if ($ch === '?' && !($i + 1 < $len && ($expr[$i + 1] === '.' || $expr[$i + 1] === '?')) && !($i > 0 && $expr[$i - 1] === '?')) {
                    if ($qPos === null) {
                        $qPos = $i;
                    } else {
                        $ternaryDepth++;
                    }
                } elseif ($ch === ':' && $qPos !== null) {
                    if ($ternaryDepth === 0) {
                        return [
                            trim(substr($expr, 0, $qPos)),
                            trim(substr($expr, $qPos + 1, $i - $qPos - 1)),
                            trim(substr($expr, $i + 1)),
                        ];
                    }
                    $ternaryDepth--;
                }
            }
            $i++;
        }

        return null;
    }

    /**
     * @return list<string>
     */
    private function splitTopLevelLogical(string $expr): array
    {
        $split = $this->splitTopLevelLogicalWithOp($expr);
        if ($split === null) {
            return [$expr];
        }

        return [$split['left'], $split['right']];
    }

    /**
     * @return array{op: string, left: string, right: string}|null
     */
    private function splitTopLevelLogicalWithOp(string $expr): ?array
    {
        $len = strlen($expr);
        $paren = 0;
        $bracket = 0;
        $brace = 0;
        $stack = [];
        $i = 0;

        while ($i < $len) {
            $top = $stack !== [] ? $stack[count($stack) - 1] : null;
            $ch = $expr[$i];

            if ($top === "'" || $top === '"') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === $top) {
                    array_pop($stack);
                }
                $i++;
                continue;
            }
            if ($top === 'template') {
                if ($ch === '\\') {
                    $i += 2;
                    continue;
                }
                if ($ch === '$' && $i + 1 < $len && $expr[$i + 1] === '{') {
                    $stack[] = 'tpl_expr';
                    $i += 2;
                    continue;
                }
                if ($ch === '`') {
                    array_pop($stack);
                }
                $i++;
                continue;
            }

            if ($ch === "'" || $ch === '"') {
                $stack[] = $ch;
            } elseif ($ch === '`') {
                $stack[] = 'template';
            } elseif ($ch === '(') {
                $paren++;
            } elseif ($ch === ')') {
                $paren = max(0, $paren - 1);
            } elseif ($ch === '[') {
                $bracket++;
            } elseif ($ch === ']') {
                $bracket = max(0, $bracket - 1);
            } elseif ($ch === '{') {
                if ($top === 'tpl_expr' || $top === 'tpl_brace') {
                    $stack[] = 'tpl_brace';
                } else {
                    $brace++;
                }
            } elseif ($ch === '}') {
                if ($top === 'tpl_brace' || $top === 'tpl_expr') {
                    array_pop($stack);
                } else {
                    $brace = max(0, $brace - 1);
                }
            } elseif ($paren === 0 && $bracket === 0 && $brace === 0 && $stack === [] && $i + 1 < $len) {
                $two = $ch . $expr[$i + 1];
                if ($two === '||' || $two === '??' || $two === '&&') {
                    return [
                        'op' => $two,
                        'left' => trim(substr($expr, 0, $i)),
                        'right' => trim(substr($expr, $i + 2)),
                    ];
                }
            }
            $i++;
        }

        return null;
    }
}
