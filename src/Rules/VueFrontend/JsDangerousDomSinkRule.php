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
        return 'Detects unsafe DOM XSS sinks (innerHTML, outerHTML, srcdoc, insertAdjacentHTML, createContextualFragment, document.write, setAttribute on href/src/on*), dynamic import(var), string setTimeout/setInterval, dynamic script.src, eval/new Function, and unsafe DOMPurify usage.';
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

        if (preg_match('/^(?:\'(?:[^\'\\\\]|\\\\.)*\'|"(?:[^"\\\\]|\\\\.)*"|`(?:[^`\\\\$]|\\\\.|\$(?!\{))*`)/s', $trimmed, $m) !== 1) {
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
        $limit = min($len, $openParenEndOffset + 2000);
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
        if (preg_match('/^(?:\'(?:[^\'\\\\]|\\\\.)*\'|"(?:[^"\\\\]|\\\\.)*"|`(?:[^`\\\\$]|\\\\.|\$(?!\{))*`)$/s', $trimmed) === 1) {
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
}
