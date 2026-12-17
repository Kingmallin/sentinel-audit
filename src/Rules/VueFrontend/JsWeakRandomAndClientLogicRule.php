<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects frontend security flaws in Vue/JS/TS:
 *  - Predictable Math.random() used for security tokens, reset codes, or keys (CWE-338)
 *  - Logging tokens/passwords/secrets via console.log() (CWE-532)
 *  - Unverified client-side JWT decoding via atob(token.split('.')[1]) for auth/admin UI (CWE-602)
 *  - Vue client-side template injection: <component :is="{ template: ... }" /> and Vue 3 runtime template compiler mounted over unguarded Blade output (CWE-1336)
 */
final class JsWeakRandomAndClientLogicRule extends AbstractRule
{
    public function id(): string
    {
        return 'JS_WEAK_RANDOM_AND_CLIENT_LOGIC';
    }

    public function title(): string
    {
        return 'Weak Math.random() security code, token logging, unverified JWT parse, or Vue template injection';
    }

    public function description(): string
    {
        return 'Flags Math.random() used for reset codes/tokens, console.log() printing access tokens/secrets, client-side unverified atob() JWT role parsing, and dynamic Vue <component :is="{ template: ... }"> compilation.';
    }

    public function category(): Category
    {
        return Category::vueFrontend();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::medium();
    }

    public function cwe(): ?string
    {
        return 'CWE-338';
    }

    public function owasp(): ?string
    {
        return 'A02:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return in_array($target->language, ['vue', 'javascript', 'typescript'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];
        $script = $target->content;
        $scriptOffset = 0;

        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);
            if ($doc->template !== null) {
                $tplOffset = $doc->templateStartLine - 1;
                // Vue Client-Side Template Injection: <component :is="{ template: ... }" />
                if (preg_match_all('/<component\b[^>]*(?:v-bind:|:)is\s*=\s*"\{\s*template\s*:\s*([^}]+)\}"/i', $doc->template, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                    foreach ($matches as $m) {
                        $line = substr_count(substr($doc->template, 0, (int) $m[0][1]), "\n") + 1 + $tplOffset;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Vue <component :is="{ template: %s }"> compiles dynamic user/runtime strings as Vue templates (Client-Side Template Injection / XSS, CWE-1336).', trim($m[1][0])),
                            'Never pass user-influenced strings into runtime Vue template compilation. Render data with static templates and {{ ... }} bindings.',
                            $line,
                            $target->lineAt($line) ?? $m[0][0],
                            Severity::high(),
                        );
                    }
                }
            }
            $script = $doc->script ?? '';
            $scriptOffset = $doc->scriptStartLine - 1;
        }

        if ($script === '') {
            return $findings;
        }

        // 1. Math.random() used in token / reset code / OTP / password / key / secret context (CWE-338)
        if (preg_match_all('/\bMath\.random\s*\(\s*\)/', $script, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $m) {
                $offset = (int) $m[1];
                $contextSlice = substr($script, max(0, $offset - 160), 260);
                if (preg_match('/reset|token|code|secret|password|auth|nonce|csrf|otp|session|key/i', $contextSlice) === 1) {
                    $line = substr_count(substr($script, 0, $offset), "\n") + 1 + $scriptOffset;
                    $findings[] = $this->finding(
                        $target,
                        'Math.random() is not cryptographically secure and produces predictable reset codes/tokens (CWE-338).',
                        'Generate security tokens server-side with CSPRNG (random_bytes) or use Web Crypto crypto.getRandomValues() / crypto.randomUUID().',
                        $line,
                        $target->lineAt($line) ?? $m[0],
                        Severity::high(),
                    );
                }
            }
        }

        // 2. console.log/info/debug/warn printing accessToken / token / password / secret (CWE-532)
        if (preg_match_all('/console\.(?:log|info|debug|warn|error)\s*\([^)]*(?:accessToken|refreshToken|authToken|password|secret|jwt|apiKey|privateKey)[^)]*\)/i', $script, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $m) {
                $line = substr_count(substr($script, 0, (int) $m[1]), "\n") + 1 + $scriptOffset;
                $findings[] = $this->finding(
                    $target,
                    'Browser console statement logs sensitive authentication token or secret material (CWE-532).',
                    'Remove console logging of tokens, credentials, and session secrets before shipping to production.',
                    $line,
                    $target->lineAt($line) ?? $m[0],
                    Severity::low(),
                );
            }
        }

        // 3. Unverified client-side JWT payload decoding via atob(token.split('.')[1]) (CWE-602)
        if (preg_match_all('/JSON\.parse\s*\(\s*atob\s*\([^)]*\.split\s*\(\s*[\'"]\.[\'"]\s*\)\s*\[\s*1\s*\][^)]*\)\s*\)/i', $script, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $m) {
                $line = substr_count(substr($script, 0, (int) $m[1]), "\n") + 1 + $scriptOffset;
                $findings[] = $this->finding(
                    $target,
                    'Client decodes an unverified JWT payload via atob() to make UI/privilege decisions (CWE-602). Attackers can forge arbitrary JWT payloads in browser storage.',
                    'Fetch verified user roles from an authenticated backend endpoint and enforce all authorization on the server.',
                    $line,
                    $target->lineAt($line) ?? $m[0],
                    Severity::medium(),
                );
            }
        }

        // 4. Vue 3 Runtime Template Compiler CSTI -> Stored XSS over unguarded Blade output (CWE-1336 / CWE-79)
        if (
            in_array($target->language, ['javascript', 'typescript'], true)
            && (stripos($script, 'vue.esm-bundler') !== false || stripos($script, 'vue.esm-browser') !== false)
        ) {
            $findings = array_merge($findings, $this->detectVueRuntimeCompilerBladeCsti($target, $script, $scriptOffset, $context));
        }

        return $findings;
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function detectVueRuntimeCompilerBladeCsti(
        ScanTarget $target,
        string $script,
        int $scriptOffset,
        ScanContext $context
    ): array {
        $stripped = $this->stripJsCommentsPreservingOffsets($script);

        if (preg_match(
            '/(?:import\b(?:(?!\bimport\b)[^;]){0,200}?\bfrom\s*|require\s*\(\s*)[\'"]([^\'"]*vue(?:@[^\/\'"]+)?\/dist\/vue\.esm-(?:bundler|browser)(?:\.prod)?(?:\.js)?)[\'"]/i',
            $stripped,
            $importMatch,
            PREG_OFFSET_CAPTURE
        ) !== 1) {
            return [];
        }

        if (preg_match('/\bcreateApp\s*\(/', $stripped) !== 1) {
            return [];
        }

        if (!preg_match_all(
            '/\.mount\s*\(\s*(?:[\'"]#([a-zA-Z_][\w-]*)[\'"]|document\.(?:getElementById\s*\(\s*[\'"]([a-zA-Z_][\w-]*)[\'"]\s*\)|querySelector\s*\(\s*[\'"]#([a-zA-Z_][\w-]*)[\'"]\s*\)))/i',
            $stripped,
            $mountMatches,
            PREG_SET_ORDER | PREG_OFFSET_CAPTURE
        )) {
            return [];
        }

        $mountIds = [];
        foreach ($mountMatches as $mm) {
            $id = '';
            if (($mm[1][0] ?? '') !== '') {
                $id = $mm[1][0];
            } elseif (($mm[2][0] ?? '') !== '') {
                $id = $mm[2][0];
            } elseif (($mm[3][0] ?? '') !== '') {
                $id = $mm[3][0];
            }
            if ($id !== '' && !isset($mountIds[$id])) {
                $mountIds[$id] = (int) $mm[0][1];
            }
        }

        if ($mountIds === []) {
            return [];
        }

        /** @var array<string, ScanTarget> $bladeTargets */
        $bladeTargets = [];
        foreach ($context->targetsByPath as $path => $candidate) {
            if ($candidate->language === 'blade' || str_ends_with(strtolower($path), '.blade.php')) {
                $bladeTargets[$path] = $candidate;
            }
        }

        if ($bladeTargets === []) {
            return [];
        }

        $compilerImport = $importMatch[1][0];
        $importOffset = (int) $importMatch[0][1];
        $importLine = substr_count(substr($script, 0, $importOffset), "\n") + 1 + $scriptOffset;
        $findings = [];

        foreach ($mountIds as $mountId => $mountOffset) {
            $vulnerableLayoutPath = null;
            $vulnerableOutputPath = null;
            $tagRegex = '/<([a-zA-Z][a-zA-Z0-9:-]*)\b((?:(?:\{\{.*?\}\}|"[^"]*"|\'[^\']*\'|[^>"\'])*?\bid\s*=\s*[\'"]' . preg_quote($mountId, '/') . '[\'"](?:\{\{.*?\}\}|"[^"]*"|\'[^\']*\'|[^>"\'])*))>/is';

            foreach ($bladeTargets as $bladePath => $bladeTarget) {
                if (!preg_match_all($tagRegex, $bladeTarget->content, $tagMatches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                    continue;
                }

                foreach ($tagMatches as $tm) {
                    $tagName = strtolower($tm[1][0]);
                    $attrs = $tm[2][0];
                    $tagStart = (int) $tm[0][1];
                    $tagEnd = $tagStart + strlen($tm[0][0]);

                    if (
                        preg_match('/(?:^|\s)v-pre(?:\s|=|$)/i', $attrs) === 1
                        || $this->isInsideVPre($bladeTarget->content, $tagStart)
                    ) {
                        continue;
                    }

                    $innerHtml = $this->extractElementInnerContent($bladeTarget->content, $tagName, $tagEnd);
                    if ($this->hasUnguardedBladeOutput($innerHtml)) {
                        $vulnerableLayoutPath = $bladePath;
                        $vulnerableOutputPath = $bladePath;
                        break 2;
                    }

                    if ($this->hasUnguardedBladeInclusion($innerHtml)) {
                        foreach ($bladeTargets as $otherPath => $otherTarget) {
                            if ($this->hasUnguardedBladeOutput($otherTarget->content)) {
                                $vulnerableLayoutPath = $bladePath;
                                $vulnerableOutputPath = $otherPath;
                                break 3;
                            }
                        }
                    }
                }
            }

            if ($vulnerableLayoutPath !== null) {
                $bladeDetail = $vulnerableOutputPath !== null && $vulnerableOutputPath !== $vulnerableLayoutPath
                    ? sprintf('Blade layout "%s" (and unguarded Blade output in "%s")', $vulnerableLayoutPath, $vulnerableOutputPath)
                    : sprintf('Blade template "%s"', $vulnerableLayoutPath);

                $findings[] = $this->finding(
                    $target,
                    sprintf(
                        'Vue 3 full runtime template compiler ("%s") is mounted on "#%s" over server-rendered %s containing unguarded {{ ... }} output without v-pre. Attacker-controlled data rendered by Blade is compiled as a Vue template (Client-Side Template Injection -> Stored XSS, CWE-1336 / CWE-79).',
                        $compilerImport,
                        $mountId,
                        $bladeDetail
                    ),
                    'Use precompiled Vue Single File Components (SFCs) with the runtime-only "vue" build instead of vue.esm-bundler/vue.esm-browser, or wrap server-rendered Blade content inside #' . $mountId . ' with the v-pre directive.',
                    $importLine,
                    $target->lineAt($importLine) ?? $importMatch[0][0],
                    Severity::high(),
                    null,
                    [
                        'mount_id' => $mountId,
                        'compiler_import' => $compilerImport,
                        'blade_layout' => $vulnerableLayoutPath,
                        'blade_output' => $vulnerableOutputPath,
                    ],
                    'CWE-1336',
                    'A03:2021'
                );
            }
        }

        return $findings;
    }

    private function stripJsCommentsPreservingOffsets(string $code): string
    {
        $result = preg_replace_callback(
            '/(\'(?:[^\'\\\\]|\\\\.)*\'|"(?:[^"\\\\]|\\\\.)*"|`(?:[^`\\\\]|\\\\.)*`)|(\/\/[^\r\n]*|\/\*.*?\*\/)/s',
            static function (array $m): string {
                if (isset($m[2]) && $m[2] !== '') {
                    return (string) preg_replace('/[^\r\n]/', ' ', $m[2]);
                }

                return $m[0];
            },
            $code
        );

        if ($result !== null) {
            return $result;
        }

        return (string) preg_replace_callback(
            '/^[ \t]*\/\/[^\r\n]*|\/\*.*?\*\//ms',
            static fn (array $m): string => (string) preg_replace('/[^\r\n]/', ' ', $m[0]),
            $code
        );
    }

    private function extractElementInnerContent(string $html, string $tagName, int $openTagEndOffset): string
    {
        $rest = substr($html, $openTagEndOffset);
        $pattern = '/<(\/?)' . preg_quote($tagName, '/') . '\b((?:(?:\{\{.*?\}\}|"[^"]*"|\'[^\']*\'|[^>"\'])*))>/is';

        if (!preg_match_all($pattern, $rest, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return $rest;
        }

        $depth = 1;
        foreach ($matches as $m) {
            $isClose = $m[1][0] === '/';
            $attrs = $m[2][0];
            $isSelfClosing = !$isClose && str_ends_with(rtrim($attrs), '/');

            if ($isSelfClosing) {
                continue;
            }

            if ($isClose) {
                $depth--;
                if ($depth === 0) {
                    return substr($rest, 0, (int) $m[0][1]);
                }
            } else {
                $depth++;
            }
        }

        return $rest;
    }

    private function hasUnguardedBladeOutput(string $html): bool
    {
        if (!preg_match_all(
            '/\{\{(?!--)\s*[^}]*(?:\$[a-zA-Z_]\w*|\b(?:Auth::|auth\s*\(|request\s*\(|old\s*\(|session\s*\())[^}]*\}\}/',
            $html,
            $matches,
            PREG_OFFSET_CAPTURE
        )) {
            return false;
        }

        foreach ($matches[0] as $m) {
            if (!$this->isInsideVPre($html, (int) $m[1])) {
                return true;
            }
        }

        return false;
    }

    private function hasUnguardedBladeInclusion(string $html): bool
    {
        if (!preg_match_all(
            '/@(?:yield|include(?:If|When|Unless|First)?)\s*\(|\{!!\s*\$slot\b|<x-[a-zA-Z0-9._:-]+/i',
            $html,
            $matches,
            PREG_OFFSET_CAPTURE
        )) {
            return false;
        }

        foreach ($matches[0] as $m) {
            if (!$this->isInsideVPre($html, (int) $m[1])) {
                return true;
            }
        }

        return false;
    }

    private function isInsideVPre(string $html, int $offset): bool
    {
        if ($offset <= 0) {
            return false;
        }

        $prefix = substr($html, 0, $offset);
        if (stripos($prefix, 'v-pre') === false) {
            return false;
        }

        if (!preg_match_all(
            '/<(\/?)([a-zA-Z][a-zA-Z0-9:-]*)((?:(?:\{\{.*?\}\}|"[^"]*"|\'[^\']*\'|[^>"\'])*))>/s',
            $prefix,
            $tags,
            PREG_SET_ORDER
        )) {
            return false;
        }

        $voidTags = [
            'area' => true,
            'base' => true,
            'br' => true,
            'col' => true,
            'embed' => true,
            'hr' => true,
            'img' => true,
            'input' => true,
            'link' => true,
            'meta' => true,
            'param' => true,
            'source' => true,
            'track' => true,
            'wbr' => true,
        ];

        /** @var list<array{0: string, 1: bool}> $stack */
        $stack = [];
        foreach ($tags as $t) {
            $isClose = $t[1] === '/';
            $tagName = strtolower($t[2]);
            $attrs = $t[3];

            if ($isClose) {
                for ($i = count($stack) - 1; $i >= 0; $i--) {
                    if ($stack[$i][0] === $tagName) {
                        array_splice($stack, $i);
                        break;
                    }
                }
                continue;
            }

            if (isset($voidTags[$tagName]) || str_ends_with(rtrim($attrs), '/')) {
                continue;
            }

            $hasVPre = preg_match('/(?:^|\s)v-pre(?:\s|=|$)/i', $attrs) === 1;
            $stack[] = [$tagName, $hasVPre];
        }

        foreach ($stack as $entry) {
            if ($entry[1]) {
                return true;
            }
        }

        return false;
    }
}
