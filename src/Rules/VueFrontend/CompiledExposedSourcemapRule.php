<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;

final class CompiledExposedSourcemapRule extends AbstractRule
{
    public function id(): string
    {
        return 'COMPILED_EXPOSED_SOURCEMAP';
    }

    public function title(): string
    {
        return 'Production source map exposed in compiled bundle';
    }

    public function description(): string
    {
        return 'Flags .js.map / .css.map files and sourceMappingURL comments inside compiled output (dist/, build/, public/build/) or live JS assets, exposing original unminified source code.';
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
        return 'CWE-540';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->language === 'sourcemap') {
            return true;
        }

        return ($target->type === TargetType::compiledAsset() || $target->isLive())
            && in_array($target->language, ['javascript', 'html'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($this->isKnownVendorAsset($target->relativePath)) {
            return [];
        }

        if ($target->language === 'sourcemap') {
            return [$this->finding(
                $target,
                sprintf('Compiled source map "%s" is present in build output, allowing anyone to reconstruct original Vue/JS source code and internal logic.', $target->relativePath),
                'Disable public sourcemaps in production builds (e.g. build.sourcemap: false or "hidden" in vite.config.js) and upload maps privately to your error tracker only.',
                null,
                $target->relativePath,
            )];
        }

        // Only match actual JS/CSS sourceMappingURL comments (not string literals like webpack style-loader's "/*# sourceMappingURL=...")
        if (preg_match(
            '/(?:^|[\r\n;\}\)])[ \t]*(?:\/\/[#@]\s*sourceMappingURL\s*=\s*([^\s\'"*`]+)[ \t]*(?=\r?\n|<\/script>|$)|\/\*[#@]\s*sourceMappingURL\s*=\s*([^\s\'"*`]+)\s*\*\/[ \t]*(?=\r?\n|<\/script>|$))/m',
            $target->content,
            $match,
            PREG_OFFSET_CAPTURE
        )) {
            $mapUrl = ($match[1][0] ?? '') !== '' ? $match[1][0] : ($match[2][0] ?? '');
            $rawOffset = (int) $match[0][1];
            $slashPos = strpos($match[0][0], '/');
            $commentOffset = $slashPos !== false ? $rawOffset + $slashPos : $rawOffset;
            $commentSnippet = $slashPos !== false ? trim(substr($match[0][0], $slashPos)) : trim($match[0][0]);
            $line = $target->lineFromOffset($commentOffset);

            return [$this->finding(
                $target,
                sprintf('Compiled asset references a source map (%s), exposing original application source if publicly served.', $mapUrl),
                'Strip sourceMappingURL comments from publicly served production bundles (vite build.sourcemap = "hidden" or false).',
                $line,
                $commentSnippet,
            )];
        }

        return [];
    }

    private function isKnownVendorAsset(string $relativePath): bool
    {
        $path = strtolower(str_replace('\\', '/', $relativePath));
        $base = basename($path);

        if (preg_match('#(?:^|/)(?:assets/js/(?:plugins|core)|public/vendor)/#i', $path) === 1) {
            return true;
        }

        // Known third-party open-source vendor library sourcemaps and minified files
        if (preg_match('/^(?:bootstrap|material-dashboard|jquery|chartist|popper|sweetalert2?|datatables|moment)(?:[._-].*)?(?:\.min\.js|\.css\.map|\.js\.map|\.map)$/i', $base) === 1) {
            return true;
        }

        // Vendor template CSS stylesheet maps outside compiled app build outputs (e.g. admin/assets/css/style.css.map)
        if (
            preg_match('#(?:^|/)assets/css/style\.css\.map$#i', $path) === 1
            && preg_match('#(?:^|/)(?:dist|build)/#i', $path) !== 1
        ) {
            return true;
        }

        return false;
    }
}
