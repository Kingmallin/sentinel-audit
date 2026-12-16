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
        return Category::VueFrontend;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Medium;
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

        return ($target->type === TargetType::CompiledAsset || $target->isLive())
            && in_array($target->language, ['javascript', 'html'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->language === 'sourcemap') {
            return [$this->finding(
                target: $target,
                description: sprintf('Compiled source map "%s" is present in build output, allowing anyone to reconstruct original Vue/JS source code and internal logic.', $target->relativePath),
                remediation: 'Disable public sourcemaps in production builds (e.g. build.sourcemap: false or "hidden" in vite.config.js) and upload maps privately to your error tracker only.',
                snippet: $target->relativePath,
            )];
        }

        if (preg_match('/[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)/i', $target->content, $match, PREG_OFFSET_CAPTURE)) {
            $line = $target->lineFromOffset((int) $match[0][1]);

            return [$this->finding(
                target: $target,
                description: sprintf('Compiled asset references a source map (%s), exposing original application source if publicly served.', $match[1][0]),
                remediation: 'Strip sourceMappingURL comments from publicly served production bundles (vite build.sourcemap = "hidden" or false).',
                line: $line,
                snippet: $match[0][0],
            )];
        }

        return [];
    }
}
