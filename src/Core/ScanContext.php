<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

use SentinelAudit\Config\Config;
use SentinelAudit\Parsers\CrossFileTaintIndex;
use SentinelAudit\Parsers\EnvParser;
use SentinelAudit\Parsers\HtmlFormParser;
use SentinelAudit\Parsers\JsAnalyzer;
use SentinelAudit\Parsers\PhpAstParser;
use SentinelAudit\Parsers\PhpTaintAnalyzer;
use SentinelAudit\Parsers\ProjectSchema;
use SentinelAudit\Parsers\VueSfcParser;

final class ScanContext
{
    public readonly PhpAstParser $phpParser;
    public readonly PhpTaintAnalyzer $taintAnalyzer;
    public readonly HtmlFormParser $htmlParser;
    public readonly VueSfcParser $vueParser;
    public readonly JsAnalyzer $jsAnalyzer;
    public readonly EnvParser $envParser;

    /**
     * @param list<string> $allRelativePaths
     * @param array<string, ScanTarget> $targetsByPath
     */
    public function __construct(
        public readonly Config $config,
        public readonly ProjectSchema $schema,
        public readonly ?string $rootDir = null,
        public readonly array $allRelativePaths = [],
        public readonly array $targetsByPath = [],
        public readonly ?CrossFileTaintIndex $crossFileIndex = null,
        ?PhpAstParser $phpParser = null,
        ?PhpTaintAnalyzer $taintAnalyzer = null,
        ?HtmlFormParser $htmlParser = null,
        ?VueSfcParser $vueParser = null,
        ?JsAnalyzer $jsAnalyzer = null,
        ?EnvParser $envParser = null,
    ) {
        $this->phpParser = $phpParser ?? new PhpAstParser();
        $this->taintAnalyzer = $taintAnalyzer ?? new PhpTaintAnalyzer();
        $this->htmlParser = $htmlParser ?? new HtmlFormParser();
        $this->vueParser = $vueParser ?? new VueSfcParser();
        $this->jsAnalyzer = $jsAnalyzer ?? new JsAnalyzer();
        $this->envParser = $envParser ?? new EnvParser();
    }
}
