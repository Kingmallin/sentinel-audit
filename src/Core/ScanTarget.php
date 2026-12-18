<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

final class ScanTarget
{
    public string $identifier;
    public string $relativePath;
    public TargetType $type;
    public string $language;
    public string $content;
    /** @var array<string, mixed> */
    public array $metadata;
    /** @var list<string>|null */
    private ?array $cachedLines = null;

    /**
     * @param array<string, mixed> $metadata
     */
    public function __construct(
        string $identifier,
        string $relativePath,
        TargetType $type,
        string $language,
        string $content,
        array $metadata = []
    ) {
        $this->identifier = $identifier;
        $this->relativePath = $relativePath;
        $this->type = $type;
        $this->language = $language;
        $this->content = $content;
        $this->metadata = $metadata;
    }

    public function isFile(): bool
    {
        return in_array($this->type, [
            TargetType::sourceFile(),
            TargetType::compiledAsset(),
            TargetType::configFile(),
        ], true);
    }

    public function isLive(): bool
    {
        return $this->type === TargetType::livePage();
    }

    public function isLaravelRuntime(): bool
    {
        return $this->type === TargetType::laravelRuntime();
    }

    public function isPhpRuntime(): bool
    {
        return $this->type === TargetType::phpRuntime();
    }

    public function isComposerAudit(): bool
    {
        return $this->type === TargetType::composerAudit();
    }

    /**
     * @param array<string, mixed> $auditData
     */
    public static function composerAudit(string $lockRelativePath, array $auditData, string $lockContent = ''): self
    {
        return new self(
            'composer-audit://' . $lockRelativePath,
            $lockRelativePath,
            TargetType::composerAudit(),
            'composer-audit',
            $lockContent,
            ['composer_audit' => $auditData]
        );
    }

    /**
     * @param array<string, string>|null $ini
     */
    public static function phpRuntime(
        ?string $version = null,
        ?string $sapi = null,
        ?array $ini = null,
        ?string $source = null
    ): self {
        if ($ini !== null) {
            $resolvedIni = $ini;
        } elseif ($source !== null) {
            $resolvedIni = [];
        } else {
            $resolvedIni = [
                'cgi.fix_pathinfo' => (string) ini_get('cgi.fix_pathinfo'),
                'session.upload_progress.enabled' => (string) ini_get('session.upload_progress.enabled'),
                'session.save_handler' => (string) ini_get('session.save_handler'),
                'opcache.jit' => (string) ini_get('opcache.jit'),
                'opcache.jit_buffer_size' => (string) ini_get('opcache.jit_buffer_size'),
            ];
        }

        $phpMeta = [
            'version' => $version ?? PHP_VERSION,
            'sapi' => $sapi ?? ($source !== null ? 'external' : PHP_SAPI),
            'ini' => $resolvedIni,
        ];
        if ($source !== null) {
            $phpMeta['source'] = $source;
        }

        return new self(
            'runtime://php',
            'runtime://php',
            TargetType::phpRuntime(),
            'php-runtime',
            '',
            [
                'php' => $phpMeta,
            ]
        );
    }

    /**
     * @return list<string>
     */
    public function lines(): array
    {
        if ($this->cachedLines !== null) {
            return $this->cachedLines;
        }

        if ($this->content === '') {
            return $this->cachedLines = [];
        }

        return $this->cachedLines = (preg_split('/\R/', $this->content) ?: []);
    }

    public function sliceLines(int $startLine, int $endLine): string
    {
        $lines = $this->lines();
        if ($lines === []) {
            return '';
        }
        $start = max(0, $startLine - 1);
        $end = max($start, $endLine - 1);

        return implode("\n", array_slice($lines, $start, $end - $start + 1));
    }

    public function lineAt(int $lineNumber): ?string
    {
        $lines = $this->lines();
        $index = $lineNumber - 1;

        return $lines[$index] ?? null;
    }

    public function lineFromOffset(int $byteOffset): int
    {
        if ($byteOffset <= 0 || $this->content === '') {
            return 1;
        }

        $len = min($byteOffset, strlen($this->content));

        return substr_count($this->content, "\n", 0, $len) + 1;
    }
}
