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

    /**
     * @param array<string, string>|null $ini
     */
    public static function phpRuntime(?string $version = null, ?string $sapi = null, ?array $ini = null): self
    {
        $resolvedIni = $ini ?? [
            'cgi.fix_pathinfo' => (string) ini_get('cgi.fix_pathinfo'),
            'session.upload_progress.enabled' => (string) ini_get('session.upload_progress.enabled'),
            'session.save_handler' => (string) ini_get('session.save_handler'),
        ];

        return new self(
            'runtime://php',
            'runtime://php',
            TargetType::phpRuntime(),
            'php-runtime',
            '',
            [
                'php' => [
                    'version' => $version ?? PHP_VERSION,
                    'sapi' => $sapi ?? PHP_SAPI,
                    'ini' => $resolvedIni,
                ],
            ]
        );
    }

    /**
     * @return list<string>
     */
    public function lines(): array
    {
        if ($this->content === '') {
            return [];
        }

        return preg_split('/\R/', $this->content) ?: [];
    }

    public function lineAt(int $lineNumber): ?string
    {
        $lines = $this->lines();
        $index = $lineNumber - 1;

        return $lines[$index] ?? null;
    }

    public function lineFromOffset(int $byteOffset): int
    {
        if ($byteOffset <= 0) {
            return 1;
        }

        return substr_count(substr($this->content, 0, $byteOffset), "\n") + 1;
    }
}
