<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

final readonly class ScanTarget
{
    /**
     * @param array<string, mixed> $metadata
     */
    public function __construct(
        public string $identifier,
        public string $relativePath,
        public TargetType $type,
        public string $language,
        public string $content,
        public array $metadata = [],
    ) {
    }

    public function isFile(): bool
    {
        return in_array($this->type, [
            TargetType::SourceFile,
            TargetType::CompiledAsset,
            TargetType::ConfigFile,
        ], true);
    }

    public function isLive(): bool
    {
        return $this->type === TargetType::LivePage;
    }

    public function isLaravelRuntime(): bool
    {
        return $this->type === TargetType::LaravelRuntime;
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
