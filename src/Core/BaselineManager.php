<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

final class BaselineManager
{
    /**
     * @return array<string, bool> Map of fingerprint => true
     */
    public function load(string $path): array
    {
        if (!is_file($path)) {
            return [];
        }

        $raw = file_get_contents($path);
        if ($raw === false) {
            return [];
        }

        try {
            $data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            return [];
        }

        $fingerprints = [];
        if (isset($data['entries']) && is_array($data['entries'])) {
            foreach ($data['entries'] as $entry) {
                if (is_array($entry) && isset($entry['fingerprint']) && is_string($entry['fingerprint'])) {
                    $fingerprints[$entry['fingerprint']] = true;
                }
            }
        }

        return $fingerprints;
    }

    /**
     * @param list<Finding> $findings
     */
    public function save(string $path, array $findings): void
    {
        $entries = [];
        foreach ($findings as $finding) {
            $entries[] = [
                'fingerprint' => $finding->fingerprint(),
                'rule_id' => $finding->ruleId,
                'target' => $finding->target,
                'line' => $finding->line,
                'severity' => $finding->severity->value,
            ];
        }

        $payload = [
            'version' => '1.0',
            'generated_at' => gmdate('c'),
            'count' => count($entries),
            'entries' => $entries,
        ];

        $encoded = json_encode(
            $payload,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR
        );

        $dir = dirname($path);
        if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
            mkdir($dir, 0775, true);
        }

        if (file_put_contents($path, $encoded . "\n") === false) {
            throw new \RuntimeException(sprintf('Unable to write baseline file: %s', $path));
        }
    }
}
