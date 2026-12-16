<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final class EnvParser
{
    /**
     * @return list<EnvEntry>
     */
    public function parse(string $content): array
    {
        $entries = [];
        $lines = preg_split('/\R/', $content) ?: [];

        foreach ($lines as $idx => $rawLine) {
            $trimmed = trim($rawLine);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }

            if (str_starts_with($trimmed, 'export ')) {
                $trimmed = trim(substr($trimmed, 7));
            }

            $eqPos = strpos($trimmed, '=');
            if ($eqPos === false) {
                continue;
            }

            $key = trim(substr($trimmed, 0, $eqPos));
            if ($key === '' || preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $key) !== 1) {
                continue;
            }

            $rawValue = trim(substr($trimmed, $eqPos + 1));
            $value = $this->unquoteValue($rawValue);

            $entries[] = new EnvEntry(
                key: $key,
                value: $value,
                line: $idx + 1,
                rawLine: $rawLine,
            );
        }

        return $entries;
    }

    private function unquoteValue(string $value): string
    {
        if ($value === '') {
            return '';
        }

        $first = $value[0];
        if (($first === '"' || $first === "'") && strlen($value) >= 2) {
            $closingPos = strpos($value, $first, 1);
            if ($closingPos !== false) {
                return substr($value, 1, $closingPos - 1);
            }
        }

        // Strip inline unquoted comments
        $commentPos = strpos($value, ' #');
        if ($commentPos !== false) {
            $value = rtrim(substr($value, 0, $commentPos));
        }

        return $value;
    }
}
