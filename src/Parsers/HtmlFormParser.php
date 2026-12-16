<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final class HtmlFormParser
{
    private const CSRF_INPUT_NAMES = [
        '_token',
        'csrf_token',
        'csrf',
        'csrftoken',
        'csrfmiddlewaretoken',
        '__requestverificationtoken',
        'authenticity_token',
        'xsrf_token',
    ];

    /**
     * Parse HTML, Blade, Vue <template>, or live response HTML into FormInfo structures.
     *
     * @return list<FormInfo>
     */
    public function parse(string $html, int $lineOffset = 0): array
    {
        if (trim($html) === '') {
            return [];
        }

        $forms = [];
        $consumedRanges = [];

        // 1. Parse explicit <form ...> ... </form> blocks first so we get exact line numbers and Blade/Vue directives intact
        if (preg_match_all('/<form\b([^>]*)>(.*?)<\/form>/is', $html, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $idx => $fullMatch) {
                $formRaw = $fullMatch[0];
                $offset = (int) $fullMatch[1];
                $consumedRanges[] = [$offset, $offset + strlen($formRaw)];

                $attrString = $matches[1][$idx][0];
                $innerHtml = $matches[2][$idx][0];
                $innerOffset = (int) $matches[2][$idx][1];

                $formLine = $this->lineFromOffset($html, $offset) + $lineOffset;
                $attrs = $this->parseAttributes($attrString);

                $explicitMethod = array_key_exists('method', $attrs) || array_key_exists(':method', $attrs);
                $method = $attrs['method'] ?? ($attrs[':method'] ?? 'GET');
                $action = $attrs['action'] ?? ($attrs[':action'] ?? ($attrs['v-bind:action'] ?? ''));

                $inputs = $this->extractInputs($innerHtml, $html, $innerOffset, $lineOffset);
                $hasCsrf = $this->detectCsrf($innerHtml, $inputs);

                $openTag = '<form' . $attrString . '>';

                $forms[] = new FormInfo(
                    method: $method,
                    action: $action,
                    inputs: $inputs,
                    hasCsrfToken: $hasCsrf,
                    line: $formLine,
                    rawSnippet: trim($openTag),
                    isImplicit: false,
                    explicitMethod: $explicitMethod,
                    attributes: $attrs,
                );
            }
        }

        // 2. Also detect standalone form controls outside <form> tags (common in Vue / AJAX components)
        $standaloneInputs = $this->extractInputs($html, $html, 0, $lineOffset, $consumedRanges);
        if ($standaloneInputs !== []) {
            $firstLine = $standaloneInputs[0]->line;
            $forms[] = new FormInfo(
                method: 'IMPLICIT',
                action: '',
                inputs: $standaloneInputs,
                hasCsrfToken: $this->detectCsrf($html, $standaloneInputs),
                line: $firstLine,
                rawSnippet: $standaloneInputs[0]->rawSnippet,
                isImplicit: true,
                explicitMethod: false,
            );
        }

        return $forms;
    }

    /**
     * @param list<array{0: int, 1: int}> $excludedRanges
     * @return list<InputInfo>
     */
    private function extractInputs(
        string $fragment,
        string $fullHtml,
        int $baseOffset,
        int $lineOffset,
        array $excludedRanges = [],
    ): array {
        $inputs = [];

        if (!preg_match_all('/<(input|select|textarea|button)\b([^>]*?)\/?>/is', $fragment, $matches, PREG_OFFSET_CAPTURE)) {
            return [];
        }

        foreach ($matches[0] as $idx => $fullMatch) {
            $rawTag = $fullMatch[0];
            $localOffset = (int) $fullMatch[1];
            $absOffset = $baseOffset + $localOffset;

            if ($this->isInsideRanges($absOffset, $excludedRanges)) {
                continue;
            }

            $tag = strtolower($matches[1][$idx][0]);
            $attrString = $matches[2][$idx][0];
            $attrs = $this->parseAttributes($attrString);

            $name = $attrs['name']
                ?? $attrs[':name']
                ?? $attrs['v-bind:name']
                ?? $attrs['v-model']
                ?? $attrs['id']
                ?? '';

            // Strip Vue dynamic modifiers like v-model.trim
            if (isset($attrs['v-model']) && !isset($attrs['name'])) {
                $name = preg_replace('/^[\w]+\./', '', $name) ?? $name;
            }

            $type = $attrs['type'] ?? ($tag === 'button' ? 'submit' : ($tag === 'input' ? 'text' : $tag));
            $value = $attrs['value'] ?? ($attrs[':value'] ?? ($attrs['v-bind:value'] ?? ''));

            if ($name === '' && $tag === 'button') {
                continue;
            }

            $line = $this->lineFromOffset($fullHtml, $absOffset) + $lineOffset;

            $inputs[] = new InputInfo(
                tag: $tag,
                name: trim($name),
                type: trim($type),
                value: trim($value),
                line: $line,
                rawSnippet: trim($rawTag),
                attributes: $attrs,
            );
        }

        return $inputs;
    }

    /**
     * @param list<InputInfo> $inputs
     */
    private function detectCsrf(string $innerHtml, array $inputs): bool
    {
        if (preg_match('/@csrf\b|csrf_field\s*\(|csrf_token\s*\(|<meta[^>]+name=["\']csrf-token["\']/i', $innerHtml) === 1) {
            return true;
        }

        foreach ($inputs as $input) {
            if (in_array(strtolower($input->name), self::CSRF_INPUT_NAMES, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string, string>
     */
    private function parseAttributes(string $attrString): array
    {
        $attrs = [];
        $pattern = '/([:@a-zA-Z_][\w:.-]*)\s*(?:=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'=<>`]+)))?/';

        if (preg_match_all($pattern, $attrString, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                $key = strtolower($match[1]);
                $val = (isset($match[2]) && $match[2] !== '')
                    ? $match[2]
                    : ((isset($match[3]) && $match[3] !== '') ? $match[3] : ($match[4] ?? ''));
                $attrs[$key] = html_entity_decode($val, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            }
        }

        return $attrs;
    }

    private function lineFromOffset(string $content, int $offset): int
    {
        if ($offset <= 0) {
            return 1;
        }

        return substr_count(substr($content, 0, $offset), "\n") + 1;
    }

    /**
     * @param list<array{0: int, 1: int}> $ranges
     */
    private function isInsideRanges(int $offset, array $ranges): bool
    {
        foreach ($ranges as [$start, $end]) {
            if ($offset >= $start && $offset < $end) {
                return true;
            }
        }

        return false;
    }
}
