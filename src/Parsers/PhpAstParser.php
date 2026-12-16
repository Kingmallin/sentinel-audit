<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

use PhpParser\Error;
use PhpParser\Node\Stmt;
use PhpParser\Parser;
use PhpParser\ParserFactory;
use PhpParser\PhpVersion;

final class PhpAstParser
{
    private Parser $newestParser;
    private ?Parser $php74Parser = null;
    private ?Parser $php70Parser = null;

    /** @var array<string, list<Stmt>|null> */
    private array $cache = [];

    public function __construct()
    {
        $this->newestParser = (new ParserFactory())->createForNewestSupportedVersion();
    }

    /**
     * Parses PHP 8.x and legacy PHP 7.4 / 7.0 codebases seamlessly by falling back
     * to legacy PHP parsers when newer reserved keywords (match, enum, readonly) or
     * legacy syntax (curly-brace string offsets) appear in older PHP apps.
     *
     * @return list<Stmt>|null
     */
    public function parse(string $code, ?string $cacheKey = null): ?array
    {
        if ($cacheKey !== null && array_key_exists($cacheKey, $this->cache)) {
            return $this->cache[$cacheKey];
        }

        $result = $this->tryParse($this->newestParser, $code);

        if ($result === null) {
            if ($this->php74Parser === null) {
                $this->php74Parser = (new ParserFactory())->createForVersion(PhpVersion::fromComponents(7, 4));
            }
            $result = $this->tryParse($this->php74Parser, $code);
        }

        if ($result === null) {
            if ($this->php70Parser === null) {
                $this->php70Parser = (new ParserFactory())->createForVersion(PhpVersion::fromComponents(7, 0));
            }
            $result = $this->tryParse($this->php70Parser, $code);
        }

        if ($cacheKey !== null) {
            $this->cache[$cacheKey] = $result;
        }

        return $result;
    }

    /**
     * @return list<Stmt>|null
     */
    private function tryParse(Parser $parser, string $code): ?array
    {
        try {
            $ast = $parser->parse($code);

            return $ast !== null ? array_values($ast) : null;
        } catch (Error $e) {
            return null;
        }
    }
}
