<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

use PhpParser\Error;
use PhpParser\Node\Stmt;
use PhpParser\Parser;
use PhpParser\ParserFactory;

final class PhpAstParser
{
    private Parser $parser;

    /** @var array<string, list<Stmt>|null> */
    private array $cache = [];

    public function __construct()
    {
        $this->parser = (new ParserFactory())->createForNewestSupportedVersion();
    }

    /**
     * @return list<Stmt>|null
     */
    public function parse(string $code, ?string $cacheKey = null): ?array
    {
        if ($cacheKey !== null && array_key_exists($cacheKey, $this->cache)) {
            return $this->cache[$cacheKey];
        }

        try {
            $ast = $this->parser->parse($code);
            $result = $ast !== null ? array_values($ast) : null;
        } catch (Error) {
            $result = null;
        }

        if ($cacheKey !== null) {
            $this->cache[$cacheKey] = $result;
        }

        return $result;
    }
}
