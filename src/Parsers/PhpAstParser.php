<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

use PhpParser\Error;
use PhpParser\ErrorHandler\Collecting;
use PhpParser\Node\Stmt;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\Parser;
use PhpParser\ParserFactory;
use PhpParser\PhpVersion;

final class PhpAstParser
{
    private Parser $newestParser;
    private ?Parser $php80Parser = null;
    private ?Parser $php74Parser = null;
    private ?Parser $php70Parser = null;

    /** @var array<string, list<Stmt>|null> */
    private array $cache = [];

    public function __construct()
    {
        $this->newestParser = (new ParserFactory())->createForNewestSupportedVersion();
    }

    /**
     * Parses PHP 8.x and legacy PHP 8.0 / 7.4 / 7.0 codebases seamlessly by falling back
     * to older PHP parsers when newer reserved keywords (enum, readonly, match) or legacy
     * syntax (curly-brace string offsets) appear in older PHP apps.
     *
     * Runs NameResolver non-destructively (replaceNodes=false) so ClassLike/Function_
     * declarations carry the `$node->namespacedName` property and Name references carry
     * the `resolvedName` attribute without altering AST node types expected by rules.
     * Note: nikic/php-parser v5's default lexer populates `startFilePos` and `endFilePos`
     * attributes on all parsed nodes, enabling flow-sensitive statement snapshots.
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
            if ($this->php80Parser === null) {
                $this->php80Parser = (new ParserFactory())->createForVersion(PhpVersion::fromComponents(8, 0));
            }
            $result = $this->tryParse($this->php80Parser, $code);
        }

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

        if ($result !== null) {
            $result = $this->annotateNames($result);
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

    /**
     * @param list<Stmt> $ast
     * @return list<Stmt>
     */
    private function annotateNames(array $ast): array
    {
        $traverser = new NodeTraverser();
        $traverser->addVisitor(new NameResolver(new Collecting(), [
            'replaceNodes' => false,
        ]));

        /** @var list<Stmt> $resolved */
        $resolved = array_values($traverser->traverse($ast));

        return $resolved;
    }
}
