<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

use PhpParser\Node;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\IntersectionType;
use PhpParser\Node\Name;
use PhpParser\Node\NullableType;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\Enum_;
use PhpParser\Node\Stmt\GroupUse;
use PhpParser\Node\Stmt\Interface_;
use PhpParser\Node\Stmt\Namespace_;
use PhpParser\Node\Stmt\Trait_;
use PhpParser\Node\Stmt\TraitUse;
use PhpParser\Node\Stmt\Use_;
use PhpParser\Node\UnionType;
use PhpParser\NodeFinder;
use SentinelAudit\Core\ScanTarget;

/**
 * Single-pass repository-wide PHP symbol index built from cached ASTs.
 * Maps FQCN & short class/interface/trait/enum names to their ScanTarget, inheritance hierarchy,
 * used traits, declared concrete methods, property types (typed properties, @var docblocks with
 * import alias resolution, and constructor DI), and method return types (including fluent self/static).
 */
final class PhpSymbolIndex
{
    /**
     * Map of lowercase FQCN => class metadata.
     *
     * @var array<string, array{
     *   fqcn: string,
     *   shortName: string,
     *   kind: string,
     *   target: ScanTarget,
     *   extends: list<string>,
     *   implements: list<string>,
     *   traits: list<string>,
     *   propertyTypes: array<string, string>,
     *   methodReturnTypes: array<string, string>
     * }>
     */
    private array $byFqcn = [];

    /**
     * Map of lowercase short name => deduplicated list of lowercase FQCNs.
     *
     * @var array<string, list<string>>
     */
    private array $byShortName = [];

    /**
     * Map of lowercase FQCN => array<lowercaseMethodName, true> for concrete declared methods.
     *
     * @var array<string, array<string, bool>>
     */
    private array $declaredMethods = [];

    /**
     * Map of lowercase FQCN => array<lowercaseMethodName, true> for methods with `static` return type.
     *
     * @var array<string, array<string, bool>>
     */
    private array $staticReturnMethods = [];

    /**
     * @param iterable<ScanTarget> $targets
     */
    public static function build(iterable $targets, PhpAstParser $parser): self
    {
        $index = new self();
        $finder = new NodeFinder();

        foreach ($targets as $target) {
            if ($target->language !== 'php') {
                continue;
            }
            $ast = $parser->parse($target->content, $target->identifier);
            if ($ast === null) {
                continue;
            }

            // Group AST statements by namespace block so @var docblocks resolve `use` aliases accurately
            $blocks = [];
            $globalStmts = [];
            foreach ($ast as $stmt) {
                if ($stmt instanceof Namespace_) {
                    $nsName = $stmt->name !== null ? ltrim($stmt->name->toString(), '\\') : '';
                    $blocks[] = ['namespace' => $nsName, 'stmts' => $stmt->stmts];
                } else {
                    $globalStmts[] = $stmt;
                }
            }
            if ($globalStmts !== []) {
                $blocks[] = ['namespace' => '', 'stmts' => $globalStmts];
            }

            foreach ($blocks as $block) {
                $namespace = $block['namespace'];
                $useMap = self::extractUseAliases($block['stmts']);

                foreach ($finder->findInstanceOf($block['stmts'], ClassLike::class) as $classLike) {
                    if ($classLike->name === null) {
                        continue;
                    }

                    $shortName = $classLike->name->toString();
                    $fqcn = self::resolvedNodeName($classLike, $namespace !== '' ? $namespace . '\\' . $shortName : $shortName);
                    $lowerFqcn = strtolower($fqcn);
                    $lowerShort = strtolower($shortName);

                    $kind = 'class';
                    $extends = [];
                    $implements = [];
                    $traits = [];
                    $propertyTypes = [];
                    $methodReturnTypes = [];

                    if ($classLike instanceof Interface_) {
                        $kind = 'interface';
                        foreach ($classLike->extends as $ext) {
                            $extends[] = self::resolvedName($ext);
                        }
                    } elseif ($classLike instanceof Trait_) {
                        $kind = 'trait';
                    } elseif ($classLike instanceof Enum_) {
                        $kind = 'enum';
                        foreach ($classLike->implements as $impl) {
                            $implements[] = self::resolvedName($impl);
                        }
                    } elseif ($classLike instanceof Class_) {
                        $kind = 'class';
                        if ($classLike->extends !== null) {
                            $extends[] = self::resolvedName($classLike->extends);
                        }
                        foreach ($classLike->implements as $impl) {
                            $implements[] = self::resolvedName($impl);
                        }
                    }

                    $parentClass = $extends[0] ?? null;

                    // Trait uses
                    foreach ($classLike->stmts as $stmt) {
                        if ($stmt instanceof TraitUse) {
                            foreach ($stmt->traits as $traitName) {
                                $traits[] = self::resolvedName($traitName);
                            }
                        }
                    }

                    // Declared properties (native typehint or @var docblock with alias resolution)
                    foreach ($classLike->getProperties() as $prop) {
                        $rawType = self::extractTypeName($prop->type);
                        $type = $rawType !== null
                            ? self::resolveRelativeTypeName($rawType, $fqcn, $parentClass)
                            : null;

                        if ($type === null) {
                            $doc = $prop->getDocComment();
                            if ($doc !== null) {
                                $type = self::extractVarDocType($doc->getText(), $useMap, $namespace, $fqcn, $parentClass);
                            }
                        }

                        if ($type !== null && !self::isScalarTypeName($type)) {
                            foreach ($prop->props as $propItem) {
                                $propertyTypes[$propItem->name->toString()] = $type;
                            }
                        }
                    }

                    // Methods: declared concrete methods, return types, and constructor DI
                    foreach ($classLike->getMethods() as $method) {
                        $mLower = strtolower($method->name->toString());
                        if ($method->getStmts() !== null) {
                            $index->declaredMethods[$lowerFqcn][$mLower] = true;
                        }

                        $rawRet = self::extractTypeName($method->returnType);
                        if ($rawRet !== null) {
                            if (strtolower(ltrim($rawRet, '\\')) === 'static') {
                                $index->staticReturnMethods[$lowerFqcn][$mLower] = true;
                            }
                            $retType = self::resolveRelativeTypeName($rawRet, $fqcn, $parentClass);
                            if ($retType !== null && !self::isScalarTypeName($retType)) {
                                $methodReturnTypes[$mLower] = $retType;
                            }
                        }

                        if ($mLower === '__construct') {
                            $ctorParamTypes = [];
                            foreach ($method->getParams() as $param) {
                                if (!$param->var instanceof Variable || !is_string($param->var->name)) {
                                    continue;
                                }
                                $rawParamType = self::extractTypeName($param->type);
                                $pType = $rawParamType !== null
                                    ? self::resolveRelativeTypeName($rawParamType, $fqcn, $parentClass)
                                    : null;
                                if ($pType !== null && !self::isScalarTypeName($pType)) {
                                    $ctorParamTypes[$param->var->name] = $pType;
                                    if ($param->flags !== 0) {
                                        $propertyTypes[$param->var->name] = $pType;
                                    }
                                }
                            }

                            foreach ($finder->findInstanceOf($method->getStmts() ?? [], Assign::class) as $assign) {
                                if (
                                    $assign->var instanceof PropertyFetch
                                    && $assign->var->var instanceof Variable
                                    && $assign->var->var->name === 'this'
                                    && $assign->var->name instanceof Identifier
                                    && $assign->expr instanceof Variable
                                    && is_string($assign->expr->name)
                                    && isset($ctorParamTypes[$assign->expr->name])
                                ) {
                                    $propertyTypes[$assign->var->name->toString()] = $ctorParamTypes[$assign->expr->name];
                                }
                            }
                        }
                    }

                    $index->byFqcn[$lowerFqcn] = [
                        'fqcn' => $fqcn,
                        'shortName' => $shortName,
                        'kind' => $kind,
                        'target' => $target,
                        'extends' => $extends,
                        'implements' => $implements,
                        'traits' => $traits,
                        'propertyTypes' => $propertyTypes,
                        'methodReturnTypes' => $methodReturnTypes,
                    ];

                    if (!isset($index->byShortName[$lowerShort]) || !in_array($lowerFqcn, $index->byShortName[$lowerShort], true)) {
                        $index->byShortName[$lowerShort][] = $lowerFqcn;
                    }
                }
            }
        }

        return $index;
    }

    /**
     * @return array{fqcn: string, shortName: string, kind: string, target: ScanTarget, extends: list<string>, implements: list<string>, traits: list<string>, propertyTypes: array<string, string>, methodReturnTypes: array<string, string>}|null
     */
    public function findClass(string $name): ?array
    {
        $clean = strtolower(ltrim($name, '\\'));
        if ($clean === '') {
            return null;
        }
        if (isset($this->byFqcn[$clean])) {
            return $this->byFqcn[$clean];
        }
        // Never fall back to short name when an explicit FQCN (contains `\`) was queried
        if (str_contains($clean, '\\')) {
            return null;
        }
        if (isset($this->byShortName[$clean]) && count($this->byShortName[$clean]) === 1) {
            return $this->byFqcn[$this->byShortName[$clean][0]] ?? null;
        }

        return null;
    }

    /**
     * Returns all indexed classes matching either an explicit FQCN or an unqualified short name.
     *
     * @return list<array{fqcn: string, shortName: string, kind: string, target: ScanTarget, extends: list<string>, implements: list<string>, traits: list<string>, propertyTypes: array<string, string>, methodReturnTypes: array<string, string>}>
     */
    public function findAllByName(string $name): array
    {
        $clean = strtolower(ltrim($name, '\\'));
        if ($clean === '') {
            return [];
        }
        if (isset($this->byFqcn[$clean])) {
            return [$this->byFqcn[$clean]];
        }
        if (str_contains($clean, '\\')) {
            return [];
        }

        $out = [];
        foreach ($this->byShortName[$clean] ?? [] as $fqcnKey) {
            if (isset($this->byFqcn[$fqcnKey])) {
                $out[] = $this->byFqcn[$fqcnKey];
            }
        }

        return $out;
    }

    /**
     * Returns true when the given class/trait/enum directly declares a concrete implementation of $methodName.
     */
    public function hasDeclaredMethod(string $className, string $methodName): bool
    {
        $clean = strtolower(ltrim($className, '\\'));
        $mLower = strtolower($methodName);
        if (isset($this->declaredMethods[$clean][$mLower])) {
            return true;
        }

        $meta = $this->findClass($className);
        if ($meta === null) {
            return false;
        }

        return isset($this->declaredMethods[strtolower($meta['fqcn'])][$mLower]);
    }

    /**
     * Returns true when the given class/trait/enum directly declares a concrete implementation
     * of $methodName OR inherits one from any trait it uses (transitively).
     */
    public function hasDeclaredOrTraitMethod(string $className, string $methodName): bool
    {
        $mLower = strtolower($methodName);
        $meta = $this->findClass($className);
        if ($meta === null) {
            $clean = strtolower(ltrim($className, '\\'));

            return isset($this->declaredMethods[$clean][$mLower]);
        }

        $rootKey = strtolower($meta['fqcn']);
        if (isset($this->declaredMethods[$rootKey][$mLower])) {
            return true;
        }

        $visited = [$rootKey => true];
        $queue = $meta['traits'];
        while ($queue !== []) {
            $traitName = array_shift($queue);
            $traitMeta = $this->findClass($traitName);
            if ($traitMeta === null) {
                $tClean = strtolower(ltrim($traitName, '\\'));
                if (isset($this->declaredMethods[$tClean][$mLower])) {
                    return true;
                }
                continue;
            }
            $tKey = strtolower($traitMeta['fqcn']);
            if (isset($visited[$tKey])) {
                continue;
            }
            $visited[$tKey] = true;
            if (isset($this->declaredMethods[$tKey][$mLower])) {
                return true;
            }
            foreach ($traitMeta['traits'] as $nestedTrait) {
                $queue[] = $nestedTrait;
            }
        }

        return false;
    }

    /**
     * Returns all indexed lowercase FQCNs that declare a concrete method named $methodName.
     *
     * @return list<string>
     */
    public function classesDeclaringMethod(string $methodName): array
    {
        $mLower = strtolower($methodName);
        $out = [];
        foreach ($this->declaredMethods as $fqcnKey => $methods) {
            if (isset($methods[$mLower])) {
                $out[] = $fqcnKey;
            }
        }

        return $out;
    }

    /**
     * Resolves a property type on a class (walking parent classes and traits).
     */
    public function resolvePropertyType(string $className, string $propertyName): ?string
    {
        $visited = [];
        $queue = [$className];

        while ($queue !== []) {
            $curr = array_shift($queue);
            $meta = $this->findClass($curr);
            if ($meta === null) {
                continue;
            }
            $key = strtolower($meta['fqcn']);
            if (isset($visited[$key])) {
                continue;
            }
            $visited[$key] = true;

            if (isset($meta['propertyTypes'][$propertyName])) {
                return $meta['propertyTypes'][$propertyName];
            }

            foreach ($meta['traits'] as $trait) {
                $queue[] = $trait;
            }
            foreach ($meta['extends'] as $parent) {
                $queue[] = $parent;
            }
        }

        return null;
    }

    /**
     * Resolves a method return type on a class (walking parent classes, traits, and interfaces).
     * Preserves late static binding (`static` return types resolve to the queried concrete class).
     */
    public function resolveMethodReturnType(string $className, string $methodName): ?string
    {
        $mLower = strtolower($methodName);
        $rootMeta = $this->findClass($className);
        $rootFqcn = $rootMeta !== null ? $rootMeta['fqcn'] : ltrim($className, '\\');
        $visited = [];
        $queue = [$className];

        while ($queue !== []) {
            $curr = array_shift($queue);
            $meta = $this->findClass($curr);
            if ($meta === null) {
                continue;
            }
            $key = strtolower($meta['fqcn']);
            if (isset($visited[$key])) {
                continue;
            }
            $visited[$key] = true;

            if (isset($this->staticReturnMethods[$key][$mLower])) {
                return $rootFqcn;
            }
            if (isset($meta['methodReturnTypes'][$mLower])) {
                return $meta['methodReturnTypes'][$mLower];
            }

            foreach ($meta['traits'] as $trait) {
                $queue[] = $trait;
            }
            foreach ($meta['extends'] as $parent) {
                $queue[] = $parent;
            }
            foreach ($meta['implements'] as $iface) {
                $queue[] = $iface;
            }
        }

        return null;
    }

    /**
     * Returns all ancestor interfaces extended transitively by the given interface(s).
     *
     * @param list<string> $interfaces
     * @return list<string> Canonical FQCNs (including the input interfaces)
     */
    public function transitiveInterfaces(array $interfaces): array
    {
        $result = [];
        $visited = [];
        $queue = $interfaces;

        while ($queue !== []) {
            $curr = array_shift($queue);
            $norm = ltrim($curr, '\\');
            $lower = strtolower($norm);
            if ($lower === '' || isset($visited[$lower])) {
                continue;
            }
            $visited[$lower] = true;

            $meta = $this->findClass($norm);
            if ($meta !== null) {
                $metaLower = strtolower($meta['fqcn']);
                $visited[$metaLower] = true;
                $result[] = $meta['fqcn'];
                foreach ($meta['extends'] as $parentIface) {
                    $queue[] = $parentIface;
                }
            } else {
                $result[] = $norm;
            }
        }

        return $result;
    }

    /**
     * Returns all interfaces implemented by a class/enum directly, via any ancestor class (`extends`),
     * and transitively via interface `extends`.
     *
     * @return list<string> Canonical FQCNs
     */
    public function allImplementedInterfaces(string $className): array
    {
        $collected = [];
        $visited = [];
        $queue = [$className];

        while ($queue !== []) {
            $curr = array_shift($queue);
            $meta = $this->findClass($curr);
            if ($meta === null) {
                continue;
            }
            $key = strtolower($meta['fqcn']);
            if (isset($visited[$key])) {
                continue;
            }
            $visited[$key] = true;

            if ($meta['kind'] === 'class' || $meta['kind'] === 'enum') {
                foreach ($meta['implements'] as $impl) {
                    $collected[] = $impl;
                }
                foreach ($meta['extends'] as $parent) {
                    $queue[] = $parent;
                }
            }
        }

        if ($collected === []) {
            return [];
        }

        return $this->transitiveInterfaces($collected);
    }

    /**
     * Returns all indexed classes/enums implementing the given interface (including via ancestor classes
     * and transitive interface extends).
     *
     * @return list<string> FQCNs
     */
    public function implementationsOf(string $interfaceName): array
    {
        $clean = strtolower(ltrim($interfaceName, '\\'));
        if ($clean === '') {
            return [];
        }
        $isExplicitFqcn = str_contains($clean, '\\');
        $out = [];

        foreach ($this->byFqcn as $meta) {
            if ($meta['kind'] !== 'class' && $meta['kind'] !== 'enum') {
                continue;
            }
            $allImpls = $this->allImplementedInterfaces($meta['fqcn']);
            if ($allImpls === []) {
                continue;
            }
            foreach ($allImpls as $impl) {
                $implLower = strtolower(ltrim($impl, '\\'));
                if ($implLower === $clean) {
                    $out[] = $meta['fqcn'];
                    break;
                }
                if (!$isExplicitFqcn) {
                    $lastSlash = strrpos($implLower, '\\');
                    $implShort = $lastSlash !== false ? substr($implLower, $lastSlash + 1) : $implLower;
                    if ($implShort === $clean) {
                        $out[] = $meta['fqcn'];
                        break;
                    }
                }
            }
        }

        return $out;
    }

    /**
     * @return array<string, array{fqcn: string, shortName: string, kind: string, target: ScanTarget, extends: list<string>, implements: list<string>, traits: list<string>, propertyTypes: array<string, string>, methodReturnTypes: array<string, string>}>
     */
    public function allClasses(): array
    {
        return $this->byFqcn;
    }

    public static function resolvedName(Name $name): string
    {
        $resolved = $name->getAttribute('resolvedName');
        if ($resolved instanceof Name) {
            return ltrim($resolved->toString(), '\\');
        }
        $namespaced = $name->getAttribute('namespacedName');
        if ($namespaced instanceof Name) {
            return ltrim($namespaced->toString(), '\\');
        }

        return ltrim($name->toString(), '\\');
    }

    public static function resolvedNodeName(Node $node, string $fallback): string
    {
        if (property_exists($node, 'namespacedName') && $node->namespacedName instanceof Name) {
            return ltrim($node->namespacedName->toString(), '\\');
        }
        $namespaced = $node->getAttribute('namespacedName');
        if ($namespaced instanceof Name) {
            return ltrim($namespaced->toString(), '\\');
        }

        return ltrim($fallback, '\\');
    }

    public static function extractTypeName(?Node $type): ?string
    {
        if ($type === null) {
            return null;
        }
        if ($type instanceof NullableType) {
            return self::extractTypeName($type->type);
        }
        if ($type instanceof Name) {
            return self::resolvedName($type);
        }
        if ($type instanceof UnionType || $type instanceof IntersectionType) {
            foreach ($type->types as $sub) {
                $candidate = self::extractTypeName($sub);
                if ($candidate !== null && !self::isScalarTypeName($candidate)) {
                    return $candidate;
                }
            }
        }

        return null;
    }

    public static function resolveRelativeTypeName(string $typeName, ?string $enclosingClass, ?string $parentClass = null): ?string
    {
        $lower = strtolower(ltrim($typeName, '\\'));
        if ($lower === 'self' || $lower === 'static') {
            return $enclosingClass;
        }
        if ($lower === 'parent') {
            return $parentClass;
        }

        return ltrim($typeName, '\\');
    }

    public static function isScalarTypeName(string $name): bool
    {
        return in_array(
            strtolower(ltrim($name, '\\')),
            ['int', 'integer', 'float', 'double', 'string', 'bool', 'boolean', 'array', 'object', 'callable', 'iterable', 'void', 'null', 'mixed', 'never', 'false', 'true'],
            true
        );
    }

    /**
     * Extracts lowercase alias => FQCN import map from a namespace's statement list.
     *
     * @param list<Node> $stmts
     * @return array<string, string>
     */
    private static function extractUseAliases(array $stmts): array
    {
        $map = [];
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Use_ && ($stmt->type === Use_::TYPE_NORMAL || $stmt->type === Use_::TYPE_UNKNOWN)) {
                foreach ($stmt->uses as $useItem) {
                    $alias = strtolower($useItem->getAlias()->toString());
                    $map[$alias] = ltrim($useItem->name->toString(), '\\');
                }
            } elseif ($stmt instanceof GroupUse && ($stmt->type === Use_::TYPE_NORMAL || $stmt->type === Use_::TYPE_UNKNOWN)) {
                $prefix = ltrim($stmt->prefix->toString(), '\\');
                foreach ($stmt->uses as $useItem) {
                    if ($useItem->type === Use_::TYPE_NORMAL || $useItem->type === Use_::TYPE_UNKNOWN) {
                        $alias = strtolower($useItem->getAlias()->toString());
                        $map[$alias] = $prefix . '\\' . ltrim($useItem->name->toString(), '\\');
                    }
                }
            }
        }

        return $map;
    }

    /**
     * Parses a `@var` PHPDoc tag supporting `null|Type`, `Type|null`, `?Type`, intersections,
     * `self`/`static`/`parent`, and `use` import alias resolution.
     *
     * @param array<string, string> $useMap
     */
    private static function extractVarDocType(
        string $docText,
        array $useMap,
        string $namespace,
        string $enclosingFqcn,
        ?string $parentClass
    ): ?string {
        if (preg_match('/@var\s+([^\r\n*$]+?)(?:\s+\$|\s*\*\/|\s*$)/m', $docText, $m) !== 1) {
            return null;
        }

        $rawExpr = trim($m[1]);
        $typeSegment = $rawExpr;
        if (preg_match('/^([?(]*(?:<[^>\r\n]*>|[^\s|&()<>])+[)]*(?:\s*[|&]\s*[?(]*(?:<[^>\r\n]*>|[^\s|&()<>])+[)]*)*)/', $rawExpr, $tm) === 1) {
            $typeSegment = $tm[1];
        }
        $parts = preg_split('/[|&()]+/', $typeSegment) ?: [];

        foreach ($parts as $part) {
            $tok = ltrim(trim($part), '?');
            if ($tok === '' || str_ends_with($tok, '[]') || str_contains($tok, '<') || str_contains($tok, '>')) {
                continue;
            }
            if (preg_match('/^\\\\?[A-Za-z_][\\\\A-Za-z0-9_]*$/', $tok) !== 1) {
                continue;
            }
            $lowerTok = strtolower(ltrim($tok, '\\'));
            if (self::isScalarTypeName($lowerTok)) {
                continue;
            }
            if ($lowerTok === 'self' || $lowerTok === 'static') {
                return $enclosingFqcn;
            }
            if ($lowerTok === 'parent') {
                if ($parentClass !== null) {
                    return $parentClass;
                }
                continue;
            }
            if (str_starts_with($tok, '\\')) {
                return ltrim($tok, '\\');
            }

            $segments = explode('\\', $tok, 2);
            $firstLower = strtolower($segments[0]);
            if (isset($useMap[$firstLower])) {
                return isset($segments[1])
                    ? $useMap[$firstLower] . '\\' . $segments[1]
                    : $useMap[$firstLower];
            }

            return $namespace !== '' ? $namespace . '\\' . $tok : $tok;
        }

        return null;
    }
}
