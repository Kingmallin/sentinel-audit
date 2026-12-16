<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

final class RuleRegistry
{
    /** @var array<string, RuleInterface> */
    private array $rules = [];

    /**
     * @param iterable<RuleInterface> $rules
     */
    public function __construct(iterable $rules = [])
    {
        foreach ($rules as $rule) {
            $this->register($rule);
        }
    }

    public function register(RuleInterface $rule): self
    {
        $this->rules[strtoupper($rule->id())] = $rule;

        return $this;
    }

    public function get(string $id): ?RuleInterface
    {
        return $this->rules[strtoupper($id)] ?? null;
    }

    /**
     * @return list<RuleInterface>
     */
    public function all(): array
    {
        return array_values($this->rules);
    }
}
