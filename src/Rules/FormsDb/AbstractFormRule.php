<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\FormsDb;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Parsers\FormInfo;

abstract class AbstractFormRule extends AbstractRule
{
    public function category(): Category
    {
        return Category::formsDb();
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->isLive()) {
            $contentType = strtolower(trim((string) ($target->metadata['content_type'] ?? '')));
            if ($contentType === '') {
                return $target->language === 'html';
            }

            return str_contains($contentType, 'html');
        }

        if (in_array($target->language, ['html', 'blade', 'vue'], true)) {
            return true;
        }

        // Plain PHP templates with embedded HTML form/input markup
        if ($target->language === 'php') {
            return preg_match('/<(form|input|select|textarea)\b/i', $target->content) === 1;
        }

        return false;
    }

    /**
     * @return list<FormInfo>
     */
    protected function extractForms(ScanTarget $target, ScanContext $context): array
    {
        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);
            if ($doc->template === null) {
                return [];
            }

            return $context->htmlParser->parse($doc->template, $doc->templateStartLine - 1);
        }

        return $context->htmlParser->parse($target->content);
    }
}
