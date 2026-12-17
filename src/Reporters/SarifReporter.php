<?php

declare(strict_types=1);

namespace SentinelAudit\Reporters;

use SentinelAudit\Cli\Application;
use SentinelAudit\Core\RuleRegistry;
use SentinelAudit\Core\ScanResult;

/**
 * Generates SARIF 2.1.0 output compatible with GitHub Code Scanning, GitLab, VS Code,
 * and cross-language security pipelines.
 */
final class SarifReporter implements ReporterInterface
{
    private RuleRegistry $registry;

    public function __construct(RuleRegistry $registry)
    {
        $this->registry = $registry;
    }

    public function render(ScanResult $result): string
    {
        $ruleDefs = [];
        $seenRules = [];

        foreach ($this->registry->all() as $rule) {
            $seenRules[$rule->id()] = true;
            $tags = ['security', $rule->category()->value];
            if ($rule->cwe() !== null) {
                $tags[] = $rule->cwe();
            }
            if ($rule->owasp() !== null) {
                $tags[] = 'OWASP-' . $rule->owasp();
            }

            $ruleDefs[] = [
                'id' => $rule->id(),
                'name' => $rule->id(),
                'shortDescription' => ['text' => $rule->title()],
                'fullDescription' => ['text' => $rule->description()],
                'defaultConfiguration' => [
                    'level' => $rule->defaultSeverity()->sarifLevel(),
                ],
                'properties' => [
                    'tags' => $tags,
                    'security-severity' => $rule->defaultSeverity()->securitySeverityScore(),
                ],
            ];
        }

        $results = [];
        foreach ($result->findings as $finding) {
            if (!isset($seenRules[$finding->ruleId])) {
                $seenRules[$finding->ruleId] = true;
                $ruleDefs[] = [
                    'id' => $finding->ruleId,
                    'shortDescription' => ['text' => $finding->title],
                ];
            }

            $physicalLocation = [
                'artifactLocation' => [
                    'uri' => str_replace('\\', '/', $finding->target),
                ],
            ];

            if ($finding->line !== null && $finding->line > 0) {
                $physicalLocation['region'] = [
                    'startLine' => $finding->line,
                ];
                if ($finding->snippet !== null && $finding->snippet !== '') {
                    $physicalLocation['region']['snippet'] = ['text' => $finding->snippet];
                }
            }

            $message = $finding->description;
            if ($finding->remediation !== '') {
                $message .= ' Remediation: ' . $finding->remediation;
            }

            $results[] = [
                'ruleId' => $finding->ruleId,
                'level' => $finding->severity->sarifLevel(),
                'message' => ['text' => $message],
                'locations' => [
                    ['physicalLocation' => $physicalLocation],
                ],
                'partialFingerprints' => [
                    'primaryLocationLineHash' => $finding->fingerprint(),
                ],
                'properties' => [
                    'severity' => $finding->severity->value,
                    'category' => $finding->category->value,
                    'cwe' => $finding->cwe,
                    'owasp' => $finding->owasp,
                ],
            ];
        }

        $sarif = [
            '$schema' => 'https://json.schemastore.org/sarif-2.1.0.json',
            'version' => '2.1.0',
            'runs' => [
                [
                    'tool' => [
                        'driver' => [
                            'name' => 'Sentinel Audit',
                            'version' => Application::VERSION,
                            'informationUri' => 'https://github.com/Kingmallin/sentinel-audit',
                            'rules' => $ruleDefs,
                        ],
                    ],
                    'results' => $results,
                ],
            ],
        ];

        return json_encode(
            $sarif,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR
        ) . "\n";
    }
}
