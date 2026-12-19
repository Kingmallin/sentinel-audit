<?php

declare(strict_types=1);

namespace SentinelAudit\Rules;

use SentinelAudit\Config\Config;
use SentinelAudit\Core\RuleRegistry;
use SentinelAudit\Rules\AuthAccess\AuthCsrfWildcardExclusionRule;
use SentinelAudit\Rules\AuthAccess\AuthMissingThrottleRule;
use SentinelAudit\Rules\AuthAccess\AuthPermissiveCorsRule;
use SentinelAudit\Rules\AuthAccess\AuthUnprotectedRouteRule;
use SentinelAudit\Rules\AuthAccess\AuthVueClientOnlyGuardRule;
use SentinelAudit\Rules\AuthAccess\AuthWeakSessionConfigRule;
use SentinelAudit\Rules\AuthAccess\GraphqlSecurityRule;
use SentinelAudit\Rules\AuthAccess\LaravelSecurityLogicRule;
use SentinelAudit\Rules\AuthAccess\PaymentWebhookSecurityRule;
use SentinelAudit\Rules\AuthAccess\PhpAssignmentInConditionRule;
use SentinelAudit\Rules\AuthAccess\PhpAuthAndSessionFlawsRule;
use SentinelAudit\Rules\AuthAccess\PhpIdorAndAuthzRule;
use SentinelAudit\Rules\AuthAccess\WeakValidationCheckRule;
use SentinelAudit\Rules\Custom\DeclarativeCustomRule;
use SentinelAudit\Rules\FormsDb\FormDbActionInputRule;
use SentinelAudit\Rules\FormsDb\FormDbColumnExposureRule;
use SentinelAudit\Rules\FormsDb\FormInsecureActionRule;
use SentinelAudit\Rules\FormsDb\FormMissingCsrfRule;
use SentinelAudit\Rules\FormsDb\FormSensitiveGetMethodRule;
use SentinelAudit\Rules\LiveHttp\LiveDebugErrorLeakRule;
use SentinelAudit\Rules\LiveHttp\LiveExposedSensitivePathRule;
use SentinelAudit\Rules\LiveHttp\LiveInsecureCookiesRule;
use SentinelAudit\Rules\LiveHttp\LiveReflectedXssRule;
use SentinelAudit\Rules\LiveHttp\LiveSecurityHeadersRule;
use SentinelAudit\Rules\LiveHttp\LiveUnauthenticatedApiRule;
use SentinelAudit\Rules\PhpLaravel\BladeUnescapedOutputRule;
use SentinelAudit\Rules\PhpLaravel\CloudStorageSecurityRule;
use SentinelAudit\Rules\PhpLaravel\LaravelInertiaLivewireRule;
use SentinelAudit\Rules\PhpLaravel\PhpCrossFileTaintRule;
use SentinelAudit\Rules\PhpLaravel\PhpDangerousCodeExecRule;
use SentinelAudit\Rules\PhpLaravel\PhpDangerousInjectionRule;
use SentinelAudit\Rules\PhpLaravel\PhpDynamicDbQueryRule;
use SentinelAudit\Rules\PhpLaravel\PhpMassAssignmentRule;
use SentinelAudit\Rules\PhpLaravel\PhpOpenRedirectRule;
use SentinelAudit\Rules\PhpLaravel\PhpPathTraversalAndLfiRule;
use SentinelAudit\Rules\PhpLaravel\PhpSsrfAndTlsRule;
use SentinelAudit\Rules\PhpLaravel\PhpUnrestrictedUploadRule;
use SentinelAudit\Rules\PhpLaravel\PhpUnsafeDeserializationRule;
use SentinelAudit\Rules\PhpLaravel\PhpUnsafeFsAndTmpRule;
use SentinelAudit\Rules\PhpLaravel\PhpWeakCryptoHashRule;
use SentinelAudit\Rules\PhpLaravel\PhpXssRule;
use SentinelAudit\Rules\PhpLaravel\PhpXxeRule;
use SentinelAudit\Rules\SecretsConfig\ComposerDependencyCveRule;
use SentinelAudit\Rules\SecretsConfig\ConfigDebugEnabledRule;
use SentinelAudit\Rules\SecretsConfig\ConfigSensitiveFileRule;
use SentinelAudit\Rules\SecretsConfig\DependencySupplyChainRule;
use SentinelAudit\Rules\SecretsConfig\InfraConfigHardeningRule;
use SentinelAudit\Rules\SecretsConfig\PhpRuntimeCveRule;
use SentinelAudit\Rules\SecretsConfig\PhpSensitiveDataExposureRule;
use SentinelAudit\Rules\SecretsConfig\SecretFrontendEnvLeakRule;
use SentinelAudit\Rules\SecretsConfig\SecretHardcodedCredentialRule;
use SentinelAudit\Rules\SecretsConfig\SecretLowEntropyRule;
use SentinelAudit\Rules\SecretsConfig\SecretWeakLengthRule;
use SentinelAudit\Rules\VueFrontend\CompiledExposedSourcemapRule;
use SentinelAudit\Rules\VueFrontend\FrontendTokenInStorageRule;
use SentinelAudit\Rules\VueFrontend\JsDangerousDomSinkRule;
use SentinelAudit\Rules\VueFrontend\JsInsecureTransportRule;
use SentinelAudit\Rules\VueFrontend\JsPostMessageOriginRule;
use SentinelAudit\Rules\VueFrontend\JsPrototypePollutionRule;
use SentinelAudit\Rules\VueFrontend\JsWeakRandomAndClientLogicRule;
use SentinelAudit\Rules\VueFrontend\VueUnsafeHrefBindingRule;
use SentinelAudit\Rules\VueFrontend\VueVHtmlXssRule;

final class DefaultRuleSet
{
    public static function createRegistry(?Config $config = null): RuleRegistry
    {
        $registry = new RuleRegistry([
            // Pack 1: Forms & DB Exposure
            new FormDbActionInputRule(),
            new FormDbColumnExposureRule(),
            new FormMissingCsrfRule(),
            new FormInsecureActionRule(),
            new FormSensitiveGetMethodRule(),

            // Pack 2: Auth & Access Control
            new AuthUnprotectedRouteRule(),
            new AuthCsrfWildcardExclusionRule(),
            new AuthWeakSessionConfigRule(),
            new AuthPermissiveCorsRule(),
            new AuthMissingThrottleRule(),
            new AuthVueClientOnlyGuardRule(),
            new PhpAuthAndSessionFlawsRule(),
            new PhpIdorAndAuthzRule(),
            new PhpAssignmentInConditionRule(),
            new WeakValidationCheckRule(),
            new LaravelSecurityLogicRule(),
            new PaymentWebhookSecurityRule(),
            new GraphqlSecurityRule(),

            // Pack 3: Secrets & Config Hygiene
            new SecretWeakLengthRule(),
            new SecretLowEntropyRule(),
            new SecretHardcodedCredentialRule(),
            new SecretFrontendEnvLeakRule(),
            new ConfigDebugEnabledRule(),
            new ConfigSensitiveFileRule(),
            new PhpSensitiveDataExposureRule(),
            new PhpRuntimeCveRule(),
            new ComposerDependencyCveRule(),
            new DependencySupplyChainRule(),
            new InfraConfigHardeningRule(),

            // Pack 4: PHP & Laravel Code Security
            new PhpDynamicDbQueryRule(),
            new PhpMassAssignmentRule(),
            new PhpDangerousCodeExecRule(),
            new PhpUnsafeDeserializationRule(),
            new PhpWeakCryptoHashRule(),
            new BladeUnescapedOutputRule(),
            new PhpOpenRedirectRule(),
            new PhpXssRule(),
            new PhpPathTraversalAndLfiRule(),
            new PhpUnrestrictedUploadRule(),
            new PhpSsrfAndTlsRule(),
            new PhpXxeRule(),
            new PhpDangerousInjectionRule(),
            new PhpCrossFileTaintRule(),
            new LaravelInertiaLivewireRule(),
            new CloudStorageSecurityRule(),
            new PhpUnsafeFsAndTmpRule(),

            // Pack 5: Vue, JS & Compiled Assets
            new VueVHtmlXssRule(),
            new JsDangerousDomSinkRule(),
            new FrontendTokenInStorageRule(),
            new VueUnsafeHrefBindingRule(),
            new CompiledExposedSourcemapRule(),
            new JsPostMessageOriginRule(),
            new JsPrototypePollutionRule(),
            new JsInsecureTransportRule(),
            new JsWeakRandomAndClientLogicRule(),

            // Pack 6: Live HTTP / DAST
            new LiveSecurityHeadersRule(),
            new LiveInsecureCookiesRule(),
            new LiveExposedSensitivePathRule(),
            new LiveDebugErrorLeakRule(),
            new LiveReflectedXssRule(),
            new LiveUnauthenticatedApiRule(),
        ]);

        // Pack 7: Declarative custom rules from config
        if ($config !== null) {
            foreach ($config->customRules as $def) {
                $customRule = new DeclarativeCustomRule($def);
                if ($customRule->isEnabledByDefinition()) {
                    $registry->register($customRule);
                }
            }
        }

        return $registry;
    }
}
