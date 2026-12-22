// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ProfileJsonReportInternal.h"

using namespace ProfileJsonReportInternal;

namespace
{
// the key orders PrettifyJson writes objects in; a key an order does not list is written after the listed keys,
// in the object's own order
template <size_t... Sizes>
consteval std::array<std::wstring_view, (Sizes + ...)>
JoinKeys(const std::array<std::wstring_view, Sizes>&... parts)
{
	std::array<std::wstring_view, (Sizes + ...)> keys{};
	auto next = keys.begin();
	((next = std::ranges::copy(parts, next).out), ...);
	return keys;
}

// the identity every rule entry starts with
constexpr auto c_ruleIdentityKeys = std::to_array<std::wstring_view>(
    {L"ruleId",
     L"name",
     L"resolvedName",
     L"nameResolution",
     L"description",
     L"resolvedDescription",
     L"descriptionResolution"});
// the package and owner identity a rule entry carries
constexpr auto c_rulePackageOwnerKeys = std::to_array<std::wstring_view>(
    {L"packageId", L"packageIdSource", L"packageIdFailures", L"packageFamilyName", L"localUserOwnerSid"});

constexpr auto c_codeStateOrder = std::to_array<std::wstring_view>({L"code", L"state"});
constexpr auto c_setOutcomeOrder = std::to_array<std::wstring_view>({L"status", L"operation", L"error"});
constexpr auto c_errorOrder = std::to_array<std::wstring_view>({L"domain", L"code", L"hex"});
constexpr auto c_profileOrder = std::to_array<std::wstring_view>(
    {L"profile",
     L"displayName",
     L"policyStore",
     L"enabled",
     L"defaultInboundAction",
     L"defaultOutboundAction",
     L"blockAllInboundTraffic",
     L"allowUserApps",
     L"allowUnicastResponseToMulticast",
     L"allowLocalFirewallRules",
     L"allowInboundRules",
     L"allowUserPorts",
     L"disabledInterfaceAliases",
     L"status",
     L"diagnostics"});
constexpr auto c_categoryOrder = std::to_array<std::wstring_view>({L"category", L"count", L"rules"});
constexpr auto c_ruleDetailsOrder =
    std::to_array<std::wstring_view>({L"totalRuleCount", L"errorRuleCount", L"categories"});
constexpr auto c_storeOrder = std::to_array<std::wstring_view>(
    {L"store",
     L"displayName",
     L"ruleDetails",
     L"applicationAnalysis",
     L"packageAnalysis",
     L"packageReferenceAnalysis",
     L"userAnalysis",
     L"userOwnerAnalysis",
     L"filterRankings",
     L"duplicateAnalysis",
     L"inboundRuleAnalysis",
     L"cleanup",
     L"ruleTextResolutionFailures",
     L"propertyFailures",
     L"ruleCount",
     L"status",
     L"reason",
     L"diagnostics"});
constexpr auto c_applicationAnalysisOrder = std::to_array<std::wstring_view>(
    {L"status",
     L"reason",
     L"applicationRuleCount",
     L"missingApplicationRuleCount",
     L"uncheckedApplicationRuleCount",
     L"perUserVariableRuleCount",
     L"serviceProfileVariableRuleCount",
     L"serviceProfileVariableRules",
     L"uncheckedApplicationRules",
     L"missingApplicationRules"});
constexpr auto c_packageAnalysisOrder = std::to_array<std::wstring_view>(
    {L"status",
     L"reason",
     L"packageIdRuleCount",
     L"missingPackageIdRuleCount",
     L"packageFamilyNameRuleCount",
     L"missingPackageFamilyNameRuleCount",
     L"missingPackageFamilyNameShapeRuleCount",
     L"matchedAppContainerRuleCount",
     L"missingPackageIdRules",
     L"missingPackageFamilyNameRules",
     L"matchedAppContainerRules",
     L"diagnostics"});
// an analysis that failed before it produced anything
constexpr auto c_failedAnalysisOrder = std::to_array<std::wstring_view>({L"status", L"diagnostics"});
constexpr auto c_appPackageInventoryOrder =
    std::to_array<std::wstring_view>({L"status", L"packageCount", L"packages", L"diagnostics"});
constexpr auto c_appContainerInventoryOrder =
    std::to_array<std::wstring_view>({L"status", L"appContainerCount", L"appContainers", L"diagnostics"});
constexpr auto c_appContainerRecordOrder = std::to_array<std::wstring_view>(
    {L"appContainerName",
     L"appContainerSid",
     L"userSid",
     L"kind",
     L"packageFullName",
     L"registeredWithPackageManager",
     L"displayName",
     L"description",
     L"workingDirectory",
     L"binaries",
     L"capabilities"});
constexpr auto c_appContainerCapabilityOrder = std::to_array<std::wstring_view>({L"sid", L"attributes"});
constexpr auto c_appPackageRecordOrder = std::to_array<std::wstring_view>(
    {L"name",
     L"version",
     L"architecture",
     L"resourceId",
     L"publisher",
     L"publisherId",
     L"fullName",
     L"fullNameSid",
     L"familyName",
     L"familyNameSid"});
constexpr auto c_appPackageVersionOrder = std::to_array<std::wstring_view>({L"major", L"minor", L"build", L"revision"});
constexpr auto c_packageReferenceAnalysisOrder = std::to_array<std::wstring_view>({L"status", L"categories"});
constexpr auto c_appPackageReferenceCategoryOrder =
    std::to_array<std::wstring_view>({L"category", L"count", L"ruleIds"});
constexpr auto c_userAnalysisOrder = std::to_array<std::wstring_view>(
    {L"status",
     L"ruleCount",
     L"applicationRuleCount",
     L"systemRuleCount",
     L"serviceRuleCount",
     L"noApplicationOrServiceRuleCount",
     L"localUserRuleCount"});
constexpr auto c_userOwnerAnalysisOrder = std::to_array<std::wstring_view>(
    {L"status",
     L"localUserOwnerRuleCount",
     L"unresolvedSidRuleCount",
     L"uncheckedSidRuleCount",
     L"localProfileCheck",
     L"missingLocalProfileRulesRecreated",
     L"missingLocalProfileRuleCount",
     L"uncheckedSidRules",
     L"unresolvedSidRules",
     L"missingLocalProfileRules",
     L"diagnostics"});
constexpr auto c_filterRankingsOrder = std::to_array<std::wstring_view>(
    {L"status",
     L"correlationMethod",
     L"filterScope",
     L"limit",
     L"byFilterCount",
     L"byFilterConditionCount",
     L"diagnostics"});
constexpr auto c_rankedRuleNameOrder =
    std::to_array<std::wstring_view>({L"ruleName", L"ruleCount", L"filterCount", L"filterConditionCount", L"ruleIds"});
constexpr auto c_duplicateAnalysisOrder = std::to_array<std::wstring_view>(
    {L"status", L"ignoredFields", L"duplicateSetCount", L"duplicateRuleCount", L"duplicateSets"});
constexpr auto c_duplicateSetOrder = std::to_array<std::wstring_view>({L"ruleCount", L"application", L"rules"});
constexpr auto c_matchedAppContainerRuleOrder = JoinKeys(
    c_ruleIdentityKeys,
    c_rulePackageOwnerKeys,
    std::to_array<std::wstring_view>(
        {L"matchedReferences", L"appContainerName", L"appContainerSid", L"userSid", L"packageFullName", L"binaries"}));
constexpr auto c_ruleEntryOrder = JoinKeys(
    c_ruleIdentityKeys,
    std::to_array<std::wstring_view>({L"application"}),
    c_rulePackageOwnerKeys,
    std::to_array<std::wstring_view>(
        {L"domain", L"user", L"reason", L"status", L"statusHex", L"outcome", L"operation", L"error"}));
constexpr auto c_inboundRuleAnalysisOrder = std::to_array<std::wstring_view>(
    {L"status", L"comparisonPolicy", L"totalRuleCount", L"excludedDeletedRuleCount", L"groups"});
constexpr auto c_comparisonPolicyOrder = std::to_array<std::wstring_view>(
    {L"matchedClassification", L"ignoredFields", L"sameTargetCategory", L"additionallyIgnored"});
constexpr auto c_additionallyIgnoredOrder = std::to_array<std::wstring_view>({L"classification", L"fields"});
constexpr auto c_inboundGroupOrder = std::to_array<std::wstring_view>(
    {L"classification",
     L"ruleCount",
     L"enabledRuleCount",
     L"disabledRuleCount",
     L"allowRuleCount",
     L"allowBypassRuleCount",
     L"applicationRuleCount",
     L"systemRuleCount",
     L"serviceRuleCount",
     L"noApplicationOrServiceRuleCount",
     L"localUserRuleCount",
     L"onlyMatchesIgnoredLocalSubnetCount",
     L"ruleLists"});
constexpr auto c_inboundRuleListOrder = std::to_array<std::wstring_view>({L"target", L"rules"});
constexpr auto c_inboundRuleEntryOrder = JoinKeys(
    c_ruleIdentityKeys,
    c_rulePackageOwnerKeys,
    std::to_array<std::wstring_view>(
        {L"userResolution", L"enabled", L"action", L"targetsLocalUser", L"contents", L"matchedPublicRules"}));
constexpr auto c_publicMatchOrder =
    JoinKeys(c_ruleIdentityKeys, std::to_array<std::wstring_view>({L"enabled", L"matchIgnoredLocalSubnet"}));
constexpr auto c_ruleContentsOrder = std::to_array<std::wstring_view>(
    {L"description",
     L"localService",
     L"application",
     L"packageFamilyName",
     L"packageId",
     L"user",
     L"localUserAuthorizationList",
     L"localAddressConstraints",
     L"remoteAddressConstraints",
     L"targetAddressConstraints",
     L"protocol",
     L"localPortConstraints",
     L"remotePortConstraints",
     L"localPorts",
     L"remotePorts",
     L"icmpTypeCodeConstraints"});
constexpr auto c_dataOrder = std::to_array<std::wstring_view>(
    {L"firewallProfiles", L"inventory", L"appContainers", L"stores", L"cleanupSummary"});
constexpr auto c_cleanupOrder = std::to_array<std::wstring_view>(
    {L"status", L"counts", L"remainingDuplicateSetCount", L"remainingDuplicateRuleCount", L"actions", L"diagnostics"});
constexpr auto c_cleanupSummaryOrder =
    std::to_array<std::wstring_view>({L"cleanedStoreCount", L"counts", L"skippedStores"});
constexpr auto c_cleanupCountsOrder = std::to_array<std::wstring_view>(
    {L"candidateRuleCount", L"attemptedCount", L"succeededCount", L"failedCount", L"declinedCount", L"skippedCount"});
constexpr auto c_cleanupActionOrder = JoinKeys(
    std::to_array<std::wstring_view>({L"action", L"reason", L"ruleCount"}),
    c_ruleIdentityKeys,
    std::to_array<std::wstring_view>({L"application"}),
    c_rulePackageOwnerKeys,
    std::to_array<std::wstring_view>(
        {L"decision", L"approvalSource", L"keepChoice", L"keptRule", L"outcome", L"operation", L"error", L"rules"}));
constexpr auto c_keepChoiceOrder =
    std::to_array<std::wstring_view>({L"choices", L"choiceRuleIds", L"result", L"answer"});
constexpr auto c_skippedStoreOrder = std::to_array<std::wstring_view>({L"store", L"reason"});
constexpr auto c_resolutionFailureOrder =
    std::to_array<std::wstring_view>({L"ruleId", L"field", L"raw", L"diagnostic"});
constexpr auto c_propertyFailureOrder =
    std::to_array<std::wstring_view>({L"ruleId", L"property", L"raw", L"diagnostic"});
constexpr auto c_ruleTextResolutionOrder = std::to_array<std::wstring_view>({L"status", L"diagnostic"});
constexpr auto c_wfpDataOrder = std::to_array<std::wstring_view>(
    {L"collection", L"summary", L"callouts", L"sublayers", L"providers", L"filtersWithoutProviderCount"});
constexpr auto c_wfpSummaryOrder = std::to_array<std::wstring_view>(
    {L"calloutCount",
     L"thirdPartyCalloutCount",
     L"sublayerCount",
     L"thirdPartySublayerCount",
     L"providerCount",
     L"thirdPartyProviderCount",
     L"filterCount",
     L"disabledFilterCount",
     L"persistentFilterCount",
     L"enabledCalloutFilterCount",
     L"thirdPartyEnabledCalloutFilterCount",
     L"disabledCalloutFilterCount",
     L"thirdPartyDisabledCalloutFilterCount",
     L"thirdPartyCallouts",
     L"thirdPartyCalloutDrivers",
     L"thirdPartySublayers",
     L"thirdPartyProviders",
     L"filters"});
constexpr auto c_wfpCalloutOrder = std::to_array<std::wstring_view>(
    {L"calloutKey",
     L"calloutId",
     L"name",
     L"symbolicName",
     L"driverName",
     L"driverNameResolution",
     L"driverImagePath",
     L"layerKey",
     L"layerName",
     L"toolClassification",
     L"enabledFilterCount",
     L"disabledFilterCount"});
constexpr auto c_wfpCalloutDriverGroupOrder = std::to_array<std::wstring_view>(
    {L"driverName",
     L"displayName",
     L"displayNameResolution",
     L"driverImagePath",
     L"driverImagePathSource",
     L"driverImagePathResolution",
     L"calloutIds",
     L"calloutNames"});
constexpr auto c_wfpFilterOrder = std::to_array<std::wstring_view>(
    {L"filterId",
     L"filterKey",
     L"name",
     L"layerKey",
     L"layerName",
     L"sublayerKey",
     L"sublayerName",
     L"calloutKey",
     L"enabled"});
// the classification and filter counts a sublayer and a provider end with
constexpr auto c_wfpFilterCountKeys = std::to_array<std::wstring_view>(
    {L"toolClassification", L"filterCount", L"disabledFilterCount", L"persistentFilterCount"});
constexpr auto c_wfpSublayerOrder = JoinKeys(
    std::to_array<std::wstring_view>({L"sublayerKey", L"displayName", L"description", L"symbolicName", L"weight"}),
    c_wfpFilterCountKeys);
constexpr auto c_wfpProviderOrder = JoinKeys(
    std::to_array<std::wstring_view>({L"providerKey", L"displayName", L"serviceName", L"symbolicName"}),
    c_wfpFilterCountKeys);
constexpr auto c_wfpUnresolvedCalloutSubjectOrder =
    std::to_array<std::wstring_view>({L"filterId", L"filterKey", L"filterName", L"calloutKey", L"enabled"});
constexpr auto c_wfpObjectSubjectOrder = std::to_array<std::wstring_view>({L"objectType", L"inventory"});
constexpr auto c_shieldsUpDataOrder = std::to_array<std::wstring_view>({L"firewallProfiles", L"change"});
constexpr auto c_shieldsUpChangeOrder = std::to_array<std::wstring_view>(
    {L"status", L"setting", L"friendlyName", L"requestedState", L"targetProfiles", L"profiles"});
constexpr auto c_shieldsUpProfileOrder = std::to_array<std::wstring_view>(
    {L"profile", L"setOutcome", L"observedState", L"observedStateStatus", L"observedMatchesRequest"});

// live event JSON and JSONL object orders
constexpr auto c_eventCaptureMetadataOrder = std::to_array<std::wstring_view>(
    {L"startedAt",
     L"finishedAt",
     L"stopReason",
     L"eventCount",
     L"droppedCount",
     L"etwLostCount",
     L"diagnosticCount",
     L"abandonedOnCloseCount",
     L"contextCollectedAt"});
constexpr auto c_eventCommandDataOrder = std::to_array<std::wstring_view>({L"capture", L"events"});
constexpr auto c_eventCaptureStartedLineOrder = std::to_array<std::wstring_view>(
    {L"schemaVersion",
     L"recordType",
     L"sequence",
     L"timestamp",
     L"tool",
     L"runId",
     L"requestedCommands",
     L"verbose",
     L"contextCollectedAt"});
constexpr auto c_eventRecordLineOrder =
    std::to_array<std::wstring_view>({L"schemaVersion", L"recordType", L"sequence", L"timestamp", L"source", L"event"});
constexpr auto c_eventDiagnosticLineOrder = std::to_array<std::wstring_view>(
    {L"schemaVersion", L"recordType", L"sequence", L"timestamp", L"source", L"diagnostic"});
constexpr auto c_eventCaptureFinishedLineOrder = std::to_array<std::wstring_view>(
    {L"schemaVersion",
     L"recordType",
     L"sequence",
     L"timestamp",
     L"status",
     L"stopReason",
     L"exitCode",
     L"eventCount",
     L"droppedCount",
     L"etwLostCount",
     L"diagnosticCount",
     L"abandonedOnCloseCount"});
constexpr auto c_wfpEventOrder = std::to_array<std::wstring_view>(
    {L"sequence",
     L"eventType",
     L"rawEventType",
     L"timestamp",
     L"header",
     L"details",
     L"classifyDropContext",
     L"diagnostics"});
constexpr auto c_wfpEventHeaderOrder = std::to_array<std::wstring_view>(
    {L"flags",
     L"ipVersion",
     L"addressFamily",
     L"ipProtocol",
     L"ipProtocolNumber",
     L"localAddress",
     L"remoteAddress",
     L"localPort",
     L"remotePort",
     L"scopeId",
     L"appId",
     L"userId",
     L"packageSid",
     L"enterpriseId",
     L"policyFlags",
     L"effectiveName",
     L"localInterface"});
constexpr auto c_wfpUserIdOrder = std::to_array<std::wstring_view>({L"sid", L"accountName", L"domain"});
constexpr auto c_interfaceAnnotationOrder = std::to_array<std::wstring_view>(
    {L"kind",
     L"isIpv6",
     L"luid",
     L"index",
     L"guid",
     L"ifType",
     L"ifTypeName",
     L"tunnelType",
     L"tunnelTypeName",
     L"alias",
     L"description"});
constexpr auto c_wfpClassifyDropContextOrder = std::to_array<std::wstring_view>(
    {L"filterId",
     L"filterName",
     L"filterDescription",
     L"invokesCallout",
     L"calloutKey",
     L"calloutText",
     L"layerKey",
     L"layerName",
     L"sublayerKey",
     L"sublayerText",
     L"contextCollectedAt"});
constexpr auto c_wfpIkeMmFailureDetailOrder = std::to_array<std::wstring_view>(
    {L"failureErrorCode",
     L"failureErrorHex",
     L"failurePoint",
     L"flags",
     L"keyingModuleType",
     L"mmState",
     L"saRole",
     L"mmAuthMethod",
     L"endCertHash",
     L"mmId",
     L"mmFilterId",
     L"localPrincipalNameForAuth",
     L"remotePrincipalNameForAuth",
     L"localPrincipalGroupSids",
     L"remotePrincipalGroupSids",
     L"providerContextKey"});
constexpr auto c_wfpIkeQmFailureDetailOrder = std::to_array<std::wstring_view>(
    {L"failureErrorCode",
     L"failureErrorHex",
     L"failurePoint",
     L"keyingModuleType",
     L"qmState",
     L"saRole",
     L"saTrafficType",
     L"qmFilterId",
     L"mmSaLuid",
     L"mmProviderContextKey"});
constexpr auto c_wfpIkeEmFailureDetailOrder = std::to_array<std::wstring_view>(
    {L"failureErrorCode",
     L"failureErrorHex",
     L"failurePoint",
     L"flags",
     L"emState",
     L"saRole",
     L"emAuthMethod",
     L"endCertHash",
     L"mmId",
     L"qmFilterId",
     L"localPrincipalNameForAuth",
     L"remotePrincipalNameForAuth",
     L"localPrincipalGroupSids",
     L"remotePrincipalGroupSids",
     L"saTrafficType"});
constexpr auto c_wfpClassifyDropMacDetailOrder = std::to_array<std::wstring_view>(
    {L"localMacAddress",
     L"remoteMacAddress",
     L"mediaType",
     L"ifType",
     L"etherType",
     L"ndisPortNumber",
     L"reserved",
     L"vlanTag",
     L"ifLuid",
     L"filterId",
     L"layerId",
     L"reauthReason",
     L"reauthReasonName",
     L"originalProfile",
     L"originalProfileName",
     L"currentProfile",
     L"currentProfileName",
     L"direction",
     L"isLoopback",
     L"vSwitchId",
     L"vSwitchSourcePort",
     L"vSwitchDestinationPort"});
constexpr auto c_wfpClassifyDropDetailOrder = std::to_array<std::wstring_view>(
    {L"filterId",
     L"layerId",
     L"reauthReason",
     L"reauthReasonName",
     L"originalProfile",
     L"originalProfileName",
     L"currentProfile",
     L"currentProfileName",
     L"direction",
     L"isLoopback",
     L"vSwitchId",
     L"vSwitchSourcePort",
     L"vSwitchDestinationPort"});
constexpr auto c_wfpClassifyAllowDetailOrder = std::to_array<std::wstring_view>(
    {L"filterId",
     L"layerId",
     L"reauthReason",
     L"reauthReasonName",
     L"originalProfile",
     L"originalProfileName",
     L"currentProfile",
     L"currentProfileName",
     L"direction",
     L"isLoopback"});
constexpr auto c_wfpIpSecKernelDropDetailOrder = std::to_array<std::wstring_view>(
    {L"failureStatus", L"failureStatusHex", L"direction", L"spi", L"filterId", L"layerId"});
constexpr auto c_wfpIpSecDosDropDetailOrder = std::to_array<std::wstring_view>(
    {L"ipVersion", L"publicHostAddress", L"internalHostAddress", L"failureStatus", L"failureStatusHex", L"direction"});
constexpr auto c_wfpCapabilityDetailOrder =
    std::to_array<std::wstring_view>({L"networkCapabilityId", L"networkCapabilityName", L"filterId", L"isLoopback"});
constexpr auto c_wfpLpmPacketArrivalDetailOrder = std::to_array<std::wstring_view>({L"spi"});
constexpr auto c_wfpUnknownDetailOrder = std::to_array<std::wstring_view>({L"rawType", L"unsupportedPayload"});
constexpr auto c_tcpipEventOrder = std::to_array<std::wstring_view>(
    {L"sequence",
     L"eventKind",
     L"providerGuid",
     L"eventId",
     L"eventVersion",
     L"timestamp",
     L"clockType",
     L"processId",
     L"threadId",
     L"fields",
     L"diagnostics"});
constexpr auto c_tcpipCodedFieldOrder = std::to_array<std::wstring_view>({L"state", L"raw", L"code", L"name"});
constexpr auto c_tcpipValueFieldOrder = std::to_array<std::wstring_view>({L"state", L"raw", L"value"});
constexpr auto c_tcpipTransportDropFieldsOrder = std::to_array<std::wstring_view>(
    {L"protocol", L"addressFamily", L"direction", L"localAddress", L"remoteAddress", L"reason"});
constexpr auto c_tcpipNetworkDropFieldsOrder = std::to_array<std::wstring_view>(
    {L"protocol",
     L"addressFamily",
     L"direction",
     L"sourceAddress",
     L"destinationAddress",
     L"isNonIpPacket",
     L"reason",
     L"ifIndex"});
constexpr auto c_tcpipFramingDropFieldsOrder =
    std::to_array<std::wstring_view>({L"addressFamily", L"direction", L"interfaceName", L"reason"});
constexpr auto c_tcpipSecurityEventFieldsOrder = std::to_array<std::wstring_view>(
    {L"synAttacksDetected",
     L"reassemblyLimitViolations",
     L"connectionRateLimitBacklog",
     L"connectionRateLimitViolations",
     L"landAttackSegmentsDropped",
     L"connectionRateLimitDepth"});

constexpr auto c_reportOrder =
    std::to_array<std::wstring_view>({L"schemaVersion", L"run", L"tool", L"results", L"diagnostics"});
constexpr auto c_runOrder = std::to_array<std::wstring_view>(
    {L"exitCode", L"startedAt", L"finishedAt", L"id", L"requestedCommands", L"status", L"verbose"});
constexpr auto c_resultOrder = std::to_array<std::wstring_view>({L"command", L"status", L"diagnostics", L"data"});
constexpr auto c_diagnosticKeys =
    std::to_array<std::wstring_view>({L"code", L"message", L"severity", L"operation", L"subject", L"error"});
constexpr auto c_friendlyValueOrder = std::to_array<std::wstring_view>({L"friendlyName", L"value"});
constexpr auto c_propertySubjectKeys = std::to_array<std::wstring_view>({L"store",           L"profile",
                                                                         L"localProfileSid", L"localUserOwnerSid",
                                                                         L"packageFullName", L"packageFamilyName",
                                                                         L"property",        L"sourceProperty",
                                                                         L"value",           L"ruleCount",
                                                                         L"coverage",        L"ruleIds",
                                                                         L"droppedCount",    L"firstDroppedSequenceGap",
                                                                         L"sessionName",     L"lostCount",
                                                                         L"source",          L"sid",
                                                                         L"filterId",        L"sublayerKey",
                                                                         L"eventId",         L"raw"});

// how PrettifyJson writes an object kind's members
enum class KeyLayout : uint8_t
{
	// one member per line, the listed keys first
	Lines,
	// on one line, only the listed keys; an object member is written the same way in error order
	Inline,
	// one member per line in the object's own order; the listed keys are the ones the kind may have
	Stored
};

// an object kind: the keys that identify it, and the order its members are written in
struct JsonObjectKind
{
	// the keys the object has; unused entries are empty
	std::array<std::wstring_view, 3> keys;
	std::span<const std::wstring_view> order;
	// the object's exact key count, or 0 for any
	uint32_t size = 0;
	// a key the object does not have, or empty
	std::wstring_view absentKey{};
	KeyLayout layout = KeyLayout::Lines;
};

// PrettifyJson writes an object as the first kind it matches, so a kind is listed before the kinds whose keys it
// also has
constexpr JsonObjectKind c_jsonObjectKinds[]{
    {.keys = {L"code", L"state"}, .order = c_codeStateOrder, .size = 2, .absentKey = {}, .layout = KeyLayout::Inline},
    // a Shields Up set outcome, with its error null or an hresult error object
    {.keys = {L"status", L"operation", L"error"},
     .order = c_setOutcomeOrder,
     .size = 3,
     .absentKey = {},
     .layout = KeyLayout::Inline},
    {.keys = {L"profile", L"policyStore", L"enabled"}, .order = c_profileOrder},
    // the inboundRuleAnalysis objects come first: they share keys with the kinds below
    {.keys = {L"comparisonPolicy"}, .order = c_inboundRuleAnalysisOrder},
    {.keys = {L"matchedClassification"}, .order = c_comparisonPolicyOrder},
    {.keys = {L"classification", L"fields"}, .order = c_additionallyIgnoredOrder},
    {.keys = {L"classification", L"ruleCount"}, .order = c_inboundGroupOrder},
    {.keys = {L"target", L"rules"}, .order = c_inboundRuleListOrder},
    {.keys = {L"ruleId", L"targetsLocalUser"}, .order = c_inboundRuleEntryOrder},
    {.keys = {L"ruleId", L"matchIgnoredLocalSubnet"}, .order = c_publicMatchOrder},
    {.keys = {L"icmpTypeCodeConstraints"}, .order = c_ruleContentsOrder},
    // the -analyze-wfp and live event objects (classifyDropContext comes before unresolved-callout subject,
    // which is narrowed to its exact 5 keys)
    {.keys = {L"summary", L"collection"}, .order = c_wfpDataOrder},
    {.keys = {L"thirdPartyCalloutCount"}, .order = c_wfpSummaryOrder},
    {.keys = {L"filterId", L"filterKey", L"layerKey"}, .order = c_wfpFilterOrder},
    {.keys = {L"filterId", L"filterName", L"invokesCallout"}, .order = c_wfpClassifyDropContextOrder},
    {.keys = {L"filterId", L"filterName"}, .order = c_wfpUnresolvedCalloutSubjectOrder, .size = 5},
    {.keys = {L"calloutKey", L"calloutId"}, .order = c_wfpCalloutOrder},
    {.keys = {L"driverName", L"calloutIds"}, .order = c_wfpCalloutDriverGroupOrder},
    {.keys = {L"sublayerKey", L"weight"}, .order = c_wfpSublayerOrder},
    {.keys = {L"providerKey", L"serviceName"}, .order = c_wfpProviderOrder},
    {.keys = {L"objectType"}, .order = c_wfpObjectSubjectOrder},
    // live event JSON and JSONL objects
    {.keys = {L"recordType", L"runId"}, .order = c_eventCaptureStartedLineOrder},
    {.keys = {L"recordType", L"event"}, .order = c_eventRecordLineOrder},
    {.keys = {L"recordType", L"diagnostic"}, .order = c_eventDiagnosticLineOrder},
    {.keys = {L"recordType", L"stopReason"}, .order = c_eventCaptureFinishedLineOrder},
    {.keys = {L"stopReason", L"eventCount"},
     .order = c_eventCaptureMetadataOrder,
     .size = 0,
     .absentKey = L"recordType"},
    {.keys = {L"capture", L"events"}, .order = c_eventCommandDataOrder, .size = 2},
    {.keys = {L"eventType", L"rawEventType", L"header"}, .order = c_wfpEventOrder},
    {.keys = {L"ipVersion", L"ipProtocolNumber", L"policyFlags"}, .order = c_wfpEventHeaderOrder},
    {.keys = {L"sid", L"accountName", L"domain"}, .order = c_wfpUserIdOrder, .size = 3},
    {.keys = {L"luid", L"ifTypeName", L"tunnelTypeName"}, .order = c_interfaceAnnotationOrder},
    {.keys = {L"mmState", L"mmAuthMethod"}, .order = c_wfpIkeMmFailureDetailOrder},
    {.keys = {L"qmState", L"mmSaLuid"}, .order = c_wfpIkeQmFailureDetailOrder},
    {.keys = {L"emState", L"emAuthMethod"}, .order = c_wfpIkeEmFailureDetailOrder},
    {.keys = {L"localMacAddress", L"etherType"}, .order = c_wfpClassifyDropMacDetailOrder},
    {.keys = {L"filterId", L"reauthReason", L"vSwitchId"}, .order = c_wfpClassifyDropDetailOrder},
    {.keys = {L"filterId", L"reauthReason", L"isLoopback"},
     .order = c_wfpClassifyAllowDetailOrder,
     .size = 0,
     .absentKey = L"vSwitchId"},
    {.keys = {L"failureStatus", L"spi", L"filterId"}, .order = c_wfpIpSecKernelDropDetailOrder},
    {.keys = {L"publicHostAddress", L"internalHostAddress"}, .order = c_wfpIpSecDosDropDetailOrder},
    {.keys = {L"networkCapabilityId", L"filterId"}, .order = c_wfpCapabilityDetailOrder},
    {.keys = {L"spi"}, .order = c_wfpLpmPacketArrivalDetailOrder, .size = 1},
    {.keys = {L"rawType", L"unsupportedPayload"}, .order = c_wfpUnknownDetailOrder, .size = 2},
    {.keys = {L"eventKind", L"providerGuid", L"fields"}, .order = c_tcpipEventOrder},
    {.keys = {L"state", L"raw", L"code"}, .order = c_tcpipCodedFieldOrder, .size = 4},
    {.keys = {L"state", L"raw", L"value"}, .order = c_tcpipValueFieldOrder, .size = 3},
    {.keys = {L"localAddress", L"remoteAddress", L"reason"}, .order = c_tcpipTransportDropFieldsOrder},
    {.keys = {L"sourceAddress", L"destinationAddress", L"isNonIpPacket"}, .order = c_tcpipNetworkDropFieldsOrder},
    {.keys = {L"addressFamily", L"interfaceName", L"reason"}, .order = c_tcpipFramingDropFieldsOrder},
    {.keys = {L"synAttacksDetected", L"landAttackSegmentsDropped"}, .order = c_tcpipSecurityEventFieldsOrder},
    // the shields_up_change data, its change, and the change's profile entries
    {.keys = {L"firewallProfiles", L"change"}, .order = c_shieldsUpDataOrder},
    {.keys = {L"requestedState"}, .order = c_shieldsUpChangeOrder},
    {.keys = {L"setOutcome"}, .order = c_shieldsUpProfileOrder},
    {.keys = {L"firewallProfiles", L"stores"}, .order = c_dataOrder},
    {.keys = {L"appContainerCount", L"appContainers"}, .order = c_appContainerInventoryOrder},
    {.keys = {L"inventory"}, .order = c_dataOrder},
    {.keys = {L"actions", L"counts"}, .order = c_cleanupOrder},
    {.keys = {L"cleanedStoreCount"}, .order = c_cleanupSummaryOrder},
    {.keys = {L"candidateRuleCount"}, .order = c_cleanupCountsOrder},
    // before the duplicate-set and rule-entry kinds, whose keys an action also has
    {.keys = {L"action", L"decision"}, .order = c_cleanupActionOrder},
    {.keys = {L"choices", L"result"}, .order = c_keepChoiceOrder},
    {.keys = {L"store", L"reason"}, .order = c_skippedStoreOrder, .size = 2},
    {.keys = {L"category", L"count"}, .order = c_appPackageReferenceCategoryOrder, .size = 0, .absentKey = L"rules"},
    {.keys = {L"category", L"count"}, .order = c_categoryOrder},
    {.keys = {L"packageCount", L"packages"}, .order = c_appPackageInventoryOrder},
    {.keys = {L"major", L"minor", L"revision"}, .order = c_appPackageVersionOrder},
    {.keys = {L"sid", L"attributes"}, .order = c_appContainerCapabilityOrder, .size = 2},
    {.keys = {L"status", L"categories"}, .order = c_packageReferenceAnalysisOrder, .size = 2},
    {.keys = {L"totalRuleCount", L"errorRuleCount", L"categories"}, .order = c_ruleDetailsOrder},
    {.keys = {L"name", L"fullName", L"familyName"}, .order = c_appPackageRecordOrder},
    {.keys = {L"appContainerName", L"appContainerSid", L"registeredWithPackageManager"},
     .order = c_appContainerRecordOrder},
    {.keys = {L"store", L"displayName", L"status"}, .order = c_storeOrder},
    // before applicationAnalysis, whose applicationRuleCount key userAnalysis also has
    {.keys = {L"ruleCount", L"applicationRuleCount", L"localUserRuleCount"}, .order = c_userAnalysisOrder, .size = 7},
    {.keys = {L"applicationRuleCount"}, .order = c_applicationAnalysisOrder},
    {.keys = {L"correlationMethod"}, .order = c_filterRankingsOrder},
    {.keys = {L"filterConditionCount"}, .order = c_rankedRuleNameOrder},
    {.keys = {L"duplicateSetCount"}, .order = c_duplicateAnalysisOrder},
    {.keys = {L"rules", L"ruleCount"}, .order = c_duplicateSetOrder},
    {.keys = {L"localUserOwnerRuleCount"}, .order = c_userOwnerAnalysisOrder},
    {.keys = {L"packageIdRuleCount"}, .order = c_packageAnalysisOrder},
    {.keys = {L"status", L"diagnostics"}, .order = c_failedAnalysisOrder, .size = 2},
    // the failures come before the rule-entry kind, whose ruleId they also have
    {.keys = {L"ruleId", L"property", L"raw"}, .order = c_propertyFailureOrder},
    {.keys = {L"ruleId", L"field", L"raw"}, .order = c_resolutionFailureOrder},
    {.keys = {L"status", L"diagnostic"}, .order = c_ruleTextResolutionOrder, .size = 2},
    {.keys = {L"ruleId", L"appContainerSid"}, .order = c_matchedAppContainerRuleOrder},
    {.keys = {L"ruleId"}, .order = c_ruleEntryOrder},
    {.keys = {L"domain", L"code", L"hex"}, .order = c_errorOrder},
    // the report, its run and results, and the diagnostics and their subjects
    {.keys = {L"schemaVersion", L"run"}, .order = c_reportOrder},
    {.keys = {L"requestedCommands"}, .order = c_runOrder},
    {.keys = {L"command", L"status"}, .order = c_resultOrder},
    {.keys = {L"code", L"message"}, .order = c_diagnosticKeys, .size = 0, .absentKey = {}, .layout = KeyLayout::Stored},
    {.keys = {L"friendlyName", L"value"}, .order = c_friendlyValueOrder, .size = 2},
    {.keys = {L"property"}, .order = c_propertySubjectKeys, .size = 0, .absentKey = {}, .layout = KeyLayout::Stored}};

const JsonObjectKind*
FindJsonObjectKind(const JsonObject& object)
{
	const auto matches = [&](const JsonObjectKind& kind)
	{
		return (kind.size == 0 || object.Size() == kind.size) &&
		       (kind.absentKey.empty() || !object.HasKey(kind.absentKey)) &&
		       std::ranges::all_of(
		           kind.keys,
		           [&](std::wstring_view key)
		           {
			           return key.empty() || object.HasKey(key);
		           });
	};
	const auto* kind = std::ranges::find_if(c_jsonObjectKinds, matches);
	return kind == std::end(c_jsonObjectKinds) ? nullptr : kind;
}

#if defined(FWDIAGNOSE_CHECK_JSON_KEY_ORDER)
// set by the tests while a report is written: PrettifyJson adds an entry for each object with a key its kind's
// order does not list, and for each object with more than one key that matches no kind
std::vector<std::wstring>* g_jsonKeyOrderDrift = nullptr;
#endif

void
CheckJsonKeyOrder([[maybe_unused]] const JsonObject& object, [[maybe_unused]] const JsonObjectKind* kind)
{
#if defined(FWDIAGNOSE_CHECK_JSON_KEY_ORDER)
	if (!g_jsonKeyOrderDrift)
	{
		return;
	}
	std::wstring keys;
	bool unlisted = !kind && object.Size() > 1;
	for (const auto& entry : object)
	{
		const std::wstring_view key = entry.Key();
		keys += (keys.empty() ? L"" : L", ") + std::wstring(key);
		unlisted = unlisted || (kind && std::ranges::find(kind->order, key) == kind->order.end());
	}
	if (unlisted)
	{
		g_jsonKeyOrderDrift->push_back(
		    (kind ? L"{" + std::wstring(kind->order.front()) + L", ...} order: " : std::wstring(L"no order: ")) + keys);
	}
#endif
}

std::wstring
InlineJson(const JsonObject& object, std::span<const std::wstring_view> order)
{
	std::wstring text = L"{ ";
	for (const auto key : order)
	{
		const auto member = object.GetNamedValue(key);
		text += (text.size() > 2 ? L", " : L"") + std::wstring(String(key).Stringify()) + L": ";
		text += member.ValueType() == JsonValueType::Object ? InlineJson(member.GetObject(), c_errorOrder)
		                                                    : std::wstring(member.Stringify());
	}
	return text + L" }";
}

std::wstring
PrettifyJsonImpl(const IJsonValue& value, size_t depth)
{
	const std::wstring indent(depth * 2, L' ');
	const std::wstring childIndent((depth + 1) * 2, L' ');

	std::wstring text = L"{\n";
	if (value.ValueType() == JsonValueType::Object)
	{
		const auto object = value.GetObject();
		if (object.Size() == 0)
		{
			return L"{}";
		}

		const auto* kind = FindJsonObjectKind(object);
		CheckJsonKeyOrder(object, kind);
		if (kind && kind->layout == KeyLayout::Inline)
		{
			return InlineJson(object, kind->order);
		}

		uint32_t index = 0;
		const auto append = [&](std::wstring_view key, const IJsonValue& member)
		{
			text += childIndent + std::wstring(String(key).Stringify()) + L": " + PrettifyJsonImpl(member, depth + 1);
			text += ++index < object.Size() ? L",\n" : L"\n";
		};

		const auto fieldOrder =
		    kind && kind->layout == KeyLayout::Lines ? kind->order : std::span<const std::wstring_view>{};

		for (const auto key : fieldOrder)
		{
			if (object.HasKey(key))
			{
				append(key, object.GetNamedValue(key));
			}
		}

		for (const auto& entry : object)
		{
			if (std::ranges::find(fieldOrder, std::wstring_view(entry.Key())) == fieldOrder.end())
			{
				append(entry.Key(), entry.Value());
			}
		}

		text += indent + L"}";
	}
	else if (value.ValueType() == JsonValueType::Array)
	{
		const auto array = value.GetArray();
		if (array.Size() == 0)
		{
			return L"[]";
		}

		text = L"[\n";
		for (uint32_t index = 0; index < array.Size(); ++index)
		{
			text += childIndent + PrettifyJsonImpl(array.GetAt(index), depth + 1);
			text += index + 1 < array.Size() ? L",\n" : L"\n";
		}

		text += indent + L"]";
	}
	else
	{
		text = std::wstring(value.Stringify());
	}

	return text;
}

std::wstring
SerializeCompactJsonImpl(const IJsonValue& value)
{
	if (value.ValueType() == JsonValueType::Object)
	{
		const auto object = value.GetObject();
		if (object.Size() == 0)
		{
			return L"{}";
		}

		const auto* kind = FindJsonObjectKind(object);
		CheckJsonKeyOrder(object, kind);

		std::wstring text = L"{";
		uint32_t index = 0;
		const auto append = [&](std::wstring_view key, const IJsonValue& member)
		{
			if (index > 0)
			{
				text += L',';
			}
			++index;
			text += std::wstring(String(key).Stringify()) + L":" + SerializeCompactJsonImpl(member);
		};

		const auto fieldOrder = (kind && (kind->layout == KeyLayout::Lines || kind->layout == KeyLayout::Inline))
		                            ? kind->order
		                            : std::span<const std::wstring_view>{};

		for (const auto key : fieldOrder)
		{
			if (object.HasKey(key))
			{
				append(key, object.GetNamedValue(key));
			}
		}

		for (const auto& entry : object)
		{
			if (std::ranges::find(fieldOrder, std::wstring_view(entry.Key())) == fieldOrder.end())
			{
				append(entry.Key(), entry.Value());
			}
		}

		text += L'}';
		return text;
	}

	if (value.ValueType() == JsonValueType::Array)
	{
		const auto array = value.GetArray();
		if (array.Size() == 0)
		{
			return L"[]";
		}

		std::wstring text = L"[";
		for (uint32_t index = 0; index < array.Size(); ++index)
		{
			if (index > 0)
			{
				text += L',';
			}
			text += SerializeCompactJsonImpl(array.GetAt(index));
		}
		text += L']';
		return text;
	}

	return std::wstring(value.Stringify());
}

std::optional<JsonCommand>
ParseJsonCommand(PCWSTR argument)
{
	for (size_t index = 0; index < std::size(c_jsonCommands); ++index)
	{
		const auto* commandArgument = c_jsonCommands[index].argument;
		if (commandArgument && _wcsicmp(argument, commandArgument) == 0)
		{
			return static_cast<JsonCommand>(index);
		}
	}
	if (IsShieldsCommand(argument, L"-enable-shields-up") || IsShieldsCommand(argument, L"-disable-shields-up"))
	{
		return JsonCommand::ShieldsUpChange;
	}
	return std::nullopt;
}

struct JsonRequest
{
	std::vector<JsonCommand> requested;
	JsonCommandFamily family = JsonCommandFamily::Report;
	bool verbose = false;
};

// throws E_INVALIDARG when -json cannot report these arguments; opens nothing
JsonRequest
ParseJsonRequest(const std::vector<PCWSTR>& arguments)
{
	JsonRequest request;
	bool sawReport = false;
	bool sawEventCapture = false;
	for (const auto* argument : arguments)
	{
		if (_wcsicmp(argument, L"-verbose") == 0)
		{
			request.verbose = true;
			continue;
		}

		const auto command = ParseJsonCommand(argument);
		THROW_HR_IF_MSG(
		    E_INVALIDARG,
		    !command.has_value(),
		    "-json supports -analyze-rules, -clean-rules, -list-app-packages, -analyze-wfp, Shields Up, -wfp-events, "
		    "and -tcpip-events commands (plus -verbose).");

		const auto family = Traits(*command).family;
		if (family == JsonCommandFamily::EventCapture)
		{
			sawEventCapture = true;
			// deduplicate repeated event-capture commands in first-seen order
			if (std::ranges::find(request.requested, *command) == request.requested.end())
			{
				request.requested.push_back(*command);
			}
		}
		else
		{
			sawReport = true;
			request.requested.push_back(*command);
		}
	}

	THROW_HR_IF_MSG(E_INVALIDARG, request.requested.empty(), "-json requires a supported report command.");
	THROW_HR_IF_MSG(
	    E_INVALIDARG,
	    sawReport && sawEventCapture,
	    "-json cannot combine live event commands (-wfp-events, -tcpip-events) with report commands.");

	request.family = sawEventCapture ? JsonCommandFamily::EventCapture : JsonCommandFamily::Report;

	for (size_t index = 0; index < std::size(c_jsonCommands); ++index)
	{
		THROW_HR_IF_MSG(
		    E_INVALIDARG,
		    c_jsonCommands[index].exclusiveMessage && request.requested.size() != 1 &&
		        std::ranges::find(request.requested, static_cast<JsonCommand>(index)) != request.requested.end(),
		    "%hs",
		    c_jsonCommands[index].exclusiveMessage);
	}

	return request;
}

JsonRequest
ParseEventJsonLinesRequest(const std::vector<PCWSTR>& arguments)
{
	JsonRequest request;
	request.family = JsonCommandFamily::EventCapture;
	for (const auto* argument : arguments)
	{
		if (_wcsicmp(argument, L"-verbose") == 0)
		{
			request.verbose = true;
			continue;
		}

		const auto command = ParseJsonCommand(argument);
		THROW_HR_IF_MSG(
		    E_INVALIDARG,
		    !command.has_value() || Traits(*command).family != JsonCommandFamily::EventCapture,
		    "-jsonl supports only -wfp-events and -tcpip-events (plus -verbose).");
		if (std::ranges::find(request.requested, *command) == request.requested.end())
		{
			request.requested.push_back(*command);
		}
	}

	THROW_HR_IF_MSG(E_INVALIDARG, request.requested.empty(), "-jsonl requires -wfp-events and/or -tcpip-events.");
	return request;
}

} // namespace

namespace ProfileJsonReportInternal
{
std::wstring
PrettifyJson(const IJsonValue& value, size_t depth)
{
	return PrettifyJsonImpl(value, depth);
}

std::wstring
SerializeCompactJson(const IJsonValue& value)
{
	return SerializeCompactJsonImpl(value);
}

void
JsonReport::Open(PCWSTR path, const std::vector<PCWSTR>& arguments)
{
	auto [requested, family, verbose] = ParseJsonRequest(arguments);
	THROW_HR_IF_MSG(
	    E_INVALIDARG,
	    family != JsonCommandFamily::Report,
	    "Live event commands must use EventJsonSpoolSession instead of JsonReport.");

	// the report is built in locals and published only when complete, so a failure leaves no report open
	wil::unique_hfile output{
	    CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
	THROW_LAST_ERROR_IF_MSG(!output, "Could not open JSON output file: %ls", path);

	JsonObject report;
	report.SetNamedValue(L"schemaVersion", String(L"1.0"));
	report.SetNamedValue(L"tool", String(L"FwDiagnose"));

	GUID id{};
	THROW_IF_FAILED(CoCreateGuid(&id));
	wchar_t idString[39]{};
	THROW_HR_IF(E_UNEXPECTED, StringFromGUID2(id, idString, ARRAYSIZE(idString)) == 0);

	JsonObject run;
	run.SetNamedValue(L"id", String(idString));
	run.SetNamedValue(L"startedAt", String(Timestamp()));
	run.SetNamedValue(
	    L"requestedCommands",
	    ToJsonArray(
	        requested,
	        [](JsonCommand command)
	        {
		        return String(Traits(command).name);
	        }));
	run.SetNamedValue(L"verbose", JsonValue::CreateBooleanValue(verbose));

	report.SetNamedValue(L"run", run);
	report.SetNamedValue(L"results", JsonArray{});
	report.SetNamedValue(L"diagnostics", JsonArray{});

	m_requested = std::move(requested);
	m_results.clear();
	m_document = std::move(report);
	m_output = std::move(output);
}

void
JsonReport::Finish(int exitCode, ReportRunOutcome outcome)
{
	// the report is closed whether or not it could be written
	const auto closeReport = wil::scope_exit(
	    [this]() noexcept
	    {
		    Close();
	    });

	// a result a writer failed stays failed; any other result that collected nothing is failed too
	bool allCompleted = m_document.GetNamedArray(L"diagnostics").Size() == 0;
	bool anyCollected = false;
	for (const auto& [command, result] : m_results)
	{
		const auto recorded = TryGetJsonStatus(result);
		if (Traits(command).statusRule == ResultStatusRule::CollectedData)
		{
			SetJsonStatus(
			    result,
			    !JsonRuleResultCollectedData(result)                                       ? JsonStatus::Failed
			    : recorded == JsonStatus::Failed || !IsJsonResultComplete(command, result) ? JsonStatus::Partial
			                                                                               : JsonStatus::Completed);
		}
		else if (recorded != JsonStatus::Failed)
		{
			SetJsonStatus(
			    result,
			    !JsonResultCollectedData(command, result) ? JsonStatus::Failed
			    : IsJsonResultComplete(command, result)   ? JsonStatus::Completed
			                                              : JsonStatus::Partial);
		}
		const auto status = TryGetJsonStatus(result);
		allCompleted = allCompleted && status == JsonStatus::Completed;
		// the run counts any collected data, including that of a result a writer failed (Shields Up readback)
		anyCollected = anyCollected || JsonResultCollectedData(command, result);
	}

	const JsonStatus runStatus = outcome != ReportRunOutcome::StoppedEarly && exitCode == 0 && allCompleted
	                                 ? JsonStatus::Completed
	                             : anyCollected ? JsonStatus::Partial
	                                            : JsonStatus::Failed;

	auto run = m_document.GetNamedObject(L"run");
	run.SetNamedValue(L"finishedAt", String(Timestamp()));
	run.SetNamedValue(L"exitCode", JsonValue::CreateNumberValue(exitCode));
	SetJsonStatus(run, runStatus);

	const auto bytes = winrt::to_string(PrettifyJson(m_document) + L"\n");
	size_t offset = 0;
	while (offset < bytes.size())
	{
		const auto length = static_cast<DWORD>(std::min(bytes.size() - offset, static_cast<size_t>(MAXDWORD)));
		DWORD written{};
		THROW_LAST_ERROR_IF_MSG(
		    !WriteFile(m_output.get(), bytes.data() + offset, length, &written, nullptr),
		    "Failed to write JSON output.");
		THROW_HR_IF_MSG(E_UNEXPECTED, written == 0, "JSON output write made no progress.");
		offset += written;
	}

	THROW_LAST_ERROR_IF_MSG(!FlushFileBuffers(m_output.get()), "Failed to flush JSON output.");
}
} // namespace ProfileJsonReportInternal

bool
ProfileJsonReportEnabled() noexcept
{
	return JsonReport::Active().IsOpen();
}

void
InitializeProfileJsonReport(PCWSTR path, const std::vector<PCWSTR>& arguments)
{
	JsonReport::Active().Open(path, arguments);
}

void
ValidateProfileJsonArguments(const std::vector<PCWSTR>& arguments)
{
	static_cast<void>(ParseJsonRequest(arguments));
}

void
ValidateEventJsonLinesArguments(const std::vector<PCWSTR>& arguments)
{
	static_cast<void>(ParseEventJsonLinesRequest(arguments));
}

bool
IsEventCaptureJsonRequest(const std::vector<PCWSTR>& arguments)
{
	return ParseJsonRequest(arguments).family == JsonCommandFamily::EventCapture;
}

void
FinishProfileJsonReport(int exitCode, ReportRunOutcome outcome)
{
	if (ProfileJsonReportEnabled())
	{
		JsonReport::Active().Finish(exitCode, outcome);
	}
}

//
// CloseProfileJsonReport
//
// Releases the JSON report and its output file without writing the report. FinishProfileJsonReport calls this
// after writing; wmain also calls it on every exit path so the WinRT objects are released before COM is
// uninitialized. Does nothing when no report is open.
//
void
CloseProfileJsonReport() noexcept
{
	JsonReport::Active().Close();
}

void
RecordProfileJsonFailure(JsonCommand command, HRESULT error, PCWSTR operation, PCSTR message)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	auto& report = JsonReport::Active();
	report.FailResult(command);
	report.Result(command)
	    .GetNamedArray(L"diagnostics")
	    .Append(FirewallProfileCollectionFailed(error, operation, std::wstring{winrt::to_hstring(message)}).ToJson());
}

void
RecordReportJsonFailure(HRESULT error, PCWSTR step, PCSTR message)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	JsonReport::Active().AddDiagnostic(RunInterrupted(error, step, std::wstring{winrt::to_hstring(message)}).ToJson());
}
