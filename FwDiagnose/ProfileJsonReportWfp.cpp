// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ProfileJsonReportInternal.h"
#include "WfpAnalysis.h"

using namespace ProfileJsonReportInternal;

namespace
{
PCWSTR
GetWfpToolClassification(bool isThirdParty) noexcept
{
	return isThirdParty ? L"third_party" : L"built_in";
}

//
// GetJsonWfpCalloutObject
//
// Builds the JSON entry of one callout. A callout without a driver name has driverName null and a
// driverNameResolution with an info diagnostic.
//
// Parameters:
//   callout [in] - the callout, with its referencing-filter counts
//   includeSymbolicName [in] - false for the summary list, which holds only third-party callouts and so never has one
//
// Returns:
//   The callout's JSON entry.
//
JsonObject
GetJsonWfpCalloutObject(const WfpCalloutEntry& callout, bool includeSymbolicName)
{
	JsonObject entry;
	entry.SetNamedValue(L"calloutKey", String(GuidToString(callout.calloutKey)));
	entry.SetNamedValue(L"calloutId", JsonCount(callout.calloutId));
	entry.SetNamedValue(L"name", String(callout.name));
	if (includeSymbolicName)
	{
		entry.SetNamedValue(L"symbolicName", JsonNullIfEmpty(callout.symbolicName));
	}
	entry.SetNamedValue(L"driverName", JsonNullIfEmpty(callout.driverName));
	if (callout.driverName.empty())
	{
		entry.SetNamedValue(
		    L"driverNameResolution",
		    GetJsonResolutionObject(
		        L"unavailable",
		        {.severity = DiagnosticSeverity::Info,
		         .code = L"wfp_callout_driver_name_unavailable",
		         .message = L"The callout rundown did not report a driver name for this callout.",
		         .operation = L"read_callout_driver_names",
		         .subject = JsonSubject(
		             {{L"calloutKey", String(GuidToString(callout.calloutKey))},
		              {L"calloutId", JsonCount(callout.calloutId)}}),
		         .error = DiagnosticError::Null()}));
	}
	entry.SetNamedValue(L"driverImagePath", JsonNullable(callout.driverImagePath));
	entry.SetNamedValue(L"layerKey", String(GuidToString(callout.layerKey)));
	entry.SetNamedValue(L"layerName", String(winrt::to_hstring(callout.layerName)));
	entry.SetNamedValue(L"toolClassification", String(GetWfpToolClassification(IsThirdParty(callout))));
	entry.SetNamedValue(L"enabledFilterCount", JsonCount(callout.enabledFilterCount));
	entry.SetNamedValue(L"disabledFilterCount", JsonCount(callout.disabledFilterCount));
	return entry;
}

JsonObject
GetJsonWfpCalloutDriverGroupObject(const WfpCalloutDriverGroup& group)
{
	const bool isHidden = group.driverName.empty();
	JsonObject entry;
	entry.SetNamedValue(L"driverName", JsonNullIfEmpty(group.driverName));
	entry.SetNamedValue(L"displayName", isHidden ? JsonValue::CreateNullValue() : JsonNullable(group.info.displayName));
	if (!isHidden && !group.info.displayName.has_value())
	{
		const PCWSTR operation = group.info.operation != nullptr ? group.info.operation : L"QueryServiceConfigW";
		const HRESULT error = FAILED(group.info.error) ? group.info.error : E_FAIL;
		entry.SetNamedValue(
		    L"displayNameResolution",
		    GetJsonResolutionObject(
		        L"unavailable",
		        {.severity = DiagnosticSeverity::Info,
		         .code = L"wfp_callout_driver_display_name_unavailable",
		         .message = L"The driver's service display name could not be resolved.",
		         .operation = operation,
		         .subject = JsonSubject({{L"driverName", String(group.driverName)}}),
		         .error = DiagnosticError::Of(error)}));
	}
	entry.SetNamedValue(
	    L"driverImagePath",
	    isHidden ? JsonValue::CreateNullValue() : JsonNullable(group.info.imagePath));
	if (!isHidden && group.info.imagePath.has_value())
	{
		const PCWSTR source = group.info.imagePathSource != nullptr ? group.info.imagePathSource : L"service_config";
		entry.SetNamedValue(L"driverImagePathSource", String(source));
	}
	if (!isHidden && !group.info.imagePath.has_value())
	{
		const PCWSTR operation =
		    group.info.imagePathOperation != nullptr ? group.info.imagePathOperation : L"EnumDeviceDrivers";
		const HRESULT error =
		    FAILED(group.info.imagePathError) ? group.info.imagePathError : HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
		entry.SetNamedValue(
		    L"driverImagePathResolution",
		    GetJsonResolutionObject(
		        L"unavailable",
		        {.severity = DiagnosticSeverity::Info,
		         .code = L"wfp_callout_driver_image_path_unavailable",
		         .message = L"The driver's image path could not be resolved.",
		         .operation = operation,
		         .subject = JsonSubject({{L"driverName", String(group.driverName)}}),
		         .error = DiagnosticError::Of(error)}));
	}
	entry.SetNamedValue(
	    L"calloutIds",
	    ToJsonArray(
	        group.calloutIds,
	        [](uint32_t calloutId)
	        {
		        return JsonCount(calloutId);
	        }));
	entry.SetNamedValue(
	    L"calloutNames",
	    ToJsonArray(
	        group.calloutNames,
	        [](const std::wstring& name)
	        {
		        return String(name);
	        }));
	return entry;
}

JsonObject
GetJsonWfpSublayerObject(const WfpSublayerEntry& sublayer)
{
	JsonObject entry;
	entry.SetNamedValue(L"sublayerKey", String(GuidToString(sublayer.details.subLayerKey)));
	entry.SetNamedValue(L"displayName", String(sublayer.details.displayName));
	entry.SetNamedValue(L"description", String(sublayer.details.description));
	entry.SetNamedValue(L"symbolicName", JsonNullIfEmpty(sublayer.symbolicName));
	entry.SetNamedValue(L"weight", JsonCount(sublayer.details.weight));
	entry.SetNamedValue(L"toolClassification", String(GetWfpToolClassification(IsThirdParty(sublayer))));
	entry.SetNamedValue(L"filterCount", JsonCount(sublayer.details.filterCount));
	entry.SetNamedValue(L"disabledFilterCount", JsonCount(sublayer.details.disabledFilterCount));
	entry.SetNamedValue(L"persistentFilterCount", JsonCount(sublayer.details.persistentFilterCount));
	return entry;
}

JsonObject
GetJsonWfpProviderObject(const WfpProviderEntry& provider)
{
	JsonObject entry;
	entry.SetNamedValue(L"providerKey", String(GuidToString(provider.details.providerKey)));
	entry.SetNamedValue(L"displayName", String(provider.details.displayName));
	entry.SetNamedValue(L"serviceName", JsonNullIfEmpty(provider.details.serviceName));
	entry.SetNamedValue(L"symbolicName", JsonNullIfEmpty(provider.symbolicName));
	entry.SetNamedValue(L"toolClassification", String(GetWfpToolClassification(IsThirdParty(provider))));
	entry.SetNamedValue(L"filterCount", JsonCount(provider.details.filterCount));
	entry.SetNamedValue(L"disabledFilterCount", JsonCount(provider.details.disabledFilterCount));
	entry.SetNamedValue(L"persistentFilterCount", JsonCount(provider.details.persistentFilterCount));
	return entry;
}

// weight descending, then key, so the JSON order does not depend on the enumeration order
std::vector<const WfpSublayerEntry*>
GetWfpSublayersInJsonOrder(const std::vector<WfpSublayerEntry>& sublayers)
{
	std::vector<std::pair<std::wstring, const WfpSublayerEntry*>> keyed;
	keyed.reserve(sublayers.size());
	for (const auto& sublayer : sublayers)
	{
		keyed.emplace_back(GuidToString(sublayer.details.subLayerKey), &sublayer);
	}
	std::ranges::sort(
	    keyed,
	    [](const auto& lhs, const auto& rhs)
	    {
		    if (lhs.second->details.weight != rhs.second->details.weight)
		    {
			    return lhs.second->details.weight > rhs.second->details.weight;
		    }
		    return lhs.first < rhs.first;
	    });

	std::vector<const WfpSublayerEntry*> ordered;
	ordered.reserve(keyed.size());
	for (const auto& entry : keyed)
	{
		ordered.push_back(entry.second);
	}
	return ordered;
}

// built-in first, then display name, then key, so the JSON order does not depend on the enumeration order
std::vector<const WfpProviderEntry*>
GetWfpProvidersInJsonOrder(const std::vector<WfpProviderEntry>& providers)
{
	std::vector<std::pair<std::wstring, const WfpProviderEntry*>> keyed;
	keyed.reserve(providers.size());
	for (const auto& provider : providers)
	{
		keyed.emplace_back(GuidToString(provider.details.providerKey), &provider);
	}
	std::ranges::sort(
	    keyed,
	    [](const auto& lhs, const auto& rhs)
	    {
		    const auto& left = lhs.second->details;
		    const auto& right = rhs.second->details;
		    if (left.is_third_party_provider != right.is_third_party_provider)
		    {
			    return !left.is_third_party_provider;
		    }
		    if (left.displayName != right.displayName)
		    {
			    return left.displayName < right.displayName;
		    }
		    return lhs.first < rhs.first;
	    });

	std::vector<const WfpProviderEntry*> ordered;
	ordered.reserve(keyed.size());
	for (const auto& entry : keyed)
	{
		ordered.push_back(entry.second);
	}
	return ordered;
}

// collection start: nothing of the object type was collected when a step before enumeration failed
bool
IsWfpCollectionStartStep(WfpLoadStep step) noexcept
{
	return step == WfpLoadStep::OpenEngine || step == WfpLoadStep::CreateEnumHandle;
}

//
// WfpLoadFailed
//
// The collection diagnostic of a WFP object type whose load failed. subject.inventory says whether
// none of the objects were collected (unavailable: the load failed at collection start) or some data is
// missing (incomplete: enumeration stopped early, or the callout driver names could not be read).
//
// Parameters:
//   objectType [in] - "callouts", "sublayers", "providers" or "filters"
//   load       [in] - the failed load
//
// Returns:
//   An error diagnostic: wfp_access_denied for access denied at collection start,
//   wfp_callout_driver_names_unavailable for the driver-name step, else wfp_object_enumeration_failed.
//
JsonDiagnostic
WfpLoadFailed(PCWSTR objectType, const WfpObjectLoadResult& load)
{
	const bool atStart = IsWfpCollectionStartStep(load.step);
	PCWSTR code{L"wfp_object_enumeration_failed"};
	std::wstring message;
	if (atStart && load.error == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED))
	{
		code = L"wfp_access_denied";
		message =
		    std::format(L"Access was denied when collection of the WFP {} started; none were collected.", objectType);
	}
	else if (load.step == WfpLoadStep::ReadDriverNames)
	{
		code = L"wfp_callout_driver_names_unavailable";
		message =
		    L"The callout driver names could not be read; every callout was collected, but none has a driver name.";
	}
	else if (atStart)
	{
		message = std::format(L"Collection of the WFP {} failed before any were collected.", objectType);
	}
	else
	{
		message = std::format(
		    L"Collection of the WFP {} stopped early; only those collected before the failure are reported.",
		    objectType);
	}

	return {
	    .severity = DiagnosticSeverity::Error,
	    .code = code,
	    .message = std::move(message),
	    .operation = GetWfpLoadOperation(load),
	    .subject = JsonSubject(
	        {{L"objectType", String(objectType)}, {L"inventory", String(atStart ? L"unavailable" : L"incomplete")}}),
	    .error = DiagnosticError::Of(load.error)};
}

// a filter whose callout is not in the collected inventory
JsonDiagnostic
ReferencedCalloutUnresolved(const WfpUnresolvedCalloutReference& reference, bool calloutInventoryComplete)
{
	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = calloutInventoryComplete ? L"referenced_callout_not_found" : L"referenced_callout_not_collected",
	    .message =
	        calloutInventoryComplete
	            ? L"A filter references a callout not found in the collected inventory."
	            : L"A filter references a callout that was not collected; the callout inventory is incomplete, so the "
	              L"callout may exist.",
	    .operation = L"resolve_callout",
	    .subject = JsonSubject(
	        {{L"filterId", String(std::to_wstring(reference.filterId))},
	         {L"filterKey", String(GuidToString(reference.filterKey))},
	         {L"filterName", String(reference.filterName)},
	         {L"calloutKey", String(GuidToString(reference.calloutKey))},
	         {L"enabled", JsonValue::CreateBooleanValue(!reference.disabled)}}),
	    .error = DiagnosticError::Null()};
}

//
// GetJsonWfpCollectionObject
//
// Builds data.collection: an error diagnostic per failed loader (callouts, sublayers, providers, filters), then
// a warning per filter whose callout was not collected, in filter order.
//
// Parameters:
//   analysis [in] - the WFP analysis
//
// Returns:
//   The collection object. Its status is failed when every object type failed at collection start, so nothing
//   at all was collected, whatever the reason; partial when any loader failed after some data was collected;
//   else completed. Warnings do not change the status.
//
JsonObject
GetJsonWfpCollectionObject(const WfpAnalysisResult& analysis)
{
	const std::pair<PCWSTR, const WfpObjectLoadResult*> loads[]{
	    {L"callouts", &analysis.loadResults.callouts},
	    {L"sublayers", &analysis.loadResults.sublayers},
	    {L"providers", &analysis.loadResults.providers},
	    {L"filters", &analysis.loadResults.filters},
	};

	JsonArray diagnostics;
	bool anyFailed = false;
	bool allUnavailable = true;
	for (const auto& [objectType, load] : loads)
	{
		if (SUCCEEDED(load->error))
		{
			allUnavailable = false;
			continue;
		}

		anyFailed = true;
		allUnavailable = allUnavailable && IsWfpCollectionStartStep(load->step);
		diagnostics.Append(WfpLoadFailed(objectType, *load).ToJson());
	}

	for (const auto& reference : analysis.unresolvedCalloutReferences)
	{
		diagnostics.Append(ReferencedCalloutUnresolved(reference, analysis.calloutInventoryComplete).ToJson());
	}

	JsonObject collection;
	SetJsonStatus(
	    collection,
	    anyFailed && allUnavailable ? JsonStatus::Failed
	    : anyFailed                 ? JsonStatus::Partial
	                                : JsonStatus::Completed);
	collection.SetNamedValue(L"diagnostics", diagnostics);
	return collection;
}

JsonObject
GetJsonWfpSummaryObject(
    const WfpAnalysisResult& analysis,
    const std::vector<const WfpSublayerEntry*>& sublayersInJsonOrder,
    const std::vector<const WfpProviderEntry*>& providersInJsonOrder)
{
	JsonArray thirdPartyCallouts;
	for (const auto& callout : analysis.callouts)
	{
		if (IsThirdParty(callout))
		{
			thirdPartyCallouts.Append(GetJsonWfpCalloutObject(callout, false));
		}
	}

	JsonArray thirdPartyCalloutDrivers;
	for (const auto& group : analysis.thirdPartyCalloutDrivers)
	{
		thirdPartyCalloutDrivers.Append(GetJsonWfpCalloutDriverGroupObject(group));
	}

	JsonArray thirdPartySublayers;
	for (const auto* sublayer : sublayersInJsonOrder)
	{
		if (IsThirdParty(*sublayer))
		{
			JsonObject entry;
			entry.SetNamedValue(L"sublayerKey", String(GuidToString(sublayer->details.subLayerKey)));
			entry.SetNamedValue(L"displayName", String(sublayer->details.displayName));
			entry.SetNamedValue(L"weight", JsonCount(sublayer->details.weight));
			thirdPartySublayers.Append(entry);
		}
	}

	JsonArray thirdPartyProviders;
	for (const auto* provider : providersInJsonOrder)
	{
		if (IsThirdParty(*provider))
		{
			JsonObject entry;
			entry.SetNamedValue(L"providerKey", String(GuidToString(provider->details.providerKey)));
			entry.SetNamedValue(L"displayName", String(provider->details.displayName));
			entry.SetNamedValue(L"serviceName", JsonNullIfEmpty(provider->details.serviceName));
			thirdPartyProviders.Append(entry);
		}
	}

	JsonArray filters;
	for (const auto& filter : analysis.thirdPartyCalloutFilters)
	{
		JsonObject entry;
		entry.SetNamedValue(L"filterId", String(std::to_wstring(filter.filterId)));
		entry.SetNamedValue(L"filterKey", String(GuidToString(filter.filterKey)));
		entry.SetNamedValue(L"name", String(filter.name));
		entry.SetNamedValue(L"layerKey", String(GuidToString(filter.layerKey)));
		entry.SetNamedValue(L"layerName", String(winrt::to_hstring(filter.layerName)));
		entry.SetNamedValue(L"sublayerKey", String(GuidToString(filter.subLayerKey)));
		entry.SetNamedValue(L"sublayerName", JsonNullable(filter.sublayerName));
		entry.SetNamedValue(L"calloutKey", String(GuidToString(filter.calloutKey)));
		entry.SetNamedValue(L"enabled", JsonValue::CreateBooleanValue(!filter.disabled));
		filters.Append(entry);
	}

	JsonObject summary;
	summary.SetNamedValue(L"calloutCount", JsonCount(analysis.callouts.size()));
	summary.SetNamedValue(L"thirdPartyCalloutCount", JsonCount(analysis.thirdPartyCalloutCount));
	summary.SetNamedValue(L"sublayerCount", JsonCount(analysis.sublayers.size()));
	summary.SetNamedValue(L"thirdPartySublayerCount", JsonCount(analysis.thirdPartySublayerCount));
	summary.SetNamedValue(L"providerCount", JsonCount(analysis.providers.size()));
	summary.SetNamedValue(L"thirdPartyProviderCount", JsonCount(analysis.thirdPartyProviderCount));
	summary.SetNamedValue(L"filterCount", JsonCount(analysis.filterCount));
	summary.SetNamedValue(L"disabledFilterCount", JsonCount(analysis.disabledFilterCount));
	summary.SetNamedValue(L"persistentFilterCount", JsonCount(analysis.persistentFilterCount));
	summary.SetNamedValue(L"enabledCalloutFilterCount", JsonCount(analysis.enabledCalloutFilterCount));
	summary.SetNamedValue(
	    L"thirdPartyEnabledCalloutFilterCount",
	    JsonCount(analysis.thirdPartyEnabledCalloutFilterCount));
	summary.SetNamedValue(L"disabledCalloutFilterCount", JsonCount(analysis.disabledCalloutFilterCount));
	summary.SetNamedValue(
	    L"thirdPartyDisabledCalloutFilterCount",
	    JsonCount(analysis.thirdPartyDisabledCalloutFilterCount));
	summary.SetNamedValue(L"thirdPartyCallouts", thirdPartyCallouts);
	summary.SetNamedValue(L"thirdPartyCalloutDrivers", thirdPartyCalloutDrivers);
	summary.SetNamedValue(L"thirdPartySublayers", thirdPartySublayers);
	summary.SetNamedValue(L"thirdPartyProviders", thirdPartyProviders);
	summary.SetNamedValue(L"filters", filters);
	return summary;
}
} // namespace

void
StartWfpAnalysisJson()
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	JsonReport::Active().Result(JsonCommand::AnalyzeWfp);
}

void
RecordWfpAnalysisFailure(HRESULT error, PCWSTR operation, std::wstring_view message)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	auto& report = JsonReport::Active();
	report.FailResult(JsonCommand::AnalyzeWfp);
	report.Result(JsonCommand::AnalyzeWfp)
	    .GetNamedArray(L"diagnostics")
	    .Append(
	        JsonDiagnostic{
	            .severity = DiagnosticSeverity::Error,
	            .code = L"firewall_admin_access_denied",
	            .message = std::wstring{message},
	            .operation = operation,
	            .subject = JsonSubject({{L"property", String(L"firewallPolicy")}}),
	            .error = DiagnosticError::Of(error)}
	            .ToJson());
}

//
// WriteWfpAnalysisJson
//
// Writes the analyze_wfp result's data from the analysis the console also prints from. The data object is
// built completely before it replaces the result's empty data, so an exception leaves the data empty, and
// JsonReport::Finish makes the result failed (JsonResultCollectedData) rather than completed with half the data.
//
// Parameters:
//   analysis [in] - the WFP analysis
//   verbose  [in] - adds callouts, sublayers, providers and filtersWithoutProviderCount; they are absent otherwise
//
void
WriteWfpAnalysisJson(const WfpAnalysisResult& analysis, bool verbose)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto sublayersInJsonOrder = GetWfpSublayersInJsonOrder(analysis.sublayers);
	const auto providersInJsonOrder = GetWfpProvidersInJsonOrder(analysis.providers);

	const auto collection = GetJsonWfpCollectionObject(analysis);
	const bool collectionFailed = TryGetJsonStatus(collection) == JsonStatus::Failed;

	JsonObject data;
	data.SetNamedValue(L"collection", collection);
	data.SetNamedValue(L"summary", GetJsonWfpSummaryObject(analysis, sublayersInJsonOrder, providersInJsonOrder));
	if (verbose)
	{
		data.SetNamedValue(
		    L"callouts",
		    ToJsonArray(
		        analysis.callouts,
		        [](const WfpCalloutEntry& callout)
		        {
			        return GetJsonWfpCalloutObject(callout, true);
		        }));
		data.SetNamedValue(
		    L"sublayers",
		    ToJsonArray(
		        sublayersInJsonOrder,
		        [](const WfpSublayerEntry* sublayer)
		        {
			        return GetJsonWfpSublayerObject(*sublayer);
		        }));
		data.SetNamedValue(
		    L"providers",
		    ToJsonArray(
		        providersInJsonOrder,
		        [](const WfpProviderEntry* provider)
		        {
			        return GetJsonWfpProviderObject(*provider);
		        }));
		data.SetNamedValue(L"filtersWithoutProviderCount", JsonCount(analysis.filtersWithoutProviderCount));
	}

	auto& report = JsonReport::Active();
	report.Result(JsonCommand::AnalyzeWfp).SetNamedValue(L"data", data);
	if (collectionFailed)
	{
		report.FailResult(JsonCommand::AnalyzeWfp);
	}
}

