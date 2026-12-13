// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <Windows.h>

#include "AnalysisOutput.h"
#include "WfpCounters.h"

// one callout, with the referencing-filter counts AnalyzeWfp computed
struct WfpCalloutEntry
{
	GUID calloutKey{};
	uint32_t calloutId{};
	GUID layerKey{};
	// CalloutDetails::layer (FwpmLayerToString at load)
	std::string layerName;
	// CalloutDetails::name as loaded (empty for a null or an empty name); the JSON reads it
	std::wstring name;
	// GetCalloutConsoleName: "(no name)" for a null name, else name; the console reads it
	std::wstring consoleName;
	// GetInternalCalloutString; empty when the callout has none
	std::wstring symbolicName;
	// empty when the ETW rundown did not report one
	std::wstring driverName;
	// PrintCallout(const CalloutDetails&), for the verbose per-layer list
	std::wstring consoleText;
	// !IsBuiltInCalloutKey(calloutKey), not CalloutDetails::is_third_party_callout
	bool isThirdParty{};
	uint64_t enabledFilterCount{};
	uint64_t disabledFilterCount{};
};

// a filter that invokes a third-party callout
struct WfpCalloutFilterEntry
{
	UINT64 filterId{};
	GUID filterKey{};
	std::wstring name;
	GUID layerKey{};
	// FwpmLayerToString(layerKey)
	std::string layerName;
	GUID subLayerKey{};
	// displayName of the first sublayer with that key; nullopt when no collected sublayer has it
	std::optional<std::wstring> sublayerName;
	GUID calloutKey{};
	bool disabled{};
};

// a filter whose callout is not in the collected callouts
struct WfpUnresolvedCalloutReference
{
	UINT64 filterId{};
	GUID filterKey{};
	std::wstring filterName;
	GUID calloutKey{};
	bool disabled{};
};

struct WfpSublayerEntry
{
	SubLayerDetails details;
	// GetBuiltInSublayerName, or empty
	std::wstring symbolicName;
	// SublayerToString
	std::wstring consoleText;
};

struct WfpProviderEntry
{
	ProviderDetails details;
	// GetBuiltInProviderName, or empty
	std::wstring symbolicName;
	// ProviderToString
	std::wstring consoleText;
};

// whether the entry is third-party; the console and the JSON report both filter by this
inline bool
IsThirdParty(const WfpCalloutEntry& callout) noexcept
{
	return callout.isThirdParty;
}

inline bool
IsThirdParty(const WfpSublayerEntry& sublayer) noexcept
{
	return sublayer.details.is_third_party_sublayer;
}

inline bool
IsThirdParty(const WfpProviderEntry& provider) noexcept
{
	return provider.details.is_third_party_provider;
}

// the load result of each WFP object type
struct WfpLoadResults
{
	WfpObjectLoadResult callouts;
	WfpObjectLoadResult sublayers;
	WfpObjectLoadResult providers;
	WfpObjectLoadResult filters;
};

struct WfpAnalysisResult
{
	WfpLoadResults loadResults;
	// true unless the callout loader failed before enumeration finished (a driver-name failure keeps it true)
	bool calloutInventoryComplete{true};
	// enabled filter count descending, then GuidToString(calloutKey)
	std::vector<WfpCalloutEntry> callouts;
	// input (load) order
	std::vector<WfpSublayerEntry> sublayers;
	// total of the three filter counts descending (the console's per-sublayer filter counts)
	std::vector<WfpSublayerEntry> sublayersByFilterCount;
	// input (load) order
	std::vector<WfpProviderEntry> providers;
	// total of the three filter counts descending (the console's per-provider filter counts)
	std::vector<WfpProviderEntry> providersByFilterCount;
	// third-party members of callouts, sublayers and providers (IsThirdParty)
	size_t thirdPartyCalloutCount{};
	size_t thirdPartySublayerCount{};
	size_t thirdPartyProviderCount{};
	size_t filterCount{};
	size_t disabledFilterCount{};
	size_t persistentFilterCount{};
	size_t filtersWithoutProviderCount{};
	uint64_t enabledCalloutFilterCount{};
	uint64_t thirdPartyEnabledCalloutFilterCount{};
	uint64_t disabledCalloutFilterCount{};
	uint64_t thirdPartyDisabledCalloutFilterCount{};
	// filter ID, then filter key
	std::vector<WfpCalloutFilterEntry> thirdPartyCalloutFilters;
	// filter ID, then filter key
	std::vector<WfpUnresolvedCalloutReference> unresolvedCalloutReferences;
};

// The vectors are the collected WFP objects; none is modified. The result does not depend on the order of the
// callouts or the filters. Sublayers and providers keep their input order, which the console prints.
WfpAnalysisResult
AnalyzeWfp(
    const std::vector<CalloutDetails>& callouts,
    const std::vector<SubLayerDetails>& sublayers,
    const std::vector<ProviderDetails>& providers,
    const std::vector<FilterDetails>& filters,
    const WfpLoadResults& loadResults);

// the -analyze-wfp console text, one element per printf call the text used to be printed with
std::vector<std::wstring>
GetWfpAnalysisConsoleLines(const WfpAnalysisResult& analysis, AnalysisOutput output);
