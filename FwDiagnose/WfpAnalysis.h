// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <Windows.h>

#include "AnalysisOutput.h"
#include "WfpCounters.h"

// SCM display name and normalized image path of a callout's driver
struct WfpDriverInfo
{
	// nullopt when lookup or @-resource resolution failed
	std::optional<std::wstring> displayName;
	// normalized absolute X:\ path; nullopt when not found (never invented)
	std::optional<std::wstring> imagePath;
	// L"service_config" or L"loaded_driver_list"; nullptr when imagePath is nullopt
	PCWSTR imagePathSource{};
	// L"OpenSCManagerW", L"OpenServiceW", L"QueryServiceConfigW", or L"resolve_display_name"; nullptr on success
	PCWSTR operation{};
	HRESULT error{S_OK};
	// L"QueryServiceConfigW", L"EnumDeviceDrivers", or L"normalize_image_path"; nullptr when imagePath is present
	PCWSTR imagePathOperation{};
	HRESULT imagePathError{S_OK};
};

// third-party callouts grouped by driver, in console order
struct WfpCalloutDriverGroup
{
	// empty when hidden
	std::wstring driverName;
	// default-empty (not looked up) when driverName is empty
	WfpDriverInfo info;
	// distinct raw console names (empty mapped to "(no name)"), sorted by NormalizedString::AlphabeticalCompare
	std::vector<std::wstring> calloutNames;
	// ascending numeric order, deduplicated
	std::vector<uint32_t> calloutIds;
};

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
	// normalized absolute X:\ image path of driverName; nullopt when driverName is empty or not found
	std::optional<std::wstring> driverImagePath;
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
	// third-party callouts grouped by driver, in console order (alphabetical, hidden group last)
	std::vector<WfpCalloutDriverGroup> thirdPartyCalloutDrivers;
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

// extracts the SCM service name from an ETW callout driver name: strips leading "\Driver\" (ASCII case-insensitive),
// else the substring after the last '\', else the full trimmed string
std::wstring
ExtractWfpDriverServiceName(std::wstring_view driverName);

// normalizes a raw SCM lpBinaryPathName or loaded-driver filename to an absolute X:\ path using systemRoot,
// or returns nullopt when the path cannot be normalized (never guesses or checks disk existence)
std::optional<std::wstring>
NormalizeDriverImagePath(std::wstring_view rawPath, std::wstring_view systemRoot);

// overload using GetSystemWindowsDirectoryW as systemRoot
std::optional<std::wstring>
NormalizeDriverImagePath(std::wstring_view rawPath);

// The vectors are the collected WFP objects; none is modified. The result does not depend on the order of the
// callouts or the filters. Sublayers and providers keep their input order, which the console prints.
WfpAnalysisResult
AnalyzeWfp(
    const std::vector<CalloutDetails>& callouts,
    const std::vector<SubLayerDetails>& sublayers,
    const std::vector<ProviderDetails>& providers,
    const std::vector<FilterDetails>& filters,
    const WfpLoadResults& loadResults,
    std::function<WfpDriverInfo(const std::wstring& driverName)> lookupDriverInfo = {});

// the -analyze-wfp console text, one element per printf call the text used to be printed with
std::vector<std::wstring>
GetWfpAnalysisConsoleLines(const WfpAnalysisResult& analysis, AnalysisOutput output);
