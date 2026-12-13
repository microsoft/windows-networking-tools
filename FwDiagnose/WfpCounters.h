// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// ReSharper disable CppInconsistentNaming
// ReSharper disable IdentifierTypo
#pragma once
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

#include <windows.h>
#include <objbase.h>
#include <fwpmu.h>

#include "FwDiagnose.h"
#include "NormalizedString.h"

#include <wil/resource.h>

bool
InitializeWfpPerfCounters() noexcept;
uint64_t
ReadWfpPerfCounters();

void
OutputWfpDetails();

HANDLE
GetFwpmEngineHandle();
uint32_t
SortedLayerRelativePriority(const GUID& layer) noexcept;
std::string
FwpmLayerToString(const GUID& layerGuid);

// the step a WFP loader was in; meaningful only when the load failed
enum class WfpLoadStep : uint8_t
{
	// GetFwpmEngineHandle (FwpmEngineOpen0)
	OpenEngine,
	// Fwpm*CreateEnumHandle0
	CreateEnumHandle,
	// Fwpm*Enum0 pages and copying the entries (callouts: also classifying and sorting them)
	Enumerate,
	// callouts only: the ETW rundown, after every callout was enumerated and classified
	ReadDriverNames,
};

// how the last load of one WFP object type ended
struct WfpObjectLoadResult
{
	HRESULT error{S_OK};
	WfpLoadStep step{WfpLoadStep::OpenEngine};
	// the API that failed (a static literal); nullptr when the failure was not an API's (for example std::bad_alloc)
	PCWSTR operation{};
};

//
// GetWfpLoadOperation
//
// The operation a failed WFP load reports, in its JSON diagnostic and on the console.
//
// Parameters:
//   load [in] - the failed load
//
// Returns:
//   The API that failed, or, when no API failed, the snake_case name of the step the load was in.
//
inline PCWSTR
GetWfpLoadOperation(const WfpObjectLoadResult& load) noexcept
{
	if (load.operation)
	{
		return load.operation;
	}
	switch (load.step)
	{
	case WfpLoadStep::OpenEngine:
		return L"open_wfp_engine";
	case WfpLoadStep::CreateEnumHandle:
		return L"create_wfp_enum_handle";
	case WfpLoadStep::Enumerate:
		return L"enumerate_wfp_objects";
	case WfpLoadStep::ReadDriverNames:
		return L"read_callout_driver_names";
	}
	return L"enumerate_wfp_objects";
}

//
// PrintWfpLoadFailure
//
// Prints why a WFP load failed: "*** Reading the WFP <objectType> failed: <operation> failed (0x........)", with the
// same operation as the JSON diagnostic.
//
// Parameters:
//   objectType [in] - "callouts", "sublayers", "providers" or "filters"
//   load       [in] - the failed load
//
inline void
PrintWfpLoadFailure(PCSTR objectType, const WfpObjectLoadResult& load) noexcept
{
	std::printf(
	    "*** Reading the WFP %s failed: %ls failed (0x%08X)\n",
	    objectType,
	    GetWfpLoadOperation(load),
	    static_cast<uint32_t>(load.error));
}

// GetFwpmEngineHandle, recording FwpmEngineOpen0 as the load's operation when it throws
inline HANDLE
GetFwpmEngineHandle(WfpObjectLoadResult& load)
{
	load.step = WfpLoadStep::OpenEngine;
	load.operation = FW_API(FwpmEngineOpen0);
	const auto engineHandle = GetFwpmEngineHandle();
	load.operation = nullptr;
	return engineHandle;
}

struct FilterDetails
{
	GUID filterKey;
	UINT64 filterId;

	GUID layerKey;
	GUID subLayerKey;

	NormalizedString name;
	std::wstring description;
	UINT32 flags;

	uint64_t weight;
	uint64_t effectiveWeight;

	std::optional<GUID> providerKey;
	std::vector<uint8_t> providerData;

	UINT32 numFilterConditions;
	std::vector<FWPM_FILTER_CONDITION0> filterConditions;

	// not deep copying filter conditions

	FWPM_ACTION0 action_type;

	[[nodiscard]] bool
	IsDisabled() const noexcept
	{
		return (flags & FWPM_FILTER_FLAG_DISABLED) != 0;
	}

	[[nodiscard]] bool
	IsPersistent() const noexcept
	{
		return (flags & FWPM_FILTER_FLAG_PERSISTENT) != 0;
	}

	[[nodiscard]] bool
	InvokesCallout() const noexcept
	{
		return (action_type.type & FWP_ACTION_FLAG_CALLOUT) != 0;
	}

	[[nodiscard]] bool
	InvokesCallout(const GUID& calloutKey) const noexcept
	{
		if ((action_type.type & FWP_ACTION_FLAG_CALLOUT) == 0)
		{
			return false;
		}
		return action_type.calloutKey == calloutKey;
	}
};

void
LoadWfpFilters() noexcept;
// S_OK, or why the last LoadWfpFilters could not read every filter
HRESULT
WfpFiltersLoadResult() noexcept;
WfpObjectLoadResult
GetWfpFiltersLoadResult() noexcept;
const std::vector<FilterDetails>&
ReadWfpFilters() noexcept;

void
UpdateCalloutsByFilterCounts() noexcept;

const std::vector<FilterDetails>&
SortFilterDetailsByFilterId();
const FilterDetails&
FindFilterByFilterId(UINT64 filter_id);

const std::vector<FilterDetails>&
SortFilterDetailsByName();
size_t
CountFiltersByName(const NormalizedString& rule_name);
size_t
CountFilterConditionsByName(const NormalizedString& rule_name);

// callout support
struct CalloutDetails
{
	GUID callout_key{};
	GUID applicable_layer{};
	uint32_t callout_id{};

	std::string layer{};
	// the name as loaded: empty for a null name and for an empty name
	std::wstring name{};
	// true when the loaded name was null; the console shows "(no name)" for it (GetCalloutConsoleName)
	bool name_is_null{false};
	std::wstring description{};
	std::wstring driver_name{};

	uint64_t referenced_by_filter_count_enabled{};
	uint64_t referenced_by_filter_count_disabled{};
	bool is_third_party_callout{false};
	bool name_is_non_ascii_string{true};
};

void
LoadWfpCallouts() noexcept;
WfpObjectLoadResult
GetWfpCalloutsLoadResult() noexcept;
std::vector<CalloutDetails>&
ReadWfpCallouts() noexcept;
void
WriteThirdPartyCalloutDetails() noexcept;

const std::vector<CalloutDetails>&
SortCalloutsByFilterCounts();

void
TemporarilyRemoveWfpCalloutFilters();

// true when the key is a built-in callout or a firewall plumber callout; the rule the callout loader classifies by
bool
IsBuiltInCalloutKey(const GUID& calloutKey);
std::wstring
GetInternalCalloutString(const CalloutDetails& callout);
// the callout name the console shows: "(no name)" for a null name, else the name as loaded
std::wstring
GetCalloutConsoleName(const CalloutDetails& callout);
std::wstring
PrintCallout(const CalloutDetails& callout);
std::wstring
PrintCallout(const GUID& calloutKey);

// the third-party callout names of one callout driver, as -remove-callouts lists them
struct CalloutDriverNames
{
	NormalizedString driver_name;
	std::vector<NormalizedString> callout_names;
};

// groups the third-party callouts by driver name, de-duplicating the callout names within a driver; a non-empty
// specificDriverName keeps only the drivers whose name contains it
std::vector<CalloutDriverNames>
GroupThirdPartyCalloutsByDriver(const std::vector<CalloutDetails>& callouts, const std::wstring& specificDriverName);

// sublayer support
struct SubLayerDetails
{
	GUID subLayerKey{};
	std::wstring displayName{};
	std::wstring description{};
	size_t filterCount{};
	size_t disabledFilterCount{};
	size_t persistentFilterCount{};
	uint16_t weight{};
	bool is_third_party_sublayer{false};
};

void
LoadWfpSubLayers() noexcept;
WfpObjectLoadResult
GetWfpSubLayersLoadResult() noexcept;
const std::vector<SubLayerDetails>&
ReadWfpSubLayers() noexcept;
void
ResetSubLayerFilterCounts() noexcept;

SubLayerDetails&
FindSublayer(const GUID& subLayerKey);
std::wstring
SublayerToString(const SubLayerDetails& sublayer);
std::wstring
SublayerToSimpleString(const SubLayerDetails& sublayer);
// the symbolic name of a built-in sublayer, or nullptr when the key is not a built-in sublayer
PCWSTR
GetBuiltInSublayerName(const GUID& subLayerKey) noexcept;

// providers support
struct ProviderDetails
{
	GUID providerKey{};
	std::wstring displayName{};
	std::wstring serviceName{};
	size_t filterCount{};
	size_t disabledFilterCount{};
	size_t persistentFilterCount{};
	bool is_third_party_provider{false};
};

void
LoadWfpProviders() noexcept;
WfpObjectLoadResult
GetWfpProvidersLoadResult() noexcept;
const std::vector<ProviderDetails>&
ReadWfpProviders() noexcept;
void
ResetProviderFilterCounts() noexcept;

ProviderDetails&
FindProvider(const GUID& providerKey);
std::wstring
ProviderToString(const ProviderDetails& provider);
// the symbolic name of a built-in provider, or nullptr when the key is not a built-in provider
PCWSTR
GetBuiltInProviderName(const GUID& providerKey) noexcept;
