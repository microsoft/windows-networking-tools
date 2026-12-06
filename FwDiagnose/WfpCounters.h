// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// ReSharper disable CppInconsistentNaming
// ReSharper disable IdentifierTypo
#pragma once
#include <cstdint>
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
};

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
	std::wstring name{};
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
std::wstring
PrintCallout(const CalloutDetails& callout);
std::wstring
PrintCallout(const GUID& calloutKey);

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
