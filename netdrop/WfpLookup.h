// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <string>

#include <Windows.h>
#include <fwpmtypes.h>

struct FilterLookupDetails
{
	UINT64 filterId{0};
	std::wstring name;
	std::wstring description;
	FWPM_ACTION0 action_type{};
	GUID layerKey{};
	GUID subLayerKey{};

	bool
	InvokesCallout() const noexcept
	{
		return (action_type.type & FWP_ACTION_FLAG_CALLOUT) != 0;
	}
};

struct SubLayerLookupDetails
{
	GUID subLayerKey{};
	std::wstring displayName;
	std::wstring description;
};

HANDLE
GetFwpmEngineHandle();

void
CloseFwpmEngineHandle() noexcept;

FilterLookupDetails
FindFilterByFilterId(UINT64 filterId);

std::wstring
PrintCallout(const GUID& calloutKey);

SubLayerLookupDetails
FindSublayer(const GUID& subLayerKey);

std::wstring
SublayerToSimpleString(const SubLayerLookupDetails& sublayer);
