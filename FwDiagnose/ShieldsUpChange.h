// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include <Windows.h>
#include <icftypes.h>
#include <wil/result_macros.h>

#include "ProfileJsonReport.h"

// sets BlockAllInboundTraffic for one profile and returns the HRESULT, as INetFwPolicy2::put_BlockAllInboundTraffic does
using SetBlockAllInboundTrafficFunction = std::function<HRESULT(NET_FW_PROFILE_TYPE2 profile, bool enabled)>;

enum class ShieldsUpSetStatus : uint8_t
{
	Succeeded,
	Failed
};

// the operation a profile's set outcome comes from
enum class ShieldsUpSetOperation : uint8_t
{
	// the INetFwPolicy2 object could not be created, so no profile was set
	CreatePolicy,
	PutBlockAllInboundTraffic
};

// the API a set operation calls, as the console and the JSON report name it
inline PCWSTR
ShieldsUpSetOperationName(ShieldsUpSetOperation operation)
{
	switch (operation)
	{
	case ShieldsUpSetOperation::CreatePolicy:
		return L"CoCreateInstance(NetFwPolicy2)";
	case ShieldsUpSetOperation::PutBlockAllInboundTraffic:
		return L"INetFwPolicy2::put_BlockAllInboundTraffic";
	}
	THROW_HR_MSG(E_UNEXPECTED, "Unknown Shields Up set operation.");
}

// whether the readback after the change reported the profile's Shields-Up value
enum class ShieldsUpObservation : uint8_t
{
	Observed,
	// the profile was read back, but its Shields-Up value could not be read
	Unavailable,
	// no readback record has the profile's name
	NotCollected
};

struct ShieldsUpProfileChange
{
	// NET_FW_PROFILE2_ALL is not a valid target: the default must be replaced
	NET_FW_PROFILE_TYPE2 profile{NET_FW_PROFILE2_ALL};
	ShieldsUpSetStatus setStatus{ShieldsUpSetStatus::Failed};
	ShieldsUpSetOperation operation{ShieldsUpSetOperation::PutBlockAllInboundTraffic};
	// S_OK when the set succeeded
	HRESULT error{S_OK};
	// has a value only when observation is Observed
	std::optional<bool> observedState;
	ShieldsUpObservation observation{ShieldsUpObservation::NotCollected};
};

struct ShieldsUpChangeResult
{
	bool requestedState{};
	// the target profiles, in GetShieldsUpProfiles() order
	std::vector<ShieldsUpProfileChange> profiles;
};

// the console name of a profile bitmask: "Domain", "Private" and "Public" separated by spaces, or "<No Profiles>"
std::string
GetFirewallProfileConsoleName(uint32_t profileBitmask);

// the console text of a profile's Enabled setting, as the Windows Firewall UI words it
std::wstring
GetFirewallProfileEnabledConsoleText(const std::optional<int32_t>& enabled);

// Sets every profile, in order, through setter. When policyError is a failure, setter is never called and every
// profile is Failed with the CreatePolicy operation and that error. Every observation is NotCollected.
ShieldsUpChangeResult
ApplyShieldsUpChange(
    const std::vector<NET_FW_PROFILE_TYPE2>& profiles,
    bool enabled,
    HRESULT policyError,
    const SetBlockAllInboundTrafficFunction& setter);

// the console set lines, one element per profile, in order
std::vector<std::wstring>
GetShieldsUpChangeConsoleLines(const ShieldsUpChangeResult& change);

// change with each profile's observation taken from the first readback record whose name matches the profile's
// console name (ignoring case); records of profiles that were not targeted are ignored
ShieldsUpChangeResult
GetShieldsUpChangeResult(const ShieldsUpChangeResult& change, const std::vector<FirewallProfileData>& readback);
