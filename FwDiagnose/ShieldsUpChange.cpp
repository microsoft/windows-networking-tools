// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ShieldsUpChange.h"

#include <format>

#include "NormalizedString.h"

std::string
GetFirewallProfileConsoleName(uint32_t profileBitmask)
{
	std::string result;
	if (profileBitmask & NET_FW_PROFILE2_DOMAIN)
	{
		result += "Domain ";
	}
	if (profileBitmask & NET_FW_PROFILE2_PRIVATE)
	{
		result += "Private ";
	}
	if (profileBitmask & NET_FW_PROFILE2_PUBLIC)
	{
		result += "Public ";
	}

	if (result.empty())
	{
		return "<No Profiles>";
	}

	// trim trailing space
	result.pop_back();
	return result;
}

std::wstring
GetFirewallProfileEnabledConsoleText(const std::optional<int32_t>& enabled)
{
	if (!enabled.has_value())
	{
		return L"Unavailable";
	}

	switch (*enabled)
	{
	case 0:
		return L"Off";
	case 1:
		return L"On";
	case 2:
		return L"Not Configured";
	default:
		return std::format(L"<Unknown Enabled value: {}>", *enabled);
	}
}

//
// ApplyShieldsUpChange
//
// Sets BlockAllInboundTraffic for each profile and records each outcome. The result's observations are all
// NotCollected; GetShieldsUpChangeResult adds them from the readback.
//
// Parameters:
//   profiles    [in] - the target profiles, in the order to set them
//   enabled     [in] - the requested Shields-Up state
//   policyError [in] - the HRESULT of creating the INetFwPolicy2 object; when it failed, no profile is set
//   setter      [in] - sets one profile; called once per profile, in order, only when policyError succeeded
//
// Returns:
//   The requested state and one outcome per profile, in input order.
//
ShieldsUpChangeResult
ApplyShieldsUpChange(
    const std::vector<NET_FW_PROFILE_TYPE2>& profiles,
    bool enabled,
    HRESULT policyError,
    const SetBlockAllInboundTrafficFunction& setter)
{
	ShieldsUpChangeResult change{.requestedState = enabled, .profiles = {}};
	change.profiles.reserve(profiles.size());
	for (const auto profile : profiles)
	{
		const bool policyCreated = SUCCEEDED(policyError);
		const HRESULT error = policyCreated ? setter(profile, enabled) : policyError;
		change.profiles.push_back(
		    {.profile = profile,
		     .setStatus = SUCCEEDED(error) ? ShieldsUpSetStatus::Succeeded : ShieldsUpSetStatus::Failed,
		     .operation =
		         policyCreated ? ShieldsUpSetOperation::PutBlockAllInboundTraffic : ShieldsUpSetOperation::CreatePolicy,
		     .error = error,
		     .observedState = std::nullopt,
		     .observation = ShieldsUpObservation::NotCollected});
	}
	return change;
}

std::vector<std::wstring>
GetShieldsUpChangeConsoleLines(const ShieldsUpChangeResult& change)
{
	std::vector<std::wstring> lines;
	lines.reserve(change.profiles.size());
	for (const auto& profile : change.profiles)
	{
		const auto name = GetFirewallProfileConsoleName(profile.profile);
		if (profile.setStatus == ShieldsUpSetStatus::Succeeded)
		{
			lines.push_back(
			    std::format(
			        L" ** Successfully set BlockAllInboundTraffic to {} for profile {}\n",
			        change.requestedState ? L"true" : L"false",
			        std::wstring(name.begin(), name.end())));
		}
		else
		{
			lines.push_back(std::format(
			    L" ** Failed to set BlockAllInboundTraffic for profile {}: {} failed (0x{:08X}) **\n",
			    std::wstring(name.begin(), name.end()),
			    ShieldsUpSetOperationName(profile.operation),
			    static_cast<uint32_t>(profile.error)));
		}
	}
	return lines;
}

ShieldsUpChangeResult
GetShieldsUpChangeResult(const ShieldsUpChangeResult& change, const std::vector<FirewallProfileData>& readback)
{
	auto result = change;
	for (auto& profile : result.profiles)
	{
		// the console names are ASCII
		const auto consoleName = GetFirewallProfileConsoleName(profile.profile);
		const std::wstring name(consoleName.begin(), consoleName.end());

		profile.observedState = std::nullopt;
		profile.observation = ShieldsUpObservation::NotCollected;
		for (const auto& record : readback)
		{
			if (record.name.has_value() && NormalizedString::StringCompare(record.name->c_str(), name.c_str()) == 0)
			{
				profile.observedState = record.blockAllInboundTraffic;
				profile.observation = record.blockAllInboundTraffic.has_value() ? ShieldsUpObservation::Observed
				                                                                : ShieldsUpObservation::Unavailable;
				break;
			}
		}
	}
	return result;
}
