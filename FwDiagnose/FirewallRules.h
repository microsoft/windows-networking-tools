// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once
#include <vector>
#include <string>
#include <tuple>
#include "NormalizedFirewallRule.h"
#include "ProfileJsonReport.h"

struct FirewallPolicyObjects
{
	FW_RULE* parent_rule{};

	std::vector<NormalizedFirewallRule> normalizedRules;

	PCSTR store_type_string{};
	FW_STORE_TYPE store_type{};
	HRESULT load_result{E_PENDING};
	// the API whose failure is load_result (a static literal); nullptr when no API failed (not yet loaded, or an
	// exception such as std::bad_alloc)
	PCWSTR load_operation{};

	// remains open until the process exits - -clean-rules deletes rules through it
	FW_POLICY_STORE_HANDLE store_handle{};
};

// the operation a store's failed load reports, on the console and in JSON: the API that failed, or
// load_firewall_rules when no API failed
inline PCWSTR
GetStoreLoadOperation(const FirewallPolicyObjects& policy) noexcept
{
	return policy.load_operation ? policy.load_operation : L"load_firewall_rules";
}

HRESULT
LoadFirewallRules() noexcept;
HRESULT
AnalyzeFirewallRulesReferencingAppPackages();

std::vector<std::tuple<std::string, FW_RULE*, WORD>>
GetRulesWithAppPackages();

// the API HasFirewallAdminAccess calls: its access-denied failure is reported under this name
inline constexpr PCWSTR c_firewallAdminAccessOperation = L"FWOpenPolicyStore";

bool
HasFirewallAdminAccess();

// prints and writes the active firewall profiles; returns the records printed, in print order
std::vector<FirewallProfileData>
ProcessFirewallPolicy(JsonCommand command) noexcept;
void
ProcessFirewallRules();
void
ProcessInboundRules();
void
ProcessShieldsUp();
