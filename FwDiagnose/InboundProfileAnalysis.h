// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <Windows.h>

#include "AnalysisOutput.h"
#include "NormalizedFirewallRule.h"

// the inbound profile groups, in console order
enum class InboundProfileClassification : uint8_t
{
	PrivateOnly,
	IncludesDomain,
	IncludesPublic,
	EquivalentToPublic
};
inline constexpr size_t InboundProfileClassificationCount = 4;

// what an inbound rule targets, in console order; a rule has the first that applies, in the order
// NT service, System, application, neither
enum class InboundRuleTarget : uint8_t
{
	Application,
	System,
	Service,
	NoApplicationOrService
};
inline constexpr size_t InboundRuleTargetCount = 4;

// a Public rule an equivalent_to_public rule matches
struct InboundPublicMatch
{
	const NormalizedFirewallRule* publicRule{};
	// true when the rules match only because the Local Subnet address keyword was ignored
	bool matchIgnoredLocalSubnet{};
};

struct InboundRuleEntry
{
	const NormalizedFirewallRule* rule{};
	InboundRuleTarget target{};
	// every Public rule the rule matches, ordered by name and then by rule ID; empty outside equivalent_to_public
	std::vector<InboundPublicMatch> matchedPublicRules;
	// the verbose fields, which the console and the JSON report both print
	std::vector<RuleContentField> contents;
};

struct InboundRuleGroup
{
	InboundProfileClassification classification{};
	// ordered by target (console order), then by name, then by rule ID
	std::vector<InboundRuleEntry> rules;
	size_t enabledRuleCount{};
	size_t disabledRuleCount{};
	size_t allowRuleCount{};
	size_t allowBypassRuleCount{};
	// indexed by InboundRuleTarget
	std::array<size_t, InboundRuleTargetCount> targetRuleCounts{};
	size_t localUserRuleCount{};
	// equivalent_to_public only: rules none of whose matches is exact (each match ignored Local Subnet)
	size_t onlyMatchesIgnoredLocalSubnetCount{};

	[[nodiscard]] size_t
	RuleCount() const noexcept
	{
		return rules.size();
	}
};

// The pointers refer to the analyzed rules, which must not be reordered, resized, or destroyed while
// the analysis is in use. The result does not depend on the order of the analyzed rules.
struct InboundProfileAnalysis
{
	// the inbound Allow and Allow-bypass rules analyzed: the sum of the group rule counts
	size_t totalRuleCount{};
	// inbound Allow and Allow-bypass rules not analyzed because an earlier -clean-rules phase deleted them
	size_t excludedDeletedRuleCount{};
	// indexed by InboundProfileClassification
	std::array<InboundRuleGroup, InboundProfileClassificationCount> groups{};

	[[nodiscard]] const InboundRuleGroup&
	Group(InboundProfileClassification classification) const noexcept
	{
		return groups[static_cast<size_t>(classification)];
	}
};

// true for an inbound rule whose action is Allow or Allow-bypass
bool
IsInboundAllowRule(const NormalizedFirewallRule& rule) noexcept;

// the profile group of an inbound rule before matching: PrivateOnly, IncludesDomain, or IncludesPublic
InboundProfileClassification
GetInboundProfileCategory(const NormalizedFirewallRule& rule) noexcept;

InboundRuleTarget
GetInboundRuleTarget(const NormalizedFirewallRule& rule);

InboundProfileAnalysis
AnalyzeInboundProfiles(const std::vector<NormalizedFirewallRule>& rules);

// the explanation of the Equivalent to Public group, printed once inside the first store's inbound section
// that has inbound rules
std::wstring
PrintInboundEquivalenceNote();

std::wstring
PrintInboundProfileAnalysis(
    const InboundProfileAnalysis& analysis, AnalysisOutput output, bool includeEquivalenceNote = false);

// the JSON names: private_only, includes_domain, includes_public, equivalent_to_public
PCWSTR
InboundClassificationJsonName(InboundProfileClassification classification) noexcept;

// the JSON names: application, system, service, no_application_or_service
PCWSTR
InboundRuleTargetJsonName(InboundRuleTarget target) noexcept;
