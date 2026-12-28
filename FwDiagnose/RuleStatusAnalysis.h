// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstddef>
#include <string>
#include <vector>
#include <Windows.h>

#include "firewall.h"
#include "NormalizedFirewallRule.h"

struct FirewallPolicyObjects;

struct RuleStatusCategory
{
	PCWSTR name;
	std::vector<const NormalizedFirewallRule*> rules;
};

struct RuleStatusCategories
{
	RuleStatusCategory partiallyIgnored{.name = L"partially_ignored", .rules = {}};
	RuleStatusCategory ignored{.name = L"ignored", .rules = {}};
	RuleStatusCategory parsingError{.name = L"parsing_error", .rules = {}};
	RuleStatusCategory semanticError{.name = L"semantic_error", .rules = {}};
	RuleStatusCategory runtimeError{.name = L"runtime_error", .rules = {}};
	RuleStatusCategory unknown{.name = L"unknown", .rules = {}};
};

// one store's rule-status analysis; the categories point at the analyzed rules, which must outlive the result and
// must not be modified or reordered while it is used
struct RuleStatusResult
{
	// rules with FW_RULE_STATUS_OK
	size_t noErrorCount{};
	RuleStatusCategories categories;
};

// the -verbose console line for each rule in each status category, in the category's rule order; each line ends
// with a line feed
struct RuleStatusConsoleLines
{
	std::vector<std::wstring> partiallyIgnored;
	std::vector<std::wstring> ignored;
	std::vector<std::wstring> parsingError;
	std::vector<std::wstring> semanticError;
	std::vector<std::wstring> runtimeError;
	std::vector<std::wstring> unknown;
};

// These stores deny read/write access, even to Administrators;
// -clean-rules opens them read-only and skips them without analysis
bool
StoreAllowsOnlyReadAccess(FW_STORE_TYPE store_type) noexcept;

// explains why findings in a read-only store under -analyze-rules remain after -clean-rules
std::wstring
GetReadOnlyStoreNote(PCSTR storeTypeString);

// A store that does not exist on this system is not a failure: it simply has no rules
bool
StoreFailedToLoad(const FirewallPolicyObjects& policy) noexcept;

// sorts by name, then by rule ID (IsOrderedByNameThenId): the order the per-store rule analyses report rules in
void
SortRulesByName(std::vector<NormalizedFirewallRule>& normalized_rules);

// sorts the rules into the status categories; the first category whose status bits are all set wins
RuleStatusResult
AnalyzeRuleStatus(const std::vector<NormalizedFirewallRule>& rules);

// the -verbose console lines for the rules in each category; nothing is printed
RuleStatusConsoleLines
GetRuleStatusConsoleLines(const RuleStatusCategories& categories);
