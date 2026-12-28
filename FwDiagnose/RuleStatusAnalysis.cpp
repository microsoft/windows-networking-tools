// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "RuleStatusAnalysis.h"
#include "FirewallRules.h"
#include <algorithm>
#include <ranges>
#include <wil/stl.h>
#include <wil/resource.h>

//
// StoreAllowsOnlyReadAccess
//
// Parameters:
//   store_type [in] - the policy store
//
// Returns:
//   true for the stores that deny read/write access, even to Administrators, which are opened read-only
//
bool
StoreAllowsOnlyReadAccess(FW_STORE_TYPE store_type) noexcept
{
	return store_type == FW_STORE_TYPE_MDM || store_type == FW_STORE_TYPE_GPO || store_type == FW_STORE_TYPE_GP_RSOP ||
	       store_type == FW_STORE_TYPE_WSH_STATIC || store_type == FW_STORE_TYPE_WSH_CONFIGURABLE;
}

//
// GetReadOnlyStoreNote
//
// Builds the note printed under a read-only store's banner in -analyze-rules, explaining that
// -clean-rules does not delete rules from the store.
//
// Parameters:
//   storeTypeString [in] - the display name of the policy store (nullptr is treated as empty)
//
// Returns:
//   The two-line note, ending with a line feed.
//
std::wstring
GetReadOnlyStoreNote(PCSTR storeTypeString)
{
	return wil::str_printf<std::wstring>(
	    L"  NOTE: The %hs Firewall Policy Store cannot be modified locally.\n"
	    L"        -clean-rules does not delete rules from this store, so the findings below remain after it runs.\n",
	    storeTypeString != nullptr ? storeTypeString : "");
}

//
// StoreFailedToLoad
//
// Parameters:
//   policy [in] - the store, after its load was attempted
//
// Returns:
//   true when the store's rules could not be loaded; a store that does not exist on this system (file not found) is
//   not a failure, it simply has no rules
//
bool
StoreFailedToLoad(const FirewallPolicyObjects& policy) noexcept
{
	return FAILED(policy.load_result) && policy.load_result != HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
}

//
// SortRulesByName
//
// Sorts rules alphabetically by name, ignoring case, then by rule ID (IsOrderedByNameThenId), the order the later
// analyses report them in.
//
// Parameters:
//   normalized_rules [in, out] - the store's rules, sorted in place
//
void
SortRulesByName(std::vector<NormalizedFirewallRule>& normalized_rules)
{
	// the analyses that follow report rules in this order
	std::ranges::sort(normalized_rules, IsOrderedByNameThenId);
}

//
// AnalyzeRuleStatus
//
// Sorts each rule into a status category by its FW_RULE status bits. The categories are tested in order (OK,
// partially ignored, ignored, parsing error, semantic error, runtime error) and the first whose bits are all set
// wins; a status with none of them is unknown.
//
// Parameters:
//   rules [in] - the store's rules; the result points at them
//
// Returns:
//   The count of rules with FW_RULE_STATUS_OK and the other rules by category, each in the order of rules.
//
RuleStatusResult
AnalyzeRuleStatus(const std::vector<NormalizedFirewallRule>& rules)
{
	RuleStatusResult result;
	auto& categories = result.categories;
	for (const auto& rule : rules)
	{
		if ((rule.fw_rule->Status & FW_RULE_STATUS_OK) == FW_RULE_STATUS_OK)
		{
			++result.noErrorCount;
		}
		else if ((rule.fw_rule->Status & FW_RULE_STATUS_PARTIALLY_IGNORED) == FW_RULE_STATUS_PARTIALLY_IGNORED)
		{
			categories.partiallyIgnored.rules.push_back(&rule);
		}
		else if ((rule.fw_rule->Status & FW_RULE_STATUS_IGNORED) == FW_RULE_STATUS_IGNORED)
		{
			categories.ignored.rules.push_back(&rule);
		}
		else if ((rule.fw_rule->Status & FW_RULE_STATUS_PARSING_ERROR) == FW_RULE_STATUS_PARSING_ERROR)
		{
			categories.parsingError.rules.push_back(&rule);
		}
		else if ((rule.fw_rule->Status & FW_RULE_STATUS_SEMANTIC_ERROR) == FW_RULE_STATUS_SEMANTIC_ERROR)
		{
			categories.semanticError.rules.push_back(&rule);
		}
		else if ((rule.fw_rule->Status & FW_RULE_STATUS_RUNTIME_ERROR) == FW_RULE_STATUS_RUNTIME_ERROR)
		{
			categories.runtimeError.rules.push_back(&rule);
		}
		else
		{
			categories.unknown.rules.push_back(&rule);
		}
	}
	return result;
}

//
// GetRuleStatusConsoleLines
//
// Builds the -verbose console line for each rule in each status category: the rule's name, escaped for the console,
// or its rule ID when it has no name, and the status for the error categories. Nothing is printed.
//
// Parameters:
//   categories [in] - the categories from AnalyzeRuleStatus
//
// Returns:
//   One line per rule, in each category's rule order; each line ends with a line feed.
//
RuleStatusConsoleLines
GetRuleStatusConsoleLines(const RuleStatusCategories& categories)
{
	RuleStatusConsoleLines lines;
	for (const auto* rule : categories.partiallyIgnored.rules)
	{
		lines.partiallyIgnored.emplace_back(
		    wil::str_printf<std::wstring>(
		        L"A rule has some fields that were not understood and ignored:  %ls:  %ls\n",
		        rule->rule_name.value.empty() ? L"(no Rule Name) RuleId" : L"Rule Name",
		        GetEscapedConsoleText(rule->rule_name.value.empty() ? rule->rule_id : rule->GetRuleNameForConsole())
		            .c_str()));
	}
	for (const auto* rule : categories.ignored.rules)
	{
		lines.ignored.emplace_back(
		    wil::str_printf<std::wstring>(
		        L"A rule was completely ignored:  %ls:  %ls\n",
		        rule->rule_name.value.empty() ? L"(no Rule Name) RuleId" : L"Rule Name",
		        GetEscapedConsoleText(rule->rule_name.value.empty() ? rule->rule_id : rule->GetRuleNameForConsole())
		            .c_str()));
	}
	for (const auto* rule : categories.parsingError.rules)
	{
		lines.parsingError.emplace_back(
		    wil::str_printf<std::wstring>(
		        L"A rule has parsing error (0x%08X):  %ls:  %ls\n",
		        rule->fw_rule->Status,
		        rule->rule_name.value.empty() ? L"(no Rule Name) RuleId" : L"Rule Name",
		        GetEscapedConsoleText(rule->rule_name.value.empty() ? rule->rule_id : rule->GetRuleNameForConsole())
		            .c_str()));
	}
	for (const auto* rule : categories.semanticError.rules)
	{
		lines.semanticError.emplace_back(
		    wil::str_printf<std::wstring>(
		        L"A rule has semantic error (0x%08X):  %ls:  %ls\n",
		        rule->fw_rule->Status,
		        rule->rule_name.value.empty() ? L"(no Rule Name) RuleId" : L"Rule Name",
		        GetEscapedConsoleText(rule->rule_name.value.empty() ? rule->rule_id : rule->GetRuleNameForConsole())
		            .c_str()));
	}
	for (const auto* rule : categories.runtimeError.rules)
	{
		lines.runtimeError.emplace_back(
		    wil::str_printf<std::wstring>(
		        L"A rule has runtime error (0x%08X):  %ls:  %ls\n",
		        rule->fw_rule->Status,
		        rule->rule_name.value.empty() ? L"(no Rule Name) RuleId" : L"Rule Name",
		        GetEscapedConsoleText(rule->rule_name.value.empty() ? rule->rule_id : rule->GetRuleNameForConsole())
		            .c_str()));
	}
	for (const auto* rule : categories.unknown.rules)
	{
		lines.unknown.emplace_back(
		    wil::str_printf<std::wstring>(
		        L"    A rule has unknown error status (0x%08X):  %ls:  %ls\n",
		        rule->fw_rule->Status,
		        rule->rule_name.value.empty() ? L"(no Rule Name) RuleId" : L"Rule Name",
		        GetEscapedConsoleText(rule->rule_name.value.empty() ? rule->rule_id : rule->GetRuleNameForConsole())
		            .c_str()));
	}
	return lines;
}
