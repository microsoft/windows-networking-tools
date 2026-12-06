// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <string>
#include <string_view>
#include <optional>
#include <vector>
#include <cstdint>
#include <Windows.h>

#include "ApplicationAnalysis.h"
#include "AppPackageReferenceAnalysis.h"
#include "PackageAnalysis.h"
#include "UserOwnerAnalysis.h"
#include "FilterRanking.h"
#include "DuplicateAnalysis.h"
#include "InboundProfileAnalysis.h"
#include "RuleDeletion.h"

struct FirewallPolicyObjects;
struct NormalizedFirewallRule;
struct WfpAnalysisResult;
struct ShieldsUpChangeResult;
struct RuleStatusCategory
{
	PCWSTR name;
	std::vector<const NormalizedFirewallRule*> rules;
};

struct RuleStatusCategories
{
	RuleStatusCategory partiallyIgnored{L"partially_ignored", {}};
	RuleStatusCategory ignored{L"ignored", {}};
	RuleStatusCategory parsingError{L"parsing_error", {}};
	RuleStatusCategory semanticError{L"semantic_error", {}};
	RuleStatusCategory runtimeError{L"runtime_error", {}};
	RuleStatusCategory unknown{L"unknown", {}};
};

enum class RuleStatusAnalysis : uint8_t
{
	Performed,
	NotPerformed
};

struct FirewallProfileDiagnostic
{
	std::wstring property;
	std::wstring operation;
	std::wstring message;
	std::wstring sourceProperty;
	HRESULT error{};
	std::optional<int32_t> unknownValue;
};

struct FirewallProfileData
{
	std::optional<std::wstring> name;
	std::optional<int32_t> enabled;
	std::optional<bool> blockAllInboundTraffic;
	std::optional<int32_t> defaultInboundAction;
	std::optional<int32_t> defaultOutboundAction;
	std::optional<int32_t> allowInboundRules;
	std::optional<int32_t> allowLocalFirewallRules;
	std::optional<int32_t> allowUserApps;
	std::optional<int32_t> allowUserPorts;
	std::optional<int32_t> allowUnicastResponseToMulticast;
	std::optional<std::vector<std::wstring>> disabledInterfaceAliases;
	std::vector<FirewallProfileDiagnostic> diagnostics;
};

// RanToEnd can still have a nonzero exit code: a failure that was reported did not stop the rest of the run
enum class ReportRunOutcome : uint8_t
{
	RanToEnd,
	StoppedEarly
};

bool
ProfileJsonReportEnabled() noexcept;
void
InitializeProfileJsonReport(PCWSTR path, const std::vector<PCWSTR>& arguments);
void
FinishProfileJsonReport(int exitCode, ReportRunOutcome outcome);
// releases the report without writing it; call before COM is uninitialized, since the report holds WinRT objects
void
CloseProfileJsonReport() noexcept;
void
WriteFirewallProfileJson(const FirewallProfileData& profile, PCWSTR command);
void
RecordProfileJsonFailure(PCWSTR command, HRESULT error, PCSTR message);
void
WriteFirewallRuleStatusJson(
    const FirewallPolicyObjects& policy,
    size_t noErrorCount,
    const RuleStatusCategories& categories,
    PCWSTR command,
    RuleStatusAnalysis analysis);
// adds applicationAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteApplicationAnalysisJson(const FirewallPolicyObjects& policy, const ApplicationAnalysis& analysis, PCWSTR command);
// adds packageAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WritePackageAnalysisJson(const FirewallPolicyObjects& policy, const PackageAnalysis& analysis, PCWSTR command);
void
WriteAppPackageInventoryJson(
    const AppPackageInventoryResult& inventory,
    PCWSTR command,
    PCWSTR inventoryKey);
void
WriteAppPackageReferenceStoreJson(
    const FirewallPolicyObjects& policy,
    const AppPackageReferenceAnalysisResult* analysis,
    PCWSTR command);
// adds userOwnerAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteUserOwnerAnalysisJson(const FirewallPolicyObjects& policy, const UserOwnerAnalysis& analysis, PCWSTR command);

// adds filterRankings to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteFilterRankingsJson(const FirewallPolicyObjects& policy, const FilterRankings& rankings, PCWSTR command);

// adds duplicateAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteDuplicateAnalysisJson(const FirewallPolicyObjects& policy, const DuplicateAnalysis& analysis, PCWSTR command);

// adds cleanup to the store record that WriteFirewallRuleStatusJson already wrote for this command, and adds its
// counts to the command's cleanupSummary; a failed interruption marks the cleanup partial
void
WriteCleanupJson(
    const FirewallPolicyObjects& policy, const StoreCleanup& cleanup, PCWSTR command, HRESULT interruption);

// lists a store in the command's cleanupSummary as skipped when its record says it cannot be modified locally
void
WriteCleanupSkippedStoreJson(const FirewallPolicyObjects& policy, PCWSTR command);

// marks the store record partial (or writes a failed record when there is none yet) after an error stopped
// the store's analysis at the given step; detail is the exception text, or nullptr
void
WriteStoreInterruptedJson(
    const FirewallPolicyObjects& policy, PCWSTR command, PCWSTR step, HRESULT error, PCSTR detail);

// writes the store record of a store whose rules could not be loaded, which -analyze-inbound-rules does not analyze
void
WriteInboundStoreUnavailableJson(const FirewallPolicyObjects& policy, PCWSTR command);

// writes the store record with its inboundRuleAnalysis; a store that is not present is not_present with zero counts
void
WriteInboundProfileAnalysisJson(
    const FirewallPolicyObjects& policy, const InboundProfileAnalysis& analysis, PCWSTR command);

// adds ruleTextResolutionFailures to the store record: every rule name or description whose string resource could
// not be resolved (GetRuleTextResolutionFailures); written for every analyzed store, empty when there are none
void
WriteRuleTextResolutionFailuresJson(
    const FirewallPolicyObjects& policy, const std::vector<RuleTextResolutionFailure>& failures, PCWSTR command);

// registers the analyze_wfp result (partial, with empty data) so an exception before WriteWfpAnalysisJson leaves a
// partial result; does nothing without -json
void
StartWfpAnalysisJson();

// marks the analyze_wfp result failed with a firewall_admin_access_denied diagnostic; does nothing without -json
void
RecordWfpAnalysisFailure(HRESULT error, std::wstring_view message);

// writes the analyze_wfp result data; verbose adds the callouts, sublayers, providers and filtersWithoutProviderCount
void
WriteWfpAnalysisJson(const WfpAnalysisResult& analysis, bool verbose);

// adds the change to the shields_up_change result's data and marks the result failed when no target profile was set;
// a WinRT JSON error is rethrown as a WIL exception; does nothing without -json
void
WriteShieldsUpChangeJson(const ShieldsUpChangeResult& change);