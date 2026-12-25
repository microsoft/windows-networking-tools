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
#include "RuleStatusAnalysis.h"
#include "RuleTargetAnalysis.h"

struct FirewallPolicyObjects;
struct NormalizedFirewallRule;
struct WfpAnalysisResult;
struct ShieldsUpChangeResult;

// the commands a JSON report has results for
enum class JsonCommand : uint8_t
{
	AnalyzeRules,
	CleanRules,
	ListAppPackages,
	AnalyzeWfp,
	ShieldsUpChange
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
// throws E_INVALIDARG, with the message InitializeProfileJsonReport would give, when -json cannot report these
// arguments; opens nothing
void
ValidateProfileJsonArguments(const std::vector<PCWSTR>& arguments);
void
FinishProfileJsonReport(int exitCode, ReportRunOutcome outcome);
// releases the report without writing it; call before COM is uninitialized, since the report holds WinRT objects
void
CloseProfileJsonReport() noexcept;
void
WriteFirewallProfileJson(const FirewallProfileData& profile, JsonCommand command);
// marks the command's result failed with a firewall_profile_collection_failed diagnostic; operation is the API that
// failed, or collect_firewall_profiles when no API failed
void
RecordProfileJsonFailure(JsonCommand command, HRESULT error, PCWSTR operation, PCSTR message);
// adds a run_interrupted diagnostic to the report's diagnostics, for an exception that ended the run; step is the
// snake_case step that was running
void
RecordReportJsonFailure(HRESULT error, PCWSTR step, PCSTR message);
void
WriteFirewallRuleStatusJson(
    const FirewallPolicyObjects& policy,
    size_t noErrorCount,
    const RuleStatusCategories& categories,
    JsonCommand command,
    RuleStatusAnalysis analysis);
// adds applicationAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteApplicationAnalysisJson(
    const FirewallPolicyObjects& policy, const ApplicationAnalysis& analysis, JsonCommand command);
// adds packageAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WritePackageAnalysisJson(const FirewallPolicyObjects& policy, const PackageAnalysis& analysis, JsonCommand command);
// adds both the PackageManager inventory and NetworkIsolationEnumAppContainers inventory to list_app_packages
void
WriteListAppPackagesJson(
    const AppPackageInventoryResult& inventory, const AppContainerInventoryResult& appContainers, JsonCommand command);
// adds packageReferenceAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WritePackageReferenceAnalysisJson(
    const FirewallPolicyObjects& policy, const AppPackageReferenceAnalysisResult& analysis, JsonCommand command);
// adds userAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteUserAnalysisJson(const FirewallPolicyObjects& policy, const RuleTargetAnalysis& analysis, JsonCommand command);
// adds userOwnerAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteUserOwnerAnalysisJson(const FirewallPolicyObjects& policy, const UserOwnerAnalysis& analysis, JsonCommand command);

// adds filterRankings to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteFilterRankingsJson(const FirewallPolicyObjects& policy, const FilterRankings& rankings, JsonCommand command);

// adds duplicateAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteDuplicateAnalysisJson(const FirewallPolicyObjects& policy, const DuplicateAnalysis& analysis, JsonCommand command);

// adds cleanup to the store record that WriteFirewallRuleStatusJson already wrote for this command, and adds its
// counts to the command's cleanupSummary; a failed interruption marks the cleanup partial
void
WriteCleanupJson(
    const FirewallPolicyObjects& policy, const StoreCleanup& cleanup, JsonCommand command, HRESULT interruption);

// lists a store in the command's cleanupSummary as skipped when its record says it cannot be modified locally
void
WriteCleanupSkippedStoreJson(const FirewallPolicyObjects& policy, JsonCommand command);

// marks the store record partial (or writes a failed record when there is none yet) after an error stopped
// the store's analysis at the given step; detail is the exception text, or nullptr
void
WriteStoreInterruptedJson(
    const FirewallPolicyObjects& policy, JsonCommand command, PCWSTR step, HRESULT error, PCSTR detail);

// adds inboundRuleAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteInboundProfileAnalysisJson(
    const FirewallPolicyObjects& policy, const InboundProfileAnalysis& analysis, JsonCommand command);

// adds ruleTextResolutionFailures to the store record: every rule name or description whose string resource could
// not be resolved (GetRuleTextResolutionFailures); written for every analyzed store, empty when there are none
void
WriteRuleTextResolutionFailuresJson(
    const FirewallPolicyObjects& policy, const std::vector<RuleTextResolutionFailure>& failures, JsonCommand command);

// appends to the store record's propertyFailures every rule property whose derivation failed (GetPropertyFailures),
// creating the list when it is missing; written for every analyzed store, empty when there are none
void
WritePropertyFailuresJson(
    const FirewallPolicyObjects& policy, const std::vector<PropertyFailure>& failures, JsonCommand command);

// registers the analyze_wfp result (partial, with empty data) so an exception before WriteWfpAnalysisJson leaves a
// partial result; does nothing without -json
void
StartWfpAnalysisJson();

// marks the analyze_wfp result failed with a firewall_admin_access_denied diagnostic; does nothing without -json
void
RecordWfpAnalysisFailure(HRESULT error, PCWSTR operation, std::wstring_view message);

// writes the analyze_wfp result data; verbose adds the callouts, sublayers, providers and filtersWithoutProviderCount
void
WriteWfpAnalysisJson(const WfpAnalysisResult& analysis, bool verbose);

// adds the change to the shields_up_change result's data and marks the result failed when no target profile was set;
// a WinRT JSON error is rethrown as a WIL exception; does nothing without -json
void
WriteShieldsUpChangeJson(const ShieldsUpChangeResult& change);