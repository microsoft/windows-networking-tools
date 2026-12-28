// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <algorithm>
#include <cstdint>
#include <functional>
#include <istream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <Windows.h>

#include "AnalysisOutput.h"
#include "AppPackageReferenceAnalysis.h"
#include "NormalizedFirewallRule.h"
#include "RuleDeletion.h"
#include "RulePackageIdentity.h"

enum class PackageReference : uint8_t
{
	PackageId,
	PackageFamilyName
};

// one missing package reference; the pointers refer to the analyzed rules, which must outlive the analysis
struct PackageRuleFinding
{
	PCWSTR ruleId{};
	// the name as stored in the rule, for JSON
	PCWSTR name{};
	PackageReference reference{};
	// the package ID SID or the package family name
	PCWSTR package{};
	// the console name (NormalizedFirewallRule::GetRuleNameForConsole), copied; empty when the rule has no name
	std::wstring displayName;
	// copied, because the rules are reordered before some findings are written
	std::optional<RulePackageIdentity> packageIdentity;
	// copied: the raw and resolved name and description
	RuleText ruleText;
};

enum class PackageNameKind : uint8_t
{
	FullName,
	FamilyName
};

// an installed package whose app-container SID could not be derived. A failure from the family name means
// a rule naming that package by package ID cannot be matched to it, so it is reported as referencing a
// missing package. A failure from the full name is informational: rules use the family-name SID, and a
// full name longer than 64 characters is never a valid app-container name.
struct AppContainerSidFailure
{
	std::wstring packageName;
	PackageNameKind kind{PackageNameKind::FamilyName};
	HRESULT error{S_OK};
	// the call that failed
	AppContainerSidStep step{AppContainerSidStep::DeriveAppContainerSid};
};

// the operation a failed AppContainer enumeration reports: the API that failed (a static literal), or
// load_app_containers when no API failed
inline PCWSTR
GetAppContainerEnumerationOperation(PCWSTR operation) noexcept
{
	return operation ? operation : L"load_app_containers";
}

struct AppContainerCapabilityRecord
{
	std::wstring sid;
	uint32_t attributes{};
};

enum class PackageManagerRegistration : uint8_t
{
	Registered,
	NotRegistered,
	Unknown
};

struct AppContainerRecord
{
	std::wstring appContainerName;
	std::wstring appContainerSid;
	std::optional<std::wstring> userSid;
	std::optional<std::wstring> packageFullName;
	PackageManagerRegistration registeredWithPackageManager{PackageManagerRegistration::Unknown};
	std::optional<std::wstring> displayName;
	std::optional<std::wstring> description;
	std::optional<std::wstring> workingDirectory;
	std::vector<std::wstring> binaries;
	std::vector<AppContainerCapabilityRecord> capabilities;
};

enum class AppContainerEnumerationStatus : uint8_t
{
	Completed,
	Failed
};

struct AppContainerInventoryDiagnostic
{
	std::wstring code;
	std::wstring operation;
	std::wstring subjectProperty;
	std::wstring message;
	HRESULT error{S_OK};
};

struct AppContainerInventoryResult
{
	AppContainerEnumerationStatus status{AppContainerEnumerationStatus::Failed};
	HRESULT enumerationError{E_PENDING};
	// the API whose failure is enumerationError (a static literal); nullptr when enumeration completed or no API
	// failed
	PCWSTR enumerationOperation{};
	std::vector<AppContainerRecord> containers;
	std::vector<AppContainerInventoryDiagnostic> diagnostics;
};

struct MatchedAppContainerInfo
{
	std::wstring appContainerName;
	std::wstring appContainerSid;
	std::optional<std::wstring> userSid;
	std::optional<std::wstring> packageFullName;
	std::optional<std::wstring> displayName;
	std::vector<std::wstring> binaries;
};

struct MatchedAppContainerRule
{
	PCWSTR ruleId{};
	PCWSTR name{};
	std::vector<PackageReference> matchedReferences;
	std::optional<std::wstring> packageId;
	std::optional<std::wstring> packageFamilyName;
	std::wstring appContainerName;
	std::wstring appContainerSid;
	std::optional<std::wstring> userSid;
	std::optional<std::wstring> packageFullName;
	std::vector<std::wstring> binaries;
	// the console name (NormalizedFirewallRule::GetRuleNameForConsole), copied; empty when the rule has no name
	std::wstring displayName;
	// copied, because the rules are reordered before some findings are written
	std::optional<RulePackageIdentity> packageIdentity;
	// copied: the raw and resolved name and description
	RuleText ruleText;
};

struct PackageAnalysis
{
	// a failure means the installed packages could not be loaded, so no rule was checked
	HRESULT packagesLoadResult{S_OK};
	// the API whose failure is packagesLoadResult, a static literal; nullptr when none did
	PCWSTR packagesLoadOperation{};
	// a failure means NetworkIsolationEnumAppContainers could not enumerate registered AppContainers
	HRESULT appContainersLoadResult{S_OK};
	// the API whose failure is appContainersLoadResult, a static literal; nullptr when none did
	PCWSTR appContainersLoadOperation{};
	size_t packageIdRuleCount{};
	size_t packageFamilyNameRuleCount{};
	// missing package-family-name rules whose name has the MSIX package family name shape (<Name>_<PublisherId>)
	size_t missingPackageFamilyNameShapeRuleCount{};
	// distinct rules whose package references did not match PackageManager but matched a registered AppContainer
	size_t matchedAppContainerRuleCount{};
	// true when a counted rule with a package family name has no package ID because its derivation failed
	bool packageIdFailed{false};
	// in rule order; a rule missing both its package ID and its package family name appears twice
	std::vector<PackageRuleFinding> missingPackageRules;
	// in rule order; one entry per distinct rule matched to a registered AppContainer (not in PackageManager)
	std::vector<MatchedAppContainerRule> matchedAppContainerRules;
	// installed packages whose app-container SID could not be derived from the family name; empty when the packages
	// were not loaded
	std::vector<AppContainerSidFailure> sidFailures;

	size_t
	MissingCount(PackageReference reference) const noexcept
	{
		return static_cast<size_t>(std::ranges::count_if(
		    missingPackageRules,
		    [reference](const PackageRuleFinding& finding)
		    {
			    return finding.reference == reference;
		    }));
	}
};

// returns true when the installed packages include the reference, or locates a registered AppContainer
struct PackageLookups
{
	std::function<bool(PCWSTR packageSid)> packageIdExists;
	std::function<bool(const NormalizedString& packageFamilyName)> packageFamilyNameExists;
	HRESULT appContainersLoadResult{S_OK};
	PCWSTR appContainersLoadOperation{};
	std::function<std::optional<MatchedAppContainerInfo>(PCWSTR packageSid, const NormalizedString& packageFamilyName)>
	    findAppContainer;
};

bool
IsPackagedAppContainer(const AppContainerRecord& record) noexcept;

PCWSTR
GetAppContainerInventoryStatusName(AppContainerEnumerationStatus status) noexcept;

PCWSTR
GetPackageManagerRegistrationName(PackageManagerRegistration registration) noexcept;

AppContainerInventoryResult
GetAppContainerInventoryResult(
    std::vector<AppContainerRecord> records,
    AppContainerEnumerationStatus enumerationStatus,
    HRESULT enumerationError,
    PCWSTR enumerationOperation = nullptr);

std::vector<AppContainerRecord>
GetAppContainerRecordsInDisplayOrder(std::span<const AppContainerRecord> records);

std::wstring
FormatAllAppPackages(const AppPackageInventoryResult& inventory, const AppContainerInventoryResult& appContainers);

// returns true when name has the MSIX package family name shape <Name>_<PublisherId>
bool
IsPackageFamilyNameShape(std::wstring_view name) noexcept;

enum class PackageInstallCheck : uint8_t
{
	NotInstalled,
	Installed,
	CheckFailed
};

struct AppContainerEntry
{
	std::wstring name;
	std::wstring sid;
	std::wstring userSid;
};

// returns true when any entry matches packageFamilyName (case-insensitive ordinal) or derivedAppContainerSid
bool
IsLiveAppContainer(
    std::wstring_view packageFamilyName,
    std::wstring_view derivedAppContainerSid,
    const std::vector<AppContainerEntry>& containers) noexcept;

// the console line for flagged package-family-name rules withheld from deletion; empty when none were withheld
std::wstring
PrintPackageNotConfirmed(const std::optional<PackageNotConfirmed>& notConfirmed);

using AppContainerCoverageProbe = std::function<AppContainerCoverage(HRESULT&)>;
using PackageInstalledCheck = std::function<PackageInstallCheck(const NormalizedString& packageFamilyName)>;

// sets missing_package_id and missing_package_family_name on the rules whose package is not installed;
// sidFailures are the installed packages whose app-container SID could not be derived from the family name
// (full-name failures are dropped), kept only when the packages were loaded
PackageAnalysis
AnalyzePackageRules(
    std::vector<NormalizedFirewallRule>& rules,
    HRESULT packagesLoadResult,
    const PackageLookups& lookups,
    std::vector<AppContainerSidFailure>&& sidFailures);

std::wstring
PrintPackageAnalysis(
    const PackageAnalysis& analysis,
    AnalysisOutput output,
    const AppPackageReferenceAnalysisResult* referenceAnalysis = nullptr);

void
DeleteMissingPackageRules(
    std::vector<NormalizedFirewallRule>& rules,
    HRESULT packagesLoadResult,
    const AppContainerCoverageProbe& getAppContainerCoverage,
    const PackageInstalledCheck& checkInstalled,
    std::wistream& input,
    const DeleteFirewallRuleFunction& deleteRule,
    StoreCleanup& cleanup);
