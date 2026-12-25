// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <Windows.h>

#include "AnalysisOutput.h"
#include "RulePackageIdentity.h"

enum class AppPackageEnumerationStatus : uint8_t
{
	Completed,
	Failed
};

enum class AppPackageInventoryStatus : uint8_t
{
	Completed,
	Partial,
	Failed
};

enum class AppPackageInventoryDiagnosticSeverity : uint8_t
{
	Error,
	Info
};

struct AppPackageRecord
{
	std::wstring name;
	std::wstring fullName;
	std::wstring familyName;
	std::wstring publisher;
	std::wstring publisherId;
	std::wstring resourceId;
	std::wstring architecture;

	struct Version
	{
		uint16_t major{};
		uint16_t minor{};
		uint16_t build{};
		uint16_t revision{};
	} version{};

	std::optional<std::wstring> fullNameSid;
	HRESULT fullNameSidError{S_OK};
	// the call that failed; meaningful only when fullNameSidError is a failure
	AppContainerSidStep fullNameSidFailedStep{AppContainerSidStep::DeriveAppContainerSid};
	std::optional<std::wstring> familyNameSid;
	HRESULT familyNameSidError{S_OK};
	// the call that failed; meaningful only when familyNameSidError is a failure
	AppContainerSidStep familyNameSidFailedStep{AppContainerSidStep::DeriveAppContainerSid};
};

struct AppPackageInventoryDiagnostic
{
	std::wstring code;
	std::wstring operation;
	std::wstring subjectProperty;
	std::wstring packageName;
	std::wstring message;
	HRESULT error{S_OK};
	AppPackageInventoryDiagnosticSeverity severity{AppPackageInventoryDiagnosticSeverity::Error};
};

struct AppPackageInventoryResult
{
	AppPackageInventoryStatus status{AppPackageInventoryStatus::Failed};
	HRESULT enumerationError{E_PENDING};
	// the API whose failure is enumerationError (a static literal); nullptr when enumeration completed or no API
	// failed
	PCWSTR enumerationOperation{};
	std::vector<AppPackageRecord> packages;
	std::vector<AppPackageInventoryDiagnostic> diagnostics;
};

enum class AppPackageReferenceCategory : uint8_t
{
	PackageFamilyName,
	PackageIdWithoutFamilyName,
	PackageLikeName
};

struct AppPackageRuleInput
{
	std::optional<std::wstring> ruleId;
	std::wstring classificationName;
	std::optional<std::wstring> packageFamilyName;
	std::optional<std::wstring> packageId;
	// console display name (empty falls back to classificationName)
	std::wstring displayName{};
};

struct AppPackageRuleReference
{
	std::optional<std::wstring> ruleId;
	std::wstring classificationName;
	std::wstring displayName;
};

struct AppPackageReferenceCategoryResult
{
	AppPackageReferenceCategory category{};
	std::vector<AppPackageRuleReference> rules;
};

struct AppPackageReferenceAnalysisResult
{
	AppPackageReferenceCategoryResult packageFamilyName{
	    .category = AppPackageReferenceCategory::PackageFamilyName, .rules = {}};
	AppPackageReferenceCategoryResult packageIdWithoutFamilyName{
	    .category = AppPackageReferenceCategory::PackageIdWithoutFamilyName, .rules = {}};
	AppPackageReferenceCategoryResult packageLikeName{
	    .category = AppPackageReferenceCategory::PackageLikeName, .rules = {}};
};

//
// GetAppPackageInventoryResult
//
// Derives inventory completeness and diagnostics from enumeration and SID derivation outcomes. Packages keep
// collection order for existing inventory consumers; SID diagnostics follow GetAppPackageRecordsInDisplayOrder
// order. A full-name SID failure is an info diagnostic and does not make the inventory partial.
//
// Parameters:
//   records           [in] - the packages yielded by enumeration
//   enumerationStatus [in] - whether package enumeration completed
//   enumerationError  [in] - the enumeration HRESULT, or S_OK on success
//   enumerationOperation [in] - the API that failed, a static literal; nullptr when none did
//
// Returns:
//   The inventory snapshot in collection order, with completed, partial, or failed status.
//
AppPackageInventoryResult
GetAppPackageInventoryResult(
    std::vector<AppPackageRecord> records,
    AppPackageEnumerationStatus enumerationStatus,
    HRESULT enumerationError,
    PCWSTR enumerationOperation = nullptr);

//
// GetAppPackageRecordsInDisplayOrder
//
// Returns a sorted copy of package records for the package command's console and JSON output.
//
// Parameters:
//   records [in] - the package records to display
//
// Returns:
//   A copy sorted by normalized family/full name and stable package metadata tie-breaks.
//
std::vector<AppPackageRecord>
GetAppPackageRecordsInDisplayOrder(std::span<const AppPackageRecord> records);

//
// GetAppPackageReferenceAnalysis
//
// Classifies package references with PFN, package ID, and package-like-name precedence, then sorts visible entries.
//
// Parameters:
//   inputs [in] - plain rule identity and package-reference fields
//
// Returns:
//   The three mutually exclusive reference categories with sorted matching rules.
//
AppPackageReferenceAnalysisResult
GetAppPackageReferenceAnalysis(std::span<const AppPackageRuleInput> inputs);

//
// PrintAppPackageReferenceRuleLines
//
// Formats the verbose per-rule lines for one package-reference category:
//   "     <escaped name or (no Rule Name)> (RuleId: <escaped id or (none)>)\n"
//
// Parameters:
//   category [in] - the package-reference category whose rules to format
//
// Returns:
//   One indented line per rule, in category order.
//
std::wstring
PrintAppPackageReferenceRuleLines(const AppPackageReferenceCategoryResult& category);

//
// PrintAppPackageReferenceLines
//
// Formats the two folded package-reference count lines appended to the app-package summary (the
// package_id_without_family_name and package_like_name categories), with per-rule lines under each when
// output is AnalysisOutput::Verbose.
//
// Parameters:
//   analysis [in] - the package-reference classification result
//   output   [in] - Summary prints counts only; Verbose adds each matching rule under its count line
//
// Returns:
//   The formatted console lines.
//
std::wstring
PrintAppPackageReferenceLines(const AppPackageReferenceAnalysisResult& analysis, AnalysisOutput output);

//
// GetAppPackageInventoryStatusName
//
// Returns the stable JSON name for an inventory status.
//
// Parameters:
//   status [in] - the inventory status
//
// Returns:
//   "completed", "partial", or "failed".
//
PCWSTR
GetAppPackageInventoryStatusName(AppPackageInventoryStatus status) noexcept;

//
// GetAppPackageReferenceCategoryName
//
// Returns the stable JSON name for a package-reference category.
//
// Parameters:
//   category [in] - the reference category
//
// Returns:
//   The category's snake_case JSON name.
//
PCWSTR
GetAppPackageReferenceCategoryName(AppPackageReferenceCategory category) noexcept;
