// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <Windows.h>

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
};

struct AppPackageRuleReference
{
	std::optional<std::wstring> ruleId;
	std::wstring classificationName;
};

struct AppPackageReferenceCategoryResult
{
	AppPackageReferenceCategory category{};
	std::vector<AppPackageRuleReference> rules;
};

struct AppPackageReferenceAnalysisResult
{
	AppPackageReferenceCategoryResult packageFamilyName{AppPackageReferenceCategory::PackageFamilyName, {}};
	AppPackageReferenceCategoryResult packageIdWithoutFamilyName{
	    AppPackageReferenceCategory::PackageIdWithoutFamilyName,
	    {}};
	AppPackageReferenceCategoryResult packageLikeName{AppPackageReferenceCategory::PackageLikeName, {}};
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
