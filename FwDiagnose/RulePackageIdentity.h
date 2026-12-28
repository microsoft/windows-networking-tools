// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include <Windows.h>

// where a rule's package ID (its app-container SID) came from
enum class PackageIdSource : uint8_t
{
	// the rule's own package ID field
	Rule,
	// derived from the rule's package family name, because the rule has no package ID
	DerivedFromFamilyName
};

// the call that failed when an app-container SID was not derived from a package name
enum class AppContainerSidStep : uint8_t
{
	// DeriveAppContainerSidFromAppContainerName
	DeriveAppContainerSid,
	// ConvertSidToStringSidW
	ConvertSidToString,
	// no call failed: the SID is missing without a recorded failure
	Unrecorded
};

// the operation an underived app-container SID reports: the API that failed, or derive_app_container_sid when no
// failure was recorded
inline PCWSTR
GetAppContainerSidOperation(AppContainerSidStep step) noexcept
{
	switch (step)
	{
	case AppContainerSidStep::DeriveAppContainerSid:
		return L"DeriveAppContainerSidFromAppContainerName";
	case AppContainerSidStep::ConvertSidToString:
		return L"ConvertSidToStringSidW";
	case AppContainerSidStep::Unrecorded:
	default:
		return L"derive_app_container_sid";
	}
}

// the operation a failed installed-package enumeration reports: the API that failed (a static literal), or
// load_app_packages when no API failed
inline PCWSTR
GetAppPackagesLoadOperation(PCWSTR operation) noexcept
{
	return operation ? operation : L"load_app_packages";
}

// the app package a rule applies to; copied into findings so they stay correct when the rules are reordered
struct RulePackageIdentity
{
	// the app-container SID; nullopt when the rule has none and it could not be derived from the family name
	std::optional<std::wstring> packageId;
	PackageIdSource packageIdSource{PackageIdSource::Rule};
	// nullopt when the rule has no package family name
	std::optional<std::wstring> packageFamilyName;
	// the failure deriving the package ID from the family name; S_OK otherwise
	HRESULT packageIdFailure{S_OK};
	// the call that failed; meaningful only when packageIdFailure is a failure
	AppContainerSidStep packageIdFailedStep{AppContainerSidStep::DeriveAppContainerSid};
};
