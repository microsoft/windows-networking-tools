// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <iostream>
#include <string>
#include <tuple>
#include <vector>
#include <utility>

#include <windows.h>

#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.ApplicationModel.h>
#include <winrt/Windows.Management.Deployment.h>

#include "AppContainers.h"
#include "NormalizedString.h"
#include "NormalizedFirewallRule.h"

static AppPackageInventoryResult g_app_package_inventory;

//
// GetAppPackagesLoadResult
//
// Returns the package-enumeration outcome from the current inventory snapshot.
//
// Returns:
//   S_OK when enumeration completed, or the failed enumeration HRESULT.
//
HRESULT
GetAppPackagesLoadResult() noexcept
{
	return g_app_package_inventory.enumerationError;
}

//
// GetAppPackageInventorySnapshot
//
// Returns the most recently published plain-data package inventory.
//
// Returns:
//   The current inventory snapshot, replaced by each LoadAllAppPackages call.
//
const AppPackageInventoryResult&
GetAppPackageInventorySnapshot() noexcept
{
	return g_app_package_inventory;
}

//
// GetAppPackageRecord
//
// Copies package identity, version, architecture, and SID outcomes into a plain-data record.
//
// Parameters:
//   package [in] - the enumerated package and its derived SID values
//
// Returns:
//   The package record used by inventory analysis and reporting.
//
static AppPackageRecord
GetAppPackageRecord(const AppContainerPackage& package)
{
	AppPackageRecord record;
	record.name = package.name.value;
	record.fullName = package.full_name.value;
	record.familyName = package.family_name.value;
	record.publisher = package.publisher.value;
	record.publisherId = package.publisher_id.value;
	record.resourceId = package.resource_id.value;
	record.architecture = package.architecture;
	record.version = {package.version.major, package.version.minor, package.version.build, package.version.revision};
	record.fullNameSidError = package.full_name_sid_error;
	if (SUCCEEDED(package.full_name_sid_error))
	{
		record.fullNameSid = package.full_name_sid;
	}
	record.familyNameSidError = package.family_name_sid_error;
	if (SUCCEEDED(package.family_name_sid_error))
	{
		record.familyNameSid = package.family_name_sid;
	}
	return record;
}

//
// LoadAllAppPackages
//
// Collects packages into a fresh local result and replaces the shared inventory snapshot, including on empty
// success or collection failure.
//
void
LoadAllAppPackages() noexcept
{
	std::vector<AppPackageRecord> records;
	auto enumerationStatus = AppPackageEnumerationStatus::Completed;
	HRESULT enumerationError = S_OK;

	try
	{
		const winrt::Windows::Management::Deployment::PackageManager packageManager;
		const auto packages = packageManager.FindPackages();
		for (auto package : packages)
		{
			AppContainerPackage app_package{package.Id()};

			switch (package.Id().Architecture())
			{
			case winrt::Windows::System::ProcessorArchitecture::X86:
				app_package.architecture = L"x86";
				break;
			case winrt::Windows::System::ProcessorArchitecture::Arm:
				app_package.architecture = L"ARM";
				break;
			case winrt::Windows::System::ProcessorArchitecture::X64:
				app_package.architecture = L"x64";
				break;
			case winrt::Windows::System::ProcessorArchitecture::Neutral:
				app_package.architecture = L"Neutral";
				break;
			case winrt::Windows::System::ProcessorArchitecture::Arm64:
				app_package.architecture = L"ARM64";
				break;
			case winrt::Windows::System::ProcessorArchitecture::X86OnArm64:
				app_package.architecture = L"x86OnARM64";
				break;
			default:
				app_package.architecture = L"Unknown";
				break;
			}

			records.emplace_back(GetAppPackageRecord(app_package));
		}
	}
	catch (const winrt::hresult_error& ex)
	{
		enumerationStatus = AppPackageEnumerationStatus::Failed;
		enumerationError = ex.code().value;
		std::wcerr << L"Failed to load app packages: " << ex.message().c_str() << L" (0x" << std::hex << ex.code()
		           << L")" << std::endl;
	}
	catch (const std::exception& ex)
	{
		enumerationStatus = AppPackageEnumerationStatus::Failed;
		enumerationError = wil::ResultFromCaughtException();
		std::cerr << "Failed to load app packages: " << ex.what() << std::endl;
	}

	try
	{
		g_app_package_inventory =
		    GetAppPackageInventoryResult(std::move(records), enumerationStatus, enumerationError);
	}
	catch (...)
	{
		g_app_package_inventory = {};
		g_app_package_inventory.status = AppPackageInventoryStatus::Failed;
		g_app_package_inventory.enumerationError = wil::ResultFromCaughtException();
	}
}

//
// PrintAllAppPackages
//
// Prints the current package inventory in the deterministic display order.
//
void
PrintAllAppPackages()
{
	const auto packages = GetAppPackageRecordsInDisplayOrder(GetAppPackageInventorySnapshot().packages);
	for (const auto& package : packages)
	{
		std::wprintf(L"\n");
		std::wprintf(L"Package: %ws\n", GetEscapedConsoleText(package.name).c_str());
		std::wprintf(
		    L"  Version: %hu.%hu.%hu.%hu\n",
		    package.version.major,
		    package.version.minor,
		    package.version.build,
		    package.version.revision);
		std::wprintf(L"  Architecture: %ws\n", package.architecture.c_str());
		std::wprintf(L"  ResourceId: %ws\n", GetEscapedConsoleText(package.resourceId).c_str());
		std::wprintf(L"  Publisher: %ws\n", GetEscapedConsoleText(package.publisher).c_str());
		std::wprintf(L"  PublisherId: %ws\n", GetEscapedConsoleText(package.publisherId).c_str());
		std::wprintf(L"  FullName: %ws\n", GetEscapedConsoleText(package.fullName).c_str());
		std::wprintf(L"   - FullName SID: %ws\n", package.fullNameSid.has_value() ? package.fullNameSid->c_str() : L"");
		std::wprintf(L"  FamilyName: %ws\n", GetEscapedConsoleText(package.familyName).c_str());
		std::wprintf(
		    L"   - FamilyName SID: %ws\n",
		    package.familyNameSid.has_value() ? package.familyNameSid->c_str() : L"");
	}
}

//
// ReturnAppContainerSidFailures
//
// Lists the installed packages whose app-container SID could not be derived from the full name or the
// family name.
//
// Returns:
//   One entry per failed derivation, in package order; empty when every SID was derived or the packages
//   were not loaded.
//
std::vector<AppContainerSidFailure>
ReturnAppContainerSidFailures()
{
	std::vector<AppContainerSidFailure> failures;
	for (const auto& package : GetAppPackageInventorySnapshot().packages)
	{
		if (FAILED(package.familyNameSidError))
		{
			failures.push_back({package.familyName, PackageNameKind::FamilyName, package.familyNameSidError});
		}
		if (FAILED(package.fullNameSidError))
		{
			failures.push_back({package.fullName, PackageNameKind::FullName, package.fullNameSidError});
		}
	}
	return failures;
}

// return {family_name_sid, AppContainerName}
std::tuple<std::wstring, AppContainerName>
FindPackageSid(PCWSTR package_sid) noexcept
{
	const auto& app_packages = GetAppPackageInventorySnapshot().packages;
	for (const auto& package : app_packages)
	{
		if (package.familyNameSid.has_value() && package.familyNameSid.value() == package_sid)
		{
			return {*package.familyNameSid, AppContainerName::SID};
		}
		if (package.fullNameSid.has_value() && package.fullNameSid.value() == package_sid)
		{
			WI_ASSERT(false);
			return {*package.fullNameSid, AppContainerName::SID};
		}
	}
	return {{}, AppContainerName::None};
}

//
// PackageNameMatches
//
// Compares a plain package name to a normalized lookup name without allocating, preserving the lookup's noexcept
// contract.
//
// Parameters:
//   package_name    [in] - the package name from the plain-data snapshot
//   normalized_name [in] - the normalized value used by package analysis
//
// Returns:
//   true when the names compare equal ignoring case.
//
static bool
PackageNameMatches(const std::wstring& package_name, const NormalizedString& normalized_name) noexcept
{
	if (package_name.size() != normalized_name.value.size())
	{
		return false;
	}
	if (package_name.empty())
	{
		return true;
	}

	return CompareStringOrdinal(
	           package_name.c_str(),
	           static_cast<int>(package_name.size()),
	           normalized_name.value.c_str(),
	           static_cast<int>(normalized_name.value.size()),
	           TRUE) == CSTR_EQUAL;
}

// return {family_name, AppContainerName}
std::tuple<std::wstring, AppContainerName>
FindPackageFamilyName(const NormalizedString& package_family_name) noexcept
{
	const auto& app_packages = GetAppPackageInventorySnapshot().packages;
	for (const auto& package : app_packages)
	{
		if (PackageNameMatches(package.familyName, package_family_name))
		{
			return {package.familyName, AppContainerName::FamilyName};
		}
		if (PackageNameMatches(package.fullName, package_family_name))
		{
			WI_ASSERT(false);
			return {package.fullName, AppContainerName::FullName};
		}
	}
	return {{}, AppContainerName::None};
}
