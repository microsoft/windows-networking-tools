// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <algorithm>
#include <cstdint>
#include <format>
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

namespace
{
// the normalized names of one package in g_app_package_inventory, for FindPackageFamilyName
struct PackageLookupNames
{
	NormalizedString familyName;
	NormalizedString fullName;
};
} // namespace

// index-aligned with g_app_package_inventory.packages; both are replaced together by LoadAllAppPackages
static std::vector<PackageLookupNames> g_app_package_lookup_names;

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
// GetAppPackagesFailedOperation
//
// Returns:
//   The API whose failure is GetAppPackagesLoadResult, a static literal; nullptr when enumeration completed or
//   no API failed.
//
PCWSTR
GetAppPackagesFailedOperation() noexcept
{
	return g_app_package_inventory.enumerationOperation;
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
	record.fullNameSidFailedStep = package.full_name_sid_failed_step;
	if (SUCCEEDED(package.full_name_sid_error))
	{
		record.fullNameSid = package.full_name_sid;
	}
	record.familyNameSidError = package.family_name_sid_error;
	record.familyNameSidFailedStep = package.family_name_sid_failed_step;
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
// success or collection failure. The normalized package names used by FindPackageFamilyName are built from the
// same result and replaced with it.
//
void
LoadAllAppPackages() noexcept
{
	std::vector<AppPackageRecord> records;
	auto enumerationStatus = AppPackageEnumerationStatus::Completed;
	HRESULT enumerationError = S_OK;
	// the API being called, reported when it throws; nullptr while no API is called
	PCWSTR operation{};

	try
	{
		operation = L"RoActivateInstance(PackageManager)";
		const winrt::Windows::Management::Deployment::PackageManager packageManager;
		operation = L"IPackageManager::FindPackages";
		const auto packages = packageManager.FindPackages();
		operation = L"IIterable::First";
		const auto iterator = packages.First();
		operation = L"IIterator::get_HasCurrent";
		auto hasCurrent = iterator.HasCurrent();
		while (hasCurrent)
		{
			operation = L"IIterator::get_Current";
			const auto package = iterator.Current();
			operation = L"IPackage::get_Id";
			const auto packageId = package.Id();
			// several IPackageId property reads, and the app-container SID derivation, which records its own failures
			operation = L"read_package_identity";
			AppContainerPackage app_package{packageId};

			operation = L"IPackageId::get_Architecture";
			const auto architecture = packageId.Architecture();
			operation = nullptr;
			switch (architecture)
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
			operation = L"IIterator::MoveNext";
			hasCurrent = iterator.MoveNext();
		}
		operation = nullptr;
	}
	catch (const winrt::hresult_error& ex)
	{
		enumerationStatus = AppPackageEnumerationStatus::Failed;
		enumerationError = ex.code().value;
		std::wcerr << L"Failed to load app packages: " << GetAppPackagesLoadOperation(operation) << L" failed (0x"
		           << std::format(L"{:08X}", static_cast<uint32_t>(enumerationError)) << L"): " << ex.message().c_str()
		           << std::endl;
	}
	catch (const std::exception& ex)
	{
		enumerationStatus = AppPackageEnumerationStatus::Failed;
		enumerationError = wil::ResultFromCaughtException();
		std::wcerr << L"Failed to load app packages: " << GetAppPackagesLoadOperation(operation) << L" failed (0x"
		           << std::format(L"{:08X}", static_cast<uint32_t>(enumerationError)) << L"): " << ex.what()
		           << std::endl;
	}

	try
	{
		auto inventory =
		    GetAppPackageInventoryResult(std::move(records), enumerationStatus, enumerationError, operation);
		std::vector<PackageLookupNames> lookupNames;
		lookupNames.reserve(inventory.packages.size());
		for (const auto& package : inventory.packages)
		{
			lookupNames.push_back(
			    {NormalizedString::Create(package.familyName), NormalizedString::Create(package.fullName)});
		}
		g_app_package_inventory = std::move(inventory);
		g_app_package_lookup_names = std::move(lookupNames);
	}
	catch (...)
	{
		g_app_package_lookup_names.clear();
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
// GetAppContainerSidFailures
//
// Lists the installed packages whose app-container SID could not be derived from the full name or the
// family name.
//
// Returns:
//   One entry per failed derivation, in package order; empty when every SID was derived or the packages
//   were not loaded.
//
std::vector<AppContainerSidFailure>
GetAppContainerSidFailures()
{
	std::vector<AppContainerSidFailure> failures;
	for (const auto& package : GetAppPackageInventorySnapshot().packages)
	{
		if (FAILED(package.familyNameSidError))
		{
			failures.push_back(
			    {package.familyName,
			     PackageNameKind::FamilyName,
			     package.familyNameSidError,
			     package.familyNameSidFailedStep});
		}
		if (FAILED(package.fullNameSidError))
		{
			failures.push_back(
			    {package.fullName, PackageNameKind::FullName, package.fullNameSidError, package.fullNameSidFailedStep});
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

// return {family_name, AppContainerName}
// compares against the normalized names built with the inventory snapshot, ignoring case; no comparison allocates
std::tuple<std::wstring, AppContainerName>
FindPackageFamilyName(const NormalizedString& package_family_name) noexcept
{
	const auto& app_packages = GetAppPackageInventorySnapshot().packages;
	WI_ASSERT(app_packages.size() == g_app_package_lookup_names.size());
	const auto package_count = std::min(app_packages.size(), g_app_package_lookup_names.size());
	for (size_t index = 0; index < package_count; ++index)
	{
		const auto& lookup_names = g_app_package_lookup_names[index];
		if (lookup_names.familyName == package_family_name)
		{
			return {app_packages[index].familyName, AppContainerName::FamilyName};
		}
		if (lookup_names.fullName == package_family_name)
		{
			WI_ASSERT(false);
			return {app_packages[index].fullName, AppContainerName::FullName};
		}
	}
	return {{}, AppContainerName::None};
}
