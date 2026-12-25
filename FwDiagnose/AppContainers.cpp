// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <algorithm>
#include <cstdint>
#include <format>
#include <iostream>
#include <map>
#include <string>
#include <tuple>
#include <vector>
#include <utility>

#include <windows.h>
#include <netfw.h>

#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.ApplicationModel.h>
#include <winrt/Windows.Management.Deployment.h>

#include "AppContainers.h"
#include "NormalizedString.h"
#include "NormalizedFirewallRule.h"

static AppPackageInventoryResult g_app_package_inventory;
static AppContainerInventoryResult g_app_container_inventory;

namespace
{
// the normalized names of one package in g_app_package_inventory, for FindPackageFamilyName
struct PackageLookupNames
{
	NormalizedString familyName;
	NormalizedString fullName;
};

// the normalized names of one container in g_app_container_inventory, for FindAppContainer
struct AppContainerLookupNames
{
	NormalizedString appContainerName;
	NormalizedString appContainerSid;
};
} // namespace

// index-aligned with g_app_package_inventory.packages; both are replaced together by LoadAllAppPackages
static std::vector<PackageLookupNames> g_app_package_lookup_names;
// index-aligned with g_app_container_inventory.containers; both are replaced together by LoadAllAppContainers
static std::vector<AppContainerLookupNames> g_app_container_lookup_names;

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
	record.version = {
	    .major = package.version.major,
	    .minor = package.version.minor,
	    .build = package.version.build,
	    .revision = package.version.revision};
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
			    {.familyName = NormalizedString::Create(package.familyName),
			     .fullName = NormalizedString::Create(package.fullName)});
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
// Prints the current package and AppContainer inventories in deterministic display order.
//
void
PrintAllAppPackages()
{
	std::wprintf(
	    L"%ls",
	    FormatAllAppPackages(GetAppPackageInventorySnapshot(), GetAppContainerInventorySnapshot()).c_str());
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
			    {.packageName = package.familyName,
			     .kind = PackageNameKind::FamilyName,
			     .error = package.familyNameSidError,
			     .step = package.familyNameSidFailedStep});
		}
		if (FAILED(package.fullNameSidError))
		{
			failures.push_back(
			    {.packageName = package.fullName,
			     .kind = PackageNameKind::FullName,
			     .error = package.fullNameSidError,
			     .step = package.fullNameSidFailedStep});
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

namespace
{
struct NetworkIsolationApi
{
	HMODULE module{};
	decltype(NetworkIsolationEnumAppContainers)* enumAppContainers{};
	decltype(NetworkIsolationFreeAppContainers)* freeAppContainers{};
	HRESULT loadError{S_OK};
	PCWSTR loadOperation{};
	bool loaded{false};
};

NetworkIsolationApi&
GetNetworkIsolationApi() noexcept
{
	static NetworkIsolationApi api;
	if (!api.loaded)
	{
		api.loaded = true;
		api.module = LoadLibraryExW(L"FirewallAPI.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
		if (!api.module)
		{
			const auto gle = GetLastError();
			api.loadError = gle == ERROR_SUCCESS ? E_FAIL : HRESULT_FROM_WIN32(gle);
			api.loadOperation = FW_API(LoadLibraryExW);
			return api;
		}
		api.enumAppContainers = reinterpret_cast<decltype(NetworkIsolationEnumAppContainers)*>(GetProcAddress(
		    api.module,
		    "NetworkIsolationEnumAppContainers")); // NOLINT(clang-diagnostic-cast-function-type-strict)
		if (!api.enumAppContainers)
		{
			const auto gle = GetLastError();
			api.loadError = gle == ERROR_SUCCESS ? E_FAIL : HRESULT_FROM_WIN32(gle);
			api.loadOperation = FW_API(GetProcAddress);
			return api;
		}
		api.freeAppContainers = reinterpret_cast<decltype(NetworkIsolationFreeAppContainers)*>(GetProcAddress(
		    api.module,
		    "NetworkIsolationFreeAppContainers")); // NOLINT(clang-diagnostic-cast-function-type-strict)
		if (!api.freeAppContainers)
		{
			const auto gle = GetLastError();
			api.loadError = gle == ERROR_SUCCESS ? E_FAIL : HRESULT_FROM_WIN32(gle);
			api.loadOperation = FW_API(GetProcAddress);
			return api;
		}
		api.loadError = S_OK;
		api.loadOperation = nullptr;
	}
	return api;
}

PackageManagerRegistration
GetPackageManagerRegistration(const std::optional<std::wstring>& packageFullName)
{
	if (g_app_package_inventory.status != AppPackageInventoryStatus::Completed)
	{
		return PackageManagerRegistration::Unknown;
	}
	if (!packageFullName.has_value() || packageFullName->empty())
	{
		return PackageManagerRegistration::NotRegistered;
	}
	const auto normalizedFullName = NormalizedString::Create(*packageFullName);
	for (const auto& lookup : g_app_package_lookup_names)
	{
		if (lookup.fullName == normalizedFullName)
		{
			return PackageManagerRegistration::Registered;
		}
	}
	return PackageManagerRegistration::NotRegistered;
}

MatchedAppContainerInfo
ToMatchedAppContainerInfo(const AppContainerRecord& record)
{
	return {
	    .appContainerName = record.appContainerName,
	    .appContainerSid = record.appContainerSid,
	    .userSid = record.userSid,
	    .packageFullName = record.packageFullName,
	    .displayName = record.displayName,
	    .binaries = record.binaries};
}

bool
EnumerateAppContainerSnapshotRecords(std::vector<AppContainerRecord>& out, HRESULT& error, PCWSTR& operation) noexcept
{
	out.clear();
	error = S_OK;
	operation = nullptr;

	const auto& api = GetNetworkIsolationApi();
	if (FAILED(api.loadError) || !api.enumAppContainers || !api.freeAppContainers)
	{
		error = FAILED(api.loadError) ? api.loadError : E_FAIL;
		operation = api.loadOperation;
		return false;
	}

	DWORD count = 0;
	PINET_FIREWALL_APP_CONTAINER containers = nullptr;
	const DWORD result = api.enumAppContainers(NETISO_FLAG_FORCE_COMPUTE_BINARIES, &count, &containers);
	auto freeContainers = wil::scope_exit(
	    [&api, &containers]() noexcept
	    {
		    if (containers)
		    {
			    api.freeAppContainers(containers);
		    }
	    });

	if (result != ERROR_SUCCESS)
	{
		error = HRESULT_FROM_WIN32(result);
		operation = L"NetworkIsolationEnumAppContainers";
		return false;
	}
	if (count > 0 && !containers)
	{
		error = E_UNEXPECTED;
		operation = nullptr;
		return false;
	}

	try
	{
		out.reserve(count);
		for (DWORD i = 0; i < count; ++i)
		{
			const auto& item = containers[i];
			if (!item.appContainerName || !item.appContainerSid)
			{
				out.clear();
				error = E_UNEXPECTED;
				operation = nullptr;
				return false;
			}
			if ((item.binaries.count > 0 && !item.binaries.binaries) ||
			    (item.capabilities.count > 0 && !item.capabilities.capabilities))
			{
				out.clear();
				error = E_UNEXPECTED;
				operation = nullptr;
				return false;
			}

			wil::unique_hlocal_string sidString;
			if (!ConvertSidToStringSidW(item.appContainerSid, &sidString))
			{
				const auto gle = GetLastError();
				out.clear();
				error = gle == ERROR_SUCCESS ? E_UNEXPECTED : HRESULT_FROM_WIN32(gle);
				operation = FW_API(ConvertSidToStringSidW);
				return false;
			}

			std::optional<std::wstring> userSid;
			if (item.userSid)
			{
				wil::unique_hlocal_string userSidString;
				if (!ConvertSidToStringSidW(item.userSid, &userSidString))
				{
					const auto gle = GetLastError();
					out.clear();
					error = gle == ERROR_SUCCESS ? E_UNEXPECTED : HRESULT_FROM_WIN32(gle);
					operation = FW_API(ConvertSidToStringSidW);
					return false;
				}
				userSid = userSidString.get();
			}

			std::vector<std::wstring> binaries;
			binaries.reserve(item.binaries.count);
			for (DWORD j = 0; j < item.binaries.count; ++j)
			{
				if (!item.binaries.binaries[j])
				{
					out.clear();
					error = E_UNEXPECTED;
					operation = nullptr;
					return false;
				}
				binaries.emplace_back(item.binaries.binaries[j]);
			}

			std::vector<AppContainerCapabilityRecord> capabilities;
			capabilities.reserve(item.capabilities.count);
			for (DWORD j = 0; j < item.capabilities.count; ++j)
			{
				const auto& cap = item.capabilities.capabilities[j];
				if (!cap.Sid)
				{
					out.clear();
					error = E_UNEXPECTED;
					operation = nullptr;
					return false;
				}
				wil::unique_hlocal_string capSidString;
				if (!ConvertSidToStringSidW(cap.Sid, &capSidString))
				{
					const auto gle = GetLastError();
					out.clear();
					error = gle == ERROR_SUCCESS ? E_UNEXPECTED : HRESULT_FROM_WIN32(gle);
					operation = FW_API(ConvertSidToStringSidW);
					return false;
				}
				capabilities.push_back({.sid = capSidString.get(), .attributes = cap.Attributes});
			}

			std::optional<std::wstring> packageFullName =
			    item.packageFullName ? std::optional<std::wstring>{item.packageFullName} : std::nullopt;
			const auto registration = GetPackageManagerRegistration(packageFullName);

			out.push_back(
			    {.appContainerName = item.appContainerName,
			     .appContainerSid = sidString.get(),
			     .userSid = std::move(userSid),
			     .packageFullName = std::move(packageFullName),
			     .registeredWithPackageManager = registration,
			     .displayName = item.displayName ? std::optional<std::wstring>{item.displayName} : std::nullopt,
			     .description = item.description ? std::optional<std::wstring>{item.description} : std::nullopt,
			     .workingDirectory =
			         item.workingDirectory ? std::optional<std::wstring>{item.workingDirectory} : std::nullopt,
			     .binaries = std::move(binaries),
			     .capabilities = std::move(capabilities)});
		}
		return true;
	}
	catch (...)
	{
		out.clear();
		error = wil::ResultFromCaughtException();
		operation = nullptr;
		return false;
	}
}

bool
EnumerateLiveAppContainers(std::vector<AppContainerEntry>& out, HRESULT& error) noexcept
{
	out.clear();
	error = S_OK;

	const auto& api = GetNetworkIsolationApi();
	if (FAILED(api.loadError) || !api.enumAppContainers || !api.freeAppContainers)
	{
		error = FAILED(api.loadError) ? api.loadError : E_FAIL;
		return false;
	}

	DWORD count = 0;
	PINET_FIREWALL_APP_CONTAINER containers = nullptr;
	const DWORD result = api.enumAppContainers(NETISO_FLAG_FORCE_COMPUTE_BINARIES, &count, &containers);
	auto freeContainers = wil::scope_exit(
	    [&api, &containers]() noexcept
	    {
		    if (containers)
		    {
			    api.freeAppContainers(containers);
		    }
	    });

	if (result != ERROR_SUCCESS)
	{
		error = HRESULT_FROM_WIN32(result);
		return false;
	}
	if (count > 0 && !containers)
	{
		error = E_UNEXPECTED;
		return false;
	}

	try
	{
		out.reserve(count);
		for (DWORD i = 0; i < count; ++i)
		{
			const auto& item = containers[i];
			if (!item.appContainerName || !item.appContainerSid)
			{
				out.clear();
				error = E_UNEXPECTED;
				return false;
			}

			wil::unique_hlocal_string sidString;
			if (!ConvertSidToStringSidW(item.appContainerSid, &sidString))
			{
				const auto gle = GetLastError();
				out.clear();
				error = gle == ERROR_SUCCESS ? E_UNEXPECTED : HRESULT_FROM_WIN32(gle);
				return false;
			}

			std::wstring userSid;
			if (item.userSid)
			{
				wil::unique_hlocal_string userSidString;
				if (!ConvertSidToStringSidW(item.userSid, &userSidString))
				{
					const auto gle = GetLastError();
					out.clear();
					error = gle == ERROR_SUCCESS ? E_UNEXPECTED : HRESULT_FROM_WIN32(gle);
					return false;
				}
				userSid = userSidString.get();
			}

			out.push_back({.name = item.appContainerName, .sid = sidString.get(), .userSid = std::move(userSid)});
		}
		return true;
	}
	catch (...)
	{
		out.clear();
		error = wil::ResultFromCaughtException();
		return false;
	}
}
} // namespace

void
LoadAllAppContainers() noexcept
{
	std::vector<AppContainerRecord> records;
	HRESULT enumerationError = S_OK;
	PCWSTR operation{};
	const auto enumerationStatus = EnumerateAppContainerSnapshotRecords(records, enumerationError, operation)
	                                   ? AppContainerEnumerationStatus::Completed
	                                   : AppContainerEnumerationStatus::Failed;

	if (enumerationStatus == AppContainerEnumerationStatus::Failed)
	{
		std::wcerr << L"Failed to enumerate AppContainers: " << GetAppContainerEnumerationOperation(operation)
		           << L" failed (0x" << std::format(L"{:08X}", static_cast<uint32_t>(enumerationError)) << L")"
		           << std::endl;
	}

	try
	{
		auto inventory =
		    GetAppContainerInventoryResult(std::move(records), enumerationStatus, enumerationError, operation);
		std::vector<AppContainerLookupNames> lookupNames;
		lookupNames.reserve(inventory.containers.size());
		for (const auto& container : inventory.containers)
		{
			lookupNames.push_back(
			    {.appContainerName = NormalizedString::Create(container.appContainerName),
			     .appContainerSid = NormalizedString::Create(container.appContainerSid)});
		}
		g_app_container_inventory = std::move(inventory);
		g_app_container_lookup_names = std::move(lookupNames);
	}
	catch (...)
	{
		const HRESULT caughtHr = wil::ResultFromCaughtException();
		g_app_container_lookup_names.clear();
		g_app_container_inventory = {};
		g_app_container_inventory.status = AppContainerEnumerationStatus::Failed;
		g_app_container_inventory.enumerationError = caughtHr;
		g_app_container_inventory.enumerationOperation = nullptr;
		try
		{
			g_app_container_inventory.diagnostics.push_back(
			    {.code = L"app_container_enumeration_failed",
			     .operation = GetAppContainerEnumerationOperation(nullptr),
			     .subjectProperty = L"installedAppContainers",
			     .message = L"AppContainers could not be enumerated.",
			     .error = caughtHr});
		}
		catch (...)
		{
		}
	}
}

HRESULT
GetAppContainersLoadResult() noexcept
{
	return g_app_container_inventory.enumerationError;
}

PCWSTR
GetAppContainersFailedOperation() noexcept
{
	return g_app_container_inventory.enumerationOperation;
}

const AppContainerInventoryResult&
GetAppContainerInventorySnapshot() noexcept
{
	return g_app_container_inventory;
}

std::optional<MatchedAppContainerInfo>
FindAppContainer(PCWSTR package_sid, const NormalizedString& package_family_name)
{
	if (g_app_container_inventory.status != AppContainerEnumerationStatus::Completed)
	{
		return std::nullopt;
	}

	const auto& containers = g_app_container_inventory.containers;
	WI_ASSERT(containers.size() == g_app_container_lookup_names.size());
	const auto containerCount = std::min(containers.size(), g_app_container_lookup_names.size());

	if (package_sid && package_sid[0] != L'\0')
	{
		const auto normalizedSid = NormalizedString::Create(package_sid);
		for (size_t index = 0; index < containerCount; ++index)
		{
			if (g_app_container_lookup_names[index].appContainerSid == normalizedSid)
			{
				return ToMatchedAppContainerInfo(containers[index]);
			}
		}
	}

	if (!package_family_name.value.empty())
	{
		for (size_t index = 0; index < containerCount; ++index)
		{
			if (g_app_container_lookup_names[index].appContainerName == package_family_name)
			{
				return ToMatchedAppContainerInfo(containers[index]);
			}
		}

		wil::unique_sid derivedSid;
		if (SUCCEEDED(DeriveAppContainerSidFromAppContainerName(package_family_name.value.c_str(), &derivedSid)))
		{
			wil::unique_hlocal_string derivedSidString;
			if (ConvertSidToStringSidW(derivedSid.get(), &derivedSidString))
			{
				const auto normalizedDerivedSid = NormalizedString::Create(derivedSidString.get());
				for (size_t index = 0; index < containerCount; ++index)
				{
					if (g_app_container_lookup_names[index].appContainerSid == normalizedDerivedSid)
					{
						return ToMatchedAppContainerInfo(containers[index]);
					}
				}
			}
		}
	}

	return std::nullopt;
}

AppContainerCoverage
ResolveAppContainerCoverageForMachine(
    bool IsWow64Process2Succeeded, USHORT processMachine, USHORT nativeMachine) noexcept
{
	if (IsWow64Process2Succeeded && processMachine == IMAGE_FILE_MACHINE_UNKNOWN &&
	    (nativeMachine == IMAGE_FILE_MACHINE_AMD64 || nativeMachine == IMAGE_FILE_MACHINE_ARM64))
	{
		return AppContainerCoverage::Complete;
	}
	return AppContainerCoverage::Unresolved;
}

AppContainerCoverage
GetAppContainerCoverage(HRESULT& error) noexcept
{
	static bool probed = false;
	static AppContainerCoverage cachedCoverage = AppContainerCoverage::Unresolved;
	static HRESULT cachedError = S_OK;
	if (!probed)
	{
		probed = true;
		USHORT processMachine = IMAGE_FILE_MACHINE_UNKNOWN;
		USHORT nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
		const bool IsWow64Process2Succeeded =
		    IsWow64Process2(GetCurrentProcess(), &processMachine, &nativeMachine) != FALSE;
		cachedCoverage = ResolveAppContainerCoverageForMachine(IsWow64Process2Succeeded, processMachine, nativeMachine);
		cachedError = S_OK;
	}
	error = cachedError;
	return cachedCoverage;
}

PackageInstallCheck
CheckPackageFamilyInstalled(const NormalizedString& packageFamilyName) noexcept
{
	if (packageFamilyName.value.empty())
	{
		return PackageInstallCheck::CheckFailed;
	}

	// Only Installed and CheckFailed may be cached for the run; NotInstalled is never cached.
	static std::map<std::wstring, PackageInstallCheck> cache;
	if (const auto found = cache.find(packageFamilyName.value); found != cache.end())
	{
		return found->second;
	}

	const auto cacheAndReturn = [&packageFamilyName](PackageInstallCheck result) noexcept -> PackageInstallCheck
	{
		if (result != PackageInstallCheck::NotInstalled)
		{
			try
			{
				cache.insert_or_assign(packageFamilyName.value, result);
			}
			catch (...)
			{
			}
		}
		return result;
	};

	try
	{
		using winrt::Windows::Management::Deployment::PackageManager;
		using winrt::Windows::Management::Deployment::PackageTypes;

		const PackageManager packageManager;
		const winrt::hstring familyName{packageFamilyName.value};

		// 1. Installed packages across all users (default types and explicit Main|Framework|Resource|Bundle|Optional)
		if (packageManager.FindPackages(familyName).First().HasCurrent())
		{
			return cacheAndReturn(PackageInstallCheck::Installed);
		}
		constexpr auto allPackageTypes = PackageTypes::Main | PackageTypes::Framework | PackageTypes::Resource |
		                                 PackageTypes::Bundle | PackageTypes::Optional;
		if (packageManager.FindPackagesWithPackageTypes(familyName, allPackageTypes).First().HasCurrent())
		{
			return cacheAndReturn(PackageInstallCheck::Installed);
		}

		// 2. Provisioned packages staged for new users
		for (const auto& package : packageManager.FindProvisionedPackages())
		{
			if (NormalizedString::Create(package.Id().FamilyName().c_str()) == packageFamilyName)
			{
				return cacheAndReturn(PackageInstallCheck::Installed);
			}
		}

		// 3. Fresh live AppContainer enumeration (matches by case-insensitive name or derived AppContainer SID)
		std::vector<AppContainerEntry> containers;
		HRESULT enumError = S_OK;
		if (!EnumerateLiveAppContainers(containers, enumError))
		{
			return cacheAndReturn(PackageInstallCheck::CheckFailed);
		}

		wil::unique_sid derivedSid;
		if (FAILED(DeriveAppContainerSidFromAppContainerName(packageFamilyName.value.c_str(), &derivedSid)))
		{
			return cacheAndReturn(PackageInstallCheck::CheckFailed);
		}
		wil::unique_hlocal_string derivedSidString;
		if (!ConvertSidToStringSidW(derivedSid.get(), &derivedSidString))
		{
			return cacheAndReturn(PackageInstallCheck::CheckFailed);
		}
		if (IsLiveAppContainer(packageFamilyName.value, derivedSidString.get(), containers))
		{
			return cacheAndReturn(PackageInstallCheck::Installed);
		}

		return PackageInstallCheck::NotInstalled;
	}
	catch (...)
	{
		return cacheAndReturn(PackageInstallCheck::CheckFailed);
	}
}
