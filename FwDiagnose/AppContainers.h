// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <string>

#include <windows.h>
#include <sddl.h>
#include <userenv.h>

#include <winrt/Windows.ApplicationModel.h>

#include "FwDiagnose.h"
#include "AppPackageReferenceAnalysis.h"
#include "NormalizedString.h"
#include "PackageAnalysis.h"

#include <wil/resource.h>

enum class AppContainerName : uint8_t
{
	None,
	SID,
	FullName,
	FamilyName
};

struct AppContainerPackage
{
	AppContainerPackage(const AppContainerPackage&) = delete;
	AppContainerPackage&
	operator=(const AppContainerPackage&) = delete;
	AppContainerPackage(AppContainerPackage&&) noexcept = default;
	AppContainerPackage&
	operator=(AppContainerPackage&&) noexcept = default;
	~AppContainerPackage() = default;

	// callers are required to call Create() to create an instance
	explicit AppContainerPackage(const winrt::Windows::ApplicationModel::PackageId& package)
	    : name(NormalizedString::Create(package.Name().c_str())),
	      full_name(NormalizedString::Create(package.FullName().c_str())),
	      family_name(NormalizedString::Create(package.FamilyName().c_str())),
	      publisher(NormalizedString::Create(package.Publisher().c_str())),
	      publisher_id(NormalizedString::Create(package.PublisherId().c_str())),
	      resource_id(NormalizedString::Create(package.ResourceId().c_str())),
	      version({
	          .major = package.Version().Major,
	          .minor = package.Version().Minor,
	          .build = package.Version().Build,
	          .revision = package.Version().Revision,
	      })
	{
		ResolveAppContainerNameToSid(full_name.value.c_str(), AppContainerName::FullName);
		ResolveAppContainerNameToSid(family_name.value.c_str(), AppContainerName::FamilyName);
	}

	NormalizedString name;
	NormalizedString full_name;
	std::wstring full_name_sid;
	// S_OK unless full_name_sid could not be derived
	HRESULT full_name_sid_error{S_OK};
	// the call that failed; meaningful only when full_name_sid_error is a failure
	AppContainerSidStep full_name_sid_failed_step{AppContainerSidStep::DeriveAppContainerSid};

	NormalizedString family_name;
	std::wstring family_name_sid;
	// S_OK unless family_name_sid could not be derived
	HRESULT family_name_sid_error{S_OK};
	// the call that failed; meaningful only when family_name_sid_error is a failure
	AppContainerSidStep family_name_sid_failed_step{AppContainerSidStep::DeriveAppContainerSid};

	NormalizedString publisher;
	NormalizedString publisher_id;
	NormalizedString resource_id;

	std::wstring architecture{};

	struct Version
	{
		uint16_t major{};
		uint16_t minor{};
		uint16_t build{};
		uint16_t revision{};
	} version{};

  private:
	void
	RecordSidError(AppContainerName container_name_type, HRESULT error, AppContainerSidStep step) noexcept
	{
		if (container_name_type == AppContainerName::FullName)
		{
			full_name_sid_error = error;
			full_name_sid_failed_step = step;
		}
		else
		{
			family_name_sid_error = error;
			family_name_sid_failed_step = step;
		}
	}

	void
	ResolveAppContainerNameToSid(PCWSTR app_container_name, AppContainerName container_name_type) noexcept
	{
		wil::unique_sid app_container_sid{};
		const auto hr = DeriveAppContainerSidFromAppContainerName(app_container_name, &app_container_sid);
		if (FAILED(hr))
		{
			LOG_HR_MSG(hr, "DeriveAppContainerSidFromAppContainerName failed");
			if (DebugOutputEnabled())
			{
				std::printf("  -- Failed to derive AppContainer SID from FullName : 0x%lx\n", hr);
			}
			RecordSidError(container_name_type, hr, AppContainerSidStep::DeriveAppContainerSid);
			return;
		}

		wil::unique_hlocal_string sid_string{};
		if (!ConvertSidToStringSidW(app_container_sid.get(), &sid_string))
		{
			const auto gle = GetLastError();
			LOG_HR_MSG(HRESULT_FROM_WIN32(gle), "ConvertSidToStringSidW failed");
			if (DebugOutputEnabled())
			{
				std::printf(
				    "  -- Failed to convert AppContainer SID to string. Error: 0x%lx\n",
				    HRESULT_FROM_WIN32(gle));
			}
			RecordSidError(
			    container_name_type,
			    gle == ERROR_SUCCESS ? E_UNEXPECTED : HRESULT_FROM_WIN32(gle),
			    AppContainerSidStep::ConvertSidToString);
			return;
		}

		if (DebugOutputEnabled())
		{
			std::printf(
			    "  AppContainer SID from %ws (%ws) : %ws\n",
			    name.value.c_str(),
			    (container_name_type == AppContainerName::FullName ? L"FullName" : L"FamilyName"),
			    sid_string.get());
		}

		if (container_name_type == AppContainerName::FullName)
		{
			full_name_sid = sid_string.get();
		}
		else if (container_name_type == AppContainerName::FamilyName)
		{
			family_name_sid = sid_string.get();
		}
		else
		{
			FAIL_FAST();
		}
	}
};

void
LoadAllAppPackages() noexcept;
HRESULT
GetAppPackagesLoadResult() noexcept;
PCWSTR
GetAppPackagesFailedOperation() noexcept;
const AppPackageInventoryResult&
GetAppPackageInventorySnapshot() noexcept;

void
LoadAllAppContainers() noexcept;
HRESULT
GetAppContainersLoadResult() noexcept;
PCWSTR
GetAppContainersFailedOperation() noexcept;
const AppContainerInventoryResult&
GetAppContainerInventorySnapshot() noexcept;

void
PrintAllAppPackages();

std::tuple<std::wstring, AppContainerName>
FindPackageSid(PCWSTR package_sid) noexcept;
std::tuple<std::wstring, AppContainerName>
FindPackageFamilyName(const NormalizedString& package_family_name) noexcept;
std::optional<MatchedAppContainerInfo>
FindAppContainer(PCWSTR package_sid, const NormalizedString& package_family_name);

// the installed packages whose app-container SIDs could not be derived, from LoadAllAppPackages
std::vector<AppContainerSidFailure>
GetAppContainerSidFailures();

// classifies whether the process has verified, complete, system-wide AppContainer coverage from an
// IsWow64Process2 result (true only for native x64 on AMD64 hardware)
AppContainerCoverage
ResolveAppContainerCoverageForMachine(
    bool IsWow64Process2Succeeded, USHORT processMachine, USHORT nativeMachine) noexcept;

// whether this run has verified, complete, system-wide AppContainer coverage; cached for the run
AppContainerCoverage
GetAppContainerCoverage(HRESULT& error) noexcept;

// targeted confirmation across all-users packages, provisioned packages, and live AppContainers;
// caches only Installed and CheckFailed for the run (never NotInstalled)
PackageInstallCheck
CheckPackageFamilyInstalled(const NormalizedString& packageFamilyName) noexcept;
