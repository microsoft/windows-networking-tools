// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <windows.h>
#include <winsvc.h>
#include <Psapi.h>

#include "firewall.h"
#include "NormalizedFirewallRule.h"
#include "NormalizedString.h"
#include "WfpAnalysis.h"
#include "WfpCounters.h"
#include "FirewallRules.h"
#include "ProfileJsonReport.h"

#include <wil/stl.h>
#include <wil/resource.h>

namespace
{
struct LoadedDriverEntry
{
	NormalizedString stem;
	std::optional<std::wstring> normalizedPath;
};

struct LoadedDriverCache
{
	bool enumerated{false};
	HRESULT enumError{S_OK};
	std::vector<LoadedDriverEntry> entries;
};

HRESULT
GetLastErrorHresult() noexcept
{
	const DWORD err = GetLastError();
	return err != ERROR_SUCCESS ? HRESULT_FROM_WIN32(err) : E_FAIL;
}

std::wstring
ExtractFileStem(std::wstring_view rawPath)
{
	while (!rawPath.empty() && (rawPath.front() == L' ' || rawPath.front() == L'\t' || rawPath.front() == L'\r' ||
	                            rawPath.front() == L'\n'))
	{
		rawPath.remove_prefix(1);
	}
	while (!rawPath.empty() &&
	       (rawPath.back() == L' ' || rawPath.back() == L'\t' || rawPath.back() == L'\r' || rawPath.back() == L'\n'))
	{
		rawPath.remove_suffix(1);
	}

	const auto lastSlash = rawPath.rfind(L'\\');
	const auto fileName = lastSlash != std::wstring_view::npos ? rawPath.substr(lastSlash + 1) : rawPath;
	const auto lastDot = fileName.rfind(L'.');
	if (lastDot != std::wstring_view::npos && lastDot > 0)
	{
		return std::wstring{fileName.substr(0, lastDot)};
	}
	return std::wstring{fileName};
}

void
EnumerateLoadedDrivers(LoadedDriverCache& cache)
{
	if (cache.enumerated)
	{
		return;
	}
	cache.enumerated = true;

	constexpr size_t c_maxDriverEntries = 65536;
	size_t capacity = 256;
	std::vector<LPVOID> drivers;
	bool enumerated = false;
	for (int attempt = 0; attempt < 16; ++attempt)
	{
		drivers.assign(capacity, nullptr);
		DWORD cbNeeded = 0;
		const auto cbBuffer = static_cast<DWORD>(drivers.size() * sizeof(LPVOID));
		if (!EnumDeviceDrivers(drivers.data(), cbBuffer, &cbNeeded))
		{
			cache.enumError = GetLastErrorHresult();
			return;
		}
		const size_t count = cbNeeded / sizeof(LPVOID);
		if (count <= drivers.size())
		{
			drivers.resize(count);
			enumerated = true;
			break;
		}
		if (count > c_maxDriverEntries)
		{
			cache.enumError = HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
			return;
		}
		capacity = count + 32;
	}
	if (!enumerated)
	{
		cache.enumError = HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
		return;
	}

	cache.entries.reserve(drivers.size());
	std::vector<wchar_t> nameBuffer(512);
	for (LPVOID baseAddress : drivers)
	{
		std::wstring rawPath;
		for (size_t bufferSize = nameBuffer.size(); bufferSize <= 32768; bufferSize *= 2)
		{
			if (nameBuffer.size() < bufferSize)
			{
				nameBuffer.resize(bufferSize);
			}
			const DWORD length =
			    GetDeviceDriverFileNameW(baseAddress, nameBuffer.data(), static_cast<DWORD>(nameBuffer.size()));
			if (length == 0)
			{
				break;
			}
			if (length < nameBuffer.size() - 1)
			{
				rawPath.assign(nameBuffer.data(), length);
				break;
			}
		}
		if (rawPath.empty())
		{
			continue;
		}

		const auto stem = ExtractFileStem(rawPath);
		if (stem.empty())
		{
			continue;
		}

		cache.entries.push_back(
		    LoadedDriverEntry{
		        .stem = NormalizedString::Create(stem),
		        .normalizedPath = NormalizeDriverImagePath(rawPath),
		    });
	}
}

WfpDriverInfo
LookupWfpDriverInfo(
    const wil::unique_schandle& scm, HRESULT scmError, LoadedDriverCache& loadedDrivers, const std::wstring& driverName)
{
	WfpDriverInfo info;
	const auto serviceName = ExtractWfpDriverServiceName(driverName);
	if (serviceName.empty())
	{
		info.operation = L"OpenServiceW";
		info.error = HRESULT_FROM_WIN32(ERROR_INVALID_NAME);
		info.imagePathOperation = L"EnumDeviceDrivers";
		info.imagePathError = HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
		return info;
	}

	bool queryConfigFailed = false;
	HRESULT queryConfigHr = S_OK;
	bool scmPathFailedNormalize = false;

	if (!scm)
	{
		info.operation = L"OpenSCManagerW";
		info.error = scmError;
	}
	else
	{
		wil::unique_schandle service{OpenServiceW(scm.get(), serviceName.c_str(), SERVICE_QUERY_CONFIG)};
		if (!service)
		{
			info.operation = L"OpenServiceW";
			info.error = GetLastErrorHresult();
		}
		else
		{
			DWORD bytesNeeded = 0;
			std::vector<BYTE> configBuffer;
			const QUERY_SERVICE_CONFIGW* config = nullptr;
			if (!QueryServiceConfigW(service.get(), nullptr, 0, &bytesNeeded))
			{
				const DWORD err = GetLastError();
				if (err == ERROR_INSUFFICIENT_BUFFER && bytesNeeded >= sizeof(QUERY_SERVICE_CONFIGW))
				{
					configBuffer.resize(bytesNeeded);
					auto* rawConfig = reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(configBuffer.data());
					if (QueryServiceConfigW(service.get(), rawConfig, bytesNeeded, &bytesNeeded))
					{
						config = rawConfig;
					}
					else
					{
						queryConfigFailed = true;
						queryConfigHr = GetLastErrorHresult();
					}
				}
				else
				{
					queryConfigFailed = true;
					queryConfigHr = err != ERROR_SUCCESS ? HRESULT_FROM_WIN32(err) : E_FAIL;
				}
			}
			else
			{
				queryConfigFailed = true;
				queryConfigHr = E_UNEXPECTED;
			}

			if (queryConfigFailed)
			{
				info.operation = L"QueryServiceConfigW";
				info.error = queryConfigHr;
			}
			else if (config != nullptr)
			{
				if (config->lpDisplayName != nullptr && *config->lpDisplayName != L'\0')
				{
					if (config->lpDisplayName[0] == L'@')
					{
						const auto resolved =
						    GetResolvedRuleText(config->lpDisplayName, GetDefaultStringResourceLoader());
						if (resolved.status == RuleTextStatus::Resolved && resolved.resolved.has_value())
						{
							info.displayName = *resolved.resolved;
						}
						else
						{
							info.displayName = std::nullopt;
							info.operation = L"resolve_display_name";
							info.error = FAILED(resolved.error) ? resolved.error : E_FAIL;
						}
					}
					else
					{
						info.displayName = config->lpDisplayName;
					}
				}
				else
				{
					info.operation = L"QueryServiceConfigW";
					info.error = HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
				}

				if (config->lpBinaryPathName != nullptr && *config->lpBinaryPathName != L'\0')
				{
					auto normalized = NormalizeDriverImagePath(config->lpBinaryPathName);
					if (normalized.has_value())
					{
						info.imagePath = std::move(*normalized);
						info.imagePathSource = L"service_config";
					}
					else
					{
						scmPathFailedNormalize = true;
					}
				}
			}
		}
	}

	bool loadedPathFailedNormalize = false;
	if (!info.imagePath.has_value())
	{
		EnumerateLoadedDrivers(loadedDrivers);
		if (SUCCEEDED(loadedDrivers.enumError))
		{
			const auto normalizedService = NormalizedString::Create(serviceName);
			std::optional<std::wstring> bestPath;
			NormalizedString bestPathNormalized;
			for (const auto& entry : loadedDrivers.entries)
			{
				if (entry.stem != normalizedService)
				{
					continue;
				}
				if (!entry.normalizedPath.has_value())
				{
					loadedPathFailedNormalize = true;
					continue;
				}
				auto candidateNormalized = NormalizedString::Create(*entry.normalizedPath);
				if (!bestPath.has_value())
				{
					bestPath = *entry.normalizedPath;
					bestPathNormalized = std::move(candidateNormalized);
				}
				else
				{
					const int cmp = NormalizedString::AlphabeticalCompare(candidateNormalized, bestPathNormalized);
					if (cmp < 0 || (cmp == 0 && *entry.normalizedPath < *bestPath))
					{
						bestPath = *entry.normalizedPath;
						bestPathNormalized = std::move(candidateNormalized);
					}
				}
			}
			if (bestPath.has_value())
			{
				info.imagePath = std::move(*bestPath);
				info.imagePathSource = L"loaded_driver_list";
			}
		}
	}

	if (!info.imagePath.has_value())
	{
		if (queryConfigFailed)
		{
			info.imagePathOperation = L"QueryServiceConfigW";
			info.imagePathError = queryConfigHr;
		}
		else if (FAILED(loadedDrivers.enumError))
		{
			info.imagePathOperation = L"EnumDeviceDrivers";
			info.imagePathError = loadedDrivers.enumError;
		}
		else if (scmPathFailedNormalize || loadedPathFailedNormalize)
		{
			info.imagePathOperation = L"normalize_image_path";
			info.imagePathError = HRESULT_FROM_WIN32(ERROR_BAD_PATHNAME);
		}
		else
		{
			info.imagePathOperation = L"EnumDeviceDrivers";
			info.imagePathError = HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
		}
	}

	return info;
}
} // namespace

void
OutputWfpDetails()
{
	// registered first, so an exception below leaves a partial result rather than none
	StartWfpAnalysisJson();

	// verify has admin access
	if (!HasFirewallAdminAccess())
	{
		std::printf(
		    "  %ls failed (0x%08X): administrative privileges required - try running from an elevated Administrator "
		    "command prompt.\n",
		    c_firewallAdminAccessOperation,
		    static_cast<uint32_t>(HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)));
		RecordWfpAnalysisFailure(
		    HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED),
		    c_firewallAdminAccessOperation,
		    L"Administrative privileges are required to analyze WFP; run from an elevated command prompt.");
		THROW_WIN32(ERROR_ACCESS_DENIED);
	}

	wil::unique_schandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
	const HRESULT scmError = scm ? S_OK : GetLastErrorHresult();
	LoadedDriverCache loadedDrivers;

	const auto analysis = AnalyzeWfp(
	    ReadWfpCallouts(),
	    ReadWfpSubLayers(),
	    ReadWfpProviders(),
	    ReadWfpFilters(),
	    WfpLoadResults{
	        .callouts = GetWfpCalloutsLoadResult(),
	        .sublayers = GetWfpSubLayersLoadResult(),
	        .providers = GetWfpProvidersLoadResult(),
	        .filters = GetWfpFiltersLoadResult(),
	    },
	    [&scm, scmError, &loadedDrivers](const std::wstring& driverName)
	    {
		    return LookupWfpDriverInfo(scm, scmError, loadedDrivers, driverName);
	    });

	// one printf per element keeps a string the C locale cannot convert from cutting more than its own line
	for (const auto& line : GetWfpAnalysisConsoleLines(
	         analysis,
	         VerboseOutputEnabled() ? AnalysisOutput::Verbose : AnalysisOutput::Summary))
	{
		std::printf("%ls", line.c_str());
	}

	WriteWfpAnalysisJson(analysis, VerboseOutputEnabled());
}
