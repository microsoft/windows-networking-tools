// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <format>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <Windows.h>
#include <winreg.h>

#include <wil/resource.h>
#include <wil/result.h>

namespace
{
using IsWow64Process2Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
using DisableRedirectionFn = BOOL(WINAPI*)(PVOID*);
using RevertRedirectionFn = BOOL(WINAPI*)(PVOID);

enum class RedirectionMode : uint8_t
{
	Normal,
	Disabled
};

struct Wow64RedirectionApi
{
	DisableRedirectionFn disable{};
	RevertRedirectionFn revert{};
};

static std::string
WideToUtf8(std::wstring_view wide)
{
	if (wide.empty())
	{
		return {};
	}
	const int bytes = WideCharToMultiByte(
	    CP_UTF8,
	    WC_ERR_INVALID_CHARS,
	    wide.data(),
	    static_cast<int>(wide.size()),
	    nullptr,
	    0,
	    nullptr,
	    nullptr);
	THROW_LAST_ERROR_IF(bytes <= 0);
	std::string utf8(static_cast<size_t>(bytes), '\0');
	const int written = WideCharToMultiByte(
	    CP_UTF8,
	    WC_ERR_INVALID_CHARS,
	    wide.data(),
	    static_cast<int>(wide.size()),
	    utf8.data(),
	    bytes,
	    nullptr,
	    nullptr);
	THROW_LAST_ERROR_IF(written <= 0);
	return utf8;
}

static std::string
EscapeJsonString(std::wstring_view text)
{
	const std::string utf8 = WideToUtf8(text);
	std::string out;
	out.reserve(utf8.size() + 8);
	out += '"';
	for (const unsigned char ch : utf8)
	{
		switch (ch)
		{
		case '"':
			out += "\\\"";
			break;
		case '\\':
			out += "\\\\";
			break;
		case '\b':
			out += "\\b";
			break;
		case '\f':
			out += "\\f";
			break;
		case '\n':
			out += "\\n";
			break;
		case '\r':
			out += "\\r";
			break;
		case '\t':
			out += "\\t";
			break;
		default:
			if (ch < 0x20)
			{
				out += std::format("\\u{:04x}", static_cast<unsigned int>(ch));
			}
			else
			{
				out += static_cast<char>(ch);
			}
			break;
		}
	}
	out += '"';
	return out;
}

static std::string
JsonNullableString(const std::optional<std::wstring>& value)
{
	return value.has_value() ? EscapeJsonString(*value) : std::string{"null"};
}

static std::string
FormatHresultHex(HRESULT hr)
{
	return std::format("0x{:08X}", static_cast<uint32_t>(hr));
}

static std::wstring
MachineToName(USHORT machine)
{
	switch (machine)
	{
	case IMAGE_FILE_MACHINE_UNKNOWN:
		return L"unknown";
	case IMAGE_FILE_MACHINE_I386:
		return L"x86";
	case IMAGE_FILE_MACHINE_AMD64:
		return L"x64";
	case IMAGE_FILE_MACHINE_ARM64:
		return L"arm64";
	case IMAGE_FILE_MACHINE_ARMNT:
		return L"arm";
	default:
		return std::format(L"0x{:04X}", machine);
	}
}

static std::wstring
ProcessCompileArch()
{
#if defined(_M_IX86)
	return L"x86";
#elif defined(_M_AMD64)
	return L"x64";
#elif defined(_M_ARM64)
	return L"arm64";
#else
	return L"unknown";
#endif
}

struct EnvQueryResult
{
	bool succeeded{};
	HRESULT error{S_OK};
	std::optional<std::wstring> value;
};

static EnvQueryResult
QueryEnvVar(PCWSTR name)
{
	SetLastError(ERROR_SUCCESS);
	const DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
	if (needed == 0)
	{
		const DWORD gle = GetLastError();
		if (gle == ERROR_SUCCESS)
		{
			return {.succeeded = true, .error = S_OK, .value = std::wstring{}};
		}
		return {.succeeded = false, .error = HRESULT_FROM_WIN32(gle), .value = std::nullopt};
	}
	std::wstring buf(needed, L'\0');
	SetLastError(ERROR_SUCCESS);
	const DWORD copied = GetEnvironmentVariableW(name, buf.data(), needed);
	if (copied == 0)
	{
		const DWORD gle = GetLastError();
		if (gle == ERROR_SUCCESS)
		{
			return {.succeeded = true, .error = S_OK, .value = std::wstring{}};
		}
		return {.succeeded = false, .error = HRESULT_FROM_WIN32(gle), .value = std::nullopt};
	}
	if (copied >= needed)
	{
		return {.succeeded = false, .error = HRESULT_FROM_WIN32(ERROR_MORE_DATA), .value = std::nullopt};
	}
	buf.resize(copied);
	return {.succeeded = true, .error = S_OK, .value = std::move(buf)};
}

static EnvQueryResult
ExpandEnvPattern(PCWSTR pattern)
{
	const DWORD needed = ExpandEnvironmentStringsW(pattern, nullptr, 0);
	if (needed == 0)
	{
		const DWORD gle = GetLastError();
		return {.succeeded = false, .error = HRESULT_FROM_WIN32(gle), .value = std::nullopt};
	}
	std::wstring buf(needed, L'\0');
	const DWORD copied = ExpandEnvironmentStringsW(pattern, buf.data(), needed);
	if (copied == 0 || copied > needed)
	{
		const DWORD gle = GetLastError();
		return {.succeeded = false, .error = HRESULT_FROM_WIN32(gle), .value = std::nullopt};
	}
	// ExpandEnvironmentStringsW includes the NUL terminator in copied when it succeeds.
	if (!buf.empty() && buf.back() == L'\0')
	{
		buf.pop_back();
	}
	return {.succeeded = true, .error = S_OK, .value = std::move(buf)};
}

struct FileProbeOutcome
{
	bool disableAttempted{};
	bool disableSucceeded{};
	HRESULT disableError{S_OK};
	bool found{};
	HRESULT error{S_OK};
	std::optional<std::wstring> foundFileName;
	bool isDirectory{};
};

static FileProbeOutcome
ProbeFile(PCWSTR expandedPath, RedirectionMode mode, const Wow64RedirectionApi& api)
{
	FileProbeOutcome outcome{};
	PVOID oldRedirection = nullptr;
	if (mode == RedirectionMode::Disabled)
	{
		outcome.disableAttempted = true;
		if (!api.disable || !api.revert)
		{
			outcome.disableSucceeded = false;
			outcome.disableError = HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
			return outcome;
		}
		if (!api.disable(&oldRedirection))
		{
			const DWORD gle = GetLastError();
			outcome.disableSucceeded = false;
			outcome.disableError = HRESULT_FROM_WIN32(gle);
			return outcome;
		}
		outcome.disableSucceeded = true;
	}

	WIN32_FIND_DATAW findData{};
	wil::unique_hfind findHandle;
	DWORD findGle = ERROR_SUCCESS;
	{
		auto revertGuard = wil::scope_exit(
		    [&]() noexcept
		    {
			    if (outcome.disableSucceeded)
			    {
				    FAIL_FAST_IF_WIN32_BOOL_FALSE(api.revert(oldRedirection));
			    }
		    });
		findHandle.reset(FindFirstFileExW(expandedPath, FindExInfoBasic, &findData, FindExSearchNameMatch, nullptr, 0));
		findGle = findHandle.is_valid() ? ERROR_SUCCESS : GetLastError();
	}

	if (findHandle.is_valid())
	{
		outcome.found = true;
		outcome.error = S_OK;
		outcome.foundFileName = findData.cFileName;
		outcome.isDirectory = (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
	}
	else
	{
		outcome.found = false;
		outcome.error = HRESULT_FROM_WIN32(findGle);
	}
	return outcome;
}

static std::set<std::wstring>
ListExeNamesInDir(PCWSTR dirPattern, RedirectionMode mode, const Wow64RedirectionApi& api)
{
	std::set<std::wstring> names;
	PVOID oldRedirection = nullptr;
	bool disabled = false;
	if (mode == RedirectionMode::Disabled)
	{
		if (!api.disable || !api.revert || !api.disable(&oldRedirection))
		{
			return names;
		}
		disabled = true;
	}

	std::vector<std::wstring> rawNames;
	{
		auto revertGuard = wil::scope_exit(
		    [&]() noexcept
		    {
			    if (disabled)
			    {
				    FAIL_FAST_IF_WIN32_BOOL_FALSE(api.revert(oldRedirection));
			    }
		    });

		WIN32_FIND_DATAW fd{};
		wil::unique_hfind h{FindFirstFileExW(dirPattern, FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0)};
		if (h.is_valid())
		{
			do
			{
				if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
				{
					rawNames.emplace_back(fd.cFileName);
				}
			} while (FindNextFileW(h.get(), &fd));
		}
	}

	for (auto& name : rawNames)
	{
		std::wstring lower = name;
		for (wchar_t& ch : lower)
		{
			ch = static_cast<wchar_t>(std::towlower(ch));
		}
		names.insert(std::move(lower));
	}
	return names;
}

static std::optional<std::wstring>
DiscoverSystem32OnlyExe(const Wow64RedirectionApi& api, bool isWow64)
{
	const auto sysRoot = ExpandEnvPattern(L"%SystemRoot%");
	if (!sysRoot.succeeded || !sysRoot.value.has_value())
	{
		return std::nullopt;
	}
	const std::wstring sys32Pattern = *sysRoot.value + L"\\System32\\*.exe";
	const std::wstring sysWowPattern = *sysRoot.value + L"\\SysWOW64\\*.exe";

	const auto nativeMode = isWow64 ? RedirectionMode::Disabled : RedirectionMode::Normal;
	const auto sys32Exes = ListExeNamesInDir(sys32Pattern.c_str(), nativeMode, api);
	const auto sysWowExes = ListExeNamesInDir(sysWowPattern.c_str(), RedirectionMode::Normal, api);

	for (const auto& exe : sys32Exes)
	{
		if (!sysWowExes.contains(exe))
		{
			return exe;
		}
	}
	return std::nullopt;
}

static std::optional<std::wstring>
ReadRegString(HKEY key, PCWSTR valueName, HRESULT& outHr)
{
	DWORD type = 0;
	DWORD cbData = 0;
	LSTATUS status = RegQueryValueExW(key, valueName, nullptr, &type, nullptr, &cbData);
	if (status != ERROR_SUCCESS)
	{
		outHr = HRESULT_FROM_WIN32(status);
		return std::nullopt;
	}
	if ((type != REG_SZ && type != REG_EXPAND_SZ) || cbData == 0)
	{
		outHr = HRESULT_FROM_WIN32(ERROR_INVALID_DATATYPE);
		return std::nullopt;
	}
	std::wstring value(cbData / sizeof(wchar_t), L'\0');
	status = RegQueryValueExW(key, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(value.data()), &cbData);
	if (status != ERROR_SUCCESS)
	{
		outHr = HRESULT_FROM_WIN32(status);
		return std::nullopt;
	}
	while (!value.empty() && value.back() == L'\0')
	{
		value.pop_back();
	}
	outHr = S_OK;
	return value;
}

static std::string
FormatProbeOutcomeJson(const FileProbeOutcome& outcome)
{
	std::string json = "{";
	json += std::format("\"disableAttempted\":{},", outcome.disableAttempted ? "true" : "false");
	json += std::format("\"disableSucceeded\":{},", outcome.disableSucceeded ? "true" : "false");
	json += std::format("\"disableErrorHex\":\"{}\",", FormatHresultHex(outcome.disableError));
	json += std::format("\"found\":{},", outcome.found ? "true" : "false");
	json += std::format("\"errorHex\":\"{}\",", FormatHresultHex(outcome.error));
	json += std::format("\"foundFileName\":{},", JsonNullableString(outcome.foundFileName));
	json += std::format("\"isDirectory\":{}", outcome.isDirectory ? "true" : "false");
	json += "}";
	return json;
}

static void
WriteUtf8File(PCWSTR path, std::string_view utf8)
{
	wil::unique_hfile file{
	    CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
	THROW_LAST_ERROR_IF(!file);
	DWORD written = 0;
	if (!utf8.empty())
	{
		THROW_LAST_ERROR_IF(!WriteFile(file.get(), utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr));
	}
}
} // namespace

int
wmain(int argc, wchar_t* argv[])
try
{
	PCWSTR outPath = nullptr;
	for (int i = 1; i < argc; ++i)
	{
		if (std::wcscmp(argv[i], L"--out") == 0 && i + 1 < argc)
		{
			outPath = argv[++i];
		}
		else
		{
			std::fprintf(stderr, "Usage: Wow64Probe.exe [--out <path>]\n");
			return ERROR_INVALID_PARAMETER;
		}
	}

	const HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
	THROW_LAST_ERROR_IF_NULL(kernel32);

	const auto isWow64Process2Fn = reinterpret_cast<IsWow64Process2Fn>(
	    GetProcAddress(kernel32, "IsWow64Process2")); // NOLINT(clang-diagnostic-cast-function-type-strict)
	const Wow64RedirectionApi redirApi{
	    .disable = reinterpret_cast<DisableRedirectionFn>(GetProcAddress(
	        kernel32,
	        "Wow64DisableWow64FsRedirection")), // NOLINT(clang-diagnostic-cast-function-type-strict)
	    .revert = reinterpret_cast<RevertRedirectionFn>(GetProcAddress(
	        kernel32,
	        "Wow64RevertWow64FsRedirection"))}; // NOLINT(clang-diagnostic-cast-function-type-strict)

	USHORT processMachine = IMAGE_FILE_MACHINE_UNKNOWN;
	USHORT nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
	bool wow64Process2Succeeded = false;
	HRESULT wow64Process2Error = S_OK;
	if (isWow64Process2Fn)
	{
		if (isWow64Process2Fn(GetCurrentProcess(), &processMachine, &nativeMachine))
		{
			wow64Process2Succeeded = true;
		}
		else
		{
			wow64Process2Error = HRESULT_FROM_WIN32(GetLastError());
		}
	}
	else
	{
		wow64Process2Error = HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
	}
	const bool isWow64 = wow64Process2Succeeded && processMachine != IMAGE_FILE_MACHINE_UNKNOWN;

	std::optional<std::wstring> systemWow64Dir;
	bool sysWow64Succeeded = false;
	HRESULT sysWow64Error = S_OK;
	std::array<wchar_t, MAX_PATH> sysWow64Buf{};
	const UINT sysWow64Len = GetSystemWow64DirectoryW(sysWow64Buf.data(), static_cast<UINT>(sysWow64Buf.size()));
	if (sysWow64Len > 0 && sysWow64Len < sysWow64Buf.size())
	{
		sysWow64Succeeded = true;
		systemWow64Dir.emplace(sysWow64Buf.data(), sysWow64Len);
	}
	else
	{
		sysWow64Error = HRESULT_FROM_WIN32(GetLastError());
	}

	// OS build info from 64-bit HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion
	std::optional<std::wstring> currentBuild;
	std::optional<DWORD> ubr;
	{
		HKEY rawKey = nullptr;
		if (RegOpenKeyExW(
		        HKEY_LOCAL_MACHINE,
		        LR"(SOFTWARE\Microsoft\Windows NT\CurrentVersion)",
		        0,
		        KEY_READ | KEY_WOW64_64KEY,
		        &rawKey) == ERROR_SUCCESS)
		{
			wil::unique_hkey key{rawKey};
			HRESULT hr = S_OK;
			currentBuild = ReadRegString(key.get(), L"CurrentBuildNumber", hr);
			DWORD valType = 0;
			DWORD valData = 0;
			DWORD cb = sizeof(valData);
			if (RegQueryValueExW(key.get(), L"UBR", nullptr, &valType, reinterpret_cast<LPBYTE>(&valData), &cb) ==
			        ERROR_SUCCESS &&
			    valType == REG_DWORD)
			{
				ubr = valData;
			}
		}
	}

	// 14 environment variables per 07-wow64.md §3.2
	constexpr std::array<PCWSTR, 14> c_envVarNames{
	    L"ProgramFiles",
	    L"ProgramFiles(x86)",
	    L"ProgramW6432",
	    L"CommonProgramFiles",
	    L"CommonProgramFiles(x86)",
	    L"CommonProgramW6432",
	    L"PROCESSOR_ARCHITECTURE",
	    L"PROCESSOR_ARCHITEW6432",
	    L"SystemRoot",
	    L"windir",
	    L"ProgramData",
	    L"ALLUSERSPROFILE",
	    L"PUBLIC",
	    L"SystemDrive"};

	// 64-bit registry HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion
	HRESULT regOpenHr = S_OK;
	std::optional<std::wstring> regProgramFilesDir;
	HRESULT regProgramFilesHr = S_OK;
	std::optional<std::wstring> regCommonFilesDir;
	HRESULT regCommonFilesHr = S_OK;
	{
		HKEY rawKey = nullptr;
		const LSTATUS openStatus = RegOpenKeyExW(
		    HKEY_LOCAL_MACHINE,
		    LR"(SOFTWARE\Microsoft\Windows\CurrentVersion)",
		    0,
		    KEY_READ | KEY_WOW64_64KEY,
		    &rawKey);
		if (openStatus != ERROR_SUCCESS)
		{
			regOpenHr = HRESULT_FROM_WIN32(openStatus);
			regProgramFilesHr = regOpenHr;
			regCommonFilesHr = regOpenHr;
		}
		else
		{
			wil::unique_hkey key{rawKey};
			regProgramFilesDir = ReadRegString(key.get(), L"ProgramFilesDir", regProgramFilesHr);
			regCommonFilesDir = ReadRegString(key.get(), L"CommonFilesDir", regCommonFilesHr);
		}
	}

	const auto sys32OnlyFile = DiscoverSystem32OnlyExe(redirApi, isWow64);
	std::vector<std::wstring> probePatterns{
	    L"%SystemRoot%\\System32\\svchost.exe",
	    L"%SystemRoot%\\System32\\drivers\\etc\\hosts",
	    L"%SystemRoot%\\Sysnative\\svchost.exe",
	    L"%SystemRoot%\\SysWOW64\\svchost.exe",
	    L"%SystemRoot%\\System32\\catroot",
	    L"%SystemRoot%\\System32\\spool\\drivers",
	    L"%SystemRoot%\\System32\\driverstore",
	    L"%ProgramFiles%\\Windows Defender\\MsMpEng.exe",
	    L"%ProgramW6432%\\Windows Defender\\MsMpEng.exe",
	    L"%SystemRoot%\\SysArm32",
	    L"%SystemRoot%\\SyChpe32"};
	if (sys32OnlyFile.has_value())
	{
		probePatterns.push_back(L"%SystemRoot%\\System32\\" + *sys32OnlyFile);
	}

	FileProbeOutcome sysnativeNormal{};
	FileProbeOutcome sysnativeDisabled{};

	std::string json = "{\n";
	json += std::format("  \"processArchitecture\": {},\n", EscapeJsonString(ProcessCompileArch()));
	json += std::format("  \"pointerSizeBits\": {},\n", static_cast<unsigned int>(sizeof(void*) * 8));
	json += "  \"osBuild\": {\n";
	json += std::format("    \"currentBuildNumber\": {},\n", JsonNullableString(currentBuild));
	json += std::format("    \"ubr\": {}\n", ubr.has_value() ? std::to_string(*ubr) : std::string{"null"});
	json += "  },\n";

	json += "  \"isWow64Process2\": {\n";
	json += std::format("    \"succeeded\": {},\n", wow64Process2Succeeded ? "true" : "false");
	json += std::format("    \"errorHex\": \"{}\",\n", FormatHresultHex(wow64Process2Error));
	json += std::format("    \"processMachine\": \"0x{:04X}\",\n", processMachine);
	json += std::format("    \"processMachineName\": {},\n", EscapeJsonString(MachineToName(processMachine)));
	json += std::format("    \"nativeMachine\": \"0x{:04X}\",\n", nativeMachine);
	json += std::format("    \"nativeMachineName\": {},\n", EscapeJsonString(MachineToName(nativeMachine)));
	json += std::format("    \"isWow64\": {}\n", isWow64 ? "true" : "false");
	json += "  },\n";

	json += "  \"systemWow64Directory\": {\n";
	json += std::format("    \"succeeded\": {},\n", sysWow64Succeeded ? "true" : "false");
	json += std::format("    \"errorHex\": \"{}\",\n", FormatHresultHex(sysWow64Error));
	json += std::format("    \"path\": {}\n", JsonNullableString(systemWow64Dir));
	json += "  },\n";

	json += "  \"environmentVariables\": [\n";
	for (size_t i = 0; i < c_envVarNames.size(); ++i)
	{
		const PCWSTR name = c_envVarNames[i];
		const auto getEnv = QueryEnvVar(name);
		const std::wstring pattern = std::wstring{L"%"} + name + L"%";
		const auto expEnv = ExpandEnvPattern(pattern.c_str());
		json += "    {\n";
		json += std::format("      \"name\": {},\n", EscapeJsonString(name));
		json += "      \"getEnvironmentVariable\": {\n";
		json += std::format("        \"present\": {},\n", getEnv.succeeded ? "true" : "false");
		json += std::format("        \"errorHex\": \"{}\",\n", FormatHresultHex(getEnv.error));
		json += std::format("        \"value\": {}\n", JsonNullableString(getEnv.value));
		json += "      },\n";
		json += "      \"expandEnvironmentStrings\": {\n";
		json += std::format("        \"input\": {},\n", EscapeJsonString(pattern));
		json += std::format("        \"succeeded\": {},\n", expEnv.succeeded ? "true" : "false");
		json += std::format("        \"errorHex\": \"{}\",\n", FormatHresultHex(expEnv.error));
		json += std::format("        \"value\": {}\n", JsonNullableString(expEnv.value));
		json += "      }\n";
		json += (i + 1 < c_envVarNames.size()) ? "    },\n" : "    }\n";
	}
	json += "  ],\n";

	json += "  \"registry64BitCurrentVersion\": {\n";
	json += std::format("    \"openErrorHex\": \"{}\",\n", FormatHresultHex(regOpenHr));
	json += "    \"programFilesDir\": {\n";
	json += std::format("      \"errorHex\": \"{}\",\n", FormatHresultHex(regProgramFilesHr));
	json += std::format("      \"value\": {}\n", JsonNullableString(regProgramFilesDir));
	json += "    },\n";
	json += "    \"commonFilesDir\": {\n";
	json += std::format("      \"errorHex\": \"{}\",\n", FormatHresultHex(regCommonFilesHr));
	json += std::format("      \"value\": {}\n", JsonNullableString(regCommonFilesDir));
	json += "    }\n";
	json += "  },\n";

	json += std::format("  \"system32OnlySampleFile\": {},\n", JsonNullableString(sys32OnlyFile));

	json += "  \"fileProbes\": [\n";
	for (size_t i = 0; i < probePatterns.size(); ++i)
	{
		const auto& pattern = probePatterns[i];
		const auto expanded = ExpandEnvPattern(pattern.c_str());
		FileProbeOutcome normal{};
		FileProbeOutcome disabled{};
		if (expanded.succeeded && expanded.value.has_value())
		{
			normal = ProbeFile(expanded.value->c_str(), RedirectionMode::Normal, redirApi);
			disabled = ProbeFile(expanded.value->c_str(), RedirectionMode::Disabled, redirApi);
		}
		if (pattern == L"%SystemRoot%\\Sysnative\\svchost.exe")
		{
			sysnativeNormal = normal;
			sysnativeDisabled = disabled;
		}
		json += "    {\n";
		json += std::format("      \"pattern\": {},\n", EscapeJsonString(pattern));
		json += std::format("      \"expandedPath\": {},\n", JsonNullableString(expanded.value));
		json += std::format("      \"withoutDisable\": {},\n", FormatProbeOutcomeJson(normal));
		json += std::format("      \"withDisable\": {}\n", FormatProbeOutcomeJson(disabled));
		json += (i + 1 < probePatterns.size()) ? "    },\n" : "    }\n";
	}
	json += "  ],\n";

	json += "  \"sysnativeWithRedirectionDisabled\": {\n";
	json += std::format("    \"resolvedWithRedirectionOn\": {},\n", sysnativeNormal.found ? "true" : "false");
	json += std::format("    \"resolvedWithRedirectionOff\": {},\n", sysnativeDisabled.found ? "true" : "false");
	json += std::format("    \"offErrorHex\": \"{}\"\n", FormatHresultHex(sysnativeDisabled.error));
	json += "  }\n";
	json += "}\n";

	if (outPath)
	{
		WriteUtf8File(outPath, json);
	}
	else
	{
		std::fwrite(json.data(), 1, json.size(), stdout);
	}
	return 0;
}
catch (const std::exception& ex)
{
	std::fprintf(stderr, "Error: %s\n", ex.what());
	return ERROR_INTERNAL_ERROR;
}
