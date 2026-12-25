#include <format>
#include <span>
#include <string>
#include <cstdint>
#include <cwchar>
#include <string_view>
#include <vector>

#include <windows.h>
#include <netfw.h>
#include <sddl.h>
#include <userenv.h>
#include <wil/resource.h>
#include "FwDiagnose.h"

#include "NormalizedFirewallRule.h"
#include "RuleDeletion.h"

#include <algorithm>
#include <ws2def.h>

namespace details
{
static WORD
MajorVersionFromSchemaVersion(WORD word) noexcept
{
	constexpr WORD MajorVersionOffset = 8;
	constexpr WORD MajorVersionBitMask = 0xFF00;
	return (word & MajorVersionBitMask) >> MajorVersionOffset;
}

static WORD
MinorVersionFromSchemaVersion(WORD word) noexcept
{
	constexpr WORD MinorVersionBitMask = 0x00FF;
	return word & MinorVersionBitMask;
}

static WORD
OSPlatformFromFWPlatform(FW_OS_PLATFORM platform)
{
	// trim off high-order FW bits to read the OS platform field that matches VER_PLATFORM_XXX values
	constexpr BYTE FWPlatformBitMask = 7;
	return platform.bPlatform & FWPlatformBitMask;
}

static std::wstring
ToString(FW_DIRECTION direction)
{
	switch (direction)
	{
	case FW_DIR_INVALID:
		return L"FW_DIR_INVALID";
	case FW_DIR_IN:
		return L"FW_DIR_IN";
	case FW_DIR_OUT:
		return L"FW_DIR_OUT";
	default:
		return L"(unknown FW_DIRECTION " + std::to_wstring(direction) + L")";
	}
}

static std::wstring
ToString(NET_FW_IP_PROTOCOL protocol)
{
	switch (protocol)
	{
	case NET_FW_IP_PROTOCOL_TCP:
		return L"NET_FW_IP_PROTOCOL_TCP";
	case NET_FW_IP_PROTOCOL_UDP:
		return L"NET_FW_IP_PROTOCOL_UDP";
	case NET_FW_IP_PROTOCOL_ANY:
		return L"NET_FW_IP_PROTOCOL_ANY";
	default:
		return std::to_wstring(protocol);
	}
}

static std::wstring
ToString(FW_RULE_ACTION action)
{
	switch (action)
	{
	case FW_RULE_ACTION_INVALID:
		return L"FW_RULE_ACTION_INVALID";
	case FW_RULE_ACTION_ALLOW_BYPASS:
		return L"FW_RULE_ACTION_ALLOW_BYPASS";
	case FW_RULE_ACTION_BLOCK:
		return L"FW_RULE_ACTION_BLOCK";
	case FW_RULE_ACTION_ALLOW:
		return L"FW_RULE_ACTION_ALLOW";
	default:
		return L"(unknown FW_RULE_ACTION " + std::to_wstring(action) + L")";
	}
}

static std::wstring
ToString(FW_OS_PLATFORM platform)
{
	std::wstring result;
	const auto os_platform = OSPlatformFromFWPlatform(platform);

	result += L"Platform: ";
	if (os_platform == VER_PLATFORM_WIN32s)
	{
		result += L"VER_PLATFORM_WIN32s";
	}
	else if (os_platform == VER_PLATFORM_WIN32_WINDOWS)
	{
		result += L"VER_PLATFORM_WIN32_WINDOWS";
	}
	else if (os_platform == VER_PLATFORM_WIN32_NT)
	{
		result += L"VER_PLATFORM_WIN32_NT";
	}
	else
	{
		result += L"(unknown platform " + std::to_wstring(platform.bPlatform) + L")";
	}

	result += L", Major Version: " + std::to_wstring(platform.bMajorVersion);
	result += L", Minor Version: " + std::to_wstring(platform.bMinorVersion);
	return result;
}

static std::wstring
ToString(FW_RULE_ORIGIN_TYPE type)
{
	switch (type)
	{
	case FW_RULE_ORIGIN_INVALID:
		return L"FW_RULE_ORIGIN_INVALID";
	case FW_RULE_ORIGIN_LOCAL:
		return L"FW_RULE_ORIGIN_LOCAL";
	case FW_RULE_ORIGIN_GP:
		return L"FW_RULE_ORIGIN_GP";
	case FW_RULE_ORIGIN_DYNAMIC:
		return L"FW_RULE_ORIGIN_DYNAMIC";
	case FW_RULE_ORIGIN_AUTOGEN:
		return L"FW_RULE_ORIGIN_AUTOGEN";
	case FW_RULE_ORIGIN_HARDCODED:
		return L"FW_RULE_ORIGIN_HARDCODED";
	case FW_RULE_ORIGIN_MDM:
		return L"FW_RULE_ORIGIN_MDM";
		// Hyper-V rule origins for host translated rules
	case FW_RULE_ORIGIN_HOST_LOCAL:
		return L"HyperV-Firewall (FW_RULE_ORIGIN_HOST_LOCAL)";
	case FW_RULE_ORIGIN_HOST_GP:
		return L"HyperV-Firewall (FW_RULE_ORIGIN_HOST_GP)";
	case FW_RULE_ORIGIN_HOST_DYNAMIC:
		return L"HyperV-Firewall (FW_RULE_ORIGIN_HOST_DYNAMIC)";
	case FW_RULE_ORIGIN_HOST_MDM:
		return L"HyperV-Firewall (FW_RULE_ORIGIN_HOST_MDM)";
	default:
		return L"(unknown FW_RULE_ORIGIN_TYPE " + std::to_wstring(type) + L")";
	}
}

static std::wstring
ToString(FW_RULE_FLAG flag)
{
	if (flag == FW_RULE_FLAGS_NONE)
	{
		return L"FW_RULE_FLAGS_NONE";
	}

	std::wstring result;
	if (flag & FW_RULE_FLAGS_ACTIVE)
	{
		result += L"FW_RULE_FLAGS_ACTIVE | ";
	}
	if (flag & FW_RULE_FLAGS_AUTHENTICATE)
	{
		result += L"FW_RULE_FLAGS_AUTHENTICATE | ";
	}
	if (flag & FW_RULE_FLAGS_AUTHENTICATE_WITH_ENCRYPTION)
	{
		result += L"FW_RULE_FLAGS_AUTHENTICATE_WITH_ENCRYPTION | ";
	}
	if (flag & FW_RULE_FLAGS_ROUTEABLE_ADDRS_TRAVERSE)
	{
		result += L"FW_RULE_FLAGS_ROUTEABLE_ADDRS_TRAVERSE | ";
	}
	if (flag & FW_RULE_FLAGS_LOOSE_SOURCE_MAPPED)
	{
		result += L"FW_RULE_FLAGS_LOOSE_SOURCE_MAPPED | ";
	}
	static_assert(FW_RULE_FLAGS_AUTOGENERATE_CONNECTION_SECURITY_RULE == FW_RULE_FLAGS_AUTH_WITH_NO_ENCAPSULATION);
	if (flag & FW_RULE_FLAGS_AUTH_WITH_NO_ENCAPSULATION)
	{
		result += L"FW_RULE_FLAGS_AUTH_WITH_NO_ENCAPSULATION + FW_RULE_FLAGS_AUTOGENERATE_CONNECTION_SECURITY_RULE | ";
	}
	if (flag & FW_RULE_FLAGS_AUTH_WITH_ENC_NEGOTIATE)
	{
		result += L"FW_RULE_FLAGS_AUTH_WITH_ENC_NEGOTIATE | ";
	}
	if (flag & FW_RULE_FLAGS_ROUTEABLE_ADDRS_TRAVERSE_DEFER_APP)
	{
		result += L"FW_RULE_FLAGS_ROUTEABLE_ADDRS_TRAVERSE_DEFER_APP | ";
	}
	if (flag & FW_RULE_FLAGS_ROUTEABLE_ADDRS_TRAVERSE_DEFER_USER)
	{
		result += L"FW_RULE_FLAGS_ROUTEABLE_ADDRS_TRAVERSE_DEFER_USER | ";
	}
	if (flag & FW_RULE_FLAGS_AUTHENTICATE_BYPASS_OUTBOUND)
	{
		result += L"FW_RULE_FLAGS_AUTHENTICATE_BYPASS_OUTBOUND | ";
	}
	if (flag & FW_RULE_FLAGS_ALLOW_PROFILE_CROSSING)
	{
		result += L"FW_RULE_FLAGS_ALLOW_PROFILE_CROSSING | ";
	}
	if (flag & FW_RULE_FLAGS_LOCAL_ONLY_MAPPED)
	{
		result += L"FW_RULE_FLAGS_LOCAL_ONLY_MAPPED | ";
	}
	if (flag & FW_RULE_FLAGS_LUA_CONDITIONAL_ACE)
	{
		result += L"FW_RULE_FLAGS_LUA_CONDITIONAL_ACE | ";
	}
	if (flag & FW_RULE_FLAGS_BIND_TO_INTERFACE)
	{
		result += L"FW_RULE_FLAGS_BIND_TO_INTERFACE | ";
	}

	if (!result.empty())
	{
		// remove trailing " | "
		result.erase(result.size() - 3);
	}
	return result;
}

static std::wstring
ToString(FW_RULE_FLAGS2 flag)
{
	if (flag == FW_RULE_FLAGS2_NONE)
	{
		return L"FW_RULE_FLAGS2_NONE";
	}

	std::wstring result;

	if (flag & FW_RULE_FLAGS2_SYSTEMOS_ONLY)
	{
		result += L"FW_RULE_FLAGS2_SYSTEMOS_ONLY | ";
	}
	if (flag & FW_RULE_FLAGS2_GAMEOS_ONLY)
	{
		result += L"FW_RULE_FLAGS2_GAMEOS_ONLY | ";
	}
	if (flag & FW_RULE_FLAGS2_DEVMODE)
	{
		result += L"FW_RULE_FLAGS2_DEVMODE | ";
	}
	if (flag & FW_RULE_FLAGS2_EMPTY_REMOTENAME)
	{
		result += L"FW_RULE_FLAGS2_EMPTY_REMOTENAME | ";
	}
	if (flag & FW_RULE_FLAGS2_NOT_REMOTENAME)
	{
		result += L"FW_RULE_FLAGS2_NOT_REMOTENAME | ";
	}
	if (flag & FW_RULE_FLAGS2_CALLOUT_AND_AUDIT)
	{
		result += L"FW_RULE_FLAGS2_CALLOUT_AND_AUDIT | ";
	}
	if (flag & FW_RULE_FLAGS2_APP_LOOPBACK)
	{
		result += L"FW_RULE_FLAGS2_APP_LOOPBACK | ";
	}
	if (flag & FW_RULE_FLAGS2_INDIRECT_NAME_RESOLVED)
	{
		result += L"FW_RULE_FLAGS2_INDIRECT_NAME_RESOLVED | ";
	}
	if (flag & FW_RULE_FLAGS2_INDIRECT_DESCRIPTION_RESOLVED)
	{
		result += L"FW_RULE_FLAGS2_INDIRECT_DESCRIPTION_RESOLVED | ";
	}
	if (flag & FW_RULE_FLAGS2_DELAY_ENFORCE)
	{
		result += L"FW_RULE_FLAGS2_DELAY_ENFORCE | ";
	}
	if (flag & FW_RULE_FLAGS2_AVOID_NETID)
	{
		result += L"FW_RULE_FLAGS2_AVOID_NETID | ";
	}
	if (flag & FW_RULE_FLAGS2_LOOPBACK)
	{
		result += L"FW_RULE_FLAGS2_LOOPBACK | ";
	}
	if (flag & FW_RULE_FLAGS2_EDP)
	{
		result += L"FW_RULE_FLAGS2_EDP | ";
	}
	if (flag & FW_RULE_FLAGS2_TENANT_RESTRICTIONS_HIGH_WEIGHT)
	{
		result += L"FW_RULE_FLAGS2_TENANT_RESTRICTIONS_HIGH_WEIGHT | ";
	}

	if (!result.empty())
	{
		// remove trailing " | "
		result.erase(result.size() - 3);
	}
	return result;
}

//
// ExpandString
//
// Expands the environment variables in a rule's application path, as this process sees them.
//
// Parameters:
//   original_filename [in]  - the path from the rule
//   error             [out] - S_OK, or the failure from ExpandEnvironmentStringsW
//
// Returns:
//   The expanded path; empty when the expansion failed.
//
static std::wstring
ExpandString(const std::wstring& original_filename, HRESULT& error)
{
	error = S_OK;
	std::wstring expanded_string;
	expanded_string.resize(original_filename.size() + 10, L' ');

	for (;;)
	{
		const auto expanded_size = ExpandEnvironmentStringsW(
		    original_filename.c_str(),
		    expanded_string.data(),
		    static_cast<DWORD>(expanded_string.size()));
		if (expanded_size == 0)
		{
			const auto gle = GetLastError();
			error = gle == ERROR_SUCCESS ? E_UNEXPECTED : HRESULT_FROM_WIN32(gle);
			if (VerboseOutputEnabled())
			{
				std::printf(
				    "ExpandEnvironmentStringsW(%ls) failed (0x%08X)\n",
				    GetEscapedConsoleText(original_filename).c_str(),
				    static_cast<uint32_t>(error));
			}
			expanded_string = {};
			break;
		}

		if (expanded_size <= expanded_string.size())
		{
			// the string was expanded, and it fits in the buffer
			expanded_string.resize(expanded_size - 1); // trim the null terminator
			break;
		}

		expanded_string.resize(expanded_size, L' '); // the buffer was not big enough, resize it and try again
	}

	return expanded_string;
}

static bool
IsRuleAnAppxRule(std::wstring_view rule_name)
{
	// 16 == length of '@{' (2) + length of 'ms-resource://' (14)
	constexpr size_t minRuleNameLength = 16;
	if (rule_name.length() < minRuleNameLength)
	{
		return false;
	}
	if (rule_name[0] != L'@' || rule_name[1] != '{')
	{
		return false;
	}

	// now search for ms-resource://  --- this is case-sensitive, but that seems correct for APPX rules
	constexpr auto* appxResourceStringId = L"ms-resource://";
	return rule_name.find(appxResourceStringId) != std::wstring_view::npos;
}

//
// GetStringResourceId
//
// Parses the ID of an indirect string "@<path>,<id>".
//
// Parameters:
//   id_text [in] - the text after the last comma
//
// Returns:
//   The ID, or nullopt unless the whole text is an optional '-' followed by ASCII digits whose value is at
//   most 65535 (string table IDs are 16 bits). No '+', whitespace, or other characters are accepted.
//
static std::optional<UINT>
GetStringResourceId(std::wstring_view id_text) noexcept
{
	if (id_text.starts_with(L'-'))
	{
		id_text.remove_prefix(1);
	}
	if (id_text.empty())
	{
		return std::nullopt;
	}

	UINT value = 0;
	for (const auto character : id_text)
	{
		constexpr UINT maximum_id = 0xFFFF;
		constexpr UINT decimal_base = 10;

		if (character < L'0' || character > L'9')
		{
			return std::nullopt;
		}
		value = value * decimal_base + static_cast<UINT>(character - L'0');
		if (value > maximum_id)
		{
			return std::nullopt;
		}
	}
	return value;
}

//
// ExpandStringResourcePath
//
// The default StringResourceLoader::expandPath: expands the environment variables in a string resource path.
//
// Parameters:
//   path          [in]  - the path from the indirect string
//   expanded_path [out] - the expanded path; empty on failure
//
// Returns:
//   S_OK, or the failure from ExpandEnvironmentStringsW.
//
static HRESULT
ExpandStringResourcePath(const std::wstring& path, std::wstring& expanded_path)
{
	HRESULT error{S_OK};
	expanded_path = ExpandString(path, error);
	return error;
}

//
// LoadStringResourceModule
//
// The default StringResourceLoader::loadModuleAsDataFile: loads a module with LOAD_LIBRARY_AS_DATAFILE, as
// the string resource resolution always has, so the system's language and MUI handling apply.
//
// Parameters:
//   expanded_path [in]  - the expanded path of the module
//   module        [out] - the module, freed when the last copy is destroyed; empty on failure
//
// Returns:
//   S_OK, or HRESULT_FROM_WIN32 of the LoadLibraryExW error (E_FAIL when it set none).
//
static HRESULT
LoadStringResourceModule(const std::wstring& expanded_path, StringResourceModule& module)
{
	module.reset();
	const HMODULE loaded_module = LoadLibraryExW(expanded_path.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE);
	if (!loaded_module)
	{
		const auto gle = GetLastError();
		const HRESULT error = gle == ERROR_SUCCESS ? E_FAIL : HRESULT_FROM_WIN32(gle);
		if (VerboseOutputEnabled())
		{
			std::printf(
			    "LoadLibraryExW(%ls) failed (0x%08X)\n",
			    GetEscapedConsoleText(expanded_path).c_str(),
			    static_cast<uint32_t>(error));
		}
		return error;
	}

	// if allocating the control block throws, shared_ptr frees the module before the exception propagates
	module = StringResourceModule{
	    loaded_module,
	    [](void* module_to_free) noexcept
	    {
		    FreeLibrary(static_cast<HMODULE>(module_to_free));
	    }};
	return S_OK;
}

//
// LoadStringResource
//
// The default StringResourceLoader::loadString: copies a string from a module's string table.
//
// Parameters:
//   module [in]  - the module loaded by LoadStringResourceModule
//   id     [in]  - the string's ID
//   text   [out] - the string, copied by its length (string table entries are not null-terminated)
//
// Returns:
//   S_OK, or HRESULT_FROM_WIN32 of the LoadStringW error when it returned 0
//   (ERROR_RESOURCE_NAME_NOT_FOUND when it set none).
//
static HRESULT
LoadStringResource(HMODULE module, UINT id, std::wstring& text)
{
	text.clear();
	PCWSTR resource{nullptr};
	const auto length = LoadStringW(module, id, reinterpret_cast<LPWSTR>(&resource), 0);
	if (length <= 0 || !resource)
	{
		const auto gle = GetLastError();
		const HRESULT error = HRESULT_FROM_WIN32(gle == ERROR_SUCCESS ? ERROR_RESOURCE_NAME_NOT_FOUND : gle);
		if (VerboseOutputEnabled())
		{
			std::printf("LoadStringW(%u) failed (0x%08X)\n", id, static_cast<uint32_t>(error));
		}
		return error;
	}

	text.assign(resource, static_cast<size_t>(length));
	return S_OK;
}
} // namespace details

const StringResourceLoader&
GetDefaultStringResourceLoader()
{
	static const StringResourceLoader loader{
	    .expandPath = details::ExpandStringResourcePath,
	    .loadModuleAsDataFile = details::LoadStringResourceModule,
	    .loadString = details::LoadStringResource};
	return loader;
}

RuleTextResolution
GetResolvedRuleText(PCWSTR rawText, const StringResourceLoader& loader)
{
	RuleTextResolution resolution;
	if (!rawText)
	{
		return resolution;
	}

	const std::wstring_view text{rawText};
	resolution.raw.emplace(text);
	if (!text.starts_with(L'@') || details::IsRuleAnAppxRule(text))
	{
		resolution.status = text.starts_with(L'@') ? RuleTextStatus::AppxResource : RuleTextStatus::NotIndirect;
		resolution.resolved = resolution.raw;
		return resolution;
	}

	const auto fail = [&resolution](RuleTextFailure failure, HRESULT error)
	{
		resolution.status = RuleTextStatus::Failed;
		resolution.failure = failure;
		resolution.error = error;
		return resolution;
	};

	// the whole reference is checked before anything is loaded
	const auto comma = text.rfind(L',');
	if (comma == std::wstring_view::npos || comma == 1)
	{
		return fail(RuleTextFailure::InvalidReference, S_OK);
	}
	const std::wstring path{text.substr(1, comma - 1)};
	const auto id = details::GetStringResourceId(text.substr(comma + 1));
	if (!id.has_value())
	{
		return fail(RuleTextFailure::InvalidReference, S_OK);
	}

	std::wstring expanded_path;
	const auto expand_error = loader.expandPath(path, expanded_path);
	if (FAILED(expand_error) || expanded_path.empty())
	{
		return fail(RuleTextFailure::PathExpansionFailed, FAILED(expand_error) ? expand_error : E_UNEXPECTED);
	}

	StringResourceModule module;
	const auto load_error = loader.loadModuleAsDataFile(expanded_path, module);
	if (FAILED(load_error) || !module)
	{
		return fail(RuleTextFailure::DllLoadFailed, FAILED(load_error) ? load_error : E_UNEXPECTED);
	}

	// copied while the module is still loaded
	std::wstring resolved;
	const auto string_error = loader.loadString(static_cast<HMODULE>(module.get()), id.value(), resolved);
	if (FAILED(string_error))
	{
		return fail(RuleTextFailure::NotFound, string_error);
	}

	resolution.status = RuleTextStatus::Resolved;
	resolution.resolved.emplace(std::move(resolved));
	return resolution;
}

const RuleTextResolver&
GetDefaultRuleTextResolver()
{
	static const RuleTextResolver resolver = [](PCWSTR rawText)
	{
		return GetResolvedRuleText(rawText, GetDefaultStringResourceLoader());
	};
	return resolver;
}

PCWSTR
GetRuleTextFailureCode(RuleTextFailure failure) noexcept
{
	switch (failure)
	{
	case RuleTextFailure::InvalidReference:
		return L"string_resource_invalid_reference";
	case RuleTextFailure::PathExpansionFailed:
		return L"string_resource_path_expansion_failed";
	case RuleTextFailure::DllLoadFailed:
		return L"string_resource_dll_load_failed";
	case RuleTextFailure::NotFound:
		return L"string_resource_not_found";
	case RuleTextFailure::None:
	default:
		return L"";
	}
}

std::wstring
GetRuleTextFailureMarker(const RuleTextResolution& resolution)
{
	if (resolution.status != RuleTextStatus::Failed)
	{
		return {};
	}
	return std::format(L" (string resource resolution failed: {})", GetRuleTextFailureCode(resolution.failure));
}

std::wstring
GetRuleTextForConsole(const RuleTextResolution& resolution)
{
	if (resolution.resolved.has_value())
	{
		return resolution.resolved->empty() ? std::wstring{FirewallRuleEmptyText} : resolution.resolved.value();
	}
	if (!resolution.raw.has_value())
	{
		return FirewallRuleNoValueText;
	}
	return resolution.raw.value() + GetRuleTextFailureMarker(resolution);
}

namespace details
{
static bool
ContainsEnvironmentVariable(const std::wstring& path, std::span<const std::wstring_view> variables)
{
	// every variable starts with '%', so only those positions in the path can match
	for (auto offset = path.find(L'%'); offset != std::wstring::npos; offset = path.find(L'%', offset + 1))
	{
		const auto remaining_path_size = path.size() - offset;
		for (const auto variable : variables)
		{
			if (variable.size() > remaining_path_size)
			{
				continue;
			}

			constexpr BOOL ignore_case = TRUE;
			if (CompareStringOrdinal(
			        path.c_str() + offset,
			        static_cast<int>(variable.size()),
			        variable.data(),
			        static_cast<int>(variable.size()),
			        ignore_case) == CSTR_EQUAL)
			{
				return true;
			}
		}
	}
	return false;
}

// These variables expand differently for each account. The Firewall service (mpssvc) resolves rule paths as
// LocalService, so a path using one of them does not reach the file of the user who the path was intended for.
static bool
ContainsPerUserEnvironmentVariable(const std::wstring& path)
{
	constexpr std::wstring_view per_user_variables[]{L"%HOMEPATH%", L"%USERNAME%", L"%ONEDRIVE%"};
	return ContainsEnvironmentVariable(path, per_user_variables);
}

// These variables resolve within the profile of the Firewall service account. That can be deliberate, but may be
// unexpected, so a path using one is reported as a warning rather than as a broken rule.
static bool
ContainsServiceProfileEnvironmentVariable(const std::wstring& path)
{
	constexpr std::wstring_view
	    service_profile_variables[]{L"%USERPROFILE%", L"%APPDATA%", L"%LOCALAPPDATA%", L"%TEMP%", L"%TMP%"};
	return ContainsEnvironmentVariable(path, service_profile_variables);
}
} // namespace details

bool
RunningUnderWow64() noexcept
{
	static const bool running_under_wow64 = []() noexcept
	{
		BOOL is_wow64 = FALSE;
		return IsWow64Process(GetCurrentProcess(), &is_wow64) && is_wow64;
	}();
	return running_under_wow64;
}

bool
RunningUnderWow64OnArm64() noexcept
{
	static const bool running_under_wow64_on_arm64 = []() noexcept
	{
		if (!RunningUnderWow64())
		{
			return false;
		}
		USHORT processMachine = IMAGE_FILE_MACHINE_UNKNOWN;
		USHORT nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
		if (!IsWow64Process2(GetCurrentProcess(), &processMachine, &nativeMachine))
		{
			// Conservatively treat unverified WOW64 hosts as ARM64 so application file checks remain skipped.
			return true;
		}
		return processMachine != IMAGE_FILE_MACHINE_UNKNOWN && nativeMachine == IMAGE_FILE_MACHINE_ARM64;
	}();
	return running_under_wow64_on_arm64;
}

namespace details
{
namespace
{
struct NativeEnvVarMapping
{
	std::wstring_view wow64Name;
	PCWSTR nativeName;
};

constexpr NativeEnvVarMapping c_nativeEnvVarMappings[]{
    {L"ProgramFiles", L"ProgramW6432"},
    {L"CommonProgramFiles", L"CommonProgramW6432"},
    {L"PROCESSOR_ARCHITECTURE", L"PROCESSOR_ARCHITEW6432"}};

bool
EqualsOrdinalIgnoreCase(std::wstring_view lhs, std::wstring_view rhs) noexcept
{
	if (lhs.size() != rhs.size())
	{
		return false;
	}
	if (lhs.empty())
	{
		return true;
	}
	return CompareStringOrdinal(
	           lhs.data(),
	           static_cast<int>(lhs.size()),
	           rhs.data(),
	           static_cast<int>(rhs.size()),
	           TRUE) == CSTR_EQUAL;
}

PCWSTR
FindMappedNativeEnvVar(std::wstring_view name) noexcept
{
	for (const auto& mapping : c_nativeEnvVarMappings)
	{
		if (EqualsOrdinalIgnoreCase(name, mapping.wow64Name))
		{
			return mapping.nativeName;
		}
	}
	return nullptr;
}

std::optional<std::wstring>
DefaultLookupEnvVar(PCWSTR name)
{
	const DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
	if (needed == 0)
	{
		return std::nullopt;
	}
	std::wstring value(needed, L'\0');
	const DWORD copied = GetEnvironmentVariableW(name, value.data(), needed);
	if (copied == 0 || copied >= needed)
	{
		return std::nullopt;
	}
	value.resize(copied);
	return value;
}
} // namespace

std::wstring
ExpandStringAsNative(const std::wstring& original_filename, HRESULT& error, const EnvVarLookupFn& lookupEnv)
{
	error = S_OK;
	std::wstring result;
	result.reserve(original_filename.size());

	for (size_t i = 0; i < original_filename.size();)
	{
		if (original_filename[i] != L'%')
		{
			const size_t nextPercent = original_filename.find(L'%', i);
			if (nextPercent == std::wstring::npos)
			{
				result.append(original_filename, i, std::wstring::npos);
				break;
			}
			result.append(original_filename, i, nextPercent - i);
			i = nextPercent;
			continue;
		}

		const size_t j = original_filename.find(L'%', i + 1);
		if (j == std::wstring::npos)
		{
			result.append(original_filename, i, std::wstring::npos);
			break;
		}

		if (j == i + 1)
		{
			result.append(L"%%");
			i = j + 1;
			continue;
		}

		const std::wstring_view name{original_filename.data() + i + 1, j - i - 1};
		if (const PCWSTR mappedNativeName = FindMappedNativeEnvVar(name); mappedNativeName != nullptr)
		{
			const auto value = lookupEnv ? lookupEnv(mappedNativeName) : DefaultLookupEnvVar(mappedNativeName);
			if (!value.has_value() || value->empty())
			{
				error = HRESULT_FROM_WIN32(ERROR_ENVVAR_NOT_FOUND);
				return {};
			}
			// Append mapped native values directly without re-expanding embedded '%' sequences.
			result.append(*value);
			i = j + 1;
			continue;
		}

		HRESULT tokenError{S_OK};
		const std::wstring expandedToken = ExpandString(original_filename.substr(i, j - i + 1), tokenError);
		if (FAILED(tokenError))
		{
			error = tokenError;
			return {};
		}
		result.append(expandedToken);
		i = j + 1;
	}

	return result;
}

bool
PathReferencesSysnative(std::wstring_view path) noexcept
{
	constexpr std::wstring_view segment = L"Sysnative";
	for (size_t pos = 0; pos < path.size(); ++pos)
	{
		if (path[pos] != L'\\' && path[pos] != L'/')
		{
			continue;
		}
		const size_t start = pos + 1;
		if (path.size() - start < segment.size())
		{
			continue;
		}
		if (!EqualsOrdinalIgnoreCase(path.substr(start, segment.size()), segment))
		{
			continue;
		}
		const size_t after = start + segment.size();
		if (after == path.size() || path[after] == L'\\' || path[after] == L'/')
		{
			return true;
		}
	}
	return false;
}

HANDLE
FindFileAsNative(PCWSTR path, WIN32_FIND_DATAW& findData, HRESULT& error) noexcept
{
	error = S_OK;
	findData = {};
	if (!path || path[0] == L'\0' || PathReferencesSysnative(path))
	{
		error = HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
		return INVALID_HANDLE_VALUE;
	}

	PVOID oldValue = nullptr;
	if (!Wow64DisableWow64FsRedirection(&oldValue))
	{
		const auto gle = GetLastError();
		error = gle == ERROR_SUCCESS ? E_FAIL : HRESULT_FROM_WIN32(gle);
		return INVALID_HANDLE_VALUE;
	}

	HANDLE foundFile = INVALID_HANDLE_VALUE;
	DWORD gle = ERROR_SUCCESS;
	{
		const auto revertRedirection = wil::scope_exit(
		    [oldValue]() noexcept
		    {
			    FAIL_FAST_IF_WIN32_BOOL_FALSE(Wow64RevertWow64FsRedirection(oldValue));
		    });
		foundFile = FindFirstFileExW(path, FindExInfoBasic, &findData, FindExSearchNameMatch, nullptr, 0);
		gle = foundFile == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
	}

	if (foundFile == INVALID_HANDLE_VALUE)
	{
		error = gle == ERROR_SUCCESS ? E_FAIL : HRESULT_FROM_WIN32(gle);
	}
	return foundFile;
}
} // namespace details

NormalizedFirewallRule::NormalizedFirewallRule(const FW_RULE* fwRule, WORD requestedRuleVersion)
    : NormalizedFirewallRule(fwRule, requestedRuleVersion, GetDefaultRuleTextResolver())
{
}

//
// NormalizedFirewallRule
//
// Normalizes a rule for comparison and reporting, resolving its name and description with a resolver.
//
// Parameters:
//   fwRule               [in] - the rule; it must outlive this object
//   requestedRuleVersion [in] - the version the store was opened with
//   resolver             [in] - resolves the rule's name and description; GetDefaultRuleTextResolver() by default
//
NormalizedFirewallRule::NormalizedFirewallRule(
    const FW_RULE* fwRule, WORD requestedRuleVersion, const RuleTextResolver& resolver)
{
	fw_rule = fwRule;
	// we must store the version we requested, not the version in the rule
	// the FW_RULE* structure will be allocated based on the requested version
	// not the actual version of the rule
	requested_rule_version = requestedRuleVersion;

	// the key is the resolved text, or the raw text when the resolution failed - never the console marker
	const auto key_of = [](const RuleTextResolution& resolution)
	{
		return resolution.resolved.has_value() ? resolution.resolved.value() : resolution.raw.value_or(L"");
	};
	rule_text.name = resolver(fwRule->wszName);
	rule_text.description = resolver(fwRule->wszDescription);
	rule_name = NormalizedString::Create(key_of(rule_text.name));
	rule_description = key_of(rule_text.description);

	if (fwRule->wszRuleId)
	{
		rule_id.assign(fwRule->wszRuleId);
	}

	// not tracking schema version to compare rules
	// if all other fields are equal, the schema version is not relevant to the rule being equal
	// AppendValue(fwRule->wSchemaVersion);

	// not tracking dwProfiles in the normalized rule
	// to allow comparing rules between profiles
	// AppendValue(fwRule->dwProfiles);

	AppendValue(fwRule->Direction);
	AppendValue(fwRule->wIpProtocol);
	// unnamed union for ports and ICMP types based on the IP Protocol
	switch (fwRule->wIpProtocol)
	{
	case IPPROTO_TCP:
	case IPPROTO_UDP:
	{
		// read TCP and UDP ports
		AppendValue(fwRule->LocalPorts.wPortKeywords);
		AppendValue(fwRule->LocalPorts.Ports);
		AppendValue(fwRule->RemotePorts.wPortKeywords);
		AppendValue(fwRule->RemotePorts.Ports);
		break;
	}

	case IPPROTO_ICMP:
	case IPPROTO_ICMPV6:
	{
		// read ICMP fields
		AppendValue(fwRule->V4TypeCodeList);
		AppendValue(fwRule->V6TypeCodeList);
		break;
	}

	// we don't have any other protocol-specific firewall rule properties
	default:
		AppendValue(0);
		break;
	}

	// not tracking the AddressKeywords or Addresses in the normalized rule
	// to allow comparing rules that want to ignore the keyword for local-subnet
	// AppendValue(fwRule->LocalAddresses.dwV4AddressKeywords);
	// AppendValue(fwRule->LocalAddresses.dwV6AddressKeywords);
	AppendValue(fwRule->LocalAddresses.V4SubNets);
	AppendValue(fwRule->LocalAddresses.V4Ranges);
	AppendValue(fwRule->LocalAddresses.V6SubNets);
	AppendValue(fwRule->LocalAddresses.V6Ranges);

	// not tracking the AddressKeywords or Addresses in the normalized rule
	// to allow comparing rules that want to ignore the keyword for local-subnet
	// AppendValue(fwRule->RemoteAddresses.dwV4AddressKeywords);
	// AppendValue(fwRule->RemoteAddresses.dwV6AddressKeywords);
	AppendValue(fwRule->RemoteAddresses.V4SubNets);
	AppendValue(fwRule->RemoteAddresses.V4Ranges);
	AppendValue(fwRule->RemoteAddresses.V6SubNets);
	AppendValue(fwRule->RemoteAddresses.V6Ranges);

	AppendValue(fwRule->LocalInterfaceIds);
	AppendValue(fwRule->dwLocalInterfaceTypes);
	AppendValue(fwRule->wszLocalApplication);
	CheckIfLocalApplicationExists();
	AppendValue(fwRule->wszLocalService);

	AppendValue(fwRule->Action);

	// not tracking wFlags in the normalized rule
	// to allow comparing rules regardless if they are enabled or disabled
	// AppendValue(fwRule->wFlags);
	is_rule_enabled = (fwRule->wFlags & FW_RULE_FLAGS_ACTIVE) == FW_RULE_FLAGS_ACTIVE;

	AppendValue(fwRule->wszRemoteMachineAuthorizationList);
	AppendValue(fwRule->wszRemoteUserAuthorizationList);
	AppendValue(fwRule->wszEmbeddedContext);
	AppendValue(fwRule->PlatformValidityList);

	AppendValue(fwRule->Status);
	AppendValue(fwRule->Origin);
	AppendValue(fwRule->wszGPOName);
	AppendValue(fwRule->Reserved);

	AppendValue(static_cast<const FW_OBJECT_METADATA*>(fwRule->pMetaData));

	AppendValue(fwRule->wszLocalUserAuthorizationList);
	AppendValue(fwRule->wszPackageId);
	AppendValue(fwRule->wszLocalUserOwner);
	ProcessLocalUserSid();

	AppendValue(fwRule->dwTrustTupleKeywords);
	AppendValue(fwRule->OnNetworkNames);
	AppendValue(fwRule->wszSecurityRealmId);
	AppendValue(fwRule->wFlags2);
	AppendValue(fwRule->RemoteOutServerNames);
	AppendValue(fwRule->wszFqbn);
	AppendValue(fwRule->compartmentId);

	if (!SupportsFieldsFromVersion(FW_BINARY_VERSION_31))
	{
		AppendValue(GUID{});  // FW_RULE::providerContextKey
		AppendValue(DWORD{}); // FW_RULE::FW_DYNAMIC_KEYWORD_ADDRESS_ID_LIST::dwNumIds
	}
	else
	{
		// fields are present in 2.31 and later
		AppendValue(fwRule->providerContextKey);
		AppendValue(fwRule->RemoteDynamicKeywordAddresses);
	}

	// nullptr when the field is not available, which matches a rule that has no package family name
	const auto package_family_name = PackageFamilyName();
	if (package_family_name)
	{
		auto temp_name = NormalizedString::Create(package_family_name);
		normalized_package_family_name.swap(temp_name);
	}
	AppendValue(package_family_name);
	ProcessPackageIdentity();
}

//
// ProcessPackageIdentity
//
// Sets package_identity for a rule with a package ID or a package family name. When the rule has only a
// family name, the package ID (the app-container SID) is derived from it; that works whether or not the
// package is installed.
//
void
NormalizedFirewallRule::ProcessPackageIdentity()
{
	const PCWSTR package_id = fw_rule->wszPackageId;
	const PCWSTR package_family_name = PackageFamilyName();
	const bool has_package_id = package_id && package_id[0] != L'\0';
	const bool has_package_family_name = package_family_name && package_family_name[0] != L'\0';
	if (!has_package_id && !has_package_family_name)
	{
		return;
	}

	RulePackageIdentity identity;
	if (has_package_family_name)
	{
		identity.packageFamilyName = package_family_name;
	}

	if (has_package_id)
	{
		identity.packageId = package_id;
	}
	else
	{
		identity.packageIdSource = PackageIdSource::DerivedFromFamilyName;
		wil::unique_sid app_container_sid;
		identity.packageIdFailure =
		    DeriveAppContainerSidFromAppContainerName(package_family_name, app_container_sid.addressof());
		if (SUCCEEDED(identity.packageIdFailure))
		{
			wil::unique_hlocal_string sid_string;
			if (ConvertSidToStringSidW(app_container_sid.get(), sid_string.addressof()))
			{
				identity.packageId = sid_string.get();
			}
			else
			{
				const auto gle = GetLastError();
				identity.packageIdFailure = gle == ERROR_SUCCESS ? E_UNEXPECTED : HRESULT_FROM_WIN32(gle);
				identity.packageIdFailedStep = AppContainerSidStep::ConvertSidToString;
			}
		}
	}
	package_identity = std::move(identity);
}

static std::wstring
AddressKeywordToString(DWORD keyword);
static std::wstring
PortKeywordToString(DWORD keyword);

namespace details
{
// Condition fields that are empty do not restrict the rule, so they print the effective policy rather than "(none)"
static std::wstring
NotRestrictedText(std::wstring_view scope)
{
	return std::format(L"(not restricted - {})", scope);
}

static std::wstring
ConditionTextToString(PCWSTR value, std::wstring_view scope)
{
	if (!value || *value == L'\0')
	{
		return NotRestrictedText(scope);
	}
	return value;
}

static bool
HasAddressEntries(const FW_ADDRESSES& addresses) noexcept
{
	return addresses.V4SubNets.dwNumEntries > 0 || addresses.V4Ranges.dwNumEntries > 0 ||
	       addresses.V6SubNets.dwNumEntries > 0 || addresses.V6Ranges.dwNumEntries > 0;
}

// The effective address restriction when a side has no subnets or ranges: keywords, then dynamic keyword addresses
// (remote side only), otherwise any address. Returns an empty string when subnets or ranges restrict the side.
static std::wstring
UnlistedAddressPolicyToString(const FW_ADDRESSES& addresses, DWORD dynamic_keyword_address_count)
{
	if (HasAddressEntries(addresses))
	{
		return {};
	}
	const DWORD keywords = addresses.dwV4AddressKeywords | addresses.dwV6AddressKeywords;
	if (keywords != FW_ADDRESS_KEYWORD_NONE)
	{
		return std::format(L"(set by address keywords: {})", AddressKeywordToString(keywords));
	}
	if (dynamic_keyword_address_count > 0)
	{
		return L"(set by dynamic keyword addresses)";
	}
	return NotRestrictedText(L"any address");
}
static std::wstring
SchemaVersionToString(WORD schema_version)
{
	return std::format(
	    L"{}.{}",
	    MajorVersionFromSchemaVersion(schema_version),
	    MinorVersionFromSchemaVersion(schema_version));
}

template <typename T>
static std::wstring
HexToString(T value)
{
	return std::format(L"0x{:x}", static_cast<uint64_t>(value));
}

static std::wstring
CountToString(DWORD count)
{
	return count == 0 ? std::wstring{FirewallRuleNoValueText} : std::to_wstring(count) + L" entries";
}

static std::wstring
AddressListToString(DWORD count, const FW_ADDRESSES& addresses, DWORD dynamic_keyword_address_count)
{
	if (count > 0)
	{
		return CountToString(count);
	}
	// an empty list only means "any address" when nothing else on that side restricts the address
	auto policy = UnlistedAddressPolicyToString(addresses, dynamic_keyword_address_count);
	return policy.empty() ? std::wstring{FirewallRuleNoValueText} : policy;
}

static std::wstring
PortsToString(const FW_PORT_RANGE_LIST& ports, PCWSTR empty_text)
{
	if (ports.dwNumEntries == 0 || !ports.pPorts)
	{
		return empty_text;
	}

	std::wstring result;
	for (DWORD i = 0; i < ports.dwNumEntries; ++i)
	{
		if (i > 0)
		{
			result += L", ";
		}
		result += std::to_wstring(ports.pPorts[i].wBegin);
		if (ports.pPorts[i].wBegin != ports.pPorts[i].wEnd)
		{
			result += L"-" + std::to_wstring(ports.pPorts[i].wEnd);
		}
	}
	return result;
}

static std::wstring
PortConditionToString(const FW_PORTS& ports)
{
	const auto unlisted_text =
	    ports.wPortKeywords != FW_PORT_KEYWORD_NONE
	        ? std::format(L"(set by port keywords: {})", PortKeywordToString(ports.wPortKeywords))
	        : NotRestrictedText(L"any port");
	return PortsToString(ports.Ports, unlisted_text.c_str());
}

static std::wstring
IcmpTypeCodesToString(const FW_ICMP_TYPE_CODE_LIST& type_codes, PCWSTR empty_text)
{
	if (type_codes.dwNumEntries == 0 || !type_codes.pEntries)
	{
		return empty_text;
	}

	std::wstring result;
	for (DWORD i = 0; i < type_codes.dwNumEntries; ++i)
	{
		if (i > 0)
		{
			result += L", ";
		}
		result += L"[type] " + std::to_wstring(type_codes.pEntries[i].bType) + L" - [code] " +
		          std::to_wstring(type_codes.pEntries[i].wCode);
	}
	return result;
}

static std::wstring
NetworkNamesToString(const FW_NETWORK_NAMES& names, std::wstring_view empty_text)
{
	if (names.dwNumEntries == 0 || !names.wszNames)
	{
		return std::wstring{empty_text};
	}

	std::wstring result;
	for (DWORD i = 0; i < names.dwNumEntries; ++i)
	{
		if (i > 0)
		{
			result += L", ";
		}
		result += FirewallRuleTextToString(names.wszNames[i]);
	}
	return result;
}

static std::wstring
GuidsToString(DWORD count, const GUID* guids, std::wstring_view empty_text)
{
	if (count == 0 || !guids)
	{
		return std::wstring{empty_text};
	}

	std::wstring result;
	for (DWORD i = 0; i < count; ++i)
	{
		if (i > 0)
		{
			result += L", ";
		}
		result += GuidToString(guids[i]);
	}
	return result;
}
} // namespace details

std::wstring
FirewallRuleTextToString(PCWSTR value)
{
	if (!value)
	{
		return FirewallRuleNoValueText;
	}
	if (*value == L'\0')
	{
		return FirewallRuleEmptyText;
	}
	return value;
}

//
// GetEscapedConsoleText
//
// Makes text read from a firewall rule safe to print on the console, so a rule cannot start a new line, overwrite
// the current one, or send a terminal escape sequence. Every console printer of rule text calls this; the JSON report
// escapes the same characters itself. Control characters (U+0000-U+001F, U+007F-U+009F) and the line and paragraph
// separators (U+2028, U+2029) print as \n, \r, \t, or \uXXXX. A backslash prints unchanged, as rule paths are full of
// them, so a rule that holds the two characters \n prints the same as one that holds a line feed; the JSON report
// tells them apart. Other format characters, such as bidirectional marks in localized names, print unchanged.
//
// Parameters:
//   text [in] - rule text
//
// Returns:
//   The text, unchanged when it has no control characters.
//
std::wstring
GetEscapedConsoleText(std::wstring_view text)
{
	const auto needs_escape = [](wchar_t ch) noexcept
	{
		return ch < L'\x20' || (ch >= L'\x7F' && ch <= L'\x9F') || ch == L'\x2028' || ch == L'\x2029';
	};
	if (std::ranges::none_of(text, needs_escape))
	{
		return std::wstring{text};
	}

	std::wstring result;
	result.reserve(text.size() + 16);
	for (const auto ch : text)
	{
		switch (ch)
		{
		case L'\n':
			result += L"\\n";
			break;
		case L'\r':
			result += L"\\r";
			break;
		case L'\t':
			result += L"\\t";
			break;
		default:
			if (needs_escape(ch))
			{
				result += std::format(L"\\u{:04X}", static_cast<uint32_t>(ch));
			}
			else
			{
				result += ch;
			}
			break;
		}
	}
	return result;
}

std::wstring
NormalizedFirewallRule::FieldNotAvailableText() const
{
	// the readable fields are limited by whichever is older: the version the store was opened with or the rule's version
	return std::format(
	    L"(not available in schema version {})",
	    details::SchemaVersionToString(std::min(requested_rule_version, fw_rule->wSchemaVersion)));
}

//
// GetRuleNameForConsole
//
// Returns:
//   The normalized name the console has always shown, followed by GetRuleTextFailureMarker when the name's
//   string resource could not be resolved; empty when the rule has no name. Not escaped.
//
std::wstring
NormalizedFirewallRule::GetRuleNameForConsole() const
{
	return rule_name.value + GetRuleTextFailureMarker(rule_text.name);
}

// Prints every FW_RULE field in declaration order for every rule, so output has the same lines regardless of schema
// version: fields the rule's schema version cannot carry print FieldNotAvailableText(), fields the IP protocol does
// not use print a not-applicable placeholder, and empty fields print FirewallRuleNoValueText.
std::wstring
NormalizedFirewallRule::PrintRule() const
{
	if (!fw_rule)
	{
		return L"<NULL>\n";
	}

	std::wstring result;
	const auto append_line = [&](std::wstring_view label, std::wstring_view value)
	{
		result.append(label);
		result.append(L": ");
		result.append(GetEscapedConsoleText(value));
		result += L'\n';
	};

	append_line(L"Rule Name", GetRuleTextForConsole(rule_text.name));
	append_line(L"Rule ID", FirewallRuleTextToString(fw_rule->wszRuleId));
	append_line(L"Description", GetRuleTextForConsole(rule_text.description));
	append_line(L"Schema Version", details::SchemaVersionToString(fw_rule->wSchemaVersion));
	append_line(
	    L"Profiles",
	    fw_rule->dwProfiles == FW_PROFILE_TYPE_ALL
	        ? details::HexToString(fw_rule->dwProfiles) + L" " + details::NotRestrictedText(L"all profiles")
	        : details::HexToString(fw_rule->dwProfiles));
	append_line(L"Direction", details::ToString(fw_rule->Direction));
	append_line(L"IP Protocol", details::ToString(static_cast<NET_FW_IP_PROTOCOL>(fw_rule->wIpProtocol)));

	// ports and ICMP type/codes share a union in FW_RULE, so only the member that matches the protocol is valid
	constexpr WORD icmp_v4_protocol = 1;
	constexpr WORD icmp_v6_protocol = 58;
	const auto not_applicable = std::format(L"(not applicable to IP protocol {})", fw_rule->wIpProtocol);
	const bool uses_ports =
	    fw_rule->wIpProtocol == NET_FW_IP_PROTOCOL_TCP || fw_rule->wIpProtocol == NET_FW_IP_PROTOCOL_UDP;
	append_line(
	    L"Local Port Keywords",
	    uses_ports ? details::HexToString(fw_rule->LocalPorts.wPortKeywords) : not_applicable);
	append_line(L"Local Ports", uses_ports ? details::PortConditionToString(fw_rule->LocalPorts) : not_applicable);
	append_line(
	    L"Remote Port Keywords",
	    uses_ports ? details::HexToString(fw_rule->RemotePorts.wPortKeywords) : not_applicable);
	append_line(L"Remote Ports", uses_ports ? details::PortConditionToString(fw_rule->RemotePorts) : not_applicable);
	const auto any_icmp_type_code = details::NotRestrictedText(L"any ICMP type and code");
	append_line(
	    L"ICMP v4 Type/Code List",
	    fw_rule->wIpProtocol == icmp_v4_protocol
	        ? details::IcmpTypeCodesToString(fw_rule->V4TypeCodeList, any_icmp_type_code.c_str())
	        : not_applicable);
	append_line(
	    L"ICMP v6 Type/Code List",
	    fw_rule->wIpProtocol == icmp_v6_protocol
	        ? details::IcmpTypeCodesToString(fw_rule->V6TypeCodeList, any_icmp_type_code.c_str())
	        : not_applicable);

	const auto& local = fw_rule->LocalAddresses;
	const auto& remote = fw_rule->RemoteAddresses;
	const DWORD dynamic_keyword_address_count =
	    SupportsFieldsFromVersion(FW_BINARY_VERSION_31) ? fw_rule->RemoteDynamicKeywordAddresses.dwNumIds : 0;
	append_line(L"Local Address V4 Keywords", details::HexToString(local.dwV4AddressKeywords));
	append_line(L"Local Address V6 Keywords", details::HexToString(local.dwV6AddressKeywords));
	append_line(L"Local Address V4 Subnets", details::AddressListToString(local.V4SubNets.dwNumEntries, local, 0));
	append_line(L"Local Address V4 Ranges", details::AddressListToString(local.V4Ranges.dwNumEntries, local, 0));
	append_line(L"Local Address V6 Subnets", details::AddressListToString(local.V6SubNets.dwNumEntries, local, 0));
	append_line(L"Local Address V6 Ranges", details::AddressListToString(local.V6Ranges.dwNumEntries, local, 0));
	append_line(L"Remote Address V4 Keywords", details::HexToString(remote.dwV4AddressKeywords));
	append_line(L"Remote Address V6 Keywords", details::HexToString(remote.dwV6AddressKeywords));
	append_line(
	    L"Remote Address V4 Subnets",
	    details::AddressListToString(remote.V4SubNets.dwNumEntries, remote, dynamic_keyword_address_count));
	append_line(
	    L"Remote Address V4 Ranges",
	    details::AddressListToString(remote.V4Ranges.dwNumEntries, remote, dynamic_keyword_address_count));
	append_line(
	    L"Remote Address V6 Subnets",
	    details::AddressListToString(remote.V6SubNets.dwNumEntries, remote, dynamic_keyword_address_count));
	append_line(
	    L"Remote Address V6 Ranges",
	    details::AddressListToString(remote.V6Ranges.dwNumEntries, remote, dynamic_keyword_address_count));
	append_line(
	    L"Local Interface IDs",
	    details::GuidsToString(
	        fw_rule->LocalInterfaceIds.dwNumLUIDs,
	        fw_rule->LocalInterfaceIds.pLUIDs,
	        details::NotRestrictedText(L"all interfaces")));
	append_line(
	    L"Local Interface Types",
	    fw_rule->dwLocalInterfaceTypes == FW_INTERFACE_TYPE_ALL
	        ? details::HexToString(fw_rule->dwLocalInterfaceTypes) + L" " +
	              details::NotRestrictedText(L"all interface types")
	        : details::HexToString(fw_rule->dwLocalInterfaceTypes));
	append_line(L"Local Application", details::ConditionTextToString(fw_rule->wszLocalApplication, L"any application"));
	append_line(L"Local Service", details::ConditionTextToString(fw_rule->wszLocalService, L"any service"));

	append_line(L"Action", details::ToString(fw_rule->Action));
	append_line(
	    L"Flags",
	    details::ToString(static_cast<FW_RULE_FLAG>(fw_rule->wFlags)) + L" (" + details::HexToString(fw_rule->wFlags) +
	        L")");
	append_line(
	    L"Remote Machine Authorization List",
	    details::ConditionTextToString(fw_rule->wszRemoteMachineAuthorizationList, L"any remote machine"));
	append_line(
	    L"Remote User Authorization List",
	    details::ConditionTextToString(fw_rule->wszRemoteUserAuthorizationList, L"any remote user"));
	append_line(L"Embedded Context", FirewallRuleTextToString(fw_rule->wszEmbeddedContext));

	append_line(
	    L"Platform Validity List",
	    fw_rule->PlatformValidityList.dwNumEntries == 0
	        ? details::NotRestrictedText(L"all platforms")
	        : details::CountToString(fw_rule->PlatformValidityList.dwNumEntries));
	if (fw_rule->PlatformValidityList.pPlatforms)
	{
		for (DWORD i = 0; i < fw_rule->PlatformValidityList.dwNumEntries; ++i)
		{
			result += L"  - " + details::ToString(fw_rule->PlatformValidityList.pPlatforms[i]) + L"\n";
		}
	}

	append_line(
	    L"Status",
	    fw_rule->Status == FW_RULE_STATUS_OK ? std::wstring{L"FW_RULE_STATUS_OK"}
	                                         : std::format(L"0x{:08X}", static_cast<uint32_t>(fw_rule->Status)));
	append_line(L"Origin", details::ToString(fw_rule->Origin));
	append_line(L"GPO Name", FirewallRuleTextToString(fw_rule->wszGPOName));
	append_line(
	    L"MetaData",
	    fw_rule->pMetaData ? details::CountToString(fw_rule->pMetaData->dwNumEntries) : FirewallRuleNoValueText);
	append_line(
	    L"Local User Authorization List",
	    details::ConditionTextToString(fw_rule->wszLocalUserAuthorizationList, L"any local user"));
	append_line(L"Package ID", details::ConditionTextToString(fw_rule->wszPackageId, L"any package"));
	append_line(L"Local User Owner", details::ConditionTextToString(fw_rule->wszLocalUserOwner, L"all users"));
	append_line(L"Trust Tuple Keywords", details::HexToString(fw_rule->dwTrustTupleKeywords));
	append_line(
	    L"Network Names",
	    details::NetworkNamesToString(fw_rule->OnNetworkNames, details::NotRestrictedText(L"any network")));
	append_line(
	    L"Security Realm ID",
	    details::ConditionTextToString(fw_rule->wszSecurityRealmId, L"any security realm"));
	append_line(
	    L"Flags2",
	    details::ToString(static_cast<FW_RULE_FLAGS2>(fw_rule->wFlags2)) + L" (" +
	        details::HexToString(fw_rule->wFlags2) + L")");
	append_line(
	    L"Remote Out Server Names",
	    details::NetworkNamesToString(fw_rule->RemoteOutServerNames, details::NotRestrictedText(L"any server name")));
	append_line(L"FQBN", details::ConditionTextToString(fw_rule->wszFqbn, L"any binary"));
	append_line(L"Compartment ID", std::to_wstring(fw_rule->compartmentId));

	if (SupportsFieldsFromVersion(FW_BINARY_VERSION_31))
	{
		constexpr GUID null_guid{};
		append_line(
		    L"Provider Context Key",
		    fw_rule->providerContextKey == null_guid ? std::wstring{FirewallRuleNoValueText}
		                                             : GuidToString(fw_rule->providerContextKey));
		append_line(
		    L"Remote Dynamic Keyword Address IDs",
		    details::GuidsToString(
		        fw_rule->RemoteDynamicKeywordAddresses.dwNumIds,
		        fw_rule->RemoteDynamicKeywordAddresses.ids,
		        L"(not restricted by dynamic keyword addresses)"));
	}
	else
	{
		append_line(L"Provider Context Key", FieldNotAvailableText());
		append_line(L"Remote Dynamic Keyword Address IDs", FieldNotAvailableText());
	}

	append_line(
	    L"Package Family Name",
	    SupportsFieldsFromVersion(FW_BINARY_VERSION_33)
	        ? details::ConditionTextToString(fw_rule->wszPackageFamilyName, L"any package family")
	        : FieldNotAvailableText());

	return result;
}

bool
NormalizedFirewallRule::RuleTargetsLocalUser() const
{
	return fw_rule->wszLocalUserAuthorizationList && *fw_rule->wszLocalUserAuthorizationList != L'\0';
}

bool
NormalizedFirewallRule::RuleTargetsNtService() const
{
	return fw_rule->wszLocalService != nullptr && fw_rule->wszLocalService[0] != L'\0';
}

bool
NormalizedFirewallRule::RuleTargetsLocalNonSystemApplication() const
{
	if (fw_rule->wszLocalApplication)
	{
		return !RuleTargetsLocalSystemApplication();
	}
	const auto package_family_name = PackageFamilyName();
	return (package_family_name && *package_family_name != L'\0') ||
	       (fw_rule->wszPackageId && *fw_rule->wszPackageId != L'\0');
}

bool
NormalizedFirewallRule::RuleTargetsLocalSystemApplication() const
{
	if (fw_rule->wszLocalApplication && fw_rule->wszLocalApplication[0] != L'\0')
	{
		return NormalizedString::StringCompare(L"system", fw_rule->wszLocalApplication) == 0;
	}
	return false;
}

bool
NormalizedFirewallRule::RuleTargetsLocalAppxRuleApplication() const
{
	if (fw_rule->wszLocalApplication && fw_rule->wszLocalApplication[0] != L'\0')
	{
		return details::IsRuleAnAppxRule(fw_rule->wszLocalApplication);
	}
	return false;
}

void
NormalizedFirewallRule::ReportListWithNoEntries(PCSTR list_description) const
{
	// the full rule cannot be printed here, as PrintRule reads the same list
	std::printf(
	    "  ** Firewall rule has a %hs with an entry count > 0 but no entries - treating it as empty. Rule Name: %ls, "
	    "RuleId: %ls\n",
	    list_description,
	    GetEscapedConsoleText(GetRuleNameForConsole()).c_str(),
	    GetEscapedConsoleText(rule_id).c_str());
}

LookupFailureKind
GetFileLookupFailureKind(HRESULT error) noexcept
{
	if (error == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) || error == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) ||
	    error == HRESULT_FROM_WIN32(ERROR_INVALID_DRIVE) || error == HRESULT_FROM_WIN32(ERROR_INVALID_NAME))
	{
		return LookupFailureKind::ExpectedAbsence;
	}
	return LookupFailureKind::OperationalError;
}

LookupFailureKind
GetUserOwnerLookupFailureKind(UserOwnerResolveFailure step, HRESULT error) noexcept
{
	switch (step)
	{
	case UserOwnerResolveFailure::InvalidSidString:
		if (error == HRESULT_FROM_WIN32(ERROR_INVALID_SID) || error == HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER))
		{
			return LookupFailureKind::ExpectedAbsence;
		}
		break;
	case UserOwnerResolveFailure::AccountLookupFailed:
		if (error == HRESULT_FROM_WIN32(ERROR_NONE_MAPPED))
		{
			return LookupFailureKind::ExpectedAbsence;
		}
		break;
	case UserOwnerResolveFailure::None:
		break;
	}
	return LookupFailureKind::OperationalError;
}

void
RecordFileLookupFailure(NormalizedFirewallRule& rule, HRESULT error)
{
	rule.local_application_lookup_error = error;
	if (GetFileLookupFailureKind(error) == LookupFailureKind::ExpectedAbsence)
	{
		rule.local_application_exists = false;
		rule.local_application_failure_string =
		    std::format("Failed to find the file (0x{:08X})", static_cast<uint32_t>(error));
	}
	else
	{
		// the lookup itself failed, so the file was not checked; such a rule is never offered for deletion
		rule.local_application_exists.reset();
		rule.local_application_failure_string =
		    std::format("FindFirstFileExW failed (0x{:08X})", static_cast<uint32_t>(error));
	}
}

PCWSTR
GetUserOwnerLookupApiName(UserOwnerResolveFailure step) noexcept
{
	switch (step)
	{
	case UserOwnerResolveFailure::InvalidSidString:
		return FW_API(ConvertStringSidToSidW);
	case UserOwnerResolveFailure::AccountLookupFailed:
		return FW_API(LookupAccountSidW);
	case UserOwnerResolveFailure::None:
		break;
	}
	return nullptr;
}

void
RecordUserOwnerLookupFailure(NormalizedFirewallRule& rule, UserOwnerResolveFailure step, HRESULT error)
{
	rule.resolve_name_failure = step;
	rule.resolve_name_error = error;
	if (GetUserOwnerLookupFailureKind(step, error) == LookupFailureKind::ExpectedAbsence)
	{
		rule.successfully_resolved_user_name = false;
		rule.resolve_name_failure_string =
		    step == UserOwnerResolveFailure::InvalidSidString
		        ? std::format("Failed to convert string SID to SID (0x{:08X})", static_cast<uint32_t>(error))
		        : std::format("Failed to lookup account SID (0x{:08X})", static_cast<uint32_t>(error));
	}
	else
	{
		// the lookup itself failed, so the owner was not checked; such a rule is never offered for deletion
		rule.successfully_resolved_user_name.reset();
		// the API names are ASCII
		std::string api;
		for (const wchar_t* character = GetUserOwnerLookupApiName(step); character != nullptr && *character != L'\0';
		     ++character)
		{
			api += static_cast<char>(*character);
		}
		rule.resolve_name_failure_string = std::format("{} failed (0x{:08X})", api, static_cast<uint32_t>(error));
	}
}

void
NormalizedFirewallRule::CheckIfLocalApplicationExists()
{
	if (!fw_rule->wszLocalApplication || fw_rule->wszLocalApplication[0] == L'\0')
	{
		return;
	}
	if (RuleTargetsLocalSystemApplication())
	{
		// "System" identifies the kernel - it is not a file path
		return;
	}
	if (RuleTargetsLocalAppxRuleApplication())
	{
		// appx rules must be checked using appx APIs to check for that package
		return;
	}

	const std::wstring original_filename{fw_rule->wszLocalApplication};
	if (details::ContainsPerUserEnvironmentVariable(original_filename))
	{
		local_application_exists = false;
		local_application_uses_per_user_variable = true;
		local_application_failure_string = "Contains per-user environment variable";
		return;
	}
	if (details::ContainsServiceProfileEnvironmentVariable(original_filename))
	{
		// this expands differently for this process than for the Firewall service, so the file cannot be checked here
		local_application_uses_service_profile_variable = true;
		return;
	}
	if (RunningUnderWow64OnArm64())
	{
		// file system and environment redirection on ARM64 x86 emulation is not yet verified
		return;
	}

	const bool useWow64Native = RunningUnderWow64();
	HRESULT expand_error{S_OK};
	const auto expanded_string = useWow64Native ? details::ExpandStringAsNative(original_filename, expand_error)
	                                            : details::ExpandString(original_filename, expand_error);
	if (FAILED(expand_error))
	{
		// the file could not be checked, which does not mean it is missing
		local_application_expand_error = expand_error;
		local_application_failure_string = std::format(
		    "ExpandEnvironmentStringsW failed (0x{:08X})",
		    static_cast<uint32_t>(local_application_expand_error));
		return;
	}
	if (expanded_string.empty())
	{
		return;
	}

	// now check if the file exists
	WIN32_FIND_DATA find_data{};
	HRESULT lookup_error{S_OK};
	HANDLE found_file = INVALID_HANDLE_VALUE;
	if (useWow64Native)
	{
		found_file = details::FindFileAsNative(expanded_string.c_str(), find_data, lookup_error);
	}
	else
	{
		found_file =
		    FindFirstFileExW(expanded_string.c_str(), FindExInfoBasic, &find_data, FindExSearchNameMatch, nullptr, 0);
		if (found_file == INVALID_HANDLE_VALUE)
		{
			const auto gle = GetLastError();
			lookup_error = gle == ERROR_SUCCESS ? E_FAIL : HRESULT_FROM_WIN32(gle);
		}
	}

	if (found_file == INVALID_HANDLE_VALUE)
	{
		if (DebugOutputEnabled())
		{
			std::printf(
			    "Failed to FindFirstFileExW(%ls) (0x%lx)\n",
			    GetEscapedConsoleText(expanded_string).c_str(),
			    static_cast<uint32_t>(lookup_error));
		}

		RecordFileLookupFailure(*this, lookup_error);
	}

	else
	{
		local_application_exists = true;
		FindClose(found_file);
	}
}

void
NormalizedFirewallRule::ProcessLocalUserSid()
{
	if (!fw_rule->wszLocalUserOwner || fw_rule->wszLocalUserOwner[0] == L'\0')
	{
		return;
	}

	// process the local user owner string for string resources
	wil::unique_any_psid localUserOwnerSid;
	if (!ConvertStringSidToSidW(fw_rule->wszLocalUserOwner, localUserOwnerSid.addressof()))
	{
		const auto gle = GetLastError();
		if (VerboseOutputEnabled())
		{
			std::printf(
			    "ConvertStringSidToSidW(%ls) failed (0x%08X)\n",
			    GetEscapedConsoleText(fw_rule->wszLocalUserOwner).c_str(),
			    static_cast<uint32_t>(HRESULT_FROM_WIN32(gle)));
		}
		RecordUserOwnerLookupFailure(*this, UserOwnerResolveFailure::InvalidSidString, HRESULT_FROM_WIN32(gle));
		return;
	}

	DWORD localUserOwnerNameSize = 0;
	DWORD cchReferencedDomainName = 0;
	SID_NAME_USE sid_name_use{SidTypeUnknown};
	if (!LookupAccountSidW(
	        nullptr,
	        localUserOwnerSid.get(),
	        local_user_owner_name.data(),
	        &localUserOwnerNameSize,
	        local_user_domain_name.data(),
	        &cchReferencedDomainName,
	        &sid_name_use))
	{
		if (GetLastError() == ERROR_INSUFFICIENT_BUFFER)
		{
			local_user_owner_name.resize(localUserOwnerNameSize);
			local_user_domain_name.resize(cchReferencedDomainName);

			if (!LookupAccountSidW(
			        nullptr,
			        localUserOwnerSid.get(),
			        local_user_owner_name.data(),
			        &localUserOwnerNameSize,
			        local_user_domain_name.data(),
			        &cchReferencedDomainName,
			        &sid_name_use))
			{
				const auto gle = GetLastError();
				if (DebugOutputEnabled())
				{
					std::printf(
					    "LookupAccountSidW(%ls) failed (0x%08X)\n",
					    GetEscapedConsoleText(fw_rule->wszLocalUserOwner).c_str(),
					    static_cast<uint32_t>(HRESULT_FROM_WIN32(gle)));
				}

				RecordUserOwnerLookupFailure(
				    *this,
				    UserOwnerResolveFailure::AccountLookupFailed,
				    HRESULT_FROM_WIN32(gle));
				return;
			}

			// on success, the sizes exclude the null terminator that the first call included
			local_user_owner_name.resize(localUserOwnerNameSize);
			local_user_domain_name.resize(cchReferencedDomainName);
			successfully_resolved_user_name = true;

			if (DebugOutputEnabled())
			{
				if (local_user_domain_name.empty())
				{
					std::printf(
					    "Successfully converted LocalUserOwner SID %ls to %ls\n",
					    GetEscapedConsoleText(fw_rule->wszLocalUserOwner).c_str(),
					    GetEscapedConsoleText(local_user_owner_name).c_str());
				}
				else
				{
					std::printf(
					    "Successfully converted LocalUserOwner SID %ls to %ls\\%ls\n",
					    GetEscapedConsoleText(fw_rule->wszLocalUserOwner).c_str(),
					    GetEscapedConsoleText(local_user_domain_name).c_str(),
					    GetEscapedConsoleText(local_user_owner_name).c_str());
				}
			}
		}
		else
		{
			const auto gle = GetLastError();
			if (DebugOutputEnabled())
			{
				std::printf(
				    "LookupAccountSidW(%ls) failed (0x%08X)\n",
				    GetEscapedConsoleText(fw_rule->wszLocalUserOwner).c_str(),
				    static_cast<uint32_t>(HRESULT_FROM_WIN32(gle)));
			}

			RecordUserOwnerLookupFailure(*this, UserOwnerResolveFailure::AccountLookupFailed, HRESULT_FROM_WIN32(gle));
		}
	}
	else
	{
		// should never happen
		FAIL_FAST();
	}
}

void
NormalizedFirewallRule::AppendValue(const GUID& guid)
{
	AppendValue(guid.Data1);
	AppendValue(guid.Data2);
	AppendValue(guid.Data3);
	// append as 1 64-bit integer
	static_assert(sizeof(guid.Data4) == sizeof(uint64_t));
	const unsigned char* data4 = guid.Data4;
	const uint64_t* data4_as_uint64 = reinterpret_cast<const uint64_t*>(data4);
	AppendValue(*data4_as_uint64);
}

// sort the port range so we can find duplicates even if they are in different order
void
NormalizedFirewallRule::AppendValue(const FW_PORT_RANGE_LIST& list)
{
	const auto* ports = list.pPorts;
	const auto ports_count = list.dwNumEntries;
	if (ports_count == 0 || !ports)
	{
		if (ports_count != 0 && !ports)
		{
			ReportListWithNoEntries("port list");
		}
		AppendValue(0);
	}
	else
	{
		AppendValue(ports_count);
		std::vector sorted_ports(ports, ports + ports_count);
		std::ranges::sort(
		    sorted_ports,
		    [](const FW_PORT_RANGE& a, const FW_PORT_RANGE& b)
		    {
			    if (a.wBegin != b.wBegin)
			    {
				    return a.wBegin < b.wBegin;
			    }
			    return a.wEnd < b.wEnd;
		    });
		for (const auto& port : sorted_ports)
		{
			AppendValue(port.wBegin);
			AppendValue(port.wEnd);
		}
	}
}

// sort the ICMP range list so we can find duplicates even if they are in different order
void
NormalizedFirewallRule::AppendValue(const FW_ICMP_TYPE_CODE_LIST& list)
{
	const auto* icmp_list = list.pEntries;
	const auto icmp_count = list.dwNumEntries;
	if (icmp_count == 0 || !icmp_list)
	{
		if (icmp_count != 0 && !icmp_list)
		{
			ReportListWithNoEntries("ICMP type and code list");
		}
		AppendValue(0);
	}
	else
	{
		AppendValue(icmp_count);
		std::vector sorted_icmp(icmp_list, icmp_list + icmp_count);
		std::ranges::sort(
		    sorted_icmp,
		    [](const FW_ICMP_TYPE_CODE& a, const FW_ICMP_TYPE_CODE& b)
		    {
			    if (a.bType != b.bType)
			    {
				    return a.bType < b.bType;
			    }
			    return a.wCode < b.wCode;
		    });
		for (const auto& icmp : sorted_icmp)
		{
			AppendValue(icmp.bType);
			AppendValue(icmp.wCode);
		}
	}
}

// sort the IP range list so we can find duplicates even if they are in different order
void
NormalizedFirewallRule::AppendValue(const FW_IPV4_SUBNET_LIST& list)
{
	const auto* subnets = list.pSubNets;
	const auto subnet_count = list.dwNumEntries;
	if (subnet_count == 0 || !subnets)
	{
		if (subnet_count != 0 && !subnets)
		{
			ReportListWithNoEntries("IPv4 subnet list");
		}
		AppendValue(0);
	}
	else
	{
		AppendValue(subnet_count);
		std::vector sorted_subnets(subnets, subnets + subnet_count);
		std::ranges::sort(
		    sorted_subnets,
		    [](const FW_IPV4_SUBNET& a, const FW_IPV4_SUBNET& b)
		    {
			    if (a.dwAddress != b.dwAddress)
			    {
				    return a.dwAddress < b.dwAddress;
			    }
			    return a.dwSubNetMask < b.dwSubNetMask;
		    });
		for (const auto& subnet : sorted_subnets)
		{
			AppendValue(subnet.dwAddress);
			AppendValue(subnet.dwSubNetMask);
		}
	}
}

// sort the IP range list so we can find duplicates even if they are in different order
void
NormalizedFirewallRule::AppendValue(const FW_IPV6_SUBNET_LIST& list)
{
	const auto* subnets = list.pSubNets;
	const auto subnet_count = list.dwNumEntries;
	if (subnet_count == 0 || !subnets)
	{
		if (subnet_count != 0 && !subnets)
		{
			ReportListWithNoEntries("IPv6 subnet list");
		}
		AppendValue(0);
	}
	else
	{
		AppendValue(subnet_count);
		std::vector sorted_subnets(subnets, subnets + subnet_count);
		std::ranges::sort(
		    sorted_subnets,
		    [](const FW_IPV6_SUBNET& a, const FW_IPV6_SUBNET& b)
		    {
			    const auto cmp = std::memcmp(a.Address, b.Address, sizeof(a.Address));
			    if (cmp != 0)
			    {
				    return cmp < 0;
			    }
			    return a.dwNumPrefixBits < b.dwNumPrefixBits;
		    });
		for (const auto& subnet : sorted_subnets)
		{
			// append as 2 64-bit integers
			static_assert(sizeof(subnet.Address) == 2 * sizeof(uint64_t));
			const BYTE* address_buffer = subnet.Address;
			const uint64_t* first_integer = reinterpret_cast<const uint64_t*>(address_buffer);
			AppendValue(*first_integer);
			const uint64_t* second_integer = reinterpret_cast<const uint64_t*>(address_buffer + sizeof(uint64_t));
			AppendValue(*second_integer);
			AppendValue(subnet.dwNumPrefixBits);
		}
	}
}

// sort the IP range list so we can find duplicates even if they are in different order
void
NormalizedFirewallRule::AppendValue(const FW_IPV4_RANGE_LIST& list)
{
	const auto* ranges = list.pRanges;
	const auto range_count = list.dwNumEntries;
	if (range_count == 0 || !ranges)
	{
		if (range_count != 0 && !ranges)
		{
			ReportListWithNoEntries("IPv4 range list");
		}
		AppendValue(0);
	}
	else
	{
		AppendValue(range_count);
		std::vector sorted_ranges(ranges, ranges + range_count);
		std::ranges::sort(
		    sorted_ranges,
		    [](const FW_IPV4_ADDRESS_RANGE& a, const FW_IPV4_ADDRESS_RANGE& b)
		    {
			    if (a.dwBegin != b.dwBegin)
			    {
				    return a.dwBegin < b.dwBegin;
			    }
			    return a.dwEnd < b.dwEnd;
		    });
		for (const auto& range : sorted_ranges)
		{
			AppendValue(range.dwBegin);
			AppendValue(range.dwEnd);
		}
	}
}

void
NormalizedFirewallRule::AppendValue(const FW_IPV6_RANGE_LIST& list)
{
	const auto* ranges = list.pRanges;
	const auto range_count = list.dwNumEntries;
	if (range_count == 0 || !ranges)
	{
		if (range_count != 0 && !ranges)
		{
			ReportListWithNoEntries("IPv6 range list");
		}
		AppendValue(0);
	}
	else
	{
		AppendValue(range_count);
		std::vector sorted_ranges(ranges, ranges + range_count);
		std::ranges::sort(
		    sorted_ranges,
		    [](const FW_IPV6_ADDRESS_RANGE& a, const FW_IPV6_ADDRESS_RANGE& b)
		    {
			    const auto cmp = std::memcmp(a.Begin, b.Begin, sizeof(a.Begin));
			    if (cmp != 0)
			    {
				    return cmp < 0;
			    }
			    return std::memcmp(a.End, b.End, sizeof(a.End)) < 0;
		    });
		for (const auto& range : sorted_ranges)
		{
			// append as 2 64-bit integers
			static_assert(sizeof(range.Begin) == 2 * sizeof(uint64_t));
			const BYTE* begin_buffer = range.Begin;
			const uint64_t* first_begin_integer = reinterpret_cast<const uint64_t*>(begin_buffer);
			AppendValue(*first_begin_integer);
			const uint64_t* second_begin_integer =
			    reinterpret_cast<const uint64_t*>(begin_buffer + sizeof(first_begin_integer));
			AppendValue(*second_begin_integer);
			// append as 2 64-bit integers
			static_assert(sizeof(range.End) == 2 * sizeof(uint64_t));
			const BYTE* end_buffer = range.End;
			const uint64_t* first_end_integer = reinterpret_cast<const uint64_t*>(end_buffer);
			AppendValue(*first_end_integer);
			const uint64_t* second_end_integer =
			    reinterpret_cast<const uint64_t*>(end_buffer + sizeof(first_end_integer));
			AppendValue(*second_end_integer);
		}
	}
}

// sort the interface LUIDs so we can find duplicates even if they are in different order
void
NormalizedFirewallRule::AppendValue(const FW_INTERFACE_LUIDS& interface_luids)
{
	const auto* luids = interface_luids.pLUIDs;
	const auto luids_count = interface_luids.dwNumLUIDs;
	if (luids_count == 0 || !luids)
	{
		if (luids_count != 0 && !luids)
		{
			ReportListWithNoEntries("interface LUID list");
		}
		AppendValue(0);
	}
	else
	{
		AppendValue(luids_count);
		std::vector sorted_luids(luids, luids + luids_count);
		std::ranges::sort(
		    sorted_luids,
		    [](const GUID& a, const GUID& b)
		    {
			    return memcmp(&a, &b, sizeof(GUID)) < 0;
		    });
		for (const auto& luid : sorted_luids)
		{
			AppendValue(luid);
		}
	}
}

// sort the platform list so we can find duplicates even if they are in different order
void
NormalizedFirewallRule::AppendValue(const FW_OS_PLATFORM_LIST& list)
{
	const auto* platforms = list.pPlatforms;
	const auto platform_count = list.dwNumEntries;
	if (platform_count == 0 || !platforms)
	{
		if (platform_count != 0 && !platforms)
		{
			ReportListWithNoEntries("OS platform list");
		}
		AppendValue(0);
	}
	else
	{
		AppendValue(platform_count);
		std::vector sorted_platforms(platforms, platforms + platform_count);
		std::ranges::sort(
		    sorted_platforms,
		    [](const FW_OS_PLATFORM& a, const FW_OS_PLATFORM& b)
		    {
			    if (a.bPlatform != b.bPlatform)
			    {
				    return a.bPlatform < b.bPlatform;
			    }
			    if (a.bMajorVersion != b.bMajorVersion)
			    {
				    return a.bMajorVersion < b.bMajorVersion;
			    }
			    if (a.bMinorVersion != b.bMinorVersion)
			    {
				    return a.bMinorVersion < b.bMinorVersion;
			    }
			    return a.Reserved < b.Reserved;
		    });
		for (const auto& platform : sorted_platforms)
		{
			AppendValue(platform.bPlatform);
			AppendValue(platform.bMajorVersion);
			AppendValue(platform.bMinorVersion);
			AppendValue(platform.Reserved);
		}
	}
}

// ReSharper disable once CppParameterMayBeConstPtrOrRef
// cannot be a const pointer, as the pointer value in the rule is not const
// sort the object metadata list so we can find duplicates even if they are in different order
void
NormalizedFirewallRule::AppendValue(const FW_OBJECT_METADATA* pMetadata)
{
	if (!pMetadata)
	{
		AppendValue(L"null,");
		return;
	}

	const auto* enforcement_states = pMetadata->pEnforcementStates;
	const auto enforcement_states_count = pMetadata->dwNumEntries;

	AppendValue(pMetadata->qwFilterContextID);

	if (enforcement_states_count == 0 || !enforcement_states)
	{
		if (enforcement_states_count != 0 && !enforcement_states)
		{
			ReportListWithNoEntries("metadata enforcement state list");
		}
		AppendValue(0);
	}
	else
	{
		AppendValue(enforcement_states_count);
		std::vector sorted_states(enforcement_states, enforcement_states + enforcement_states_count);
		std::ranges::sort(sorted_states);
		for (const auto& state : sorted_states)
		{
			AppendValue(state);
		}
	}
}

// sort the network names list so we can find duplicates even if they are in different order
void
NormalizedFirewallRule::AppendValue(const FW_NETWORK_NAMES& network_names)
{
	const auto* names = network_names.wszNames;
	const auto names_count = network_names.dwNumEntries;

	if (names_count == 0 || !names)
	{
		if (names_count != 0 && !names)
		{
			ReportListWithNoEntries("network name list");
		}
		AppendValue(0);
	}
	else
	{
		AppendValue(names_count);
		std::vector sorted_names(names, names + names_count);
		std::ranges::sort(
		    sorted_names,
		    [](const LPWSTR& a, const LPWSTR& b)
		    {
			    return NormalizedString::StringCompare(a, b) < 0;
		    });
		for (const auto& name : sorted_names)
		{
			AppendValue(name);
		}
	}
}

// sort the dynamic keyword list so we can find duplicates even if they are in different order
void
NormalizedFirewallRule::AppendValue(const FW_RULE::FW_DYNAMIC_KEYWORD_ADDRESS_ID_LIST& list)
{
	const auto* ids = list.ids;
	const auto ids_count = list.dwNumIds;
	if (ids_count == 0 || !ids)
	{
		if (ids_count != 0 && !ids)
		{
			ReportListWithNoEntries("dynamic keyword address ID list");
		}

		AppendValue(0); // for the count
	}
	else
	{
		AppendValue(ids_count);
		for (const auto& id : wil::make_range(ids, ids + ids_count))
		{
			AppendValue(id);
		}
	}
}

static std::wstring
AddressKeywordToString(DWORD keyword)
{
	FW_ADDRESS_KEYWORD address_keyword = static_cast<FW_ADDRESS_KEYWORD>(keyword);

	if (address_keyword == FW_ADDRESS_KEYWORD_NONE)
	{
		return L"None";
	}

	std::wstring result;
	if (address_keyword & FW_ADDRESS_KEYWORD_LOCAL_SUBNET)
	{
		result += L"LocalSubnet ";
	}
	if (address_keyword & FW_ADDRESS_KEYWORD_DNS)
	{
		result += L"DNS ";
	}
	if (address_keyword & FW_ADDRESS_KEYWORD_DHCP)
	{
		result += L"DHCP ";
	}
	if (address_keyword & FW_ADDRESS_KEYWORD_WINS)
	{
		result += L"WINS ";
	}
	if (address_keyword & FW_ADDRESS_KEYWORD_DEFAULT_GATEWAY)
	{
		result += L"DefaultGateway ";
	}
	if (address_keyword & FW_ADDRESS_KEYWORD_INTRANET)
	{
		result += L"Intranet ";
	}
	if (address_keyword & FW_ADDRESS_KEYWORD_INTERNET)
	{
		result += L"Internet ";
	}
	if (address_keyword & FW_ADDRESS_KEYWORD_PLAYTO_RENDERERS)
	{
		result += L"PlayToRenderers ";
	}
	if (address_keyword & FW_ADDRESS_KEYWORD_REMOTE_INTRANET)
	{
		result += L"RemoteIntranet ";
	}
	if (address_keyword & FW_ADDRESS_KEYWORD_CAPTIVE_PORTAL)
	{
		result += L"CaptivePortal ";
	}
	if (!result.empty())
	{
		// strip off the trailing space
		result.pop_back();
	}

	if (result.empty())
	{
		result = L"<Unknown FW_ADDRESS_KEYWORD> " + std::to_wstring(address_keyword);
	}
	return result;
}

static bool
IsAnyAddressSpecified(const FW_RULE* fw_rule) noexcept
{
	return fw_rule->LocalAddresses.V4Ranges.dwNumEntries > 0 || fw_rule->LocalAddresses.V4SubNets.dwNumEntries > 0 ||
	       fw_rule->LocalAddresses.V6Ranges.dwNumEntries > 0 || fw_rule->LocalAddresses.V6SubNets.dwNumEntries > 0 ||
	       fw_rule->RemoteAddresses.V4Ranges.dwNumEntries > 0 || fw_rule->RemoteAddresses.V4SubNets.dwNumEntries > 0 ||
	       fw_rule->RemoteAddresses.V6Ranges.dwNumEntries > 0 || fw_rule->RemoteAddresses.V6SubNets.dwNumEntries > 0;
}

static std::wstring
PortKeywordToString(DWORD keyword)
{
	FW_PORT_KEYWORD port_keyword = static_cast<FW_PORT_KEYWORD>(keyword);

	if (port_keyword == FW_PORT_KEYWORD_NONE)
	{
		return L"None";
	}

	std::wstring result;
	if (port_keyword & FW_PORT_KEYWORD_DYNAMIC_RPC_PORTS)
	{
		result += L"DynamicRpcPorts ";
	}
	if (port_keyword & FW_PORT_KEYWORD_RPC_EP)
	{
		result += L"RpcEphemeralPorts ";
	}
	if (port_keyword & FW_PORT_KEYWORD_TEREDO_PORT)
	{
		result += L"TeredoPort ";
	}
	if (port_keyword & FW_PORT_KEYWORD_IP_TLS_IN)
	{
		result += L"IpTlsIn ";
	}
	if (port_keyword & FW_PORT_KEYWORD_IP_TLS_OUT)
	{
		result += L"IpTlsOut ";
	}
	if (port_keyword & FW_PORT_KEYWORD_DHCP)
	{
		result += L"Dhcp ";
	}
	if (port_keyword & FW_PORT_KEYWORD_PLAYTO_DISCOVERY)
	{
		result += L"PlayToDiscovery ";
	}
	if (port_keyword & FW_PORT_KEYWORD_MDNS)
	{
		result += L"Mdns ";
	}
	if (port_keyword & FW_PORT_KEYWORD_CORTANA_OUT)
	{
		result += L"CortanaOut ";
	}
	if (port_keyword & FW_PORT_KEYWORD_PROXIMAL_TCP_CDP)
	{
		result += L"ProximalTcpCdp ";
	}

	if (!result.empty())
	{
		// strip off the trailing space
		result.pop_back();
	}

	if (result.empty())
	{
		result = L"<Unknown FW_PORT_KEYWORD> " + std::to_wstring(port_keyword);
	}
	return result;
}

//
// GetRuleContentFields
//
// Returns the fields PrintRuleContents prints for a rule, so the console and the JSON report can be
// written from the same values. Every rule has the same fields: fields that are empty have a placeholder,
// fields the rule's schema version cannot carry have NormalizedFirewallRule::FieldNotAvailableText(), and
// fields the IP protocol does not use have a not-applicable placeholder (ports and ICMP type/codes share a
// union in FW_RULE, so only one of them is valid).
//
// Parameters:
//   rule_details [in] - the rule to describe
//
// Returns:
//   The fields in console order, starting with the description; the rule name is not included.
//
std::vector<RuleContentField>
GetRuleContentFields(const NormalizedFirewallRule& rule_details)
{
	const auto* fw_rule = rule_details.fw_rule;
	std::vector<RuleContentField> fields;
	const auto append_line = [&](PCWSTR json_key, PCWSTR label, std::wstring value)
	{
		fields.push_back({.jsonKey = json_key, .label = label, .value = std::move(value)});
	};

	append_line(
	    L"description",
	    L"Description",
	    rule_details.rule_description.empty() ? std::wstring{FirewallRuleNoValueText} : rule_details.rule_description);

	append_line(
	    L"localService", L"Local Service", details::ConditionTextToString(fw_rule->wszLocalService, L"any service"));
	append_line(
	    L"application",
	    L"Application",
	    details::ConditionTextToString(fw_rule->wszLocalApplication, L"any application"));
	append_line(
	    L"packageFamilyName", L"Package Family Name",
	    rule_details.SupportsFieldsFromVersion(FW_BINARY_VERSION_33)
	        ? details::ConditionTextToString(fw_rule->wszPackageFamilyName, L"any package family")
	        : rule_details.FieldNotAvailableText());
	append_line(L"packageId", L"Package ID", details::ConditionTextToString(fw_rule->wszPackageId, L"any package"));

	if (rule_details.successfully_resolved_user_name.value_or(false))
	{
		append_line(
		    L"user",
		    L"User",
		    std::format(
		        L"{}\\{}",
		        rule_details.local_user_domain_name.empty() ? L"<empty>" : rule_details.local_user_domain_name,
		        rule_details.local_user_owner_name.empty() ? L"<empty>" : rule_details.local_user_owner_name));
	}
	else if (!fw_rule->wszLocalUserOwner || fw_rule->wszLocalUserOwner[0] == L'\0')
	{
		append_line(L"user", L"User", details::NotRestrictedText(L"all users"));
	}
	else
	{
		append_line(L"user", L"User", std::format(L"{} (not resolved)", fw_rule->wszLocalUserOwner));
	}
	append_line(
	    L"localUserAuthorizationList", L"Local User Authorization List",
	    details::ConditionTextToString(fw_rule->wszLocalUserAuthorizationList, L"any local user"));

	// keywords are the restriction when a side has no subnets or ranges; otherwise both apply
	const auto address_constraints_to_string = [](const FW_ADDRESSES& addresses, DWORD dynamic_keyword_address_count)
	{
		if (!details::HasAddressEntries(addresses) && addresses.dwV4AddressKeywords == FW_ADDRESS_KEYWORD_NONE &&
		    addresses.dwV6AddressKeywords == FW_ADDRESS_KEYWORD_NONE)
		{
			return details::UnlistedAddressPolicyToString(addresses, dynamic_keyword_address_count);
		}
		return std::format(
		    L"IPv4 ({}) IPv6 ({})",
		    AddressKeywordToString(addresses.dwV4AddressKeywords),
		    AddressKeywordToString(addresses.dwV6AddressKeywords));
	};
	const DWORD dynamic_keyword_address_count = rule_details.SupportsFieldsFromVersion(FW_BINARY_VERSION_31)
	                                                ? fw_rule->RemoteDynamicKeywordAddresses.dwNumIds
	                                                : 0;
	append_line(
	    L"localAddressConstraints",
	    L"Local Addresses Constraints",
	    address_constraints_to_string(fw_rule->LocalAddresses, 0));
	append_line(
	    L"remoteAddressConstraints", L"Remote Addresses Constraints",
	    address_constraints_to_string(fw_rule->RemoteAddresses, dynamic_keyword_address_count));
	append_line(
	    L"targetAddressConstraints", L"Target Address Constraints",
	    IsAnyAddressSpecified(fw_rule) ? L"address subnets or ranges are specified"
	                                   : L"(not restricted by address subnets or ranges)");

	const auto protocol = fw_rule->wIpProtocol;
	const bool uses_ports = protocol == IPPROTO_TCP || protocol == IPPROTO_UDP;
	std::wstring protocol_string;
	switch (protocol)
	{
	case IPPROTO_TCP:
		protocol_string = L"TCP";
		break;
	case IPPROTO_UDP:
		protocol_string = L"UDP";
		break;
	case IPPROTO_ICMP:
		protocol_string = L"ICMPv4";
		break;
	case IPPROTO_ICMPV6:
		protocol_string = L"ICMPv6";
		break;
	case FW_IP_PROTOCOL_ANY:
		protocol_string = L"any protocol";
		break;
	default:
		protocol_string = L"IP protocol " + std::to_wstring(protocol);
		break;
	}
	const auto not_applicable = std::format(L"(not applicable to {})", protocol_string);

	append_line(
	    L"protocol", L"Protocol",
	    protocol == FW_IP_PROTOCOL_ANY ? details::NotRestrictedText(L"any protocol") : protocol_string);
	append_line(
	    L"localPortConstraints", L"Local Port Constraints",
	    uses_ports ? PortKeywordToString(fw_rule->LocalPorts.wPortKeywords) : not_applicable);
	append_line(
	    L"remotePortConstraints", L"Remote Port Constraints",
	    uses_ports ? PortKeywordToString(fw_rule->RemotePorts.wPortKeywords) : not_applicable);
	append_line(
	    L"localPorts", L"Local Ports", uses_ports ? details::PortConditionToString(fw_rule->LocalPorts) : not_applicable);
	append_line(
	    L"remotePorts",
	    L"Remote Ports",
	    uses_ports ? details::PortConditionToString(fw_rule->RemotePorts) : not_applicable);

	const auto any_icmp_type_code = details::NotRestrictedText(L"any ICMP type and code");
	std::wstring icmp_type_codes = not_applicable;
	if (protocol == IPPROTO_ICMP)
	{
		icmp_type_codes = details::IcmpTypeCodesToString(fw_rule->V4TypeCodeList, any_icmp_type_code.c_str());
	}
	else if (protocol == IPPROTO_ICMPV6)
	{
		icmp_type_codes = details::IcmpTypeCodesToString(fw_rule->V6TypeCodeList, any_icmp_type_code.c_str());
	}
	append_line(L"icmpTypeCodeConstraints", L"ICMP Type/Code Constraints", icmp_type_codes);

	return fields;
}

//
// FormatRuleContents
//
// Formats one numbered rule for the console: the normalized rule name, then one line per field. A name or
// description whose string resource could not be resolved is followed by GetRuleTextFailureMarker.
//
// Parameters:
//   rule_details [in] - the rule the fields describe
//   counter      [in] - the rule's number in its list
//   fields       [in] - the rule's fields, from GetRuleContentFields
//   notice       [in] - whether to print the line saying the rule's app package is not installed, when an earlier
//                       analysis marked the package missing
//
// Returns:
//   The text, each line ending with a newline.
//
std::wstring
FormatRuleContents(
    const NormalizedFirewallRule& rule_details,
    size_t counter,
    const std::vector<RuleContentField>& fields,
    MissingPackageNotice notice)
{
	std::wstring return_string = std::format(
	    L"       {} : Rule Name: {}\n",
	    counter,
	    rule_details.rule_name.value.empty() ? L"<empty>"
	                                         : GetEscapedConsoleText(rule_details.GetRuleNameForConsole()));
	for (size_t index = 0; index < fields.size(); ++index)
	{
		// the JSON description stays the presentation value; only the console adds the failure marker
		const bool is_description = fields[index].jsonKey && std::wstring_view{fields[index].jsonKey} == L"description";
		return_string.append(
		    std::format(
		        L"           {}: {}\n",
		        fields[index].label,
		        GetEscapedConsoleText(
		            is_description ? fields[index].value + GetRuleTextFailureMarker(rule_details.rule_text.description)
		                           : fields[index].value)));
		// the notice follows the description
		if (index == 0 && notice == MissingPackageNotice::Print &&
		    (rule_details.missing_package_family_name || rule_details.missing_package_id))
		{
			return_string.append(L"           Inbound rule targeting an application that is not installed\n");
		}
	}
	return return_string;
}

//
// PrintRuleContents
//
// Formats one numbered rule with the same labels for every schema version and protocol, including the
// not-installed notice when an earlier analysis marked the rule's app package missing.
//
// Parameters:
//   rule_details [in] - the rule to print
//   counter      [in] - the rule's number in its list
//
// Returns:
//   The text, each line ending with a newline.
//
std::wstring
PrintRuleContents(const NormalizedFirewallRule& rule_details, size_t counter)
{
	return FormatRuleContents(rule_details, counter, GetRuleContentFields(rule_details), MissingPackageNotice::Print);
}

//
// GetRuleDeletionRecord
//
// Copies the fields -clean-rules reports for a rule into a new deletion record, so the record stays
// correct when the store's rules are reordered or the rule is deleted.
//
// Parameters:
//   rule [in] - the rule proposed for deletion
//
// Returns:
//   A record with outcome NotAttempted; each field is nullopt where the rule's field is null.
//
RuleDeletionRecord
GetRuleDeletionRecord(const NormalizedFirewallRule& rule)
{
	const auto copy = [](PCWSTR value)
	{
		return value ? std::optional<std::wstring>{value} : std::nullopt;
	};

	RuleDeletionRecord record;
	record.ruleId = copy(rule.fw_rule->wszRuleId);
	record.name = copy(rule.fw_rule->wszName);
	record.ruleText = rule.rule_text;
	record.application = copy(rule.fw_rule->wszLocalApplication);
	record.localUserOwnerSid = copy(rule.fw_rule->wszLocalUserOwner);
	record.packageIdentity = rule.package_identity;
	return record;
}

//
// GetRuleTextResolutionFailures
//
// Collects a store's rule names and descriptions whose string resource could not be resolved.
//
// Parameters:
//   rules [in] - the store's rules
//
// Returns:
//   One entry per failed name or description, copied from the rules, sorted alphabetically by rule ID (a null
//   ID first), the name before the description of the same rule.
//
std::vector<RuleTextResolutionFailure>
GetRuleTextResolutionFailures(const std::vector<NormalizedFirewallRule>& rules)
{
	std::vector<RuleTextResolutionFailure> failures;
	for (const auto& rule : rules)
	{
		const auto rule_id =
		    rule.fw_rule->wszRuleId ? std::optional<std::wstring>{rule.fw_rule->wszRuleId} : std::nullopt;
		if (rule.rule_text.name.status == RuleTextStatus::Failed)
		{
			failures.push_back({.ruleId = rule_id, .field = RuleTextField::Name, .resolution = rule.rule_text.name});
		}
		if (rule.rule_text.description.status == RuleTextStatus::Failed)
		{
			failures.push_back(
			    {.ruleId = rule_id, .field = RuleTextField::Description, .resolution = rule.rule_text.description});
		}
	}

	std::ranges::stable_sort(
	    failures,
	    [](const RuleTextResolutionFailure& lhs, const RuleTextResolutionFailure& rhs)
	    {
		    if (lhs.ruleId.has_value() != rhs.ruleId.has_value())
		    {
			    return !lhs.ruleId.has_value();
		    }
		    if (lhs.ruleId.has_value())
		    {
			    const auto ids = NormalizedString::AlphabeticalCompare(
			        NormalizedString::Create(lhs.ruleId.value()),
			        NormalizedString::Create(rhs.ruleId.value()));
			    if (ids != 0)
			    {
				    return ids < 0;
			    }
		    }
		    return lhs.field < rhs.field;
	    });
	return failures;
}

//
// HasOperationalOwnerLookupFailure
//
// Parameters:
//   rule [in] - the rule
//
// Returns:
//   True when the lookup of the rule's local user owner failed with an operational error, which left the
//   owner unchecked; false when it succeeded, was not attempted, or failed with an expected outcome.
//
static bool
HasOperationalOwnerLookupFailure(const NormalizedFirewallRule& rule) noexcept
{
	return rule.resolve_name_failure != UserOwnerResolveFailure::None &&
	       GetUserOwnerLookupFailureKind(rule.resolve_name_failure, rule.resolve_name_error) ==
	           LookupFailureKind::OperationalError;
}

bool
EntryHasDerivationFailure(const std::optional<RulePackageIdentity>& packageIdentity, const RuleText& ruleText) noexcept
{
	return ruleText.name.status == RuleTextStatus::Failed || ruleText.description.status == RuleTextStatus::Failed ||
	       (packageIdentity.has_value() && FAILED(packageIdentity->packageIdFailure));
}

bool
RuleHasDerivationFailure(const NormalizedFirewallRule& rule) noexcept
{
	return EntryHasDerivationFailure(rule.package_identity, rule.rule_text) || HasOperationalOwnerLookupFailure(rule);
}

//
// GetPropertyFailures
//
// Collects a store's rule properties whose derivation failed. The rules are visited by name and then by rule
// ID, so the order does not depend on the order the store enumerated them in.
//
// Parameters:
//   rules [in] - the store's rules
//   scope [in] - the properties and rules to collect
//
// Returns:
//   The packageId entries, then the localUserOwner entries, each in rule order.
//
std::vector<PropertyFailure>
GetPropertyFailures(const std::vector<NormalizedFirewallRule>& rules, PropertyFailureScope scope)
{
	std::vector<const NormalizedFirewallRule*> ordered;
	ordered.reserve(rules.size());
	for (const auto& rule : rules)
	{
		ordered.push_back(&rule);
	}
	std::ranges::stable_sort(
	    ordered,
	    [](const NormalizedFirewallRule* lhs, const NormalizedFirewallRule* rhs)
	    {
		    return IsOrderedByNameThenId(*lhs, *rhs);
	    });

	const auto rule_id = [](const NormalizedFirewallRule& rule)
	{
		return rule.fw_rule->wszRuleId ? std::optional<std::wstring>{rule.fw_rule->wszRuleId} : std::nullopt;
	};

	std::vector<PropertyFailure> failures;
	if (scope == PropertyFailureScope::PackageId)
	{
		for (const auto* rule : ordered)
		{
			const auto& identity = rule->package_identity;
			if (identity.has_value() && FAILED(identity->packageIdFailure))
			{
				failures.push_back(
				    {.ruleId = rule_id(*rule),
				     .property = DerivedProperty::PackageId,
				     .raw = identity->packageFamilyName.has_value() ? identity->packageFamilyName.value() : L"",
				     .operation = GetAppContainerSidOperation(identity->packageIdFailedStep),
				     .error = identity->packageIdFailure});
			}
		}
	}

	if (scope == PropertyFailureScope::DeletedRuleLocalUserOwner)
	{
		for (const auto* rule : ordered)
		{
			if (!rule->is_rule_deleted)
			{
				continue;
			}
			if (HasOperationalOwnerLookupFailure(*rule))
			{
				failures.push_back(
				    {.ruleId = rule_id(*rule),
				     .property = DerivedProperty::LocalUserOwner,
				     .raw = rule->fw_rule->wszLocalUserOwner ? rule->fw_rule->wszLocalUserOwner : L"",
				     .operation = GetUserOwnerLookupApiName(rule->resolve_name_failure),
				     .error = rule->resolve_name_error});
			}
		}
	}
	return failures;
}

//
// PrintRuleTextResolutionFailures
//
// Formats the failures from GetRuleTextResolutionFailures as console text. Printed in summary and verbose
// output, because most rule lists are printed only with -verbose.
//
// Parameters:
//   failures [in] - one store's failures
//
// Returns:
//   A count line and one line per failure with the rule ID, the field, the raw text, the failure code, and the
//   error when there is one; all text from the rules is escaped. Empty when there are no failures.
//
std::wstring
PrintRuleTextResolutionFailures(const std::vector<RuleTextResolutionFailure>& failures)
{
	if (failures.empty())
	{
		return {};
	}

	std::wstring text = std::format(
	    L"  * Rule names or descriptions whose string resource could not be resolved: {}\n",
	    failures.size());
	for (const auto& failure : failures)
	{
		text += std::format(
		    L"   - RuleId: {}  {}: {}{}",
		    GetEscapedConsoleText(
		        FirewallRuleTextToString(failure.ruleId.has_value() ? failure.ruleId->c_str() : nullptr)),
		    failure.field == RuleTextField::Name ? L"Name" : L"Description",
		    GetEscapedConsoleText(failure.resolution.raw.value_or(L"")),
		    GetRuleTextFailureMarker(failure.resolution));
		if (FAILED(failure.resolution.error))
		{
			text += std::format(L" (0x{:x})", static_cast<uint32_t>(failure.resolution.error));
		}
		text += L'\n';
	}
	return text;
}

//
// CompareRuleIds
//
// Orders two rule IDs, treating a missing ID as before any other.
//
// Parameters:
//   lhs [in] - a rule ID, or nullptr
//   rhs [in] - a rule ID, or nullptr
//
// Returns:
//   A negative value, zero, or a positive value, as for wcscmp.
//
static int
CompareRuleIds(PCWSTR lhs, PCWSTR rhs) noexcept
{
	if (!lhs || !rhs)
	{
		return (lhs ? 1 : 0) - (rhs ? 1 : 0);
	}
	return std::wcscmp(lhs, rhs);
}

//
// IsOrderedByNameThenId
//
// The order rules are reported in: by name, then by rule ID, so the order never depends on the order the
// store enumerated the rules in.
//
// Parameters:
//   lhs [in] - a rule
//   rhs [in] - another rule
//
// Returns:
//   true when lhs belongs before rhs: alphabetically by normalized name (NormalizedString::AlphabeticalCompare),
//   then by rule ID as for wcscmp, a missing rule ID first.
//
bool
IsOrderedByNameThenId(const NormalizedFirewallRule& lhs, const NormalizedFirewallRule& rhs) noexcept
{
	const auto names = NormalizedString::AlphabeticalCompare(lhs.rule_name, rhs.rule_name);
	if (names != 0)
	{
		return names < 0;
	}
	return CompareRuleIds(lhs.fw_rule->wszRuleId, rhs.fw_rule->wszRuleId) < 0;
}