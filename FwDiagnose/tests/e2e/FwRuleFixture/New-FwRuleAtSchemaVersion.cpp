// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <algorithm>
#include <array>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <cwctype>
#include <deque>
#include <format>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <wil/network.h>
#include <Windows.h>
#include <fwpmu.h>
#include <netfw.h>
#include <rpcdce.h>
#include <sddl.h>
#include <userenv.h>

#include <wil/resource.h>
#include <wil/result.h>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/base.h>

#include "firewall.h"

namespace
{
using winrt::Windows::Data::Json::IJsonValue;
using winrt::Windows::Data::Json::JsonArray;
using winrt::Windows::Data::Json::JsonObject;
using winrt::Windows::Data::Json::JsonValue;
using winrt::Windows::Data::Json::JsonValueType;

constexpr PCWSTR c_groupPrefix = L"FwDiagnoseE2E-";
constexpr PCWSTR c_ruleIdPrefix = L"FwdE2E-";
constexpr PCWSTR c_ruleIdBracedPrefix = L"{FwdE2E-";

enum class StoreAccessMode : uint8_t
{
	ReadOnly,
	ReadWrite
};

enum class CtrlSignalMode : uint8_t
{
	CtrlBreak,
	CtrlC,
	WmClose
};

struct FirewallApiTable
{
	wil::unique_hmodule module;
	decltype(FWOpenPolicyStore)* openStore{};
	decltype(FWClosePolicyStore)* closeStore{};
	decltype(FWAddFirewallRule)* addRule{};
	decltype(FWDeleteFirewallRule)* deleteRule{};
	decltype(FWEnumFirewallRules)* enumRules{};
	decltype(FWFreeFirewallRules)* freeRules{};
	decltype(NetworkIsolationEnumAppContainers)* enumAppContainers{};
	decltype(NetworkIsolationFreeAppContainers)* freeAppContainers{};
};

struct UserenvApiTable
{
	wil::unique_hmodule module;
	decltype(CreateAppContainerProfile)* createProfile{};
	decltype(DeleteAppContainerProfile)* deleteProfile{};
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

static std::wstring
Utf8ToWide(std::string_view utf8)
{
	if (utf8.empty())
	{
		return {};
	}
	const int chars =
	    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
	THROW_LAST_ERROR_IF(chars <= 0);
	std::wstring wide(static_cast<size_t>(chars), L'\0');
	const int written = MultiByteToWideChar(
	    CP_UTF8,
	    MB_ERR_INVALID_CHARS,
	    utf8.data(),
	    static_cast<int>(utf8.size()),
	    wide.data(),
	    chars);
	THROW_LAST_ERROR_IF(written <= 0);
	return wide;
}

static void
WriteTextFileUtf8(PCWSTR path, std::string_view bytes)
{
	wil::unique_hfile file{
	    CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
	THROW_LAST_ERROR_IF(!file);
	DWORD written = 0;
	if (!bytes.empty())
	{
		THROW_LAST_ERROR_IF(!WriteFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr));
	}
}

static void
PrintJsonUtf8(const IJsonValue& value)
{
	const auto text = WideToUtf8(value.Stringify());
	std::printf("%s\n", text.c_str());
}

static void
WriteJsonOutput(const IJsonValue& value, PCWSTR outPath)
{
	if (outPath != nullptr)
	{
		std::string text = WideToUtf8(value.Stringify());
		text += '\n';
		WriteTextFileUtf8(outPath, text);
	}
	else
	{
		PrintJsonUtf8(value);
	}
}

static std::wstring
ReadUtf8File(PCWSTR path)
{
	wil::unique_hfile file{
	    CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
	THROW_LAST_ERROR_IF(!file);

	LARGE_INTEGER size{};
	THROW_LAST_ERROR_IF(!GetFileSizeEx(file.get(), &size));
	THROW_HR_IF(E_INVALIDARG, size.QuadPart < 0 || size.QuadPart > 16 * 1024 * 1024);

	std::string bytes(static_cast<size_t>(size.QuadPart), '\0');
	DWORD totalRead = 0;
	while (totalRead < bytes.size())
	{
		DWORD chunkRead = 0;
		THROW_LAST_ERROR_IF(!ReadFile(
		    file.get(),
		    bytes.data() + totalRead,
		    static_cast<DWORD>(bytes.size() - totalRead),
		    &chunkRead,
		    nullptr));
		if (chunkRead == 0)
		{
			break;
		}
		totalRead += chunkRead;
	}
	bytes.resize(totalRead);

	// strip optional UTF-8 BOM
	std::string_view view{bytes};
	if (view.starts_with("\xEF\xBB\xBF"))
	{
		view.remove_prefix(3);
	}
	return Utf8ToWide(view);
}

static bool
EqualsIgnoreCase(std::wstring_view lhs, std::wstring_view rhs) noexcept
{
	if (lhs.size() != rhs.size())
	{
		return false;
	}
	return _wcsnicmp(lhs.data(), rhs.data(), lhs.size()) == 0;
}

static bool
IsHexDigit(wchar_t ch) noexcept
{
	return (ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'f') || (ch >= L'A' && ch <= L'F');
}

// Validates a canonical 36-character GUID without braces and returns lowercase canonical form.
static std::wstring
ValidateCanonicalRunGuid(PCWSTR rawGuid)
{
	THROW_HR_IF_NULL(E_INVALIDARG, rawGuid);
	const std::wstring_view text{rawGuid};
	// xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
	THROW_HR_IF_MSG(E_INVALIDARG, text.size() != 36, "run-guid must be a canonical 36-char GUID.");
	for (size_t i = 0; i < text.size(); ++i)
	{
		if (i == 8 || i == 13 || i == 18 || i == 23)
		{
			THROW_HR_IF_MSG(E_INVALIDARG, text[i] != L'-', "run-guid is malformed.");
		}
		else
		{
			THROW_HR_IF_MSG(E_INVALIDARG, !IsHexDigit(text[i]), "run-guid contains non-hex characters.");
		}
	}

	GUID parsed{};
	const RPC_STATUS rpcStatus = UuidFromStringW(reinterpret_cast<RPC_WSTR>(const_cast<PWSTR>(rawGuid)), &parsed);
	THROW_HR_IF_MSG(E_INVALIDARG, rpcStatus != RPC_S_OK, "run-guid failed UuidFromStringW.");

	std::wstring normalized;
	normalized.reserve(text.size());
	for (const wchar_t ch : text)
	{
		normalized += static_cast<wchar_t>(std::towlower(ch));
	}
	return normalized;
}

static GUID
ParseGuidString(std::wstring_view text)
{
	if (text.size() >= 2 && text.front() == L'{' && text.back() == L'}')
	{
		text = text.substr(1, text.size() - 2);
	}
	std::wstring copy{text};
	GUID guid{};
	const RPC_STATUS status = UuidFromStringW(reinterpret_cast<RPC_WSTR>(copy.data()), &guid);
	THROW_HR_IF_MSG(E_INVALIDARG, status != RPC_S_OK, "Invalid GUID string.");
	return guid;
}

static std::wstring
GuidToLowerString(const GUID& guid)
{
	return std::format(
	    L"{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
	    guid.Data1,
	    guid.Data2,
	    guid.Data3,
	    guid.Data4[0],
	    guid.Data4[1],
	    guid.Data4[2],
	    guid.Data4[3],
	    guid.Data4[4],
	    guid.Data4[5],
	    guid.Data4[6],
	    guid.Data4[7]);
}

template <typename Fn>
static Fn
LoadProc(HMODULE module, PCSTR name)
{
	const auto proc =
	    reinterpret_cast<Fn>(GetProcAddress(module, name)); // NOLINT(clang-diagnostic-cast-function-type-strict)
	THROW_LAST_ERROR_IF_NULL(proc);
	return proc;
}

static FirewallApiTable
LoadFirewallApi()
{
	FirewallApiTable api;
	api.module.reset(LoadLibraryExW(L"FirewallAPI.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32));
	THROW_LAST_ERROR_IF(!api.module);
	api.openStore = LoadProc<decltype(FWOpenPolicyStore)*>(api.module.get(), "FWOpenPolicyStore");
	api.closeStore = LoadProc<decltype(FWClosePolicyStore)*>(api.module.get(), "FWClosePolicyStore");
	api.addRule = LoadProc<decltype(FWAddFirewallRule)*>(api.module.get(), "FWAddFirewallRule");
	api.deleteRule = LoadProc<decltype(FWDeleteFirewallRule)*>(api.module.get(), "FWDeleteFirewallRule");
	api.enumRules = LoadProc<decltype(FWEnumFirewallRules)*>(api.module.get(), "FWEnumFirewallRules");
	api.freeRules = LoadProc<decltype(FWFreeFirewallRules)*>(api.module.get(), "FWFreeFirewallRules");
	api.enumAppContainers =
	    LoadProc<decltype(NetworkIsolationEnumAppContainers)*>(api.module.get(), "NetworkIsolationEnumAppContainers");
	api.freeAppContainers =
	    LoadProc<decltype(NetworkIsolationFreeAppContainers)*>(api.module.get(), "NetworkIsolationFreeAppContainers");
	return api;
}

static UserenvApiTable
LoadUserenvApi()
{
	UserenvApiTable api;
	api.module.reset(LoadLibraryExW(L"Userenv.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32));
	THROW_LAST_ERROR_IF(!api.module);
	api.createProfile = LoadProc<decltype(CreateAppContainerProfile)*>(api.module.get(), "CreateAppContainerProfile");
	api.deleteProfile = LoadProc<decltype(DeleteAppContainerProfile)*>(api.module.get(), "DeleteAppContainerProfile");
	return api;
}

static std::optional<std::wstring>
TryGetString(const JsonObject& obj, PCWSTR key)
{
	if (!obj.HasKey(key))
	{
		return std::nullopt;
	}
	const auto val = obj.GetNamedValue(key);
	if (val.ValueType() == JsonValueType::Null)
	{
		return std::nullopt;
	}
	THROW_HR_IF(E_INVALIDARG, val.ValueType() != JsonValueType::String);
	return std::wstring{val.GetString()};
}

static std::optional<bool>
TryGetBool(const JsonObject& obj, PCWSTR key)
{
	if (!obj.HasKey(key))
	{
		return std::nullopt;
	}
	const auto val = obj.GetNamedValue(key);
	if (val.ValueType() == JsonValueType::Null)
	{
		return std::nullopt;
	}
	THROW_HR_IF(E_INVALIDARG, val.ValueType() != JsonValueType::Boolean);
	return val.GetBoolean();
}

static std::optional<double>
TryGetNumber(const JsonObject& obj, PCWSTR key)
{
	if (!obj.HasKey(key))
	{
		return std::nullopt;
	}
	const auto val = obj.GetNamedValue(key);
	if (val.ValueType() == JsonValueType::Null)
	{
		return std::nullopt;
	}
	THROW_HR_IF(E_INVALIDARG, val.ValueType() != JsonValueType::Number);
	return val.GetNumber();
}

static WORD
ParseSchemaVersion(const std::optional<std::wstring>& text)
{
	if (!text.has_value() || *text == L"2.33")
	{
		return FW_BINARY_VERSION_33;
	}
	if (*text == L"2.31")
	{
		return FW_BINARY_VERSION_31;
	}
	if (*text == L"2.27")
	{
		return FW_BINARY_VERSION_27;
	}
	THROW_HR_MSG(E_INVALIDARG, "Unsupported schemaVersion: must be 2.27, 2.31, or 2.33.");
}

static FW_STORE_TYPE
ParseStoreType(const std::optional<std::wstring>& text)
{
	if (!text.has_value() || EqualsIgnoreCase(*text, L"local"))
	{
		return FW_STORE_TYPE_LOCAL;
	}
	if (EqualsIgnoreCase(*text, L"app_iso") || EqualsIgnoreCase(*text, L"appiso"))
	{
		return FW_STORE_TYPE_APP_ISO;
	}
	THROW_HR_MSG(E_INVALIDARG, "Unsupported storeType: must be local or app_iso.");
}

static DWORD
ParseProfiles(const JsonObject& obj)
{
	if (!obj.HasKey(L"profiles"))
	{
		return FW_PROFILE_TYPE_ALL;
	}
	const auto val = obj.GetNamedValue(L"profiles");
	if (val.ValueType() == JsonValueType::String)
	{
		const auto str = std::wstring_view{val.GetString()};
		if (EqualsIgnoreCase(str, L"all"))
		{
			return FW_PROFILE_TYPE_ALL;
		}
		if (EqualsIgnoreCase(str, L"domain"))
		{
			return FW_PROFILE_TYPE_DOMAIN;
		}
		if (EqualsIgnoreCase(str, L"private"))
		{
			return FW_PROFILE_TYPE_PRIVATE;
		}
		if (EqualsIgnoreCase(str, L"public"))
		{
			return FW_PROFILE_TYPE_PUBLIC;
		}
		THROW_HR_MSG(E_INVALIDARG, "Invalid profile string.");
	}
	THROW_HR_IF(E_INVALIDARG, val.ValueType() != JsonValueType::Array);
	DWORD mask = 0;
	for (const auto& item : val.GetArray())
	{
		THROW_HR_IF(E_INVALIDARG, item.ValueType() != JsonValueType::String);
		const std::wstring_view str{item.GetString()};
		if (EqualsIgnoreCase(str, L"domain"))
		{
			mask |= FW_PROFILE_TYPE_DOMAIN;
		}
		else if (EqualsIgnoreCase(str, L"private"))
		{
			mask |= FW_PROFILE_TYPE_PRIVATE;
		}
		else if (EqualsIgnoreCase(str, L"public"))
		{
			mask |= FW_PROFILE_TYPE_PUBLIC;
		}
		else if (EqualsIgnoreCase(str, L"all"))
		{
			mask = FW_PROFILE_TYPE_ALL;
		}
		else
		{
			THROW_HR_MSG(E_INVALIDARG, "Invalid profile array item.");
		}
	}
	return mask == 0 ? static_cast<DWORD>(FW_PROFILE_TYPE_ALL) : mask;
}

static FW_DIRECTION
ParseDirection(const std::optional<std::wstring>& text)
{
	if (!text.has_value() || EqualsIgnoreCase(*text, L"in") || EqualsIgnoreCase(*text, L"inbound"))
	{
		return FW_DIR_IN;
	}
	if (EqualsIgnoreCase(*text, L"out") || EqualsIgnoreCase(*text, L"outbound"))
	{
		return FW_DIR_OUT;
	}
	THROW_HR_MSG(E_INVALIDARG, "Invalid direction.");
}

static FW_RULE_ACTION
ParseAction(const std::optional<std::wstring>& text)
{
	if (!text.has_value() || EqualsIgnoreCase(*text, L"allow"))
	{
		return FW_RULE_ACTION_ALLOW;
	}
	if (EqualsIgnoreCase(*text, L"block"))
	{
		return FW_RULE_ACTION_BLOCK;
	}
	if (EqualsIgnoreCase(*text, L"allow_bypass"))
	{
		return FW_RULE_ACTION_ALLOW_BYPASS;
	}
	THROW_HR_MSG(E_INVALIDARG, "Invalid action.");
}

static uint32_t
ParseBoundedUInt32(double value, uint32_t minValue, uint32_t maxValue, PCSTR fieldName)
{
	THROW_HR_IF_MSG(
	    E_INVALIDARG,
	    !std::isfinite(value) || std::floor(value) != value || value < static_cast<double>(minValue) ||
	        value > static_cast<double>(maxValue),
	    "%hs is out of valid range [%u, %u].",
	    fieldName,
	    minValue,
	    maxValue);
	return static_cast<uint32_t>(value);
}

static WORD
ParseProtocol(const JsonObject& obj)
{
	if (!obj.HasKey(L"protocol"))
	{
		return FW_IP_PROTOCOL_ANY;
	}
	const auto val = obj.GetNamedValue(L"protocol");
	if (val.ValueType() == JsonValueType::Number)
	{
		return static_cast<WORD>(ParseBoundedUInt32(val.GetNumber(), 0, FW_IP_PROTOCOL_ANY, "protocol"));
	}
	THROW_HR_IF(E_INVALIDARG, val.ValueType() != JsonValueType::String);
	const std::wstring_view str{val.GetString()};
	if (EqualsIgnoreCase(str, L"any"))
	{
		return FW_IP_PROTOCOL_ANY;
	}
	if (EqualsIgnoreCase(str, L"tcp"))
	{
		return IPPROTO_TCP;
	}
	if (EqualsIgnoreCase(str, L"udp"))
	{
		return IPPROTO_UDP;
	}
	if (EqualsIgnoreCase(str, L"icmpv4") || EqualsIgnoreCase(str, L"icmp"))
	{
		return IPPROTO_ICMP;
	}
	if (EqualsIgnoreCase(str, L"icmpv6"))
	{
		return IPPROTO_ICMPV6;
	}
	THROW_HR_MSG(E_INVALIDARG, "Invalid protocol.");
}

static DWORD
ParseAddressKeywords(const JsonArray& keywords)
{
	DWORD flags = FW_ADDRESS_KEYWORD_NONE;
	for (const auto& item : keywords)
	{
		THROW_HR_IF(E_INVALIDARG, item.ValueType() != JsonValueType::String);
		const std::wstring_view name{item.GetString()};
		if (EqualsIgnoreCase(name, L"LocalSubnet"))
		{
			flags |= FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
		}
		else if (EqualsIgnoreCase(name, L"DNS"))
		{
			flags |= FW_ADDRESS_KEYWORD_DNS;
		}
		else if (EqualsIgnoreCase(name, L"DHCP"))
		{
			flags |= FW_ADDRESS_KEYWORD_DHCP;
		}
		else if (EqualsIgnoreCase(name, L"WINS"))
		{
			flags |= FW_ADDRESS_KEYWORD_WINS;
		}
		else if (EqualsIgnoreCase(name, L"DefaultGateway"))
		{
			flags |= FW_ADDRESS_KEYWORD_DEFAULT_GATEWAY;
		}
		else if (EqualsIgnoreCase(name, L"Intranet"))
		{
			flags |= FW_ADDRESS_KEYWORD_INTRANET;
		}
		else if (EqualsIgnoreCase(name, L"Internet"))
		{
			flags |= FW_ADDRESS_KEYWORD_INTERNET;
		}
		else if (EqualsIgnoreCase(name, L"PlayToRenderers"))
		{
			flags |= FW_ADDRESS_KEYWORD_PLAYTO_RENDERERS;
		}
		else if (EqualsIgnoreCase(name, L"RemoteIntranet"))
		{
			flags |= FW_ADDRESS_KEYWORD_REMOTE_INTRANET;
		}
		else if (EqualsIgnoreCase(name, L"CaptivePortal"))
		{
			flags |= FW_ADDRESS_KEYWORD_CAPTIVE_PORTAL;
		}
		else
		{
			THROW_HR_MSG(E_INVALIDARG, "Invalid address keyword.");
		}
	}
	return flags;
}

static WORD
ParsePortKeywords(const JsonArray& keywords)
{
	WORD flags = FW_PORT_KEYWORD_NONE;
	for (const auto& item : keywords)
	{
		THROW_HR_IF(E_INVALIDARG, item.ValueType() != JsonValueType::String);
		const std::wstring_view name{item.GetString()};
		if (EqualsIgnoreCase(name, L"DynamicRPC") || EqualsIgnoreCase(name, L"RPC"))
		{
			flags |= FW_PORT_KEYWORD_DYNAMIC_RPC_PORTS;
		}
		else if (EqualsIgnoreCase(name, L"RPCEP") || EqualsIgnoreCase(name, L"RPC-EPMap"))
		{
			flags |= FW_PORT_KEYWORD_RPC_EP;
		}
		else if (EqualsIgnoreCase(name, L"Teredo"))
		{
			flags |= FW_PORT_KEYWORD_TEREDO_PORT;
		}
		else if (EqualsIgnoreCase(name, L"IPHTTPSIn"))
		{
			flags |= FW_PORT_KEYWORD_IP_HTTPS_IN;
		}
		else if (EqualsIgnoreCase(name, L"IPHTTPSOut"))
		{
			flags |= FW_PORT_KEYWORD_IP_HTTPS_OUT;
		}
		else if (EqualsIgnoreCase(name, L"DHCP"))
		{
			flags |= FW_PORT_KEYWORD_DHCP;
		}
		else if (EqualsIgnoreCase(name, L"PlayTo"))
		{
			flags |= FW_PORT_KEYWORD_PLAYTO_DISCOVERY;
		}
		else if (EqualsIgnoreCase(name, L"mDNS"))
		{
			flags |= FW_PORT_KEYWORD_MDNS;
		}
		else
		{
			THROW_HR_MSG(E_INVALIDARG, "Invalid port keyword.");
		}
	}
	return flags;
}

static DWORD
ParseIpv4HostOrder(PCWSTR text)
{
	IN_ADDR addr{};
	const int rc = InetPtonW(AF_INET, text, &addr);
	THROW_HR_IF_MSG(E_INVALIDARG, rc != 1, "Invalid IPv4 address.");
	return ntohl(addr.S_un.S_addr);
}

static std::array<BYTE, 16>
ParseIpv6Bytes(PCWSTR text)
{
	IN6_ADDR addr{};
	const int rc = InetPtonW(AF_INET6, text, &addr);
	THROW_HR_IF_MSG(E_INVALIDARG, rc != 1, "Invalid IPv6 address.");
	std::array<BYTE, 16> bytes{};
	std::copy(std::begin(addr.u.Byte), std::end(addr.u.Byte), bytes.begin());
	return bytes;
}

struct OwnedRuleStorage
{
	OwnedRuleStorage() = default;
	OwnedRuleStorage(const OwnedRuleStorage&) = delete;
	OwnedRuleStorage&
	operator=(const OwnedRuleStorage&) = delete;
	OwnedRuleStorage(OwnedRuleStorage&&) = delete;
	OwnedRuleStorage&
	operator=(OwnedRuleStorage&&) = delete;

	std::wstring ruleId;
	std::wstring name;
	std::wstring description;
	std::wstring embeddedContext;
	std::wstring localApplication;
	std::wstring localService;
	std::wstring packageId;
	std::wstring packageFamilyName;
	std::wstring localUserOwner;
	std::wstring localUserAuthList;
	std::wstring remoteMachineAuthList;
	std::wstring remoteUserAuthList;

	std::vector<FW_PORT_RANGE> localPortRanges;
	std::vector<FW_PORT_RANGE> remotePortRanges;
	std::vector<FW_ICMP_TYPE_CODE> icmpTypeCodes;

	std::vector<FW_IPV4_SUBNET> localV4Subnets;
	std::vector<FW_IPV4_ADDRESS_RANGE> localV4Ranges;
	std::vector<FW_IPV6_SUBNET> localV6Subnets;
	std::vector<FW_IPV6_ADDRESS_RANGE> localV6Ranges;

	std::vector<FW_IPV4_SUBNET> remoteV4Subnets;
	std::vector<FW_IPV4_ADDRESS_RANGE> remoteV4Ranges;
	std::vector<FW_IPV6_SUBNET> remoteV6Subnets;
	std::vector<FW_IPV6_ADDRESS_RANGE> remoteV6Ranges;

	std::vector<GUID> interfaceIds;
	std::vector<GUID> dynamicKeywordIds;

	FW_RULE rule{};
};

static void
PopulatePorts(const JsonObject& portObj, FW_PORTS& target, std::vector<FW_PORT_RANGE>& backing)
{
	if (portObj.HasKey(L"keywords"))
	{
		target.wPortKeywords = ParsePortKeywords(portObj.GetNamedArray(L"keywords"));
	}
	if (portObj.HasKey(L"ranges"))
	{
		for (const auto& item : portObj.GetNamedArray(L"ranges"))
		{
			if (item.ValueType() == JsonValueType::Number)
			{
				const auto p = static_cast<WORD>(ParseBoundedUInt32(item.GetNumber(), 0, 65535, "port"));
				backing.push_back({.wBegin = p, .wEnd = p});
			}
			else
			{
				THROW_HR_IF(E_INVALIDARG, item.ValueType() != JsonValueType::Object);
				const auto rangeObj = item.GetObject();
				const auto begin =
				    static_cast<WORD>(ParseBoundedUInt32(rangeObj.GetNamedNumber(L"begin"), 0, 65535, "port.begin"));
				const auto end =
				    rangeObj.HasKey(L"end")
				        ? static_cast<WORD>(ParseBoundedUInt32(rangeObj.GetNamedNumber(L"end"), 0, 65535, "port.end"))
				        : begin;
				THROW_HR_IF_MSG(E_INVALIDARG, end < begin, "port.end must be >= port.begin.");
				backing.push_back({.wBegin = begin, .wEnd = end});
			}
		}
		if (!backing.empty())
		{
			target.Ports.dwNumEntries = static_cast<DWORD>(backing.size());
			target.Ports.pPorts = backing.data();
		}
	}
}

static void
PopulateAddresses(
    const JsonObject& addrObj,
    FW_ADDRESSES& target,
    std::vector<FW_IPV4_SUBNET>& v4Subnets,
    std::vector<FW_IPV4_ADDRESS_RANGE>& v4Ranges,
    std::vector<FW_IPV6_SUBNET>& v6Subnets,
    std::vector<FW_IPV6_ADDRESS_RANGE>& v6Ranges)
{
	if (addrObj.HasKey(L"keywords"))
	{
		const DWORD mask = ParseAddressKeywords(addrObj.GetNamedArray(L"keywords"));
		target.dwV4AddressKeywords = mask;
		target.dwV6AddressKeywords = mask;
	}
	if (addrObj.HasKey(L"v4Subnets"))
	{
		for (const auto& item : addrObj.GetNamedArray(L"v4Subnets"))
		{
			const auto obj = item.GetObject();
			v4Subnets.push_back(
			    {.dwAddress = ParseIpv4HostOrder(obj.GetNamedString(L"address").c_str()),
			     .dwSubNetMask = ParseIpv4HostOrder(obj.GetNamedString(L"mask").c_str())});
		}
		if (!v4Subnets.empty())
		{
			target.V4SubNets.dwNumEntries = static_cast<DWORD>(v4Subnets.size());
			target.V4SubNets.pSubNets = v4Subnets.data();
		}
	}
	if (addrObj.HasKey(L"v4Ranges"))
	{
		for (const auto& item : addrObj.GetNamedArray(L"v4Ranges"))
		{
			const auto obj = item.GetObject();
			v4Ranges.push_back(
			    {.dwBegin = ParseIpv4HostOrder(obj.GetNamedString(L"begin").c_str()),
			     .dwEnd = ParseIpv4HostOrder(obj.GetNamedString(L"end").c_str())});
		}
		if (!v4Ranges.empty())
		{
			target.V4Ranges.dwNumEntries = static_cast<DWORD>(v4Ranges.size());
			target.V4Ranges.pRanges = v4Ranges.data();
		}
	}
	if (addrObj.HasKey(L"v6Subnets"))
	{
		for (const auto& item : addrObj.GetNamedArray(L"v6Subnets"))
		{
			const auto obj = item.GetObject();
			FW_IPV6_SUBNET subnet{
			    .dwNumPrefixBits = static_cast<DWORD>(
			        ParseBoundedUInt32(obj.GetNamedNumber(L"prefixLength"), 0, 128, "prefixLength"))};
			const auto bytes = ParseIpv6Bytes(obj.GetNamedString(L"address").c_str());
			std::copy(bytes.begin(), bytes.end(), std::begin(subnet.Address));
			v6Subnets.push_back(subnet);
		}
		if (!v6Subnets.empty())
		{
			target.V6SubNets.dwNumEntries = static_cast<DWORD>(v6Subnets.size());
			target.V6SubNets.pSubNets = v6Subnets.data();
		}
	}
	if (addrObj.HasKey(L"v6Ranges"))
	{
		for (const auto& item : addrObj.GetNamedArray(L"v6Ranges"))
		{
			const auto obj = item.GetObject();
			FW_IPV6_ADDRESS_RANGE range{};
			const auto beginBytes = ParseIpv6Bytes(obj.GetNamedString(L"begin").c_str());
			const auto endBytes = ParseIpv6Bytes(obj.GetNamedString(L"end").c_str());
			std::copy(beginBytes.begin(), beginBytes.end(), std::begin(range.Begin));
			std::copy(endBytes.begin(), endBytes.end(), std::begin(range.End));
			v6Ranges.push_back(range);
		}
		if (!v6Ranges.empty())
		{
			target.V6Ranges.dwNumEntries = static_cast<DWORD>(v6Ranges.size());
			target.V6Ranges.pRanges = v6Ranges.data();
		}
	}
}

static void
BuildRuleFromJson(
    const JsonObject& spec,
    const std::wstring& runGuid,
    size_t index,
    OwnedRuleStorage& storage,
    WORD& outStoreVersion,
    FW_STORE_TYPE& outStoreType)
{
	outStoreVersion = ParseSchemaVersion(TryGetString(spec, L"schemaVersion"));
	outStoreType = ParseStoreType(TryGetString(spec, L"storeType"));

	const auto suffix = TryGetString(spec, L"idSuffix").value_or(std::to_wstring(index + 1));
	storage.ruleId = std::format(L"{}{}-{}", c_ruleIdPrefix, runGuid, suffix);
	storage.embeddedContext = std::format(L"{}{}", c_groupPrefix, runGuid);

	storage.rule.wSchemaVersion = outStoreVersion;
	storage.rule.wszRuleId = storage.ruleId.data();
	storage.rule.wszEmbeddedContext = storage.embeddedContext.data();
	storage.rule.Status = FW_RULE_STATUS_OK;

	if (const auto name = TryGetString(spec, L"name"); name.has_value())
	{
		storage.name = *name;
		storage.rule.wszName = storage.name.data();
	}
	if (const auto desc = TryGetString(spec, L"description"); desc.has_value())
	{
		storage.description = *desc;
		storage.rule.wszDescription = storage.description.data();
	}

	storage.rule.dwProfiles = ParseProfiles(spec);
	storage.rule.Direction = ParseDirection(TryGetString(spec, L"direction"));
	storage.rule.Action = ParseAction(TryGetString(spec, L"action"));
	storage.rule.wIpProtocol = ParseProtocol(spec);

	WORD flags = 0;
	if (TryGetBool(spec, L"active").value_or(true))
	{
		flags |= FW_RULE_FLAGS_ACTIVE;
	}
	if (TryGetBool(spec, L"authenticate").value_or(false))
	{
		flags |= FW_RULE_FLAGS_AUTHENTICATE;
	}
	if (TryGetBool(spec, L"edgeTraversal").value_or(false))
	{
		flags |= FW_RULE_FLAGS_ROUTEABLE_ADDRS_TRAVERSE;
	}
	if (TryGetBool(spec, L"deferToApp").value_or(false))
	{
		flags |= FW_RULE_FLAGS_ROUTEABLE_ADDRS_TRAVERSE_DEFER_APP;
	}
	if (TryGetBool(spec, L"deferToUser").value_or(false))
	{
		flags |= FW_RULE_FLAGS_ROUTEABLE_ADDRS_TRAVERSE_DEFER_USER;
	}
	if (const auto extraFlags = TryGetNumber(spec, L"flags"); extraFlags.has_value())
	{
		flags |= static_cast<WORD>(ParseBoundedUInt32(*extraFlags, 0, 65535, "flags"));
	}
	storage.rule.wFlags = flags;

	if (const auto app = TryGetString(spec, L"localApplication"); app.has_value())
	{
		storage.localApplication = *app;
		storage.rule.wszLocalApplication = storage.localApplication.data();
	}
	if (const auto svc = TryGetString(spec, L"localService"); svc.has_value())
	{
		storage.localService = *svc;
		storage.rule.wszLocalService = storage.localService.data();
	}
	if (const auto pkgId = TryGetString(spec, L"packageId"); pkgId.has_value())
	{
		storage.packageId = *pkgId;
		storage.rule.wszPackageId = storage.packageId.data();
	}
	if (const auto owner = TryGetString(spec, L"localUserOwner"); owner.has_value())
	{
		storage.localUserOwner = *owner;
		storage.rule.wszLocalUserOwner = storage.localUserOwner.data();
	}
	if (const auto lua = TryGetString(spec, L"localUserAuthorizationList"); lua.has_value())
	{
		storage.localUserAuthList = *lua;
		storage.rule.wszLocalUserAuthorizationList = storage.localUserAuthList.data();
	}
	if (const auto rma = TryGetString(spec, L"remoteMachineAuthorizationList"); rma.has_value())
	{
		storage.remoteMachineAuthList = *rma;
		storage.rule.wszRemoteMachineAuthorizationList = storage.remoteMachineAuthList.data();
	}
	if (const auto rua = TryGetString(spec, L"remoteUserAuthorizationList"); rua.has_value())
	{
		storage.remoteUserAuthList = *rua;
		storage.rule.wszRemoteUserAuthorizationList = storage.remoteUserAuthList.data();
	}

	if (spec.HasKey(L"localAddresses"))
	{
		PopulateAddresses(
		    spec.GetNamedObject(L"localAddresses"),
		    storage.rule.LocalAddresses,
		    storage.localV4Subnets,
		    storage.localV4Ranges,
		    storage.localV6Subnets,
		    storage.localV6Ranges);
	}
	if (spec.HasKey(L"remoteAddresses"))
	{
		PopulateAddresses(
		    spec.GetNamedObject(L"remoteAddresses"),
		    storage.rule.RemoteAddresses,
		    storage.remoteV4Subnets,
		    storage.remoteV4Ranges,
		    storage.remoteV6Subnets,
		    storage.remoteV6Ranges);
	}

	if (storage.rule.wIpProtocol == IPPROTO_TCP || storage.rule.wIpProtocol == IPPROTO_UDP)
	{
		if (spec.HasKey(L"localPorts"))
		{
			PopulatePorts(spec.GetNamedObject(L"localPorts"), storage.rule.LocalPorts, storage.localPortRanges);
		}
		if (spec.HasKey(L"remotePorts"))
		{
			PopulatePorts(spec.GetNamedObject(L"remotePorts"), storage.rule.RemotePorts, storage.remotePortRanges);
		}
	}
	else if (storage.rule.wIpProtocol == IPPROTO_ICMP || storage.rule.wIpProtocol == IPPROTO_ICMPV6)
	{
		if (spec.HasKey(L"icmpTypeCodes"))
		{
			for (const auto& item : spec.GetNamedArray(L"icmpTypeCodes"))
			{
				const auto obj = item.GetObject();
				storage.icmpTypeCodes.push_back(
				    {.bType = static_cast<BYTE>(ParseBoundedUInt32(obj.GetNamedNumber(L"type"), 0, 255, "icmp.type")),
				     .wCode =
				         obj.HasKey(L"code")
				             ? static_cast<WORD>(ParseBoundedUInt32(obj.GetNamedNumber(L"code"), 0, 65535, "icmp.code"))
				             : static_cast<WORD>(FW_ICMP_CODE_ANY)});
			}
			if (!storage.icmpTypeCodes.empty())
			{
				auto& list = (storage.rule.wIpProtocol == IPPROTO_ICMP) ? storage.rule.V4TypeCodeList
				                                                        : storage.rule.V6TypeCodeList;
				list.dwNumEntries = static_cast<DWORD>(storage.icmpTypeCodes.size());
				list.pEntries = storage.icmpTypeCodes.data();
			}
		}
	}

	if (spec.HasKey(L"localInterfaceIds"))
	{
		for (const auto& item : spec.GetNamedArray(L"localInterfaceIds"))
		{
			storage.interfaceIds.push_back(ParseGuidString(item.GetString()));
		}
		if (!storage.interfaceIds.empty())
		{
			storage.rule.LocalInterfaceIds.dwNumLUIDs = static_cast<DWORD>(storage.interfaceIds.size());
			storage.rule.LocalInterfaceIds.pLUIDs = storage.interfaceIds.data();
		}
	}

	if (spec.HasKey(L"localInterfaceTypes"))
	{
		DWORD ifTypes = FW_INTERFACE_TYPE_ALL;
		for (const auto& item : spec.GetNamedArray(L"localInterfaceTypes"))
		{
			const std::wstring_view t{item.GetString()};
			if (EqualsIgnoreCase(t, L"lan"))
			{
				ifTypes |= FW_INTERFACE_TYPE_LAN;
			}
			else if (EqualsIgnoreCase(t, L"wireless"))
			{
				ifTypes |= FW_INTERFACE_TYPE_WIRELESS;
			}
			else if (EqualsIgnoreCase(t, L"remote_access"))
			{
				ifTypes |= FW_INTERFACE_TYPE_REMOTE_ACCESS;
			}
			else if (EqualsIgnoreCase(t, L"mobile_bband"))
			{
				ifTypes |= FW_INTERFACE_TYPE_MOBILE_BBAND;
			}
			else if (!EqualsIgnoreCase(t, L"all"))
			{
				THROW_HR_MSG(E_INVALIDARG, "Invalid localInterfaceType.");
			}
		}
		storage.rule.dwLocalInterfaceTypes = ifTypes;
	}

	if (const auto flags2 = TryGetNumber(spec, L"flags2"); flags2.has_value())
	{
		storage.rule.wFlags2 = static_cast<WORD>(ParseBoundedUInt32(*flags2, 0, 65535, "flags2"));
	}

	// Schema 2.31+ fields
	const bool hasProviderContext = spec.HasKey(L"providerContextKey");
	const bool hasDynamicKeywords = spec.HasKey(L"remoteDynamicKeywordAddresses");
	if (hasProviderContext || hasDynamicKeywords)
	{
		THROW_HR_IF_MSG(
		    E_INVALIDARG,
		    outStoreVersion < FW_BINARY_VERSION_31,
		    "providerContextKey/remoteDynamicKeywordAddresses require schemaVersion >= 2.31.");
		if (hasProviderContext)
		{
			storage.rule.providerContextKey = ParseGuidString(spec.GetNamedString(L"providerContextKey"));
		}
		if (hasDynamicKeywords)
		{
			for (const auto& item : spec.GetNamedArray(L"remoteDynamicKeywordAddresses"))
			{
				storage.dynamicKeywordIds.push_back(ParseGuidString(item.GetString()));
			}
			if (!storage.dynamicKeywordIds.empty())
			{
				storage.rule.RemoteDynamicKeywordAddresses.dwNumIds =
				    static_cast<DWORD>(storage.dynamicKeywordIds.size());
				storage.rule.RemoteDynamicKeywordAddresses.ids = storage.dynamicKeywordIds.data();
			}
		}
	}

	// Schema 2.33+ fields
	if (const auto pfn = TryGetString(spec, L"packageFamilyName"); pfn.has_value())
	{
		THROW_HR_IF_MSG(
		    E_INVALIDARG,
		    outStoreVersion < FW_BINARY_VERSION_33,
		    "packageFamilyName requires schemaVersion >= 2.33.");
		storage.packageFamilyName = *pfn;
		storage.rule.wszPackageFamilyName = storage.packageFamilyName.data();
	}
}

static bool
MatchesGroupAndRuleIdPrefix(const FW_RULE& rule, std::wstring_view expectedGroup, std::wstring_view runGuid)
{
	if (!rule.wszEmbeddedContext || !rule.wszRuleId)
	{
		return false;
	}
	if (std::wstring_view{rule.wszEmbeddedContext} != expectedGroup)
	{
		return false;
	}
	const std::wstring_view id{rule.wszRuleId};
	const std::wstring prefix1 = std::format(L"{}{}-", c_ruleIdPrefix, runGuid);
	const std::wstring prefix2 = std::format(L"{}{}-", c_ruleIdBracedPrefix, runGuid);
	return id.starts_with(prefix1) || id.starts_with(prefix2);
}

static int
HandleRulesAdd(std::span<const PCWSTR> args)
{
	PCWSTR rawGuid = nullptr;
	PCWSTR specPath = nullptr;
	for (size_t i = 0; i < args.size(); ++i)
	{
		if (std::wcscmp(args[i], L"--run-guid") == 0 && i + 1 < args.size())
		{
			rawGuid = args[++i];
		}
		else if (std::wcscmp(args[i], L"--spec") == 0 && i + 1 < args.size())
		{
			specPath = args[++i];
		}
		else
		{
			THROW_HR_MSG(E_INVALIDARG, "Unknown or incomplete option in rules -add.");
		}
	}

	const auto runGuid = ValidateCanonicalRunGuid(rawGuid);
	THROW_HR_IF_NULL(E_INVALIDARG, specPath);
	const auto specText = ReadUtf8File(specPath);

	JsonArray rulesArray;
	const auto parsed = JsonValue::Parse(specText);
	if (parsed.ValueType() == JsonValueType::Array)
	{
		rulesArray = parsed.GetArray();
	}
	else if (parsed.ValueType() == JsonValueType::Object)
	{
		rulesArray = parsed.GetObject().GetNamedArray(L"rules");
	}
	else
	{
		THROW_HR_MSG(E_INVALIDARG, "Spec JSON must be an object with 'rules' or an array.");
	}

	const auto api = LoadFirewallApi();
	JsonArray addedRules;
	std::deque<OwnedRuleStorage> builtRules;

	for (uint32_t i = 0; i < rulesArray.Size(); ++i)
	{
		const auto ruleSpec = rulesArray.GetObjectAt(i);
		WORD storeVersion = FW_BINARY_VERSION_33;
		FW_STORE_TYPE storeType = FW_STORE_TYPE_LOCAL;
		auto& built = builtRules.emplace_back();
		BuildRuleFromJson(ruleSpec, runGuid, i, built, storeVersion, storeType);
		const bool allowStatusError = TryGetBool(ruleSpec, L"allowStatusError").value_or(false);

		FW_POLICY_STORE_HANDLE store = nullptr;
		const DWORD openErr = api.openStore(
		    storeVersion,
		    nullptr,
		    storeType,
		    FW_POLICY_ACCESS_RIGHT_READ_WRITE,
		    FW_POLICY_STORE_FLAGS_NONE,
		    &store);
		THROW_HR_IF_MSG(
		    HRESULT_FROM_WIN32(openErr),
		    openErr != ERROR_SUCCESS,
		    "FWOpenPolicyStore failed (0x%08X).",
		    static_cast<uint32_t>(HRESULT_FROM_WIN32(openErr)));
		auto closeStore = wil::scope_exit(
		    [&]() noexcept
		    {
			    if (store)
			    {
				    api.closeStore(store);
			    }
		    });

		const DWORD addErr = api.addRule(store, &built.rule);
		THROW_HR_IF_MSG(
		    HRESULT_FROM_WIN32(addErr),
		    addErr != ERROR_SUCCESS,
		    "FWAddFirewallRule failed (0x%08X) for %ls.",
		    static_cast<uint32_t>(HRESULT_FROM_WIN32(addErr)),
		    built.ruleId.c_str());

		if (!allowStatusError && built.rule.Status != FW_RULE_STATUS_OK)
		{
			THROW_HR_MSG(
			    E_FAIL,
			    "FWAddFirewallRule returned rule.Status=0x%08X for %ls.",
			    static_cast<uint32_t>(built.rule.Status),
			    built.ruleId.c_str());
		}

		JsonObject entry;
		entry.SetNamedValue(L"ruleId", JsonValue::CreateStringValue(built.ruleId));
		entry.SetNamedValue(L"group", JsonValue::CreateStringValue(built.embeddedContext));
		entry.SetNamedValue(
		    L"schemaVersion",
		    JsonValue::CreateStringValue(std::format(L"{}.{}", storeVersion >> 8, storeVersion & 0xFF)));
		entry.SetNamedValue(
		    L"statusHex",
		    JsonValue::CreateStringValue(std::format(L"0x{:08X}", static_cast<uint32_t>(built.rule.Status))));
		addedRules.Append(entry);
	}

	JsonObject output;
	output.SetNamedValue(L"runGuid", JsonValue::CreateStringValue(runGuid));
	output.SetNamedValue(L"group", JsonValue::CreateStringValue(std::format(L"{}{}", c_groupPrefix, runGuid)));
	output.SetNamedValue(L"addedCount", JsonValue::CreateNumberValue(static_cast<double>(addedRules.Size())));
	output.SetNamedValue(L"rules", addedRules);
	PrintJsonUtf8(output);
	return 0;
}

static int
HandleRulesRemoveGroup(std::span<const PCWSTR> args)
{
	PCWSTR rawGuid = nullptr;
	bool dryRun = false;
	std::optional<std::wstring> storeName;
	for (size_t i = 0; i < args.size(); ++i)
	{
		if (std::wcscmp(args[i], L"--run-guid") == 0 && i + 1 < args.size())
		{
			rawGuid = args[++i];
		}
		else if (std::wcscmp(args[i], L"--dry-run") == 0)
		{
			dryRun = true;
		}
		else if (std::wcscmp(args[i], L"--store") == 0 && i + 1 < args.size())
		{
			storeName = args[++i];
		}
		else
		{
			THROW_HR_MSG(E_INVALIDARG, "Unknown or incomplete option in rules -remove-group.");
		}
	}

	const auto runGuid = ValidateCanonicalRunGuid(rawGuid);
	const auto storeType = ParseStoreType(storeName);
	const std::wstring expectedGroup = std::format(L"{}{}", c_groupPrefix, runGuid);
	const StoreAccessMode accessMode = dryRun ? StoreAccessMode::ReadOnly : StoreAccessMode::ReadWrite;

	const auto api = LoadFirewallApi();
	FW_POLICY_STORE_HANDLE store = nullptr;
	const DWORD openErr = api.openStore(
	    FW_BINARY_VERSION_33,
	    nullptr,
	    storeType,
	    accessMode == StoreAccessMode::ReadOnly ? FW_POLICY_ACCESS_RIGHT_READ : FW_POLICY_ACCESS_RIGHT_READ_WRITE,
	    FW_POLICY_STORE_FLAGS_NONE,
	    &store);
	THROW_HR_IF_MSG(
	    HRESULT_FROM_WIN32(openErr),
	    openErr != ERROR_SUCCESS,
	    "FWOpenPolicyStore failed (0x%08X).",
	    static_cast<uint32_t>(HRESULT_FROM_WIN32(openErr)));
	auto closeStore = wil::scope_exit(
	    [&]() noexcept
	    {
		    if (store)
		    {
			    api.closeStore(store);
		    }
	    });

	DWORD numRules = 0;
	FW_RULE* rules = nullptr;
	const DWORD enumErr = api.enumRules(
	    store,
	    static_cast<DWORD>(FW_RULE_STATUS_CLASS_ALL),
	    FW_PROFILE_TYPE_ALL,
	    FW_ENUM_RULES_FLAG_NONE,
	    &numRules,
	    &rules);
	THROW_HR_IF_MSG(
	    HRESULT_FROM_WIN32(enumErr),
	    enumErr != ERROR_SUCCESS,
	    "FWEnumFirewallRules failed (0x%08X).",
	    static_cast<uint32_t>(HRESULT_FROM_WIN32(enumErr)));
	auto freeRules = wil::scope_exit(
	    [&]() noexcept
	    {
		    if (rules)
		    {
			    api.freeRules(rules);
		    }
	    });

	std::vector<std::wstring> matchedIds;
	for (FW_RULE* cursor = rules; cursor != nullptr; cursor = cursor->pNext)
	{
		if (MatchesGroupAndRuleIdPrefix(*cursor, expectedGroup, runGuid))
		{
			matchedIds.emplace_back(cursor->wszRuleId);
		}
	}

	JsonArray idsArray;
	for (const auto& id : matchedIds)
	{
		if (!dryRun)
		{
			const DWORD delErr = api.deleteRule(store, id.c_str());
			THROW_HR_IF_MSG(
			    HRESULT_FROM_WIN32(delErr),
			    delErr != ERROR_SUCCESS,
			    "FWDeleteFirewallRule failed (0x%08X) for %ls.",
			    static_cast<uint32_t>(HRESULT_FROM_WIN32(delErr)),
			    id.c_str());
		}
		idsArray.Append(JsonValue::CreateStringValue(id));
	}

	JsonObject output;
	output.SetNamedValue(L"dryRun", JsonValue::CreateBooleanValue(dryRun));
	output.SetNamedValue(L"runGuid", JsonValue::CreateStringValue(runGuid));
	output.SetNamedValue(L"group", JsonValue::CreateStringValue(expectedGroup));
	output.SetNamedValue(L"matchedCount", JsonValue::CreateNumberValue(static_cast<double>(matchedIds.size())));
	output.SetNamedValue(dryRun ? L"matchedRuleIds" : L"deletedRuleIds", idsArray);
	PrintJsonUtf8(output);
	return 0;
}

static JsonArray
EnumerateAppContainersJson(const FirewallApiTable& api, DWORD flags)
{
	DWORD count = 0;
	PINET_FIREWALL_APP_CONTAINER containers = nullptr;
	const DWORD err = api.enumAppContainers(flags, &count, &containers);
	auto freeContainers = wil::scope_exit(
	    [&]() noexcept
	    {
		    if (containers)
		    {
			    api.freeAppContainers(containers);
		    }
	    });
	THROW_HR_IF_MSG(
	    HRESULT_FROM_WIN32(err),
	    err != ERROR_SUCCESS,
	    "NetworkIsolationEnumAppContainers(0x%08X) failed (0x%08X).",
	    flags,
	    static_cast<uint32_t>(HRESULT_FROM_WIN32(err)));

	JsonArray result;
	for (DWORD i = 0; i < count; ++i)
	{
		const auto& item = containers[i];
		JsonObject obj;
		obj.SetNamedValue(
		    L"appContainerName",
		    item.appContainerName ? IJsonValue{JsonValue::CreateStringValue(item.appContainerName)}
		                          : IJsonValue{JsonValue::CreateNullValue()});

		if (item.appContainerSid)
		{
			wil::unique_hlocal_string sidStr;
			THROW_LAST_ERROR_IF(!ConvertSidToStringSidW(item.appContainerSid, &sidStr));
			obj.SetNamedValue(L"appContainerSid", JsonValue::CreateStringValue(sidStr.get()));
		}
		else
		{
			obj.SetNamedValue(L"appContainerSid", JsonValue::CreateNullValue());
		}

		if (item.userSid)
		{
			wil::unique_hlocal_string userSidStr;
			THROW_LAST_ERROR_IF(!ConvertSidToStringSidW(item.userSid, &userSidStr));
			obj.SetNamedValue(L"userSid", JsonValue::CreateStringValue(userSidStr.get()));
		}
		else
		{
			obj.SetNamedValue(L"userSid", JsonValue::CreateNullValue());
		}

		obj.SetNamedValue(
		    L"packageFullName",
		    item.packageFullName ? IJsonValue{JsonValue::CreateStringValue(item.packageFullName)}
		                         : IJsonValue{JsonValue::CreateNullValue()});
		obj.SetNamedValue(
		    L"displayName",
		    item.displayName ? IJsonValue{JsonValue::CreateStringValue(item.displayName)}
		                     : IJsonValue{JsonValue::CreateNullValue()});

		JsonArray binaries;
		if (item.binaries.binaries)
		{
			for (DWORD j = 0; j < item.binaries.count; ++j)
			{
				if (item.binaries.binaries[j])
				{
					binaries.Append(JsonValue::CreateStringValue(item.binaries.binaries[j]));
				}
			}
		}
		obj.SetNamedValue(L"binaries", binaries);
		result.Append(obj);
	}
	return result;
}

static int
HandleAppContainer(std::span<const PCWSTR> args)
{
	THROW_HR_IF(E_INVALIDARG, args.empty());
	const std::wstring_view op{args[0]};
	if (op == L"-add")
	{
		THROW_HR_IF(E_INVALIDARG, args.size() < 2);
		PCWSTR name = args[1];
		PCWSTR displayName = name;
		PCWSTR description = L"FwDiagnose E2E non-packaged AppContainer fixture";
		PCWSTR outPath = nullptr;
		for (size_t i = 2; i < args.size(); ++i)
		{
			if (std::wcscmp(args[i], L"--display-name") == 0 && i + 1 < args.size())
			{
				displayName = args[++i];
			}
			else if (std::wcscmp(args[i], L"--description") == 0 && i + 1 < args.size())
			{
				description = args[++i];
			}
			else if (std::wcscmp(args[i], L"--out") == 0 && i + 1 < args.size())
			{
				outPath = args[++i];
			}
			else
			{
				THROW_HR_MSG(E_INVALIDARG, "Unknown option in appcontainer -add.");
			}
		}

		const auto userenv = LoadUserenvApi();
		PSID rawSid = nullptr;
		const HRESULT hr = userenv.createProfile(name, displayName, description, nullptr, 0, &rawSid);
		auto freeSid = wil::scope_exit(
		    [&]() noexcept
		    {
			    if (rawSid)
			    {
				    FreeSid(rawSid);
			    }
		    });
		THROW_IF_FAILED(hr);

		wil::unique_hlocal_string sidStr;
		THROW_LAST_ERROR_IF(!ConvertSidToStringSidW(rawSid, &sidStr));

		JsonObject output;
		output.SetNamedValue(L"name", JsonValue::CreateStringValue(name));
		output.SetNamedValue(L"sid", JsonValue::CreateStringValue(sidStr.get()));
		WriteJsonOutput(output, outPath);
		return 0;
	}
	if (op == L"-delete")
	{
		THROW_HR_IF(E_INVALIDARG, args.size() < 2);
		PCWSTR name = args[1];
		PCWSTR outPath = nullptr;
		for (size_t i = 2; i < args.size(); ++i)
		{
			if (std::wcscmp(args[i], L"--out") == 0 && i + 1 < args.size())
			{
				outPath = args[++i];
			}
			else
			{
				THROW_HR_MSG(E_INVALIDARG, "Unknown option in appcontainer -delete.");
			}
		}
		const auto userenv = LoadUserenvApi();
		const HRESULT deleteProfileHr = userenv.deleteProfile(name);
		if (deleteProfileHr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
		{
			std::fprintf(
			    stderr,
			    "Error 0x%08X: AppContainer profile not found.\n",
			    static_cast<uint32_t>(deleteProfileHr));
			return deleteProfileHr;
		}
		THROW_IF_FAILED(deleteProfileHr);
		JsonObject output;
		output.SetNamedValue(L"deleted", JsonValue::CreateStringValue(name));
		WriteJsonOutput(output, outPath);
		return 0;
	}
	if (op == L"-probe")
	{
		PCWSTR outPath = nullptr;
		for (size_t i = 1; i < args.size(); ++i)
		{
			if (std::wcscmp(args[i], L"--out") == 0 && i + 1 < args.size())
			{
				outPath = args[++i];
			}
			else
			{
				THROW_HR_MSG(E_INVALIDARG, "Unknown option in appcontainer -probe.");
			}
		}
		const auto api = LoadFirewallApi();
		JsonObject output;
		output.SetNamedValue(L"flags0", EnumerateAppContainersJson(api, 0));
		output.SetNamedValue(L"flagsForceCompute", EnumerateAppContainersJson(api, NETISO_FLAG_FORCE_COMPUTE_BINARIES));
		WriteJsonOutput(output, outPath);
		return 0;
	}
	THROW_HR_MSG(E_INVALIDARG, "Unknown appcontainer operation.");
}

static const GUID&
ResolveWfpLayerKey(std::wstring_view layerName)
{
	if (EqualsIgnoreCase(layerName, L"ALE_AUTH_CONNECT_V4"))
	{
		return FWPM_LAYER_ALE_AUTH_CONNECT_V4;
	}
	if (EqualsIgnoreCase(layerName, L"ALE_AUTH_RECV_ACCEPT_V4"))
	{
		return FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
	}
	if (EqualsIgnoreCase(layerName, L"ALE_AUTH_CONNECT_V6"))
	{
		return FWPM_LAYER_ALE_AUTH_CONNECT_V6;
	}
	if (EqualsIgnoreCase(layerName, L"ALE_AUTH_RECV_ACCEPT_V6"))
	{
		return FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
	}
	THROW_HR_MSG(E_INVALIDARG, "Unsupported WFP layer name.");
}

static int
HandleWfpAdd(PCWSTR specPath)
{
	const auto specText = ReadUtf8File(specPath);
	const auto spec = JsonObject::Parse(specText);

	GUID providerKey = ParseGuidString(spec.GetNamedString(L"providerKey"));
	std::wstring providerName{spec.GetNamedString(L"providerName")};
	GUID sublayerKey = ParseGuidString(spec.GetNamedString(L"sublayerKey"));
	std::wstring sublayerName{spec.GetNamedString(L"sublayerName")};
	const auto sublayerWeight =
	    spec.HasKey(L"sublayerWeight")
	        ? static_cast<UINT16>(
	              ParseBoundedUInt32(spec.GetNamedNumber(L"sublayerWeight"), 0, 65535, "sublayerWeight"))
	        : UINT16{0xFFFF};

	HANDLE engine = nullptr;
	const DWORD openErr = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
	THROW_HR_IF_MSG(
	    HRESULT_FROM_WIN32(openErr),
	    openErr != ERROR_SUCCESS,
	    "FwpmEngineOpen0 failed (0x%08X).",
	    static_cast<uint32_t>(HRESULT_FROM_WIN32(openErr)));
	auto closeEngine = wil::scope_exit(
	    [&]() noexcept
	    {
		    if (engine)
		    {
			    FwpmEngineClose0(engine);
		    }
	    });

	bool inTxn = false;
	const DWORD txnErr = FwpmTransactionBegin0(engine, 0);
	THROW_HR_IF_MSG(HRESULT_FROM_WIN32(txnErr), txnErr != ERROR_SUCCESS, "FwpmTransactionBegin0 failed.");
	inTxn = true;
	auto abortTxn = wil::scope_exit(
	    [&]() noexcept
	    {
		    if (inTxn)
		    {
			    FwpmTransactionAbort0(engine);
		    }
	    });

	FWPM_PROVIDER0 provider{
	    .providerKey = providerKey,
	    .displayData = {.name = providerName.data(), .description = providerName.data()},
	    .flags = 0};
	const DWORD addProvErr = FwpmProviderAdd0(engine, &provider, nullptr);
	THROW_HR_IF_MSG(HRESULT_FROM_WIN32(addProvErr), addProvErr != ERROR_SUCCESS, "FwpmProviderAdd0 failed.");

	FWPM_SUBLAYER0 sublayer{
	    .subLayerKey = sublayerKey,
	    .displayData = {.name = sublayerName.data(), .description = sublayerName.data()},
	    .flags = 0,
	    .providerKey = &providerKey,
	    .weight = sublayerWeight};
	const DWORD addSubErr = FwpmSubLayerAdd0(engine, &sublayer, nullptr);
	THROW_HR_IF_MSG(HRESULT_FROM_WIN32(addSubErr), addSubErr != ERROR_SUCCESS, "FwpmSubLayerAdd0 failed.");

	JsonArray addedFilters;
	const auto filters = spec.GetNamedArray(L"filters");
	for (uint32_t i = 0; i < filters.Size(); ++i)
	{
		const auto fObj = filters.GetObjectAt(i);
		GUID filterKey = ParseGuidString(fObj.GetNamedString(L"filterKey"));
		std::wstring filterName{fObj.GetNamedString(L"name")};
		const GUID& layerKey = ResolveWfpLayerKey(fObj.GetNamedString(L"layer"));
		const auto actionStr = std::wstring_view{fObj.GetNamedString(L"action")};
		FWP_ACTION_TYPE actionType = FWP_ACTION_BLOCK;
		if (EqualsIgnoreCase(actionStr, L"permit") || EqualsIgnoreCase(actionStr, L"allow"))
		{
			actionType = FWP_ACTION_PERMIT;
		}
		else if (!EqualsIgnoreCase(actionStr, L"block"))
		{
			THROW_HR_MSG(E_INVALIDARG, "WFP filter action must be block or permit.");
		}

		std::vector<FWPM_FILTER_CONDITION0> conditions;
		uint8_t protoByte = 0;
		uint16_t remotePort = 0;
		uint16_t localPort = 0;

		if (const auto protoNum = TryGetNumber(fObj, L"protocol"); protoNum.has_value())
		{
			protoByte = static_cast<uint8_t>(ParseBoundedUInt32(*protoNum, 0, 255, "wfp.protocol"));
			conditions.push_back(
			    {.fieldKey = FWPM_CONDITION_IP_PROTOCOL,
			     .matchType = FWP_MATCH_EQUAL,
			     .conditionValue = {.type = FWP_UINT8, .uint8 = protoByte}});
		}
		if (const auto rPort = TryGetNumber(fObj, L"remotePort"); rPort.has_value())
		{
			remotePort = static_cast<uint16_t>(ParseBoundedUInt32(*rPort, 0, 65535, "wfp.remotePort"));
			conditions.push_back(
			    {.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT,
			     .matchType = FWP_MATCH_EQUAL,
			     .conditionValue = {.type = FWP_UINT16, .uint16 = remotePort}});
		}
		if (const auto lPort = TryGetNumber(fObj, L"localPort"); lPort.has_value())
		{
			localPort = static_cast<uint16_t>(ParseBoundedUInt32(*lPort, 0, 65535, "wfp.localPort"));
			conditions.push_back(
			    {.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT,
			     .matchType = FWP_MATCH_EQUAL,
			     .conditionValue = {.type = FWP_UINT16, .uint16 = localPort}});
		}

		const uint8_t weightByte =
		    fObj.HasKey(L"weight")
		        ? static_cast<uint8_t>(ParseBoundedUInt32(fObj.GetNamedNumber(L"weight"), 0, 255, "wfp.weight"))
		        : uint8_t{15};
		FWPM_FILTER0 filter{
		    .filterKey = filterKey,
		    .displayData = {.name = filterName.data(), .description = filterName.data()},
		    .flags = 0,
		    .providerKey = &providerKey,
		    .layerKey = layerKey,
		    .subLayerKey = sublayerKey,
		    .weight = {.type = FWP_UINT8, .uint8 = weightByte},
		    .numFilterConditions = static_cast<UINT32>(conditions.size()),
		    .filterCondition = conditions.empty() ? nullptr : conditions.data(),
		    .action = {.type = actionType}};

		UINT64 filterId = 0;
		const DWORD addFilterErr = FwpmFilterAdd0(engine, &filter, nullptr, &filterId);
		THROW_HR_IF_MSG(
		    HRESULT_FROM_WIN32(addFilterErr),
		    addFilterErr != ERROR_SUCCESS,
		    "FwpmFilterAdd0 failed (0x%08X).",
		    static_cast<uint32_t>(HRESULT_FROM_WIN32(addFilterErr)));

		JsonObject fOut;
		fOut.SetNamedValue(L"filterKey", JsonValue::CreateStringValue(GuidToLowerString(filterKey)));
		fOut.SetNamedValue(L"filterId", JsonValue::CreateStringValue(std::to_wstring(filterId)));
		fOut.SetNamedValue(L"name", JsonValue::CreateStringValue(filterName));
		addedFilters.Append(fOut);
	}

	const DWORD commitErr = FwpmTransactionCommit0(engine);
	THROW_HR_IF_MSG(HRESULT_FROM_WIN32(commitErr), commitErr != ERROR_SUCCESS, "FwpmTransactionCommit0 failed.");
	inTxn = false;

	JsonObject output;
	output.SetNamedValue(L"providerKey", JsonValue::CreateStringValue(GuidToLowerString(providerKey)));
	output.SetNamedValue(L"sublayerKey", JsonValue::CreateStringValue(GuidToLowerString(sublayerKey)));
	output.SetNamedValue(L"filters", addedFilters);
	PrintJsonUtf8(output);
	return 0;
}

static int
HandleWfpRemove(PCWSTR providerKeyText)
{
	GUID providerKey = ParseGuidString(providerKeyText);

	HANDLE engine = nullptr;
	const DWORD openErr = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
	THROW_HR_IF_MSG(HRESULT_FROM_WIN32(openErr), openErr != ERROR_SUCCESS, "FwpmEngineOpen0 failed.");
	auto closeEngine = wil::scope_exit(
	    [&]() noexcept
	    {
		    if (engine)
		    {
			    FwpmEngineClose0(engine);
		    }
	    });

	// Enumerate filters for providerKey (pass nullptr template; zeroed layerKey causes FWP_E_LAYER_NOT_FOUND)
	std::vector<GUID> filterKeys;
	{
		HANDLE enumHandle = nullptr;
		const DWORD enumCreateErr = FwpmFilterCreateEnumHandle0(engine, nullptr, &enumHandle);
		THROW_HR_IF_MSG(
		    HRESULT_FROM_WIN32(enumCreateErr),
		    enumCreateErr != ERROR_SUCCESS,
		    "FwpmFilterCreateEnumHandle0 failed.");
		auto destroyEnum = wil::scope_exit(
		    [&]() noexcept
		    {
			    FwpmFilterDestroyEnumHandle0(engine, enumHandle);
		    });

		for (;;)
		{
			FWPM_FILTER0** entries = nullptr;
			UINT32 returned = 0;
			const DWORD enumErr = FwpmFilterEnum0(engine, enumHandle, 128, &entries, &returned);
			auto freeMem = wil::scope_exit(
			    [&]() noexcept
			    {
				    if (entries)
				    {
					    FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
				    }
			    });
			THROW_HR_IF_MSG(HRESULT_FROM_WIN32(enumErr), enumErr != ERROR_SUCCESS, "FwpmFilterEnum0 failed.");
			if (returned == 0)
			{
				break;
			}
			for (UINT32 i = 0; i < returned; ++i)
			{
				if (entries[i]->providerKey && IsEqualGUID(*entries[i]->providerKey, providerKey))
				{
					filterKeys.push_back(entries[i]->filterKey);
				}
			}
		}
	}

	// Enumerate sublayers for providerKey
	std::vector<GUID> sublayerKeys;
	{
		FWPM_SUBLAYER_ENUM_TEMPLATE0 sublayerTemplate{.providerKey = &providerKey};
		HANDLE enumHandle = nullptr;
		const DWORD enumCreateErr = FwpmSubLayerCreateEnumHandle0(engine, &sublayerTemplate, &enumHandle);
		THROW_HR_IF_MSG(
		    HRESULT_FROM_WIN32(enumCreateErr),
		    enumCreateErr != ERROR_SUCCESS,
		    "FwpmSubLayerCreateEnumHandle0 failed.");
		auto destroyEnum = wil::scope_exit(
		    [&]() noexcept
		    {
			    FwpmSubLayerDestroyEnumHandle0(engine, enumHandle);
		    });

		for (;;)
		{
			FWPM_SUBLAYER0** entries = nullptr;
			UINT32 returned = 0;
			const DWORD enumErr = FwpmSubLayerEnum0(engine, enumHandle, 128, &entries, &returned);
			auto freeMem = wil::scope_exit(
			    [&]() noexcept
			    {
				    if (entries)
				    {
					    FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
				    }
			    });
			THROW_HR_IF_MSG(HRESULT_FROM_WIN32(enumErr), enumErr != ERROR_SUCCESS, "FwpmSubLayerEnum0 failed.");
			if (returned == 0)
			{
				break;
			}
			for (UINT32 i = 0; i < returned; ++i)
			{
				sublayerKeys.push_back(entries[i]->subLayerKey);
			}
		}
	}

	for (const auto& fk : filterKeys)
	{
		const DWORD delErr = FwpmFilterDeleteByKey0(engine, &fk);
		THROW_HR_IF_MSG(
		    HRESULT_FROM_WIN32(delErr),
		    delErr != ERROR_SUCCESS && delErr != FWP_E_FILTER_NOT_FOUND,
		    "FwpmFilterDeleteByKey0 failed.");
	}
	for (const auto& sk : sublayerKeys)
	{
		const DWORD delErr = FwpmSubLayerDeleteByKey0(engine, &sk);
		THROW_HR_IF_MSG(
		    HRESULT_FROM_WIN32(delErr),
		    delErr != ERROR_SUCCESS && delErr != FWP_E_SUBLAYER_NOT_FOUND,
		    "FwpmSubLayerDeleteByKey0 failed.");
	}
	const DWORD delProvErr = FwpmProviderDeleteByKey0(engine, &providerKey);
	THROW_HR_IF_MSG(
	    HRESULT_FROM_WIN32(delProvErr),
	    delProvErr != ERROR_SUCCESS && delProvErr != FWP_E_PROVIDER_NOT_FOUND,
	    "FwpmProviderDeleteByKey0 failed.");

	JsonObject output;
	output.SetNamedValue(L"providerKey", JsonValue::CreateStringValue(GuidToLowerString(providerKey)));
	output.SetNamedValue(L"deletedFilters", JsonValue::CreateNumberValue(static_cast<double>(filterKeys.size())));
	output.SetNamedValue(L"deletedSublayers", JsonValue::CreateNumberValue(static_cast<double>(sublayerKeys.size())));
	output.SetNamedValue(L"deletedProvider", JsonValue::CreateBooleanValue(delProvErr == ERROR_SUCCESS));
	PrintJsonUtf8(output);
	return 0;
}

static std::wstring
BuildCommandLine(std::span<const PCWSTR> args)
{
	std::wstring cmd;
	for (size_t i = 0; i < args.size(); ++i)
	{
		if (i > 0)
		{
			cmd += L' ';
		}
		const std::wstring_view arg{args[i]};
		const bool needsQuotes = arg.empty() || arg.find_first_of(L" \t\"") != std::wstring_view::npos;
		if (!needsQuotes)
		{
			cmd += arg;
		}
		else
		{
			cmd += L'"';
			size_t backslashes = 0;
			for (const wchar_t ch : arg)
			{
				if (ch == L'\\')
				{
					++backslashes;
				}
				else if (ch == L'"')
				{
					cmd.append(backslashes * 2 + 1, L'\\');
					cmd += L'"';
					backslashes = 0;
				}
				else
				{
					cmd.append(backslashes, L'\\');
					cmd += ch;
					backslashes = 0;
				}
			}
			cmd.append(backslashes * 2, L'\\');
			cmd += L'"';
		}
	}
	return cmd;
}

constexpr size_t c_maxCaptureBufferBytes = 4 * 1024 * 1024;

struct PipeCaptureState
{
	wil::unique_handle pipeRead;
	wil::unique_hfile outFile;
	std::string buffer;
	std::string readyToken;
	bool readySeen{};
	HANDLE readyEvent{};
};

static DWORD WINAPI
PipeReaderThread(LPVOID param) noexcept
{
	std::unique_ptr<std::shared_ptr<PipeCaptureState>> holder{static_cast<std::shared_ptr<PipeCaptureState>*>(param)};
	const std::shared_ptr<PipeCaptureState> state = *holder;
	std::array<char, 4096> chunk{};
	DWORD bytesRead = 0;
	while (ReadFile(state->pipeRead.get(), chunk.data(), static_cast<DWORD>(chunk.size()), &bytesRead, nullptr) &&
	       bytesRead > 0)
	{
		if (state->outFile.is_valid())
		{
			DWORD written = 0;
			WriteFile(state->outFile.get(), chunk.data(), bytesRead, &written, nullptr);
		}
		if (state->buffer.size() + bytesRead > c_maxCaptureBufferBytes)
		{
			const size_t keepTail = std::min(state->buffer.size(), state->readyToken.size());
			state->buffer.erase(0, state->buffer.size() - keepTail);
		}
		if (bytesRead <= c_maxCaptureBufferBytes - state->buffer.size())
		{
			state->buffer.append(chunk.data(), bytesRead);
		}
		if (!state->readySeen && !state->readyToken.empty() &&
		    state->buffer.find(state->readyToken) != std::string::npos)
		{
			state->readySeen = true;
			if (state->readyEvent)
			{
				SetEvent(state->readyEvent);
			}
		}
	}
	return 0;
}

static bool
FileExists(PCWSTR path) noexcept
{
	const DWORD attrs = GetFileAttributesW(path);
	return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

static DWORD
ParseStrictDword(PCWSTR text, PCSTR optionName)
{
	THROW_HR_IF_NULL(E_INVALIDARG, text);
	THROW_HR_IF_MSG(
	    E_INVALIDARG,
	    text[0] == L'\0' || text[0] == L'-',
	    "%hs must be a non-negative integer.",
	    optionName);
	errno = 0;
	wchar_t* end = nullptr;
	const unsigned long value = std::wcstoul(text, &end, 10);
	THROW_HR_IF_MSG(
	    E_INVALIDARG,
	    errno == ERANGE || end == text || *end != L'\0',
	    "%hs is not a valid unsigned 32-bit integer.",
	    optionName);
	return static_cast<DWORD>(value);
}

static std::wstring
ResolveExecutablePath(PCWSTR exeArg)
{
	THROW_HR_IF_NULL(E_INVALIDARG, exeArg);
	const std::wstring_view argView{exeArg};
	THROW_HR_IF_MSG(E_INVALIDARG, argView.empty(), "Executable path cannot be empty.");

	if (argView.find_first_of(L"\\/") != std::wstring_view::npos)
	{
		const DWORD needed = GetFullPathNameW(exeArg, 0, nullptr, nullptr);
		THROW_LAST_ERROR_IF(needed == 0);
		std::wstring fullPath(needed, L'\0');
		const DWORD copied = GetFullPathNameW(exeArg, needed, fullPath.data(), nullptr);
		THROW_LAST_ERROR_IF(copied == 0 || copied >= needed);
		fullPath.resize(copied);
		THROW_HR_IF_MSG(
		    HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
		    !FileExists(fullPath.c_str()),
		    "Executable not found: %ls",
		    fullPath.c_str());
		return fullPath;
	}

	const DWORD needed = SearchPathW(nullptr, exeArg, L".exe", 0, nullptr, nullptr);
	THROW_LAST_ERROR_IF(needed == 0);
	std::wstring resolved(needed, L'\0');
	const DWORD copied = SearchPathW(nullptr, exeArg, L".exe", needed, resolved.data(), nullptr);
	THROW_LAST_ERROR_IF(copied == 0 || copied >= needed);
	resolved.resize(copied);
	return resolved;
}

static bool
TryReadFileSharedPrefix(PCWSTR path, std::string& outBytes)
{
	outBytes.clear();
	wil::unique_hfile file{CreateFileW(
	    path,
	    GENERIC_READ,
	    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
	    nullptr,
	    OPEN_EXISTING,
	    FILE_ATTRIBUTE_NORMAL,
	    nullptr)};
	if (!file.is_valid())
	{
		return false;
	}
	std::array<char, 4096> chunk{};
	DWORD bytesRead = 0;
	while (outBytes.size() < c_maxCaptureBufferBytes &&
	       ReadFile(file.get(), chunk.data(), static_cast<DWORD>(chunk.size()), &bytesRead, nullptr) && bytesRead > 0)
	{
		const size_t toAppend = std::min<size_t>(bytesRead, c_maxCaptureBufferBytes - outBytes.size());
		outBytes.append(chunk.data(), toAppend);
	}
	return true;
}

static void
CaptureAttachedConsoleStdout(PCWSTR stdoutPath)
{
	if (stdoutPath == nullptr)
	{
		return;
	}
	wil::unique_hfile conOut{CreateFileW(
	    L"CONOUT$",
	    GENERIC_READ | GENERIC_WRITE,
	    FILE_SHARE_READ | FILE_SHARE_WRITE,
	    nullptr,
	    OPEN_EXISTING,
	    0,
	    nullptr)};
	CONSOLE_SCREEN_BUFFER_INFO csbi{};
	if (!conOut.is_valid() || !GetConsoleScreenBufferInfo(conOut.get(), &csbi))
	{
		return;
	}
	const SHORT width = csbi.dwSize.X;
	const SHORT rows = static_cast<SHORT>(std::min<int>(csbi.dwCursorPosition.Y + 1, csbi.dwSize.Y));
	if (width <= 0 || rows <= 0)
	{
		WriteTextFileUtf8(stdoutPath, "");
		return;
	}
	std::wstring lineBuf(static_cast<size_t>(width), L' ');
	std::wstring captured;
	for (SHORT row = 0; row < rows; ++row)
	{
		DWORD charsRead = 0;
		if (ReadConsoleOutputCharacterW(
		        conOut.get(),
		        lineBuf.data(),
		        static_cast<DWORD>(width),
		        COORD{0, row},
		        &charsRead))
		{
			std::wstring_view line{lineBuf.data(), charsRead};
			while (!line.empty() && line.back() == L' ')
			{
				line.remove_suffix(1);
			}
			captured.append(line);
			captured += L'\n';
		}
	}
	WriteTextFileUtf8(stdoutPath, WideToUtf8(captured));
}

static HWND
FindConsoleWindowForAttachedConsole() noexcept
{
	if (const HWND direct = GetConsoleWindow(); direct != nullptr)
	{
		return direct;
	}
	std::array<DWORD, 16> pids{};
	const DWORD count = GetConsoleProcessList(pids.data(), static_cast<DWORD>(pids.size()));
	if (count == 0)
	{
		return nullptr;
	}
	struct SearchCtx
	{
		const DWORD* pids{};
		DWORD count{};
		HWND found{};
	} ctx{pids.data(), std::min<DWORD>(count, static_cast<DWORD>(pids.size())), nullptr};

	EnumWindows(
	    [](HWND hwnd, LPARAM lParam) noexcept -> BOOL
	    {
		    auto* state = reinterpret_cast<SearchCtx*>(lParam);
		    std::array<wchar_t, 64> cls{};
		    if (GetClassNameW(hwnd, cls.data(), static_cast<int>(cls.size())) > 0 &&
		        std::wcscmp(cls.data(), L"ConsoleWindowClass") == 0)
		    {
			    DWORD pid = 0;
			    GetWindowThreadProcessId(hwnd, &pid);
			    for (DWORD i = 0; i < state->count; ++i)
			    {
				    if (state->pids[i] == pid)
				    {
					    state->found = hwnd;
					    return FALSE;
				    }
			    }
		    }
		    return TRUE;
	    },
	    reinterpret_cast<LPARAM>(&ctx));
	return ctx.found;
}

static int
HandleRunWithCtrl(std::span<const PCWSTR> args)
{
	CtrlSignalMode signalMode = CtrlSignalMode::CtrlBreak;
	std::string readyToken;
	PCWSTR readyFile = nullptr;
	PCWSTR readyMarker = nullptr;
	PCWSTR stopFile = nullptr;
	PCWSTR exitCodeFile = nullptr;
	PCWSTR stdoutPath = nullptr;
	PCWSTR stderrPath = nullptr;
	DWORD timeoutMs = 30000;
	DWORD postReadyDelayMs = 1000;
	std::optional<DWORD> readySettleMs;
	DWORD exitTimeoutMs = 30000;
	std::span<const PCWSTR> childArgs;

	for (size_t i = 0; i < args.size(); ++i)
	{
		if (std::wcscmp(args[i], L"--") == 0)
		{
			childArgs = args.subspan(i + 1);
			break;
		}
		if (std::wcscmp(args[i], L"--signal") == 0 && i + 1 < args.size())
		{
			const std::wstring_view mode{args[++i]};
			if (EqualsIgnoreCase(mode, L"ctrl-break"))
			{
				signalMode = CtrlSignalMode::CtrlBreak;
			}
			else if (EqualsIgnoreCase(mode, L"ctrl-c"))
			{
				signalMode = CtrlSignalMode::CtrlC;
			}
			else if (EqualsIgnoreCase(mode, L"wm-close"))
			{
				signalMode = CtrlSignalMode::WmClose;
			}
			else
			{
				THROW_HR_MSG(E_INVALIDARG, "Unsupported --signal mode.");
			}
		}
		else if (std::wcscmp(args[i], L"--ready-token") == 0 && i + 1 < args.size())
		{
			readyToken = WideToUtf8(args[++i]);
		}
		else if (std::wcscmp(args[i], L"--ready-file") == 0 && i + 1 < args.size())
		{
			readyFile = args[++i];
		}
		else if (std::wcscmp(args[i], L"--ready-marker") == 0 && i + 1 < args.size())
		{
			readyMarker = args[++i];
		}
		else if (std::wcscmp(args[i], L"--ready-settle-ms") == 0 && i + 1 < args.size())
		{
			readySettleMs = ParseStrictDword(args[++i], "--ready-settle-ms");
		}
		else if (std::wcscmp(args[i], L"--stop-file") == 0 && i + 1 < args.size())
		{
			stopFile = args[++i];
		}
		else if (std::wcscmp(args[i], L"--exit-code-file") == 0 && i + 1 < args.size())
		{
			exitCodeFile = args[++i];
		}
		else if (std::wcscmp(args[i], L"--stdout") == 0 && i + 1 < args.size())
		{
			stdoutPath = args[++i];
		}
		else if (std::wcscmp(args[i], L"--stderr") == 0 && i + 1 < args.size())
		{
			stderrPath = args[++i];
		}
		else if (std::wcscmp(args[i], L"--timeout-ms") == 0 && i + 1 < args.size())
		{
			timeoutMs = ParseStrictDword(args[++i], "--timeout-ms");
		}
		else if (std::wcscmp(args[i], L"--post-ready-delay-ms") == 0 && i + 1 < args.size())
		{
			postReadyDelayMs = ParseStrictDword(args[++i], "--post-ready-delay-ms");
		}
		else if (std::wcscmp(args[i], L"--exit-timeout-ms") == 0 && i + 1 < args.size())
		{
			exitTimeoutMs = ParseStrictDword(args[++i], "--exit-timeout-ms");
		}
		else
		{
			THROW_HR_MSG(E_INVALIDARG, "Unknown or incomplete option in run-with-ctrl.");
		}
	}

	THROW_HR_IF_MSG(E_INVALIDARG, childArgs.empty(), "run-with-ctrl requires '-- <exe> [args...]'.");
	const std::wstring resolvedExe = ResolveExecutablePath(childArgs[0]);
	auto cmdLine = BuildCommandLine(childArgs);
	const DWORD effectiveSettleMs = readySettleMs.value_or(readyFile != nullptr ? 1500u : 0u);

	PROCESS_INFORMATION pi{};
	wil::unique_event readyEvent;
	wil::unique_handle outThread;
	wil::unique_handle errThread;

	if (signalMode == CtrlSignalMode::WmClose)
	{
		// Run in a real console without stdout/stderr pipe redirection so WM_CLOSE delivers CTRL_CLOSE_EVENT reliably.
		STARTUPINFOW si{.cb = sizeof(si), .dwFlags = STARTF_USESHOWWINDOW, .wShowWindow = SW_HIDE};
		const DWORD creationFlags = CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP;
		THROW_LAST_ERROR_IF(!CreateProcessW(
		    resolvedExe.c_str(),
		    cmdLine.data(),
		    nullptr,
		    nullptr,
		    FALSE,
		    creationFlags,
		    nullptr,
		    nullptr,
		    &si,
		    &pi));
	}
	else
	{
		SECURITY_ATTRIBUTES sa{.nLength = sizeof(sa), .lpSecurityDescriptor = nullptr, .bInheritHandle = TRUE};

		wil::unique_handle stdoutRead;
		wil::unique_handle stdoutWrite;
		wil::unique_handle stderrRead;
		wil::unique_handle stderrWrite;
		THROW_LAST_ERROR_IF(!CreatePipe(stdoutRead.addressof(), stdoutWrite.addressof(), &sa, 0));
		THROW_LAST_ERROR_IF(!SetHandleInformation(stdoutRead.get(), HANDLE_FLAG_INHERIT, 0));
		THROW_LAST_ERROR_IF(!CreatePipe(stderrRead.addressof(), stderrWrite.addressof(), &sa, 0));
		THROW_LAST_ERROR_IF(!SetHandleInformation(stderrRead.get(), HANDLE_FLAG_INHERIT, 0));

		wil::unique_hfile nulInput{CreateFileW(
		    L"NUL",
		    GENERIC_READ,
		    FILE_SHARE_READ | FILE_SHARE_WRITE,
		    &sa,
		    OPEN_EXISTING,
		    FILE_ATTRIBUTE_NORMAL,
		    nullptr)};
		THROW_LAST_ERROR_IF(!nulInput);

		wil::unique_hfile stdoutFile;
		if (stdoutPath)
		{
			stdoutFile.reset(CreateFileW(
			    stdoutPath,
			    GENERIC_WRITE,
			    FILE_SHARE_READ,
			    nullptr,
			    CREATE_ALWAYS,
			    FILE_ATTRIBUTE_NORMAL,
			    nullptr));
			THROW_LAST_ERROR_IF(!stdoutFile);
		}
		wil::unique_hfile stderrFile;
		if (stderrPath)
		{
			stderrFile.reset(CreateFileW(
			    stderrPath,
			    GENERIC_WRITE,
			    FILE_SHARE_READ,
			    nullptr,
			    CREATE_ALWAYS,
			    FILE_ATTRIBUTE_NORMAL,
			    nullptr));
			THROW_LAST_ERROR_IF(!stderrFile);
		}

		SIZE_T attrSize = 0;
		InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
		std::vector<BYTE> attrBuf(attrSize);
		auto* attrList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
		THROW_LAST_ERROR_IF(!InitializeProcThreadAttributeList(attrList, 1, 0, &attrSize));
		auto deleteAttrList = wil::scope_exit(
		    [&]() noexcept
		    {
			    DeleteProcThreadAttributeList(attrList);
		    });

		std::array<HANDLE, 3> inheritHandles{nulInput.get(), stdoutWrite.get(), stderrWrite.get()};
		THROW_LAST_ERROR_IF(!UpdateProcThreadAttribute(
		    attrList,
		    0,
		    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		    inheritHandles.data(),
		    inheritHandles.size() * sizeof(HANDLE),
		    nullptr,
		    nullptr));

		STARTUPINFOEXW siEx{};
		siEx.StartupInfo.cb = sizeof(siEx);
		siEx.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
		siEx.StartupInfo.wShowWindow = SW_HIDE;
		siEx.StartupInfo.hStdInput = nulInput.get();
		siEx.StartupInfo.hStdOutput = stdoutWrite.get();
		siEx.StartupInfo.hStdError = stderrWrite.get();
		siEx.lpAttributeList = attrList;

		DWORD creationFlags = CREATE_NEW_CONSOLE | EXTENDED_STARTUPINFO_PRESENT;
		if (signalMode == CtrlSignalMode::CtrlBreak)
		{
			creationFlags |= CREATE_NEW_PROCESS_GROUP;
		}

		THROW_LAST_ERROR_IF(!CreateProcessW(
		    resolvedExe.c_str(),
		    cmdLine.data(),
		    nullptr,
		    nullptr,
		    TRUE,
		    creationFlags,
		    nullptr,
		    nullptr,
		    &siEx.StartupInfo,
		    &pi));

		// Close parent copies of write ends so reader threads observe EOF when child exits.
		stdoutWrite.reset();
		stderrWrite.reset();
		nulInput.reset();

		const bool needsPipeToken = (readyFile == nullptr) && !readyToken.empty();
		readyEvent.reset(CreateEventW(nullptr, TRUE, needsPipeToken ? FALSE : TRUE, nullptr));
		THROW_LAST_ERROR_IF(!readyEvent);

		auto outState = std::make_shared<PipeCaptureState>(PipeCaptureState{
		    .pipeRead = std::move(stdoutRead),
		    .outFile = std::move(stdoutFile),
		    .readyToken = needsPipeToken ? readyToken : std::string{},
		    .readyEvent = readyEvent.get()});
		auto errState = std::make_shared<PipeCaptureState>(
		    PipeCaptureState{.pipeRead = std::move(stderrRead), .outFile = std::move(stderrFile)});

		auto outParam = std::make_unique<std::shared_ptr<PipeCaptureState>>(outState);
		outThread.reset(CreateThread(nullptr, 0, PipeReaderThread, outParam.get(), 0, nullptr));
		THROW_LAST_ERROR_IF(!outThread);
		outParam.release();

		auto errParam = std::make_unique<std::shared_ptr<PipeCaptureState>>(errState);
		errThread.reset(CreateThread(nullptr, 0, PipeReaderThread, errParam.get(), 0, nullptr));
		THROW_LAST_ERROR_IF(!errThread);
		errParam.release();
	}

	wil::unique_handle childProcess{pi.hProcess};
	wil::unique_handle childThread{pi.hThread};

	bool readySeen = false;
	if (readyFile != nullptr)
	{
		const std::string fileToken = readyToken.empty() ? std::string{"\"capture_started\""} : readyToken;
		const ULONGLONG readyDeadline = GetTickCount64() + timeoutMs;
		std::string content;
		while (GetTickCount64() < readyDeadline)
		{
			if (TryReadFileSharedPrefix(readyFile, content) && content.find(fileToken) != std::string::npos)
			{
				readySeen = true;
				break;
			}
			if (WaitForSingleObject(childProcess.get(), 100) == WAIT_OBJECT_0)
			{
				break;
			}
		}
	}
	else if (readyEvent.is_valid())
	{
		const std::array<HANDLE, 2> waitHandles{readyEvent.get(), childProcess.get()};
		const DWORD readyWait = WaitForMultipleObjects(2, waitHandles.data(), FALSE, timeoutMs);
		readySeen = (readyWait == WAIT_OBJECT_0);
	}
	else
	{
		readySeen = (WaitForSingleObject(childProcess.get(), 0) == WAIT_TIMEOUT);
	}

	if (readySeen && effectiveSettleMs > 0)
	{
		const ULONGLONG settleDeadline = GetTickCount64() + effectiveSettleMs;
		while (GetTickCount64() < settleDeadline)
		{
			if (WaitForSingleObject(childProcess.get(), 50) == WAIT_OBJECT_0)
			{
				readySeen = false;
				break;
			}
		}
	}

	if (readySeen && WaitForSingleObject(childProcess.get(), 0) != WAIT_TIMEOUT)
	{
		readySeen = false;
	}

	if (readySeen && readyMarker != nullptr)
	{
		WriteTextFileUtf8(readyMarker, "ready\n");
	}

	if (readySeen)
	{
		if (stopFile != nullptr)
		{
			const ULONGLONG deadline = GetTickCount64() + timeoutMs;
			while (!FileExists(stopFile) && GetTickCount64() < deadline)
			{
				if (WaitForSingleObject(childProcess.get(), 100) == WAIT_OBJECT_0)
				{
					break;
				}
			}
		}
		else if (postReadyDelayMs > 0)
		{
			WaitForSingleObject(childProcess.get(), postReadyDelayMs);
		}
	}

	// Give the child console a brief moment to complete attaching before signaling.
	bool signaled = false;
	for (int attempt = 0; attempt < 20; ++attempt)
	{
		FreeConsole();
		if (AttachConsole(pi.dwProcessId))
		{
			if (signalMode == CtrlSignalMode::WmClose)
			{
				CaptureAttachedConsoleStdout(stdoutPath);
				const HWND hwnd = FindConsoleWindowForAttachedConsole();
				FreeConsole();
				if (hwnd != nullptr)
				{
					signaled = PostMessageW(hwnd, WM_CLOSE, 0, 0) != FALSE;
				}
			}
			else if (signalMode == CtrlSignalMode::CtrlBreak)
			{
				SetConsoleCtrlHandler(nullptr, TRUE);
				signaled = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pi.dwProcessId) != FALSE;
				FreeConsole();
			}
			else
			{
				SetConsoleCtrlHandler(nullptr, TRUE);
				signaled = GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) != FALSE;
				FreeConsole();
			}
			break;
		}
		if (WaitForSingleObject(childProcess.get(), 50) == WAIT_OBJECT_0)
		{
			break;
		}
	}

	const DWORD exitWait = WaitForSingleObject(childProcess.get(), exitTimeoutMs);
	if (exitWait == WAIT_TIMEOUT)
	{
		TerminateProcess(childProcess.get(), ERROR_TIMEOUT);
		WaitForSingleObject(childProcess.get(), 5000);
	}

	DWORD childExitCode = ERROR_INTERNAL_ERROR;
	GetExitCodeProcess(childProcess.get(), &childExitCode);

	if (outThread.is_valid())
	{
		WaitForSingleObject(outThread.get(), 5000);
	}
	if (errThread.is_valid())
	{
		WaitForSingleObject(errThread.get(), 5000);
	}

	int returnCode = static_cast<int>(childExitCode);
	if (!readySeen)
	{
		returnCode = (childExitCode != STILL_ACTIVE && childExitCode != 0) ? static_cast<int>(childExitCode)
		                                                                   : static_cast<int>(WAIT_TIMEOUT);
	}
	else if (exitWait == WAIT_TIMEOUT)
	{
		returnCode = static_cast<int>(WAIT_TIMEOUT);
	}
	else if (!signaled)
	{
		returnCode = static_cast<int>(ERROR_SIGNAL_REFUSED);
	}

	if (exitCodeFile != nullptr)
	{
		WriteTextFileUtf8(exitCodeFile, std::format("{}\n", returnCode));
	}
	return returnCode;
}

static int
HandleRunAsUser(std::span<const PCWSTR> args)
{
	PCWSTR username = nullptr;
	std::span<const PCWSTR> childArgs;

	for (size_t i = 0; i < args.size(); ++i)
	{
		if (std::wcscmp(args[i], L"--") == 0)
		{
			childArgs = args.subspan(i + 1);
			break;
		}
		if (std::wcscmp(args[i], L"--user") == 0 && i + 1 < args.size())
		{
			username = args[++i];
		}
		else
		{
			THROW_HR_MSG(E_INVALIDARG, "Unknown or incomplete option in run-as-user.");
		}
	}

	THROW_HR_IF_MSG(
	    E_INVALIDARG,
	    username == nullptr || username[0] == L'\0',
	    "run-as-user requires non-empty --user <username>.");
	THROW_HR_IF_MSG(E_INVALIDARG, childArgs.empty(), "run-as-user requires '-- <exe> [args...]'.");

	const std::wstring resolvedExe = ResolveExecutablePath(childArgs[0]);
	auto cmdLine = BuildCommandLine(childArgs);

	std::array<char, 4096> rawBuf{};
	auto wipeRaw = wil::scope_exit(
	    [&]() noexcept
	    {
		    SecureZeroMemory(rawBuf.data(), rawBuf.size());
	    });

	const HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
	THROW_LAST_ERROR_IF(hStdin == INVALID_HANDLE_VALUE || hStdin == nullptr);

	size_t len = 0;
	bool sawLineEnd = false;
	while (len < rawBuf.size())
	{
		char ch = '\0';
		DWORD bytesRead = 0;
		if (!ReadFile(hStdin, &ch, 1, &bytesRead, nullptr))
		{
			const DWORD err = GetLastError();
			if (err == ERROR_BROKEN_PIPE)
			{
				break;
			}
			THROW_WIN32(err);
		}
		if (bytesRead == 0 || ch == '\n')
		{
			sawLineEnd = true;
			break;
		}
		if (ch != '\r')
		{
			rawBuf[len++] = ch;
		}
	}
	THROW_HR_IF_MSG(E_INVALIDARG, !sawLineEnd && len == rawBuf.size(), "Password line on stdin exceeds buffer limit.");

	std::string_view pwdView{rawBuf.data(), len};
	if (pwdView.starts_with("\xEF\xBB\xBF"))
	{
		pwdView.remove_prefix(3);
	}
	THROW_HR_IF_MSG(E_INVALIDARG, pwdView.empty(), "run-as-user requires a password line on stdin.");

	std::wstring pwdWide = Utf8ToWide(pwdView);
	SecureZeroMemory(rawBuf.data(), rawBuf.size());
	auto wipeWide = wil::scope_exit(
	    [&]() noexcept
	    {
		    if (!pwdWide.empty())
		    {
			    SecureZeroMemory(pwdWide.data(), pwdWide.size() * sizeof(wchar_t));
		    }
	    });

	STARTUPINFOW si{.cb = sizeof(si), .dwFlags = STARTF_USESHOWWINDOW, .wShowWindow = SW_HIDE};
	wil::unique_process_information pi;
	const BOOL created = CreateProcessWithLogonW(
	    username,
	    L".",
	    pwdWide.c_str(),
	    LOGON_WITH_PROFILE,
	    resolvedExe.c_str(),
	    cmdLine.data(),
	    CREATE_UNICODE_ENVIRONMENT,
	    nullptr,
	    nullptr,
	    &si,
	    &pi);
	const DWORD createErr = created ? ERROR_SUCCESS : GetLastError();
	SecureZeroMemory(pwdWide.data(), pwdWide.size() * sizeof(wchar_t));
	pwdWide.clear();
	THROW_HR_IF_MSG(
	    HRESULT_FROM_WIN32(createErr),
	    !created,
	    "CreateProcessWithLogonW failed (0x%08X) for user %ls.",
	    static_cast<uint32_t>(HRESULT_FROM_WIN32(createErr)),
	    username);

	const DWORD waitResult = WaitForSingleObject(pi.hProcess, 30000);
	if (waitResult == WAIT_TIMEOUT)
	{
		TerminateProcess(pi.hProcess, ERROR_TIMEOUT);
		WaitForSingleObject(pi.hProcess, 5000);
		THROW_HR_MSG(HRESULT_FROM_WIN32(ERROR_TIMEOUT), "Child process launched via run-as-user timed out after 30s.");
	}
	THROW_LAST_ERROR_IF(waitResult != WAIT_OBJECT_0);

	DWORD childExitCode = ERROR_INTERNAL_ERROR;
	THROW_LAST_ERROR_IF(!GetExitCodeProcess(pi.hProcess, &childExitCode));
	return static_cast<int>(childExitCode);
}

static void
PrintUsage() noexcept
{
	std::printf(
	    "Usage:\n"
	    "  New-FwRuleAtSchemaVersion.exe rules -add --run-guid <guid> --spec <json>\n"
	    "  New-FwRuleAtSchemaVersion.exe rules -remove-group --run-guid <guid> [--dry-run] [--store local|app_iso]\n"
	    "  New-FwRuleAtSchemaVersion.exe appcontainer -add <name> [--display-name <d>] [--description <desc>] [--out "
	    "<json>]\n"
	    "  New-FwRuleAtSchemaVersion.exe appcontainer -delete <name> [--out <json>]\n"
	    "  New-FwRuleAtSchemaVersion.exe appcontainer -probe [--out <json>]\n"
	    "  New-FwRuleAtSchemaVersion.exe wfp -add <specJson>\n"
	    "  New-FwRuleAtSchemaVersion.exe wfp -remove <providerKey>\n"
	    "  New-FwRuleAtSchemaVersion.exe run-with-ctrl --signal <ctrl-break|ctrl-c|wm-close> [opts] -- <exe> "
	    "[args...]\n"
	    "  New-FwRuleAtSchemaVersion.exe run-as-user --user <username> -- <exe> [args...]\n");
}
} // namespace

int
wmain(int argc, wchar_t* argv[])
try
{
	winrt::init_apartment();

	if (argc < 2)
	{
		PrintUsage();
		return ERROR_INVALID_PARAMETER;
	}

	const std::span<const PCWSTR> allArgs{argv + 1, static_cast<size_t>(argc - 1)};
	const std::wstring_view command{allArgs[0]};

	if (command == L"rules")
	{
		THROW_HR_IF(E_INVALIDARG, allArgs.size() < 2);
		const std::wstring_view sub{allArgs[1]};
		if (sub == L"-add")
		{
			return HandleRulesAdd(allArgs.subspan(2));
		}
		if (sub == L"-remove-group")
		{
			return HandleRulesRemoveGroup(allArgs.subspan(2));
		}
		THROW_HR_MSG(E_INVALIDARG, "Unknown rules subcommand.");
	}

	if (command == L"appcontainer")
	{
		return HandleAppContainer(allArgs.subspan(1));
	}

	if (command == L"wfp")
	{
		THROW_HR_IF(E_INVALIDARG, allArgs.size() != 3);
		const std::wstring_view sub{allArgs[1]};
		if (sub == L"-add")
		{
			return HandleWfpAdd(allArgs[2]);
		}
		if (sub == L"-remove")
		{
			return HandleWfpRemove(allArgs[2]);
		}
		THROW_HR_MSG(E_INVALIDARG, "Unknown wfp subcommand.");
	}

	if (command == L"run-with-ctrl")
	{
		return HandleRunWithCtrl(allArgs.subspan(1));
	}

	if (command == L"run-as-user")
	{
		return HandleRunAsUser(allArgs.subspan(1));
	}

	PrintUsage();
	return ERROR_INVALID_PARAMETER;
}
catch (const winrt::hresult_error& ex)
{
	const auto msg = WideToUtf8(ex.message());
	std::fprintf(stderr, "Error 0x%08X: %s\n", static_cast<uint32_t>(ex.code().value), msg.c_str());
	return ex.code().value;
}
catch (const std::exception& ex)
{
	std::fprintf(stderr, "Error: %s\n", ex.what());
	return ERROR_INTERNAL_ERROR;
}
