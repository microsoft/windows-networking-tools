// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Verifies that the -wfp-events printers in WfpEvents.cpp escape control characters in the text a WFP event carries
// (app IDs, enterprise IDs, effective names, IKE principal names and group SIDs), so an event cannot forge console
// lines. The escape set is the one in JSON-OUTPUT-PLAN.md, "Console and JSON agreement". The events are synthetic;
// the tests never open a WFP engine or subscribe to events.

#include <algorithm>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>

#include "..\FirewallRules.h"
#include "..\IpProperties.h"
#include "..\WfpCounters.h"
#include "..\WfpEvents.h"

namespace
{
int g_failures = 0;
int g_checks = 0;
// calls to the stubs below; the events these tests print never need them
int g_unexpected_stub_calls = 0;

void
Check(bool condition, const char* description)
{
	++g_checks;
	if (!condition)
	{
		++g_failures;
		std::printf("FAIL: %s\n", description);
	}
}
} // namespace

// NormalizedFirewallRule.cpp, compiled into this test, reads the command-line output flags
bool
VerboseOutputEnabled() noexcept
{
	return false;
}

bool
DebugOutputEnabled() noexcept
{
	return false;
}

// Stubs for the WFP, firewall, and interface state WfpEvents.cpp reads from other modules. Only
// ListenForWfpNetEvents and events with address flags set reach them, and these tests use neither.
bool
HasFirewallAdminAccess()
{
	++g_unexpected_stub_calls;
	return false;
}

const std::vector<FilterDetails>&
SortFilterDetailsByFilterId()
{
	++g_unexpected_stub_calls;
	static const std::vector<FilterDetails> filters;
	return filters;
}

const FilterDetails&
FindFilterByFilterId(UINT64)
{
	++g_unexpected_stub_calls;
	static const FilterDetails filter{};
	return filter;
}

SubLayerDetails&
FindSublayer(const GUID&)
{
	++g_unexpected_stub_calls;
	static SubLayerDetails sublayer{};
	return sublayer;
}

std::wstring
SublayerToSimpleString(const SubLayerDetails&)
{
	++g_unexpected_stub_calls;
	return {};
}

std::wstring
PrintCallout(const GUID&)
{
	++g_unexpected_stub_calls;
	return {};
}

HANDLE
GetFwpmEngineHandle()
{
	++g_unexpected_stub_calls;
	return nullptr;
}

std::string
FwpmLayerToString(const GUID&)
{
	++g_unexpected_stub_calls;
	return {};
}

std::string
IfTypeToString(ULONG)
{
	++g_unexpected_stub_calls;
	return {};
}

std::wstring
PrintIPInterfaceInfo(int, const in_addr&) noexcept
{
	++g_unexpected_stub_calls;
	return {};
}

std::wstring
PrintIPInterfaceInfo(int, const in6_addr&) noexcept
{
	++g_unexpected_stub_calls;
	return {};
}

namespace
{
// whether a test event's text holds console control characters
enum class EventTextKind : uint8_t
{
	Hostile,
	Benign
};

// CR, LF, tab, a C0 escape sequence, DEL, C1 controls, and the Unicode line and paragraph separators
constexpr std::wstring_view HostileSuffix = L"\r\nforged: line\n\x1b[2J\u2028\u2029\x85\x9b\x7f\x01\tend";
constexpr std::wstring_view EscapedHostileSuffix =
    L"\\r\\nforged: line\\n\\u001B[2J\\u2028\\u2029\\u0085\\u009B\\u007F\\u0001\\tend";
constexpr std::wstring_view BenignSuffix = L" forged: line [2J end";

//
// GetEventText
//
// Parameters:
//   base [in] - the start of the text
//   kind [in] - whether to add control characters
//
// Returns:
//   base followed by HostileSuffix or BenignSuffix.
//
std::wstring
GetEventText(std::wstring_view base, EventTextKind kind)
{
	return std::wstring{base} + std::wstring{kind == EventTextKind::Hostile ? HostileSuffix : BenignSuffix};
}

//
// GetPrintedText
//
// Returns:
//   What the printer should print for text built by GetEventText: hostile text with its control characters
//   escaped, benign text unchanged.
//
std::wstring
GetPrintedText(std::wstring_view base, EventTextKind kind)
{
	return std::wstring{base} + std::wstring{kind == EventTextKind::Hostile ? EscapedHostileSuffix : BenignSuffix};
}

//
// GetLines
//
// Returns:
//   The lines of printed text, split at each line feed, without the line feeds.
//
std::vector<std::wstring>
GetLines(const std::wstring& printed)
{
	std::vector<std::wstring> lines;
	size_t line_start = 0;
	while (line_start < printed.size())
	{
		auto line_end = printed.find(L'\n', line_start);
		if (line_end == std::wstring::npos)
		{
			line_end = printed.size();
		}
		lines.push_back(printed.substr(line_start, line_end - line_start));
		line_start = line_end + 1;
	}
	return lines;
}

//
// GetUnescapedControlCount
//
// Returns:
//   The number of characters in text, other than line feed, that GetEscapedConsoleText must escape.
//
size_t
GetUnescapedControlCount(std::wstring_view text)
{
	return static_cast<size_t>(std::ranges::count_if(
	    text,
	    [](wchar_t ch)
	    {
		    return ch != L'\n' && (ch < 0x20 || (ch >= 0x7F && ch <= 0x9F) || ch == 0x2028 || ch == 0x2029);
	    }));
}

//
// CheckPrintedLines
//
// Checks that printed holds exactly the expected lines, in order, each ending in the line feed the printer writes,
// and no control character other than those line feeds.
//
// Parameters:
//   printed     [in] - what the printer returned
//   expected    [in] - the lines it should print, without line feeds
//   description [in] - the check's description
//
void
CheckPrintedLines(const std::wstring& printed, const std::vector<std::wstring>& expected, const char* description)
{
	const auto lines = GetLines(printed);
	const bool matches = lines == expected && printed.ends_with(L'\n') && GetUnescapedControlCount(printed) == 0;
	Check(matches, description);
	if (!matches)
	{
		std::printf("  expected %zu lines, got %zu; printed:\n%ls\n", expected.size(), lines.size(), printed.c_str());
		for (size_t index = 0; index < std::min(lines.size(), expected.size()); ++index)
		{
			if (lines[index] != expected[index])
			{
				std::printf(
				    "  first difference at line %zu:\n    expected '%ls'\n    got      '%ls'\n",
				    index,
				    expected[index].c_str(),
				    lines[index].c_str());
				break;
			}
		}
	}
}

// 2026-01-05 03:04:05 UTC: a valid time, so PrintNetEventHeader can convert it
FILETIME
GetTestTimeStamp()
{
	const SYSTEMTIME system_time{2026, 1, 1, 5, 3, 4, 5, 0};
	FILETIME file_time{};
	FAIL_FAST_IF_WIN32_BOOL_FALSE(SystemTimeToFileTime(&system_time, &file_time));
	return file_time;
}

//
// GetTimeStampLine
//
// Returns:
//   The TimeStamp line PrintNetEventHeader prints for GetTestTimeStamp, in the local time zone.
//
std::wstring
GetTimeStampLine()
{
	const auto file_time = GetTestTimeStamp();
	SYSTEMTIME system_time{};
	FAIL_FAST_IF_WIN32_BOOL_FALSE(FileTimeToSystemTime(&file_time, &system_time));
	SYSTEMTIME local_time{};
	FAIL_FAST_IF_WIN32_BOOL_FALSE(SystemTimeToTzSpecificLocalTime(nullptr, &system_time, &local_time));
	return L"  - TimeStamp: " + std::to_wstring(local_time.wMonth) + L"/" + std::to_wstring(local_time.wDay) + L"/" +
	       std::to_wstring(local_time.wYear) + L"  " + std::to_wstring(local_time.wHour) + L":" +
	       std::to_wstring(local_time.wMinute) + L":" + std::to_wstring(local_time.wSecond);
}

//
// GetBlobText
//
// Returns:
//   text as WFP supplies it in an FWP_BYTE_BLOB: UTF-16 code units followed by a terminating NUL.
//
std::vector<UINT8>
GetBlobText(std::wstring_view text)
{
	std::vector<UINT8> bytes((text.size() + 1) * sizeof(wchar_t));
	std::copy_n(reinterpret_cast<const UINT8*>(text.data()), text.size() * sizeof(wchar_t), bytes.data());
	return bytes;
}

FWP_BYTE_BLOB
GetBlob(std::vector<UINT8>& bytes)
{
	return FWP_BYTE_BLOB{static_cast<UINT32>(bytes.size()), bytes.data()};
}

//
// TestNetEventHeaderEscapesEventText
//
// PrintNetEventHeader escapes the AppId, EnterpriseId, and EffectiveName an event carries, so each prints on one
// line, and prints text with nothing to escape (including the backslashes of a device path) unchanged. The AppId and
// EffectiveName blobs end in a NUL, as WFP supplies them, which is not printed.
//
void
TestNetEventHeaderEscapesEventText()
{
	constexpr std::wstring_view app_id = L"\\device\\harddiskvolume3\\program files\\contoso\\app.exe";
	constexpr std::wstring_view enterprise_id = L"contoso.com";
	constexpr std::wstring_view effective_name = L"\\device\\harddiskvolume3\\windows\\system32\\svchost.exe";

	for (const auto kind : {EventTextKind::Hostile, EventTextKind::Benign})
	{
		auto app_id_bytes = GetBlobText(GetEventText(app_id, kind));
		auto enterprise_id_text = GetEventText(enterprise_id, kind);
		auto effective_name_bytes = GetBlobText(GetEventText(effective_name, kind));

		FWPM_NET_EVENT5 net_event{};
		net_event.type = FWPM_NET_EVENT_TYPE_CLASSIFY_DROP;
		net_event.header.timeStamp = GetTestTimeStamp();
		net_event.header.flags = FWPM_NET_EVENT_FLAG_APP_ID_SET | FWPM_NET_EVENT_FLAG_ENTERPRISE_ID_SET |
		                         FWPM_NET_EVENT_FLAG_EFFECTIVE_NAME_SET;
		net_event.header.appId = GetBlob(app_id_bytes);
		net_event.header.enterpriseId = enterprise_id_text.data();
		net_event.header.effectiveName = GetBlob(effective_name_bytes);

		CheckPrintedLines(
		    PrintNetEventHeader(&net_event),
		    {GetTimeStampLine(),
		     L"    AppId: " + GetPrintedText(app_id, kind),
		     L"    EnterpriseId: " + GetPrintedText(enterprise_id, kind),
		     L"    EffectiveName: " + GetPrintedText(effective_name, kind)},
		    kind == EventTextKind::Hostile
		        ? "PrintNetEventHeader escapes control characters in AppId, EnterpriseId, and EffectiveName"
		        : "PrintNetEventHeader prints AppId, EnterpriseId, and EffectiveName with nothing to escape unchanged");
	}
}

//
// TestNetEventHeaderBlobNuls
//
// PrintNetEventHeader removes NULs from the AppId and EffectiveName blobs before it escapes them, so a NUL never
// prints, not even as \u0000, and the text after an embedded NUL still prints. It escapes the rest of the text.
//
void
TestNetEventHeaderBlobNuls()
{
	constexpr wchar_t app_id_text[] = L"\\device\\app\0.exe\r\nAppId: forged";
	constexpr wchar_t effective_name_text[] = L"svc\0host\x1b[2J\0";
	const std::wstring app_id{app_id_text, std::size(app_id_text) - 1};
	const std::wstring effective_name{effective_name_text, std::size(effective_name_text) - 1};
	auto app_id_bytes = GetBlobText(app_id);
	auto effective_name_bytes = GetBlobText(effective_name);

	FWPM_NET_EVENT5 net_event{};
	net_event.type = FWPM_NET_EVENT_TYPE_CLASSIFY_DROP;
	net_event.header.timeStamp = GetTestTimeStamp();
	net_event.header.flags = FWPM_NET_EVENT_FLAG_APP_ID_SET | FWPM_NET_EVENT_FLAG_EFFECTIVE_NAME_SET;
	net_event.header.appId = GetBlob(app_id_bytes);
	net_event.header.effectiveName = GetBlob(effective_name_bytes);

	CheckPrintedLines(
	    PrintNetEventHeader(&net_event),
	    {GetTimeStampLine(),
	     L"    AppId: \\device\\app.exe\\r\\nAppId: forged",
	     L"    EffectiveName: svchost\\u001B[2J"},
	    "PrintNetEventHeader drops NULs from AppId and EffectiveName and escapes the rest");
}

//
// IkePrincipalText
//
// The principal names and group SIDs of a synthetic IKE failure event, and the lines PrintNetEventIkeExtMmFailure
// and PrintNetEventIkeExtEmFailure should print for them.
//
struct IkePrincipalText
{
	std::wstring local_name;
	std::wstring remote_name;
	std::vector<std::wstring> local_group_sids;
	std::vector<std::wstring> remote_group_sids;
	std::vector<PWSTR> local_group_sid_pointers;
	std::vector<PWSTR> remote_group_sid_pointers;
	std::vector<std::wstring> expected_lines;

	explicit IkePrincipalText(EventTextKind kind)
	    : local_name{GetEventText(L"host/local.contoso.com", kind)},
	      remote_name{GetEventText(L"CONTOSO\\remote$", kind)},
	      local_group_sids{GetEventText(L"S-1-5-21-1-2-3-513", kind), L"S-1-5-11"},
	      remote_group_sids{L"S-1-5-32-545", GetEventText(L"S-1-5-21-4-5-6-1104", kind)}
	{
		for (auto& sid : local_group_sids)
		{
			local_group_sid_pointers.push_back(sid.data());
		}
		for (auto& sid : remote_group_sids)
		{
			remote_group_sid_pointers.push_back(sid.data());
		}
		expected_lines = {
		    L"    LocalPrincipalNameForAuth: " + GetPrintedText(L"host/local.contoso.com", kind),
		    L"    RemotePrincipalNameForAuth: " + GetPrintedText(L"CONTOSO\\remote$", kind),
		    L"    NumLocalPrincipalGroupSids: 2",
		    L"      LocalPrincipalGroupSid[0]: " + GetPrintedText(L"S-1-5-21-1-2-3-513", kind),
		    L"      LocalPrincipalGroupSid[1]: S-1-5-11",
		    L"    NumRemotePrincipalGroupSids: 2",
		    L"      RemotePrincipalGroupSid[0]: S-1-5-32-545",
		    L"      RemotePrincipalGroupSid[1]: " + GetPrintedText(L"S-1-5-21-4-5-6-1104", kind)};
	}

	IkePrincipalText(const IkePrincipalText&) = delete;
	IkePrincipalText&
	operator=(const IkePrincipalText&) = delete;
};

//
// GetEndCertHashLine
//
// Returns:
//   The EndCertHash line for an all-zero hash.
//
std::wstring
GetEndCertHashLine()
{
	return L"    EndCertHash: " + std::wstring(2 * IKEEXT_CERT_HASH_LEN, L'0');
}

//
// TestIkeExtMmFailureEscapesPrincipalText
//
// PrintNetEventIkeExtMmFailure escapes the local and remote principal names and each local and remote group SID, so
// each prints on its own line, and prints text with nothing to escape unchanged.
//
void
TestIkeExtMmFailureEscapesPrincipalText()
{
	for (const auto kind : {EventTextKind::Hostile, EventTextKind::Benign})
	{
		IkePrincipalText text{kind};

		FWPM_NET_EVENT_IKEEXT_MM_FAILURE2 event{};
		event.localPrincipalNameForAuth = text.local_name.data();
		event.remotePrincipalNameForAuth = text.remote_name.data();
		event.numLocalPrincipalGroupSids = static_cast<UINT32>(text.local_group_sid_pointers.size());
		event.localPrincipalGroupSids = text.local_group_sid_pointers.data();
		event.numRemotePrincipalGroupSids = static_cast<UINT32>(text.remote_group_sid_pointers.size());
		event.remotePrincipalGroupSids = text.remote_group_sid_pointers.data();

		std::vector<std::wstring> expected{
		    L"    FailureErrorCode: 0x0",
		    L"    FailurePoint: 0",
		    L"    Flags: 0x0",
		    L"    KeyingModuleType: 0",
		    L"    MmState: 0",
		    L"    SaRole: 0",
		    L"    MmAuthMethod: 0",
		    GetEndCertHashLine(),
		    L"    MmId: 0",
		    L"    MmFilterId: 0"};
		expected.insert(expected.end(), text.expected_lines.begin(), text.expected_lines.end());

		CheckPrintedLines(
		    PrintNetEventIkeExtMmFailure(&event),
		    expected,
		    kind == EventTextKind::Hostile
		        ? "PrintNetEventIkeExtMmFailure escapes control characters in principal names and group SIDs"
		        : "PrintNetEventIkeExtMmFailure prints principal text with nothing to escape unchanged");
	}
}

//
// TestIkeExtEmFailureEscapesPrincipalText
//
// PrintNetEventIkeExtEmFailure escapes the local and remote principal names and each local and remote group SID, so
// each prints on its own line, and prints text with nothing to escape unchanged.
//
void
TestIkeExtEmFailureEscapesPrincipalText()
{
	for (const auto kind : {EventTextKind::Hostile, EventTextKind::Benign})
	{
		IkePrincipalText text{kind};

		FWPM_NET_EVENT_IKEEXT_EM_FAILURE1 event{};
		event.localPrincipalNameForAuth = text.local_name.data();
		event.remotePrincipalNameForAuth = text.remote_name.data();
		event.numLocalPrincipalGroupSids = static_cast<UINT32>(text.local_group_sid_pointers.size());
		event.localPrincipalGroupSids = text.local_group_sid_pointers.data();
		event.numRemotePrincipalGroupSids = static_cast<UINT32>(text.remote_group_sid_pointers.size());
		event.remotePrincipalGroupSids = text.remote_group_sid_pointers.data();

		std::vector<std::wstring> expected{
		    L"    FailureErrorCode: 0x0",
		    L"    FailurePoint: 0",
		    L"    Flags: 0x0",
		    L"    EmState: 0",
		    L"    SaRole: 0",
		    L"    EmAuthMethod: 0",
		    GetEndCertHashLine(),
		    L"    MmId: 0",
		    L"    QmFilterId: 0"};
		expected.insert(expected.end(), text.expected_lines.begin(), text.expected_lines.end());
		expected.emplace_back(L"    SA-TrafficType: 0");

		CheckPrintedLines(
		    PrintNetEventIkeExtEmFailure(&event),
		    expected,
		    kind == EventTextKind::Hostile
		        ? "PrintNetEventIkeExtEmFailure escapes control characters in principal names and group SIDs"
		        : "PrintNetEventIkeExtEmFailure prints principal text with nothing to escape unchanged");
	}
}
} // namespace

int
wmain()
{
	TestNetEventHeaderEscapesEventText();
	TestNetEventHeaderBlobNuls();
	TestIkeExtMmFailureEscapesPrincipalText();
	TestIkeExtEmFailureEscapesPrincipalText();
	Check(g_unexpected_stub_calls == 0, "the printers under test never reach the WFP, firewall, or interface stubs");

	std::printf("%d checks, %d failures\n", g_checks, g_failures);
	return g_failures == 0 ? 0 : 1;
}
