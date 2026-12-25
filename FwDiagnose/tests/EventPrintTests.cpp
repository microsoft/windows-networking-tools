// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Unit tests for live event capture, console rendering, interface annotation formatting, bounded EventSink queueing,
// EventCaptureStopper signal handling, and RunEventCapture orchestration (Batch 6A: E1 + E2 + E6 core).
// All events, filters, interfaces, ETW property maps, and control events are synthetic; the tests never open a WFP
// engine, start an ETW trace session, register a real process console control handler, or change machine state.

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>
#include <ipifcons.h>
#include <nldef.h>
#include <sddl.h>
#include <wil/network.h>
#include <wil/resource.h>
#include <wil/result.h>

#include "..\EventRecords.h"
#include "..\EventSink.h"
#include "..\FirewallRules.h"
#include "..\IpProperties.h"
#include "..\TcpipEvents.h"
#include "..\WfpCounters.h"
#include "..\WfpEvents.h"

namespace
{
int g_failures = 0;
int g_checks = 0;
int g_unexpected_stub_calls = 0;

struct ClassifyDropStubConfig
{
	bool armed{false};
	bool throwOnFilterLookup{false};
	std::string filterErrorMessage;
	bool throwOnSublayerLookup{false};
	std::string sublayerErrorMessage;
	FilterDetails filter{};
	SubLayerDetails sublayer{};
	std::wstring sublayerText;
	std::wstring calloutText;
	std::string layerName;
};

ClassifyDropStubConfig g_classifyDropStub{};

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

void
CheckEqualWString(const std::wstring& actual, const std::wstring& expected, const char* description)
{
	const bool matches = actual == expected;
	Check(matches, description);
	if (!matches)
	{
		std::printf("  expected:\n%ls\n  got:\n%ls\n", expected.c_str(), actual.c_str());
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

// Stubs for the WFP and firewall state WfpEvents.cpp / EventSink.cpp read from other modules.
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
FindFilterByFilterId(UINT64 filterId)
{
	if (!g_classifyDropStub.armed)
	{
		++g_unexpected_stub_calls;
		static const FilterDetails empty{};
		return empty;
	}
	if (g_classifyDropStub.throwOnFilterLookup)
	{
		throw std::runtime_error(g_classifyDropStub.filterErrorMessage);
	}
	if (g_classifyDropStub.filter.filterId != filterId)
	{
		throw std::runtime_error("unexpected filterId in test stub");
	}
	return g_classifyDropStub.filter;
}

SubLayerDetails&
FindSublayer(const GUID&)
{
	if (!g_classifyDropStub.armed)
	{
		++g_unexpected_stub_calls;
		static SubLayerDetails empty{};
		return empty;
	}
	if (g_classifyDropStub.throwOnSublayerLookup)
	{
		throw std::runtime_error(g_classifyDropStub.sublayerErrorMessage);
	}
	return g_classifyDropStub.sublayer;
}

std::wstring
SublayerToSimpleString(const SubLayerDetails&)
{
	if (!g_classifyDropStub.armed)
	{
		++g_unexpected_stub_calls;
		return {};
	}
	return g_classifyDropStub.sublayerText;
}

std::wstring
PrintCallout(const GUID&)
{
	if (!g_classifyDropStub.armed)
	{
		++g_unexpected_stub_calls;
		return {};
	}
	return g_classifyDropStub.calloutText;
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
	if (!g_classifyDropStub.armed)
	{
		++g_unexpected_stub_calls;
		return {};
	}
	return g_classifyDropStub.layerName;
}

namespace
{
// ============================================================================
// Section A: Original WFP console-escaping tests (preserved intact)
// ============================================================================

enum class EventTextKind : uint8_t
{
	Hostile,
	Benign
};

constexpr std::wstring_view HostileSuffix = L"\r\nforged: line\n\x1b[2J\u2028\u2029\x85\x9b\x7f\x01\tend";
constexpr std::wstring_view EscapedHostileSuffix =
    L"\\r\\nforged: line\\n\\u001B[2J\\u2028\\u2029\\u0085\\u009B\\u007F\\u0001\\tend";
constexpr std::wstring_view BenignSuffix = L" forged: line [2J end";

std::wstring
GetEventText(std::wstring_view base, EventTextKind kind)
{
	return std::wstring{base} + std::wstring{kind == EventTextKind::Hostile ? HostileSuffix : BenignSuffix};
}

std::wstring
GetPrintedText(std::wstring_view base, EventTextKind kind)
{
	return std::wstring{base} + std::wstring{kind == EventTextKind::Hostile ? EscapedHostileSuffix : BenignSuffix};
}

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

FILETIME
GetTestTimeStamp()
{
	const SYSTEMTIME system_time{2026, 1, 1, 5, 3, 4, 5, 0};
	FILETIME file_time{};
	FAIL_FAST_IF_WIN32_BOOL_FALSE(SystemTimeToFileTime(&system_time, &file_time));
	return file_time;
}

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

std::wstring
GetEndCertHashLine()
{
	return L"    EndCertHash: " + std::wstring(2 * IKEEXT_CERT_HASH_LEN, L'0');
}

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

// ============================================================================
// Section B: All 11 WFP detail variants, unknown detail, header, classify-drop
// context, and InterfaceAnnotation formatting
// ============================================================================

constexpr GUID c_testGuid1 = {0x11223344, 0x5566, 0x7788, {0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01}};
constexpr GUID c_testGuid2 = {0xAABBCCDD, 0x1122, 0x3344, {0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC}};
constexpr GUID c_testGuid3 = {0x01020304, 0x0506, 0x0708, {0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10}};

FWPM_NET_EVENT5
MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE type)
{
	FWPM_NET_EVENT5 event{};
	event.type = type;
	event.header.timeStamp = GetTestTimeStamp();
	return event;
}

void
TestWfpAllDetailVariantsCaptureAndRenderGolden()
{
	// 1. IKEEXT_MM_FAILURE
	{
		GUID providerContextKey = c_testGuid1;
		std::wstring localPrincipal = L"local@contoso.com";
		std::wstring remotePrincipal = L"remote@contoso.com";
		std::wstring localSid0 = L"S-1-5-11";
		std::vector<PWSTR> localSids{localSid0.data(), nullptr};

		FWPM_NET_EVENT_IKEEXT_MM_FAILURE2 detail{};
		detail.failureErrorCode = ERROR_ACCESS_DENIED;
		detail.failurePoint = IPSEC_FAILURE_ME;
		detail.flags = 0x12;
		detail.keyingModuleType = IKEEXT_KEY_MODULE_IKEV2;
		detail.mmState = IKEEXT_MM_SA_STATE_SA_SENT;
		detail.saRole = IKEEXT_SA_ROLE_RESPONDER;
		detail.mmAuthMethod = IKEEXT_CERTIFICATE;
		for (size_t i = 0; i < IKEEXT_CERT_HASH_LEN; ++i)
		{
			detail.endCertHash[i] = static_cast<UINT8>(i);
		}
		detail.mmId = 42;
		detail.mmFilterId = 9001;
		detail.localPrincipalNameForAuth = localPrincipal.data();
		detail.remotePrincipalNameForAuth = remotePrincipal.data();
		detail.numLocalPrincipalGroupSids = static_cast<UINT32>(localSids.size());
		detail.localPrincipalGroupSids = localSids.data();
		detail.providerContextKey = &providerContextKey;

		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE);
		netEvent.ikeMmFailure = &detail;

		const auto captured = CaptureWfpEvent(netEvent);
		Check(
		    std::holds_alternative<WfpIkeMmFailureDetail>(captured.details),
		    "WFP MM failure captured into WfpIkeMmFailureDetail");
		const auto& mm = std::get<WfpIkeMmFailureDetail>(captured.details);
		Check(
		    mm.failureErrorCode == ERROR_ACCESS_DENIED && mm.flags == 0x12 && mm.mmId == 42 && mm.mmFilterId == 9001 &&
		        mm.localPrincipalGroupSids.size() == 2 && mm.localPrincipalGroupSids[0].has_value() &&
		        !mm.localPrincipalGroupSids[1].has_value() && mm.providerContextKey.has_value() &&
		        mm.providerContextKey.value() == c_testGuid1,
		    "WFP MM failure preserves exact raw fields");

		const std::wstring expectedDetail = L"    FailureErrorCode: 0x80070005\n"
		                                    L"    FailurePoint: 1\n"
		                                    L"    Flags: 0x12\n"
		                                    L"    KeyingModuleType: 2\n"
		                                    L"    MmState: 1\n"
		                                    L"    SaRole: 1\n"
		                                    L"    MmAuthMethod: 1\n"
		                                    L"    EndCertHash: 000102030405060708090a0b0c0d0e0f10111213\n"
		                                    L"    MmId: 42\n"
		                                    L"    MmFilterId: 9001\n"
		                                    L"    LocalPrincipalNameForAuth: local@contoso.com\n"
		                                    L"    RemotePrincipalNameForAuth: remote@contoso.com\n"
		                                    L"    NumLocalPrincipalGroupSids: 2\n"
		                                    L"      LocalPrincipalGroupSid[0]: S-1-5-11\n"
		                                    L"    NumRemotePrincipalGroupSids: 0\n"
		                                    L"    ProviderContextKey: {11223344-5566-7788-99AA-BBCCDDEEFF01}\n";
		const std::wstring expectedFull = L"\n** NetEvent received **\n"
		                                  L"  - Type: IKEEXT_MM_FAILURE\n" +
		                                  GetTimeStampLine() + L"\n" + expectedDetail;

		const auto detailRendered = RenderWfpEventDetailsConsole(captured.details);
		CheckEqualWString(
		    detailRendered,
		    expectedDetail,
		    "WFP MM failure detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    expectedFull,
		    "WFP MM failure full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    detailRendered,
		    PrintNetEventIkeExtMmFailure(&detail),
		    "WFP MM failure Render matches PrintNetEventIkeExtMmFailure");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    L"\n** NetEvent received **\n" + PrintNetEventType(&netEvent) + PrintNetEventHeader(&netEvent) +
		        PrintNetEventIkeExtMmFailure(&detail),
		    "WFP MM failure full RenderWfpEventConsole matches PrintNetEvent*");
	}

	// 2. IKEEXT_QM_FAILURE
	{
		FWPM_NET_EVENT_IKEEXT_QM_FAILURE1 detail{};
		detail.failureErrorCode = ERROR_INVALID_PARAMETER;
		detail.failurePoint = IPSEC_FAILURE_PEER;
		detail.keyingModuleType = IKEEXT_KEY_MODULE_AUTHIP;
		detail.qmState = IKEEXT_QM_SA_STATE_INITIAL;
		detail.saRole = IKEEXT_SA_ROLE_INITIATOR;
		detail.saTrafficType = IPSEC_TRAFFIC_TYPE_TUNNEL;
		detail.qmFilterId = 777;
		detail.mmSaLuid = 888;
		detail.mmProviderContextKey = c_testGuid2;

		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_IKEEXT_QM_FAILURE);
		netEvent.ikeQmFailure = &detail;

		const auto captured = CaptureWfpEvent(netEvent);
		Check(
		    std::holds_alternative<WfpIkeQmFailureDetail>(captured.details),
		    "WFP QM failure captured into WfpIkeQmFailureDetail");
		const auto& qm = std::get<WfpIkeQmFailureDetail>(captured.details);
		Check(
		    qm.qmFilterId == 777 && qm.mmSaLuid == 888 && qm.mmProviderContextKey == c_testGuid2,
		    "WFP QM failure preserves exact raw fields");

		const std::wstring expectedDetail = L"    FailureErrorCode: 0x80070057\n"
		                                    L"    FailurePoint: 2\n"
		                                    L"    KeyingModuleType: 1\n"
		                                    L"    QmState: 1\n"
		                                    L"    SaRole: 0\n"
		                                    L"    SaTrafficType: 1\n"
		                                    L"    QmFilterId: 777\n"
		                                    L"    MmSaLuid: 888\n"
		                                    L"    MmProviderContextKey: {AABBCCDD-1122-3344-5566-778899AABBCC}\n";
		const std::wstring expectedFull = L"\n** NetEvent received **\n"
		                                  L"  - Type: IKEEXT_QM_FAILURE\n" +
		                                  GetTimeStampLine() + L"\n" + expectedDetail;

		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    expectedDetail,
		    "WFP QM failure detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    expectedFull,
		    "WFP QM failure full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    PrintNetEventIkeExtQmFailure(&detail),
		    "WFP QM failure Render matches PrintNetEventIkeExtQmFailure");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    L"\n** NetEvent received **\n" + PrintNetEventType(&netEvent) + PrintNetEventHeader(&netEvent) +
		        PrintNetEventIkeExtQmFailure(&detail),
		    "WFP QM failure full RenderWfpEventConsole matches PrintNetEvent*");
	}

	// 3. IKEEXT_EM_FAILURE
	{
		std::wstring localPrincipal = L"user@contoso.com";
		FWPM_NET_EVENT_IKEEXT_EM_FAILURE1 detail{};
		detail.failureErrorCode = ERROR_LOGON_FAILURE;
		detail.failurePoint = IPSEC_FAILURE_ME;
		detail.flags = 0x10;
		detail.emState = IKEEXT_EM_SA_STATE_SENT_ATTS;
		detail.saRole = IKEEXT_SA_ROLE_INITIATOR;
		detail.emAuthMethod = IKEEXT_KERBEROS;
		detail.endCertHash[0] = 0xAB;
		detail.endCertHash[IKEEXT_CERT_HASH_LEN - 1] = 0xCD;
		detail.mmId = 100;
		detail.qmFilterId = 200;
		detail.localPrincipalNameForAuth = localPrincipal.data();
		detail.saTrafficType = IPSEC_TRAFFIC_TYPE_TRANSPORT;

		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_IKEEXT_EM_FAILURE);
		netEvent.ikeEmFailure = &detail;

		const auto captured = CaptureWfpEvent(netEvent);
		Check(
		    std::holds_alternative<WfpIkeEmFailureDetail>(captured.details),
		    "WFP EM failure captured into WfpIkeEmFailureDetail");
		const auto& em = std::get<WfpIkeEmFailureDetail>(captured.details);
		Check(
		    em.mmId == 100 && em.qmFilterId == 200 && em.endCertHash[0] == 0xAB &&
		        em.endCertHash[IKEEXT_CERT_HASH_LEN - 1] == 0xCD,
		    "WFP EM failure preserves exact raw fields");

		const std::wstring expectedDetail = L"    FailureErrorCode: 0x8007052e\n"
		                                    L"    FailurePoint: 1\n"
		                                    L"    Flags: 0x10\n"
		                                    L"    EmState: 1\n"
		                                    L"    SaRole: 0\n"
		                                    L"    EmAuthMethod: 2\n"
		                                    L"    EndCertHash: ab000000000000000000000000000000000000cd\n"
		                                    L"    MmId: 100\n"
		                                    L"    QmFilterId: 200\n"
		                                    L"    LocalPrincipalNameForAuth: user@contoso.com\n"
		                                    L"    NumLocalPrincipalGroupSids: 0\n"
		                                    L"    NumRemotePrincipalGroupSids: 0\n"
		                                    L"    SA-TrafficType: 0\n";
		const std::wstring expectedFull = L"\n** NetEvent received **\n"
		                                  L"  - Type: IKEEXT_EM_FAILURE\n" +
		                                  GetTimeStampLine() + L"\n" + expectedDetail;

		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    expectedDetail,
		    "WFP EM failure detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    expectedFull,
		    "WFP EM failure full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    PrintNetEventIkeExtEmFailure(&detail),
		    "WFP EM failure Render matches PrintNetEventIkeExtEmFailure");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    L"\n** NetEvent received **\n" + PrintNetEventType(&netEvent) + PrintNetEventHeader(&netEvent) +
		        PrintNetEventIkeExtEmFailure(&detail),
		    "WFP EM failure full RenderWfpEventConsole matches PrintNetEvent*");
	}

	// 4. CLASSIFY_DROP (with vSwitchId, ports, reauth, profile crossing, loopback, and classify-drop context)
	{
		std::vector<UINT8> vSwitchBytes{0xDE, 0xAD, 0xBE, 0xEF};
		FWPM_NET_EVENT_CLASSIFY_DROP2 detail{};
		detail.filterId = 54321;
		detail.layerId = 44;
		detail.reauthReason =
		    FWP_CONDITION_REAUTHORIZE_REASON_POLICY_CHANGE | FWP_CONDITION_REAUTHORIZE_REASON_PROFILE_CROSSING;
		detail.originalProfile = NlincPrivate;
		detail.currentProfile = NlincPublic;
		detail.msFwpDirection = 0x00003900L; // FWP_DIRECTION_IN
		detail.isLoopback = TRUE;
		detail.vSwitchId = GetBlob(vSwitchBytes);
		detail.vSwitchSourcePort = 12;
		detail.vSwitchDestinationPort = 34;

		g_classifyDropStub = {};
		g_classifyDropStub.armed = true;
		g_classifyDropStub.filter.filterId = 54321;
		g_classifyDropStub.filter.name.value = L"Block Test Filter";
		g_classifyDropStub.filter.description = L"Blocks test traffic";
		g_classifyDropStub.filter.layerKey = c_testGuid1;
		g_classifyDropStub.filter.subLayerKey = c_testGuid2;
		g_classifyDropStub.filter.action_type.type = FWP_ACTION_BLOCK;
		g_classifyDropStub.layerName = "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4";
		g_classifyDropStub.sublayerText = L"Universal Sublayer";
		const auto disarmStub = wil::scope_exit(
		    []() noexcept
		    {
			    g_classifyDropStub = {};
		    });

		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP);
		netEvent.classifyDrop = &detail;

		const auto captured = CaptureWfpEvent(netEvent);
		Check(
		    std::holds_alternative<WfpClassifyDropDetail>(captured.details),
		    "WFP CLASSIFY_DROP captured into WfpClassifyDropDetail");
		const auto& drop = std::get<WfpClassifyDropDetail>(captured.details);
		Check(
		    drop.filterId == 54321 && drop.layerId == 44 && drop.isLoopback && drop.vSwitchId == vSwitchBytes &&
		        drop.vSwitchSourcePort == 12 && drop.vSwitchDestinationPort == 34,
		    "WFP CLASSIFY_DROP preserves vSwitchId, ports, and metadata");

		const std::wstring expectedDetail = L"    Direction: In\n"
		                                    L"    FilterId: 54321\n"
		                                    L"    LayerId: 44\n"
		                                    L"    ReauthReason: POLICY_CHANGE PROFILE_CROSSING \n"
		                                    L"    OriginalProfile: Private\n"
		                                    L"    CurrentProfile: Public\n"
		                                    L"    IsLoopback: True\n"
		                                    L"    VSwitchId: deadbeef\n"
		                                    L"    VSwitchSourcePort: 12\n"
		                                    L"    VSwitchDestinationPort: 34\n";
		const std::wstring expectedContext = L"   * Classify Drop Event\n"
		                                     L"     * Filter name: Block Test Filter\n"
		                                     L"     * Filter description: Blocks test traffic\n"
		                                     L"     * Filter layer: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4\n"
		                                     L"     * Filter sublayer: Universal Sublayer\n";
		const std::wstring expectedFull = L"\n** NetEvent received **\n"
		                                  L"  - Type: CLASSIFY_DROP\n" +
		                                  GetTimeStampLine() + L"\n" + expectedDetail + expectedContext;

		const auto detailRendered = RenderWfpEventDetailsConsole(captured.details);
		CheckEqualWString(
		    detailRendered,
		    expectedDetail,
		    "WFP CLASSIFY_DROP detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpClassifyDropContextConsole(captured.classifyDropContext),
		    expectedContext,
		    "WFP CLASSIFY_DROP context matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    detailRendered,
		    PrintNetEventClassifyDrop(&detail),
		    "WFP CLASSIFY_DROP Render matches PrintNetEventClassifyDrop");
		Check(
		    captured.classifyDropContext.attempted && captured.classifyDropContext.filterId == 54321 &&
		        captured.classifyDropContext.filterName.has_value() &&
		        captured.classifyDropContext.filterName.value() == L"Block Test Filter",
		    "WFP CLASSIFY_DROP captures WfpClassifyDropContext");
		const auto fullRendered = RenderWfpEventConsole(captured);
		CheckEqualWString(
		    fullRendered,
		    expectedFull,
		    "WFP CLASSIFY_DROP full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    fullRendered,
		    L"\n** NetEvent received **\n" + PrintNetEventType(&netEvent) + PrintNetEventHeader(&netEvent) +
		        PrintNetEventClassifyDrop(&detail) + RenderWfpClassifyDropContextConsole(captured.classifyDropContext),
		    "WFP CLASSIFY_DROP full RenderWfpEventConsole matches PrintNetEvent* + classifyDropContext");
	}

	// 5. IPSEC_KERNEL_DROP
	{
		FWPM_NET_EVENT_IPSEC_KERNEL_DROP0 detail{};
		detail.failureStatus = static_cast<LONG>(0xC0000225L);
		detail.direction = FWP_DIRECTION_INBOUND;
		detail.spi = 0x12345678;
		detail.filterId = 1111;
		detail.layerId = 22;

		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_IPSEC_KERNEL_DROP);
		netEvent.ipsecDrop = &detail;

		const auto captured = CaptureWfpEvent(netEvent);
		Check(
		    std::holds_alternative<WfpIpSecKernelDropDetail>(captured.details),
		    "WFP IPSEC_KERNEL_DROP captured into WfpIpSecKernelDropDetail");
		const auto& kdrop = std::get<WfpIpSecKernelDropDetail>(captured.details);
		Check(
		    kdrop.failureStatus == static_cast<LONG>(0xC0000225L) && kdrop.spi == 0x12345678 &&
		        kdrop.filterId == 1111 && kdrop.layerId == 22,
		    "WFP IPSEC_KERNEL_DROP preserves exact raw fields");

		const std::wstring expectedDetail = L"    FailureStatus: 0xc0000225\n"
		                                    L"    Direction: 1\n"
		                                    L"    Spi: 305419896\n"
		                                    L"    FilterId: 1111\n"
		                                    L"    LayerId: 22\n";
		const std::wstring expectedFull = L"\n** NetEvent received **\n"
		                                  L"  - Type: IPSEC_KERNEL_DROP\n" +
		                                  GetTimeStampLine() + L"\n" + expectedDetail;

		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    expectedDetail,
		    "WFP IPSEC_KERNEL_DROP detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    expectedFull,
		    "WFP IPSEC_KERNEL_DROP full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    PrintNetEventIpSecKernelDrop(&detail),
		    "WFP IPSEC_KERNEL_DROP Render matches PrintNetEventIpSecKernelDrop");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    L"\n** NetEvent received **\n" + PrintNetEventType(&netEvent) + PrintNetEventHeader(&netEvent) +
		        PrintNetEventIpSecKernelDrop(&detail),
		    "WFP IPSEC_KERNEL_DROP full RenderWfpEventConsole matches PrintNetEvent*");
	}

	// 6. IPSEC_DOSP_DROP (IPv4 ntohl console vs raw host-order record, IPv6, and unknown)
	{
		FWPM_NET_EVENT_IPSEC_DOSP_DROP0 v4Detail{};
		v4Detail.ipVersion = FWP_IP_VERSION_V4;
		v4Detail.publicHostV4Addr = 0xC0000201U;   // 192.0.2.1 host-order
		v4Detail.internalHostV4Addr = 0x0A000005U; // 10.0.0.5 host-order
		v4Detail.failureStatus = static_cast<LONG>(0xC0000022L);
		v4Detail.direction = FWP_DIRECTION_INBOUND;

		auto netEventV4 = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP);
		netEventV4.idpDrop = &v4Detail;

		const auto capturedV4 = CaptureWfpEvent(netEventV4);
		Check(
		    std::holds_alternative<WfpIpSecDosDropDetail>(capturedV4.details),
		    "WFP IPSEC_DOSP_DROP V4 captured into WfpIpSecDosDropDetail");
		const auto& dosV4 = std::get<WfpIpSecDosDropDetail>(capturedV4.details);
		Check(
		    dosV4.ipVersion == FWP_IP_VERSION_V4 && dosV4.publicHostV4Addr == 0xC0000201U &&
		        dosV4.internalHostV4Addr == 0x0A000005U,
		    "WFP IPSEC_DOSP_DROP V4 stores exact uncorrupted host-order raw addresses");

		const std::wstring expectedV4Detail = L"    IpVersion: IPv4\n"
		                                      L"    PublicHostV4Addr: 192.0.2.1\n"
		                                      L"    InternalHostV4Addr: 10.0.0.5\n"
		                                      L"    FailureStatus: 0xc0000022\n"
		                                      L"    Direction: 1\n";
		const std::wstring expectedV4Full = L"\n** NetEvent received **\n"
		                                    L"  - Type: IPSEC_DOSP_DROP\n" +
		                                    GetTimeStampLine() + L"\n" + expectedV4Detail;

		const auto renderedV4 = RenderWfpEventDetailsConsole(capturedV4.details);
		CheckEqualWString(
		    renderedV4,
		    expectedV4Detail,
		    "WFP IPSEC_DOSP_DROP V4 detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventConsole(capturedV4),
		    expectedV4Full,
		    "WFP IPSEC_DOSP_DROP V4 full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    renderedV4,
		    PrintNetEventIpSecDosDrop(&v4Detail),
		    "WFP IPSEC_DOSP_DROP V4 Render matches PrintNetEventIpSecDosDrop");

		FWPM_NET_EVENT_IPSEC_DOSP_DROP0 v6Detail{};
		v6Detail.ipVersion = FWP_IP_VERSION_V6;
		const std::array<UINT8, 16> pubV6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
		const std::array<UINT8, 16> intV6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};
		std::memcpy(v6Detail.publicHostV6Addr, pubV6.data(), pubV6.size());
		std::memcpy(v6Detail.internalHostV6Addr, intV6.data(), intV6.size());
		v6Detail.failureStatus = static_cast<LONG>(0xC0000001L);
		v6Detail.direction = FWP_DIRECTION_OUTBOUND;

		auto netEventV6 = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP);
		netEventV6.idpDrop = &v6Detail;
		const auto capturedV6 = CaptureWfpEvent(netEventV6);
		const auto& dosV6 = std::get<WfpIpSecDosDropDetail>(capturedV6.details);
		Check(
		    dosV6.ipVersion == FWP_IP_VERSION_V6 && dosV6.publicHostV6Addr == pubV6 &&
		        dosV6.internalHostV6Addr == intV6,
		    "WFP IPSEC_DOSP_DROP V6 stores exact IPv6 bytes");

		const std::wstring expectedV6Detail = L"    IpVersion: IPv6\n"
		                                      L"    PublicHostV6Addr: 2001:db8::1\n"
		                                      L"    InternalHostV6Addr: 2001:db8::2\n"
		                                      L"    FailureStatus: 0xc0000001\n"
		                                      L"    Direction: 0\n";
		const std::wstring expectedV6Full = L"\n** NetEvent received **\n"
		                                    L"  - Type: IPSEC_DOSP_DROP\n" +
		                                    GetTimeStampLine() + L"\n" + expectedV6Detail;

		const auto renderedV6 = RenderWfpEventDetailsConsole(capturedV6.details);
		CheckEqualWString(
		    renderedV6,
		    expectedV6Detail,
		    "WFP IPSEC_DOSP_DROP V6 detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventConsole(capturedV6),
		    expectedV6Full,
		    "WFP IPSEC_DOSP_DROP V6 full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    renderedV6,
		    PrintNetEventIpSecDosDrop(&v6Detail),
		    "WFP IPSEC_DOSP_DROP V6 Render matches PrintNetEventIpSecDosDrop");

		FWPM_NET_EVENT_IPSEC_DOSP_DROP0 unknownIpDetail{};
		unknownIpDetail.ipVersion = FWP_IP_VERSION_NONE;
		CheckEqualWString(
		    PrintNetEventIpSecDosDrop(&unknownIpDetail),
		    L"    IpVersion: (unknown)\n"
		    L"    FailureStatus: 0x0\n"
		    L"    Direction: 0\n",
		    "WFP IPSEC_DOSP_DROP unknown ipVersion matches pre-refactor b5 literal golden");
	}

	// 7. CLASSIFY_ALLOW
	{
		FWPM_NET_EVENT_CLASSIFY_ALLOW0 detail{};
		detail.filterId = 65432;
		detail.layerId = 48;
		detail.reauthReason = FWP_CONDITION_REAUTHORIZE_REASON_CLASSIFY_COMPLETION;
		detail.originalProfile = NlincDomainAuthenticated;
		detail.currentProfile = NlincDomainAuthenticated;
		detail.msFwpDirection = 0x00003901L; // FWP_DIRECTION_OUT
		detail.isLoopback = FALSE;

		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW);
		netEvent.classifyAllow = &detail;

		const auto captured = CaptureWfpEvent(netEvent);
		Check(
		    std::holds_alternative<WfpClassifyAllowDetail>(captured.details),
		    "WFP CLASSIFY_ALLOW captured into WfpClassifyAllowDetail");

		const std::wstring expectedDetail = L"    Direction: Out\n"
		                                    L"    FilterId: 65432\n"
		                                    L"    LayerId: 48\n"
		                                    L"    ReauthReason: CLASSIFY_COMPLETION \n"
		                                    L"    Profile: DomainAuthenticated\n";
		const std::wstring expectedFull = L"\n** NetEvent received **\n"
		                                  L"  - Type: CLASSIFY_ALLOW\n" +
		                                  GetTimeStampLine() + L"\n" + expectedDetail;

		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    expectedDetail,
		    "WFP CLASSIFY_ALLOW detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    expectedFull,
		    "WFP CLASSIFY_ALLOW full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    PrintNetEventClassifyAllow(&detail),
		    "WFP CLASSIFY_ALLOW Render matches PrintNetEventClassifyAllow");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    L"\n** NetEvent received **\n" + PrintNetEventType(&netEvent) + PrintNetEventHeader(&netEvent) +
		        PrintNetEventClassifyAllow(&detail),
		    "WFP CLASSIFY_ALLOW full RenderWfpEventConsole matches PrintNetEvent*");
	}

	// 8. CAPABILITY_DROP
	{
		FWPM_NET_EVENT_CAPABILITY_DROP0 detail{};
		detail.networkCapabilityId = FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT_SERVER;
		detail.filterId = 31415;
		detail.isLoopback = TRUE;

		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CAPABILITY_DROP);
		netEvent.capabilityDrop = &detail;

		const auto captured = CaptureWfpEvent(netEvent);
		Check(
		    std::holds_alternative<WfpCapabilityDropDetail>(captured.details),
		    "WFP CAPABILITY_DROP captured into WfpCapabilityDropDetail");

		const std::wstring expectedDetail = L"    NetworkCapabilityId: INTERNET_CLIENT_SERVER\n"
		                                    L"    FilterId: 31415\n"
		                                    L"    IsLoopback: True\n";
		const std::wstring expectedFull = L"\n** NetEvent received **\n"
		                                  L"  - Type: CAPABILITY_DROP\n" +
		                                  GetTimeStampLine() + L"\n" + expectedDetail;

		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    expectedDetail,
		    "WFP CAPABILITY_DROP detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    expectedFull,
		    "WFP CAPABILITY_DROP full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    PrintNetEventCapabilityDrop(&detail),
		    "WFP CAPABILITY_DROP Render matches PrintNetEventCapabilityDrop");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    L"\n** NetEvent received **\n" + PrintNetEventType(&netEvent) + PrintNetEventHeader(&netEvent) +
		        PrintNetEventCapabilityDrop(&detail),
		    "WFP CAPABILITY_DROP full RenderWfpEventConsole matches PrintNetEvent*");
	}

	// 9. CAPABILITY_ALLOW
	{
		FWPM_NET_EVENT_CAPABILITY_ALLOW0 detail{};
		detail.networkCapabilityId = FWPM_APPC_NETWORK_CAPABILITY_INTERNET_PRIVATE_NETWORK;
		detail.filterId = 27182;
		detail.isLoopback = FALSE;

		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CAPABILITY_ALLOW);
		netEvent.capabilityAllow = &detail;

		const auto captured = CaptureWfpEvent(netEvent);
		Check(
		    std::holds_alternative<WfpCapabilityAllowDetail>(captured.details),
		    "WFP CAPABILITY_ALLOW captured into WfpCapabilityAllowDetail");

		const std::wstring expectedDetail = L"    NetworkCapabilityId: INTERNET_PRIVATE_NETWORK\n"
		                                    L"    FilterId: 27182\n";
		const std::wstring expectedFull = L"\n** NetEvent received **\n"
		                                  L"  - Type: CAPABILITY_ALLOW\n" +
		                                  GetTimeStampLine() + L"\n" + expectedDetail;

		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    expectedDetail,
		    "WFP CAPABILITY_ALLOW detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    expectedFull,
		    "WFP CAPABILITY_ALLOW full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    PrintNetEventCapabilityAllow(&detail),
		    "WFP CAPABILITY_ALLOW Render matches PrintNetEventCapabilityAllow");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    L"\n** NetEvent received **\n" + PrintNetEventType(&netEvent) + PrintNetEventHeader(&netEvent) +
		        PrintNetEventCapabilityAllow(&detail),
		    "WFP CAPABILITY_ALLOW full RenderWfpEventConsole matches PrintNetEvent*");
	}

	// 10. CLASSIFY_DROP_MAC (all MAC, NDIS, VLAN, LUID, vSwitch fields)
	{
		std::vector<UINT8> vSwitchBytes{0x01, 0x23, 0x45, 0x67};
		FWPM_NET_EVENT_CLASSIFY_DROP_MAC0 detail{};
		const std::array<UINT8, 6> localMac{0x00, 0x15, 0x5D, 0x01, 0x02, 0x03};
		const std::array<UINT8, 6> remoteMac{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
		std::memcpy(detail.localMacAddr.byteArray6, localMac.data(), localMac.size());
		std::memcpy(detail.remoteMacAddr.byteArray6, remoteMac.data(), remoteMac.size());
		detail.mediaType = 0;
		detail.ifType = IF_TYPE_ETHERNET_CSMACD;
		detail.etherType = 0x0800;
		detail.ndisPortNumber = 7;
		detail.reserved = 3;
		detail.vlanTag = 100;
		detail.ifLuid = 0x0006000000000001ULL;
		detail.filterId = 8080;
		detail.layerId = 71;
		detail.reauthReason = FWP_CONDITION_REAUTHORIZE_REASON_NEW_ARRIVAL_INTERFACE;
		detail.originalProfile = NlincPublic;
		detail.currentProfile = NlincPrivate;
		detail.msFwpDirection = 0x00003902L; // FWP_DIRECTION_FORWARD
		detail.isLoopback = TRUE;
		detail.vSwitchId = GetBlob(vSwitchBytes);
		detail.vSwitchSourcePort = 9;
		detail.vSwitchDestinationPort = 10;

		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP_MAC);
		netEvent.classifyDropMac = &detail;

		const auto captured = CaptureWfpEvent(netEvent);
		Check(
		    std::holds_alternative<WfpClassifyDropMacDetail>(captured.details),
		    "WFP CLASSIFY_DROP_MAC captured into WfpClassifyDropMacDetail");
		const auto& mac = std::get<WfpClassifyDropMacDetail>(captured.details);
		Check(
		    mac.localMacAddr == localMac && mac.remoteMacAddr == remoteMac && mac.ifType == IF_TYPE_ETHERNET_CSMACD &&
		        mac.etherType == 0x0800 && mac.ndisPortNumber == 7 && mac.reserved == 3 && mac.vlanTag == 100 &&
		        mac.ifLuid == 0x0006000000000001ULL && mac.vSwitchId == vSwitchBytes && mac.vSwitchSourcePort == 9 &&
		        mac.vSwitchDestinationPort == 10,
		    "WFP CLASSIFY_DROP_MAC preserves all raw MAC/NDIS/VLAN/LUID/vSwitch fields");

		const std::wstring expectedDetail = L"    LocalMacAddr: 00:15:5d:01:02:03\n"
		                                    L"    RemoteMacAddr: aa:bb:cc:dd:ee:ff\n"
		                                    L"    Direction: Forward\n"
		                                    L"    MediaType: 0\n"
		                                    L"    IfType: 6 (ETHERNET)\n"
		                                    L"    EtherType: 0x800\n"
		                                    L"    NdisPortNumber: 7\n"
		                                    L"    Reserved: 3\n"
		                                    L"    VlanTag: 100\n"
		                                    L"    IfLuid: 1688849860263937\n"
		                                    L"    FilterId: 8080\n"
		                                    L"    LayerId: 71\n"
		                                    L"    ReauthReason: NEW_ARRIVAL_INTERFACE \n"
		                                    L"    OriginalProfile: Public\n"
		                                    L"    CurrentProfile: Private\n"
		                                    L"    IsLoopback: True\n"
		                                    L"    VSwitchId: 01234567\n"
		                                    L"    VSwitchSourcePort: 9\n"
		                                    L"    VSwitchDestinationPort: 10\n";
		const std::wstring expectedFull = L"\n** NetEvent received **\n"
		                                  L"  - Type: CLASSIFY_DROP_MAC\n" +
		                                  GetTimeStampLine() + L"\n" + expectedDetail;

		const auto detailRendered = RenderWfpEventDetailsConsole(captured.details);
		CheckEqualWString(
		    detailRendered,
		    expectedDetail,
		    "WFP CLASSIFY_DROP_MAC detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    expectedFull,
		    "WFP CLASSIFY_DROP_MAC full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    detailRendered,
		    PrintNetEventClassifyDropMac(&detail),
		    "WFP CLASSIFY_DROP_MAC Render matches PrintNetEventClassifyDropMac");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    L"\n** NetEvent received **\n" + PrintNetEventType(&netEvent) + PrintNetEventHeader(&netEvent) +
		        PrintNetEventClassifyDropMac(&detail),
		    "WFP CLASSIFY_DROP_MAC full RenderWfpEventConsole matches PrintNetEvent*");
	}

	// 11. LPM_PACKET_ARRIVAL
	{
		FWPM_NET_EVENT_LPM_PACKET_ARRIVAL0 detail{};
		detail.spi = 0xCAFEBABE;

		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_LPM_PACKET_ARRIVAL);
		netEvent.lpmPacketArrival = &detail;

		const auto captured = CaptureWfpEvent(netEvent);
		Check(
		    std::holds_alternative<WfpLpmPacketArrivalDetail>(captured.details),
		    "WFP LPM_PACKET_ARRIVAL captured into WfpLpmPacketArrivalDetail");
		Check(
		    std::get<WfpLpmPacketArrivalDetail>(captured.details).spi == 0xCAFEBABE,
		    "WFP LPM_PACKET_ARRIVAL preserves raw spi");

		const std::wstring expectedDetail = L"    SA-Spi: 3405691582\n";
		const std::wstring expectedFull = L"\n** NetEvent received **\n"
		                                  L"  - Type: LPM_PACKET_ARRIVAL\n" +
		                                  GetTimeStampLine() + L"\n" + expectedDetail;

		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    expectedDetail,
		    "WFP LPM_PACKET_ARRIVAL detail matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    expectedFull,
		    "WFP LPM_PACKET_ARRIVAL full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    PrintNetEventLpmPacketArrival(&detail),
		    "WFP LPM_PACKET_ARRIVAL Render matches PrintNetEventLpmPacketArrival");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    L"\n** NetEvent received **\n" + PrintNetEventType(&netEvent) + PrintNetEventHeader(&netEvent) +
		        PrintNetEventLpmPacketArrival(&detail),
		    "WFP LPM_PACKET_ARRIVAL full RenderWfpEventConsole matches PrintNetEvent*");
	}

	// 12. Unknown WFP event type -> WfpUnknownDetail with unsupportedPayload == true
	{
		auto netEvent = MakeBaseWfpEvent(static_cast<FWPM_NET_EVENT_TYPE>(99));
		const auto captured = CaptureWfpEvent(netEvent);
		Check(
		    std::holds_alternative<WfpUnknownDetail>(captured.details),
		    "Unknown WFP event type captured into WfpUnknownDetail");
		const auto& unknown = std::get<WfpUnknownDetail>(captured.details);
		Check(
		    unknown.rawType == 99 && unknown.unsupportedPayload,
		    "WfpUnknownDetail stores rawType and unsupportedPayload == true");
		CheckEqualWString(
		    RenderWfpEventTypeConsole(captured.type),
		    L"  - Type: (unknown FWPM_NET_EVENT_TYPE - 99)\n",
		    "Unknown WFP event type console line");
		CheckEqualWString(
		    RenderWfpEventDetailsConsole(captured.details),
		    L"(unknown FWPM_NET_EVENT_TYPE (not expected - should never see this) - 99)",
		    "WfpUnknownDetail console line");
		CheckEqualWString(
		    RenderWfpEventConsole(captured),
		    L"\n** NetEvent received **\n"
		    L"  - Type: (unknown FWPM_NET_EVENT_TYPE - 99)\n" +
		        GetTimeStampLine() + L"\n(unknown FWPM_NET_EVENT_TYPE (not expected - should never see this) - 99)",
		    "Unknown WFP event full RenderWfpEventConsole matches pre-refactor b5 literal golden");
		CheckEqualWString(
		    PrintNetEventDetailedStruct(&netEvent),
		    RenderWfpEventDetailsConsole(captured.details),
		    "PrintNetEventDetailedStruct matches RenderWfpEventDetailsConsole for unknown type");
	}
}

void
TestWfpEventHeaderCoverage()
{
	// 1. ICMPv4 Q7 console quirk vs clean raw record (flags set)
	{
		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP);
		netEvent.header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET |
		                        FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET |
		                        FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET |
		                        FWPM_NET_EVENT_FLAG_POLICY_FLAGS_SET | FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET;
		netEvent.header.ipVersion = FWP_IP_VERSION_V4;
		netEvent.header.ipProtocol = IPPROTO_ICMP;
		netEvent.header.localAddrV4 = 0xC000020AU;  // 192.0.2.10 host order
		netEvent.header.remoteAddrV4 = 0xC6336414U; // 198.51.100.20 host order
		netEvent.header.localPort = 3;              // Destination Unreachable
		netEvent.header.remotePort = 1;             // Host Unreachable
		netEvent.header.policyFlags = 0x10;

		const auto captured = CaptureWfpEventHeader(netEvent);
		Check(
		    captured.localPort == 3 && captured.remotePort == 1 && captured.policyFlags == 0x10 &&
		        captured.localAddrBytes[0] == 192 && captured.localAddrBytes[1] == 0 &&
		        captured.localAddrBytes[2] == 2 && captured.localAddrBytes[3] == 10 &&
		        captured.remoteAddrBytes[0] == 198 && captured.remoteAddrBytes[1] == 51 &&
		        captured.remoteAddrBytes[2] == 100 && captured.remoteAddrBytes[3] == 20,
		    "WfpEventHeaderRecord stores accurate network-order IPv4 bytes, raw ICMP type/code, and raw policyFlags");

		const auto rendered = RenderWfpEventHeaderConsole(captured);
		CheckEqualWString(
		    rendered,
		    PrintNetEventHeader(&netEvent),
		    "ICMP header RenderWfpEventHeaderConsole matches PrintNetEventHeader");
		CheckPrintedLines(
		    rendered,
		    {GetTimeStampLine(),
		     L"    Reauthorization Event",
		     L"    IPVersion: IPv4",
		     L"    IPProtocol: (1) ICMP",
		     L"    LocalAddr: 192.0.2.10",
		     L"               Interface: (address is not assigned to a local interface)",
		     L"    RemoteAddr: 198.51.100.20",
		     L"    ICMP Type: Destination Unreachable (3)",
		     L"    ICMP Code: Host Unreachable (1)",
		     L"    PolicyFlags: 0x10"},
		    "ICMP header prints single ICMP Code and hex PolicyFlags");
	}

	// 2. ICMPv4 when port flags are NOT set but localPort/remotePort are non-zero
	{
		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP);
		netEvent.header.flags = FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET;
		netEvent.header.ipProtocol = IPPROTO_ICMP;
		netEvent.header.localPort = 3;
		netEvent.header.remotePort = 1;

		const auto rendered = RenderWfpEventHeaderConsole(CaptureWfpEventHeader(netEvent));
		CheckPrintedLines(
		    rendered,
		    {GetTimeStampLine(),
		     L"    IPProtocol: (1) ICMP",
		     L"    ICMP Type (event flag not set): Destination Unreachable (3)",
		     L"    ICMP Code (event flag not set): Host Unreachable (1)"},
		    "ICMP header prints single 'ICMP Type (event flag not set)' when port flags unset");
	}

	// 3. FWP_IP_VERSION_NONE addressFamily fallback
	{
		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP_MAC);
		netEvent.header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET;
		netEvent.header.ipVersion = FWP_IP_VERSION_NONE;
		netEvent.header.addressFamily = FWP_AF_ETHER;

		const auto captured = CaptureWfpEventHeader(netEvent);
		Check(
		    captured.ipVersion == FWP_IP_VERSION_NONE && captured.addressFamily == FWP_AF_ETHER,
		    "WfpEventHeaderRecord stores FWP_AF fallback when ipVersion == FWP_IP_VERSION_NONE");
		CheckPrintedLines(
		    RenderWfpEventHeaderConsole(captured),
		    {GetTimeStampLine(), L"    IPVersion: IP_VERSION_NONE    AddressFamily: 2"},
		    "RenderWfpEventHeaderConsole prints FWP_AF fallback for FWP_IP_VERSION_NONE");
	}

	// 3b. IPv4 TCP header with ports and null optional fields against explicit pre-refactor b5 literals
	{
		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW);
		netEvent.header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET |
		                        FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET |
		                        FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET |
		                        FWPM_NET_EVENT_FLAG_APP_ID_SET | FWPM_NET_EVENT_FLAG_USER_ID_SET |
		                        FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET | FWPM_NET_EVENT_FLAG_ENTERPRISE_ID_SET |
		                        FWPM_NET_EVENT_FLAG_EFFECTIVE_NAME_SET;
		netEvent.header.ipVersion = FWP_IP_VERSION_V4;
		netEvent.header.ipProtocol = IPPROTO_TCP;
		netEvent.header.localAddrV4 = 0xC000020AU;  // 192.0.2.10
		netEvent.header.remoteAddrV4 = 0xC6336414U; // 198.51.100.20
		netEvent.header.localPort = 443;
		netEvent.header.remotePort = 54321;

		const auto captured = CaptureWfpEventHeader(netEvent);
		CheckPrintedLines(
		    RenderWfpEventHeaderConsole(captured),
		    {GetTimeStampLine(),
		     L"    IPVersion: IPv4",
		     L"    IPProtocol: (6) TCP",
		     L"    LocalAddr: 192.0.2.10 : 443",
		     L"               Interface: (address is not assigned to a local interface)",
		     L"    RemoteAddr: 198.51.100.20 : 54321",
		     L"    AppId: (null AppId)",
		     L"    UserId: (null UserId)",
		     L"    PackageSid: (null PackageSid)",
		     L"    EnterpriseId: (null EnterpriseId)",
		     L"    EffectiveName: (null EffectiveName)"},
		    "RenderWfpEventHeaderConsole IPv4 TCP + null optional fields matches pre-refactor b5 literal golden");

		WfpEventHeaderRecord resolvedWithDomain{};
		resolvedWithDomain.timeStamp = GetTestTimeStamp();
		resolvedWithDomain.flags = FWPM_NET_EVENT_FLAG_USER_ID_SET;
		resolvedWithDomain.hasUserId = true;
		resolvedWithDomain.userIdSid = L"S-1-5-21-1-2-3-4";
		resolvedWithDomain.userDomain = L"CONTOSO";
		resolvedWithDomain.userName = L"alice";
		CheckPrintedLines(
		    RenderWfpEventHeaderConsole(resolvedWithDomain),
		    {GetTimeStampLine(), L"    UserId: CONTOSO\\alice (S-1-5-21-1-2-3-4)"},
		    "RenderWfpEventHeaderConsole resolved UserId with domain matches pre-refactor b5 literal golden");

		WfpEventHeaderRecord resolvedNoDomain = resolvedWithDomain;
		resolvedNoDomain.userDomain = L"";
		CheckPrintedLines(
		    RenderWfpEventHeaderConsole(resolvedNoDomain),
		    {GetTimeStampLine(), L"    UserId: alice (S-1-5-21-1-2-3-4)"},
		    "RenderWfpEventHeaderConsole resolved UserId without domain matches pre-refactor b5 literal golden");
	}

	// 4. LookupAccountSidW success (S-1-5-18), 1st-call error (unmapped SID), 2nd-call error, invalid SID, and PackageSid
	{
		// Unmapped synthetic SID: LookupAccountSidW fails on 1st call with ERROR_NONE_MAPPED
		wil::unique_hlocal unmappedSid;
		Check(
		    ConvertStringSidToSidW(L"S-1-5-21-999-888-777-666", &unmappedSid) != FALSE,
		    "ConvertStringSidToSidW creates synthetic unmapped SID");

		wil::unique_hlocal nullPkgSid;
		Check(
		    ConvertStringSidToSidW(L"S-1-0-0", &nullPkgSid) != FALSE,
		    "ConvertStringSidToSidW creates S-1-0-0 package SID");

		auto netEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP);
		netEvent.header.flags = FWPM_NET_EVENT_FLAG_USER_ID_SET | FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET;
		netEvent.header.userId = static_cast<SID*>(unmappedSid.get());
		netEvent.header.packageSid = static_cast<SID*>(nullPkgSid.get());

		const auto captured = CaptureWfpEventHeader(netEvent);
		Check(
		    captured.hasUserId && !captured.userSidConvertFailed && captured.userIdSid == L"S-1-5-21-999-888-777-666" &&
		        captured.userLookupError == HRESULT_FROM_WIN32(ERROR_NONE_MAPPED) &&
		        captured.userLookupFailedFirstCall && captured.hasPackageSid && captured.packageSid == L"S-1-0-0",
		    "CaptureWfpEventHeader captures LookupAccountSidW 1st-call failure and S-1-0-0 PackageSid");
		CheckPrintedLines(
		    RenderWfpEventHeaderConsole(captured),
		    {GetTimeStampLine(),
		     L"    UserId: LookupAccountSidW(S-1-5-21-999-888-777-666) failed (0x80070534)",
		     L"    PackageSid: S-1-0-0 (null PackageSid)"},
		    "RenderWfpEventHeaderConsole renders LookupAccountSidW 1st-call failure and S-1-0-0 PackageSid");

		// 2nd-call LookupAccountSidW failure uses the same unbracketed format as 1st-call failure
		WfpEventHeaderRecord secondCallFail{};
		secondCallFail.timeStamp = GetTestTimeStamp();
		secondCallFail.flags = FWPM_NET_EVENT_FLAG_USER_ID_SET;
		secondCallFail.hasUserId = true;
		secondCallFail.userIdSid = L"S-1-5-21-1-2-3-4";
		secondCallFail.userLookupError = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
		secondCallFail.userLookupFailedFirstCall = false;
		CheckPrintedLines(
		    RenderWfpEventHeaderConsole(secondCallFail),
		    {GetTimeStampLine(), L"    UserId: LookupAccountSidW(S-1-5-21-1-2-3-4) failed (0x80070005)"},
		    "RenderWfpEventHeaderConsole renders unified LookupAccountSidW 2nd-call failure");

		// Well-known SID S-1-5-18 (NT AUTHORITY\SYSTEM) resolves cleanly
		std::array<BYTE, SECURITY_MAX_SID_SIZE> systemSidBuf{};
		DWORD systemSidSize = static_cast<DWORD>(systemSidBuf.size());
		Check(
		    CreateWellKnownSid(WinLocalSystemSid, nullptr, systemSidBuf.data(), &systemSidSize) != FALSE,
		    "CreateWellKnownSid creates S-1-5-18");
		auto sysEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW);
		sysEvent.header.flags = FWPM_NET_EVENT_FLAG_USER_ID_SET;
		sysEvent.header.userId = reinterpret_cast<SID*>(systemSidBuf.data());
		const auto sysCaptured = CaptureWfpEventHeader(sysEvent);
		Check(
		    sysCaptured.hasUserId && SUCCEEDED(sysCaptured.userLookupError) && sysCaptured.userIdSid == L"S-1-5-18" &&
		        sysCaptured.userName.has_value() && !sysCaptured.userName.value().empty(),
		    "CaptureWfpEventHeader resolves well-known S-1-5-18 account name");
		CheckEqualWString(
		    RenderWfpEventHeaderConsole(sysCaptured),
		    PrintNetEventHeader(&sysEvent),
		    "Resolved S-1-5-18 header matches PrintNetEventHeader");

		// Invalid SID bytes -> ConvertSidToStringSidW failure for both UserId and PackageSid
		std::array<BYTE, 16> badSid{}; // Revision == 0 is invalid
		auto badSidEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP);
		badSidEvent.header.flags = FWPM_NET_EVENT_FLAG_USER_ID_SET | FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET;
		badSidEvent.header.userId = reinterpret_cast<SID*>(badSid.data());
		badSidEvent.header.packageSid = reinterpret_cast<SID*>(badSid.data());
		const auto badSidCaptured = CaptureWfpEventHeader(badSidEvent);
		Check(
		    badSidCaptured.userSidConvertFailed && FAILED(badSidCaptured.userSidConvertError) &&
		        badSidCaptured.packageSidConvertFailed && FAILED(badSidCaptured.packageSidConvertError),
		    "CaptureWfpEventHeader records ConvertSidToStringSidW failure for invalid UserId and PackageSid");
	}

	// 5. 05-Q8: invalid FILETIME renders fallback without crashing (no FAIL_FAST)
	{
		auto invalidTsEvent = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP);
		invalidTsEvent.header.timeStamp = FILETIME{0xFFFFFFFFU, 0xFFFFFFFFU};
		const auto captured = CaptureWfpEventHeader(invalidTsEvent);
		const auto rendered = RenderWfpEventHeaderConsole(captured);
		CheckEqualWString(
		    rendered,
		    L"  - TimeStamp: (invalid timestamp)\n",
		    "RenderWfpEventHeaderConsole renders (invalid timestamp) for invalid FILETIME without crashing");
		CheckEqualWString(
		    rendered,
		    PrintNetEventHeader(&invalidTsEvent),
		    "PrintNetEventHeader matches RenderWfpEventHeaderConsole for invalid FILETIME");
	}
}

void
TestWfpClassifyDropContext()
{
	const auto disarmStub = wil::scope_exit(
	    []() noexcept
	    {
		    g_classifyDropStub = {};
	    });

	// 1. Happy path with callout and hostile control chars in all text fields
	{
		g_classifyDropStub = {};
		g_classifyDropStub.armed = true;
		g_classifyDropStub.filter.filterId = 101;
		g_classifyDropStub.filter.name.value = L"Drop\r\nFilter";
		g_classifyDropStub.filter.description = L"Desc\tLine\x1b[31m";
		g_classifyDropStub.filter.layerKey = c_testGuid1;
		g_classifyDropStub.filter.subLayerKey = c_testGuid2;
		g_classifyDropStub.filter.action_type.type = FWP_ACTION_CALLOUT_TERMINATING;
		g_classifyDropStub.filter.action_type.calloutKey = c_testGuid3;
		g_classifyDropStub.calloutText = L"Callout\nForged";
		g_classifyDropStub.layerName = "FWPM_LAYER_ALE_AUTH_CONNECT_V4";
		g_classifyDropStub.sublayerText = L"Sublayer\rName";

		const auto ctx = CaptureWfpClassifyDropContext(101);
		Check(
		    ctx.attempted && ctx.filterId == 101 && SUCCEEDED(ctx.filterLookupError) &&
		        SUCCEEDED(ctx.sublayerLookupError) && ctx.invokesCallout && ctx.calloutKey.has_value() &&
		        ctx.calloutKey.value() == c_testGuid3,
		    "CaptureWfpClassifyDropContext captures filter, callout, layer, and sublayer");
		CheckPrintedLines(
		    RenderWfpClassifyDropContextConsole(ctx),
		    {L"   * Classify Drop Event",
		     L"     * Filter name: Drop\\r\\nFilter",
		     L"     * Filter description: Desc\\tLine\\u001B[31m",
		     L"     * Filter invokes callout: Callout\\nForged",
		     L"     * Filter layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4",
		     L"     * Filter sublayer: Sublayer\\rName"},
		    "RenderWfpClassifyDropContextConsole escapes control characters and includes callout");
	}

	// 2. Filter lookup error
	{
		g_classifyDropStub = {};
		g_classifyDropStub.armed = true;
		g_classifyDropStub.throwOnFilterLookup = true;
		g_classifyDropStub.filterErrorMessage = "filter 202 not found";

		const auto ctx = CaptureWfpClassifyDropContext(202);
		Check(
		    ctx.attempted && FAILED(ctx.filterLookupError) && ctx.filterLookupErrorMessage == "filter 202 not found",
		    "CaptureWfpClassifyDropContext records filter lookup exception");
		CheckEqualWString(
		    RenderWfpClassifyDropContextConsole(ctx),
		    L"   * Classify Drop Event\n\n*** An error occurred processing a NetEvent: filter 202 not found\n",
		    "RenderWfpClassifyDropContextConsole renders filter lookup error");
	}

	// 3. Sublayer lookup error
	{
		g_classifyDropStub = {};
		g_classifyDropStub.armed = true;
		g_classifyDropStub.filter.filterId = 303;
		g_classifyDropStub.filter.name.value = L"Named Filter";
		g_classifyDropStub.filter.description = L"Filter Desc";
		g_classifyDropStub.filter.action_type.type = FWP_ACTION_BLOCK;
		g_classifyDropStub.throwOnSublayerLookup = true;
		g_classifyDropStub.sublayerErrorMessage = "sublayer missing";

		const auto ctx = CaptureWfpClassifyDropContext(303);
		Check(
		    ctx.attempted && SUCCEEDED(ctx.filterLookupError) && FAILED(ctx.sublayerLookupError),
		    "CaptureWfpClassifyDropContext records sublayer lookup exception");
		CheckEqualWString(
		    RenderWfpClassifyDropContextConsole(ctx),
		    L"   * Classify Drop Event\n"
		    L"     * Filter name: Named Filter\n"
		    L"     * Filter description: Filter Desc\n"
		    L"\n*** An error occurred processing a NetEvent: sublayer missing\n",
		    "RenderWfpClassifyDropContextConsole renders sublayer lookup error after filter lines");
	}
}

InterfaceAnnotation g_stubIpv4Annotation{};
InterfaceAnnotation g_stubIpv6Annotation{};

InterfaceAnnotation
StubFindIpv4Annotation(const in_addr&) noexcept
{
	return g_stubIpv4Annotation;
}

InterfaceAnnotation
StubFindIpv6Annotation(const in6_addr&) noexcept
{
	return g_stubIpv6Annotation;
}

void
TestFormatInterfaceAnnotation()
{
	// 1. IPv4 L2 regular Ethernet (verifies %ls UB fix and alias/description escaping)
	{
		InterfaceAnnotation ann{};
		ann.kind = InterfaceAnnotation::Kind::L2;
		ann.isIpv6 = false;
		ann.luid = 0x6000001000000ULL;
		ann.index = 12;
		ann.guid = c_testGuid1;
		ann.ifType = IF_TYPE_ETHERNET_CSMACD;
		ann.alias = L"Ethernet\r\n0";
		ann.description = L"Adapter\tDesc";
		ann.ifTypeName = IfTypeToString(IF_TYPE_ETHERNET_CSMACD);

		CheckPrintedLines(
		    FormatInterfaceAnnotation(15, ann),
		    {L"               Interface: Ethernet\\r\\n0 (Adapter\\tDesc)",
		     L"               LUID: 0x6000001000000, Index: 12, Guid: {11223344-5566-7788-99AA-BBCCDDEEFF01}",
		     L"               IfType: 6 (ETHERNET)"},
		    "FormatInterfaceAnnotation formats IPv4 L2 Ethernet with %ls fix and escaped text");
	}

	// 2. IPv4 L2 Tunnel (verifies %ls fix on both IfType and Tunnel Type)
	{
		InterfaceAnnotation ann{};
		ann.kind = InterfaceAnnotation::Kind::L2;
		ann.isIpv6 = false;
		ann.luid = 0x83000002000000ULL;
		ann.index = 25;
		ann.guid = c_testGuid2;
		ann.ifType = IF_TYPE_TUNNEL;
		ann.tunnelType = TUNNEL_TYPE_TEREDO;
		ann.alias = L"Teredo";
		ann.description = L"Microsoft Teredo Tunneling Adapter";
		ann.ifTypeName = IfTypeToString(IF_TYPE_TUNNEL);
		ann.tunnelTypeName = IfTunnelTypeToString(TUNNEL_TYPE_TEREDO);

		CheckPrintedLines(
		    FormatInterfaceAnnotation(4, ann),
		    {L"    Interface: Teredo (Microsoft Teredo Tunneling Adapter)",
		     L"    LUID: 0x83000002000000, Index: 25, Guid: {AABBCCDD-1122-3344-5566-778899AABBCC}",
		     L"    IfType: 131 (TUNNEL) , Tunnel Type: 14 (TEREDO)"},
		    "FormatInterfaceAnnotation formats IPv4 L2 Tunnel with %ls fix");
	}

	// 3. IPv6 L2 Tunnel (verifies non-duplicated indentation and %ls UB fixes)
	{
		InterfaceAnnotation ann{};
		ann.kind = InterfaceAnnotation::Kind::L2;
		ann.isIpv6 = true;
		ann.luid = 0x83000003000000ULL;
		ann.index = 31;
		ann.guid = c_testGuid3;
		ann.ifType = IF_TYPE_TUNNEL;
		ann.tunnelType = TUNNEL_TYPE_IPHTTPS;
		ann.alias = L"IPHTTPSInterface";
		ann.description = L"IPHTTPS Tunnel";
		ann.ifTypeName = IfTypeToString(IF_TYPE_TUNNEL);
		ann.tunnelTypeName = IfTunnelTypeToString(TUNNEL_TYPE_IPHTTPS);

		CheckPrintedLines(
		    FormatInterfaceAnnotation(15, ann),
		    {L"               Interface: IPHTTPSInterface (IPHTTPS Tunnel)",
		     L"               LUID: 0x83000003000000 (Index: 31, Guid: {01020304-0506-0708-090A-0B0C0D0E0F10})",
		     L"               IfType: 131 (TUNNEL) , Tunnel Type: 15 (IPHTTPS)"},
		    "FormatInterfaceAnnotation formats IPv6 L2 Tunnel without duplicated indentation and with %ls fix");
	}

	// 4. L3 (IPv4 and IPv6) and NotLocal (including negative indent safety)
	{
		InterfaceAnnotation l3v4{};
		l3v4.kind = InterfaceAnnotation::Kind::L3;
		l3v4.isIpv6 = false;
		l3v4.luid = 0x100ULL;
		l3v4.index = 5;
		CheckPrintedLines(
		    FormatInterfaceAnnotation(2, l3v4),
		    {L"  Interface: (no L2 information available)", L"  LUID: 0x100, Index: 5"},
		    "FormatInterfaceAnnotation formats IPv4 L3");

		InterfaceAnnotation l3v6 = l3v4;
		l3v6.isIpv6 = true;
		CheckPrintedLines(
		    FormatInterfaceAnnotation(2, l3v6),
		    {L"  Interface: (no L2 information available)", L"  LUID: 0x100 (Index: 5)"},
		    "FormatInterfaceAnnotation formats IPv6 L3");

		InterfaceAnnotation notLocal{};
		notLocal.kind = InterfaceAnnotation::Kind::NotLocal;
		CheckPrintedLines(
		    FormatInterfaceAnnotation(-5, notLocal),
		    {L"Interface: (address is not assigned to a local interface)"},
		    "FormatInterfaceAnnotation handles NotLocal and negative space_count safely");
	}

	// 5. Header integration via injectable FindInterfaceAnnotation hooks (IPv4 & IPv6 with scopeId)
	{
		const auto prevV4 = detail::g_findIpv4InterfaceAnnotation.load(std::memory_order_acquire);
		const auto prevV6 = detail::g_findIpv6InterfaceAnnotation.load(std::memory_order_acquire);
		const auto restoreHooks = wil::scope_exit(
		    [prevV4, prevV6]() noexcept
		    {
			    detail::g_findIpv4InterfaceAnnotation.store(prevV4, std::memory_order_release);
			    detail::g_findIpv6InterfaceAnnotation.store(prevV6, std::memory_order_release);
		    });

		g_stubIpv6Annotation = {};
		g_stubIpv6Annotation.kind = InterfaceAnnotation::Kind::L2;
		g_stubIpv6Annotation.isIpv6 = true;
		g_stubIpv6Annotation.luid = 0x6000002000000ULL;
		g_stubIpv6Annotation.index = 7;
		g_stubIpv6Annotation.guid = c_testGuid1;
		g_stubIpv6Annotation.ifType = IF_TYPE_IEEE80211;
		g_stubIpv6Annotation.alias = L"Wi-Fi";
		g_stubIpv6Annotation.description = L"Wireless Adapter";
		g_stubIpv6Annotation.ifTypeName = IfTypeToString(IF_TYPE_IEEE80211);

		detail::g_findIpv4InterfaceAnnotation.store(&StubFindIpv4Annotation, std::memory_order_release);
		detail::g_findIpv6InterfaceAnnotation.store(&StubFindIpv6Annotation, std::memory_order_release);

		auto v6Event = MakeBaseWfpEvent(FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW);
		v6Event.header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET |
		                       FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET | FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET;
		v6Event.header.ipVersion = FWP_IP_VERSION_V6;
		v6Event.header.ipProtocol = IPPROTO_TCP;
		const std::array<UINT8, 16> localV6{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
		std::memcpy(v6Event.header.localAddrV6.byteArray16, localV6.data(), localV6.size());
		v6Event.header.scopeId = 7;
		v6Event.header.localPort = 443;

		const auto captured = CaptureWfpEventHeader(v6Event);
		Check(
		    captured.localInterface.has_value() &&
		        captured.localInterface.value().kind == InterfaceAnnotation::Kind::L2,
		    "CaptureWfpEventHeader populates structured localInterface for IPv6");
		CheckPrintedLines(
		    RenderWfpEventHeaderConsole(captured),
		    {GetTimeStampLine(),
		     L"    IPVersion: IPv6",
		     L"    IPProtocol: (6) TCP",
		     L"    LocalAddr: fe80::1%7 : 443",
		     L"               Interface: Wi-Fi (Wireless Adapter)",
		     L"               LUID: 0x6000002000000 (Index: 7, Guid: {11223344-5566-7788-99AA-BBCCDDEEFF01})",
		     L"               IfType: 71 (IEEE80211 (Wi-Fi))"},
		    "RenderWfpEventHeaderConsole renders IPv6 scopeId, port, and 15-space aligned L2 interface");
	}
}

// ============================================================================
// Section C: TCP/IP event capture, ETW timestamp conversion, & console rendering
// ============================================================================

void
TestConvertEtwTimestampToFileTime()
{
	EtwClockReference ref{};
	ref.utcFileTime = GetTestTimeStamp();
	ref.qpcCounter = 1'000'000'000LL;
	ref.qpcFrequency = 1'000'000LL; // 1 MHz (1 QPC tick = 10 100-ns ticks)
	const uint64_t baseTicks = detail::FileTimeToUInt64(ref.utcFileTime);

	// 1. QPC positive delta (+2.5 seconds = +2,500,000 QPC ticks = +25,000,000 100-ns ticks)
	const FILETIME posFt = ConvertEtwTimestampToFileTime(ref.qpcCounter + 2'500'000LL, c_etwClockTypeQpc, ref);
	Check(
	    detail::FileTimeToUInt64(posFt) == baseTicks + 25'000'000ULL,
	    "ConvertEtwTimestampToFileTime computes exact positive QPC delta");

	// 2. QPC negative delta (-1.25 seconds = -1,250,000 QPC ticks = -12,500,000 100-ns ticks)
	const FILETIME negFt = ConvertEtwTimestampToFileTime(ref.qpcCounter - 1'250'000LL, c_etwClockTypeQpc, ref);
	Check(
	    detail::FileTimeToUInt64(negFt) == baseTicks - 12'500'000ULL,
	    "ConvertEtwTimestampToFileTime computes exact negative QPC delta");

	// 3. QPC large positive delta (100 days at 10 MHz) - verifies no 64-bit multiplication overflow
	EtwClockReference ref10Mhz = ref;
	ref10Mhz.qpcFrequency = 10'000'000LL;
	constexpr int64_t c_100DaysTicks100ns = 100LL * 86'400LL * 10'000'000LL;
	const FILETIME largeFt =
	    ConvertEtwTimestampToFileTime(ref10Mhz.qpcCounter + c_100DaysTicks100ns, c_etwClockTypeQpc, ref10Mhz);
	Check(
	    detail::FileTimeToUInt64(largeFt) == baseTicks + static_cast<uint64_t>(c_100DaysTicks100ns),
	    "ConvertEtwTimestampToFileTime handles large 100-day QPC delta without overflow");

	// 4. QPC negative underflow clamps to zero FILETIME
	EtwClockReference smallBaseRef = ref;
	smallBaseRef.utcFileTime = detail::UInt64ToFileTime(1'000ULL);
	const FILETIME underflowFt =
	    ConvertEtwTimestampToFileTime(smallBaseRef.qpcCounter - 500LL, c_etwClockTypeQpc, smallBaseRef);
	Check(
	    detail::FileTimeToUInt64(underflowFt) == 0ULL,
	    "ConvertEtwTimestampToFileTime clamps negative QPC underflow to zero");

	// 5. SystemTime (clockType == 2) passthrough and <= 0 clamp
	const FILETIME sysFt =
	    ConvertEtwTimestampToFileTime(static_cast<int64_t>(baseTicks + 12345ULL), c_etwClockTypeSystemTime, ref);
	Check(
	    detail::FileTimeToUInt64(sysFt) == baseTicks + 12345ULL,
	    "ConvertEtwTimestampToFileTime passes SystemTime through verbatim");
	const FILETIME sysZeroFt = ConvertEtwTimestampToFileTime(0, c_etwClockTypeSystemTime, ref);
	const FILETIME sysNegFt = ConvertEtwTimestampToFileTime(-10, c_etwClockTypeSystemTime, ref);
	Check(
	    detail::FileTimeToUInt64(sysZeroFt) == 0ULL && detail::FileTimeToUInt64(sysNegFt) == 0ULL,
	    "ConvertEtwTimestampToFileTime returns zero FILETIME for non-positive SystemTime");

	// 6. Zero-frequency safety (no divide-by-zero) and unknown clockType fallback
	EtwClockReference zeroFreqRef = ref;
	zeroFreqRef.qpcFrequency = 0;
	const FILETIME zeroFreqFt =
	    ConvertEtwTimestampToFileTime(zeroFreqRef.qpcCounter + 5000LL, c_etwClockTypeQpc, zeroFreqRef);
	Check(
	    detail::FileTimeToUInt64(zeroFreqFt) == baseTicks,
	    "ConvertEtwTimestampToFileTime falls back safely when qpcFrequency == 0");
	const FILETIME unknownClockFt = ConvertEtwTimestampToFileTime(12345LL, 99, ref);
	Check(
	    detail::FileTimeToUInt64(unknownClockFt) == baseTicks,
	    "ConvertEtwTimestampToFileTime falls back to reference UTC for unknown clockType");
}

TcpipPropertyReader
MakeMapReader(std::map<std::wstring, std::wstring> props)
{
	return [props = std::move(props)](PCWSTR name) -> std::optional<std::wstring>
	{
		if (name == nullptr)
		{
			return std::nullopt;
		}
		const auto it = props.find(name);
		if (it == props.end())
		{
			return std::nullopt;
		}
		return it->second;
	};
}

EtwClockReference
MakeTestClockRef()
{
	EtwClockReference ref{};
	ref.utcFileTime = GetTestTimeStamp();
	ref.qpcCounter = 500'000LL;
	ref.qpcFrequency = 10'000'000LL;
	return ref;
}

void
TestTcpipEvent1214TransportDrop()
{
	const auto clockRef = MakeTestClockRef();
	TcpipEventMetadata meta{};
	meta.providerGuid = c_testGuid1;
	meta.eventId = c_tcpipEventIdTransportDrop;
	meta.eventVersion = 1;
	meta.rawTimeStamp = clockRef.qpcCounter + 1000LL;
	meta.clockType = c_etwClockTypeQpc;
	meta.processId = 1234;
	meta.threadId = 5678;

	const auto alwaysLocal = [](const wil::network::socket_address&) -> bool
	{
		return true;
	};
	const auto neverLocal = [](const wil::network::socket_address&) -> bool
	{
		return false;
	};

	// 1. IPv4 happy path
	{
		const auto reader = MakeMapReader(
		    {{L"IPTransportProtocol", L"6"},
		     {L"Reason", L"4"},
		     {L"LocalSockAddr", L"192.0.2.10:443"},
		     {L"RemoteSockAddr", L"198.51.100.20:54321"}});
		const auto captured = CaptureTcpipEventFromProperties(meta, reader, clockRef, alwaysLocal);
		Check(captured.has_value(), "TCP/IP 1214 IPv4 happy path captured");
		if (captured.has_value())
		{
			const auto& rec = captured.value();
			Check(
			    rec.kind == TcpipEventRecord::Kind::TransportDrop && rec.protocolValue.has_value() &&
			        rec.protocolValue.value() == 6 && rec.reasonValue.has_value() && rec.reasonValue.value() == 4 &&
			        rec.addressFamilyValue.has_value() && rec.addressFamilyValue.value() == AF_INET &&
			        detail::FileTimeToUInt64(rec.utcTimeStamp) == detail::FileTimeToUInt64(clockRef.utcFileTime) + 1000,
			    "TCP/IP 1214 IPv4 record stores parsed fields and converted UTC timestamp");
			CheckEqualWString(
			    RenderTcpipEventConsole(rec),
			    L"\n** TcpipTransportPacketDrops **\n"
			    L"       Protocol TCP (6)\n"
			    L"       AddressFamily IPv4\n"
			    L"       Direction Inbound\n"
			    L"       Local Address 192.0.2.10:443\n"
			    L"       Remote Address 198.51.100.20:54321\n"
			    L"       Reason InetDiscardEndpointNotFound\n",
			    "TCP/IP 1214 IPv4 console output matches golden");
		}
	}

	// 2. IPv6 happy path + unset RemoteSockAddr + verify local checker receives zeroed port/flow/scope
	{
		bool checkerCalled = false;
		bool checkerSawZeroedFields = false;
		const auto verifyIpv6Local = [&](const wil::network::socket_address& addr) -> bool
		{
			checkerCalled = true;
			checkerSawZeroedFields =
			    addr.family() == AF_INET6 && addr.port() == 0 && addr.flow_info() == 0 && addr.scope_id() == 0;
			return true;
		};

		const auto reader = MakeMapReader(
		    {{L"IPTransportProtocol", L"17"}, {L"Reason", L"7"}, {L"LocalSockAddr", L"[2001:db8::10%5]:8443"}});
		const auto captured = CaptureTcpipEventFromProperties(meta, reader, clockRef, verifyIpv6Local);
		Check(
		    captured.has_value() && checkerCalled && checkerSawZeroedFields,
		    "TCP/IP 1214 IPv6 captured and zeroes port/flow/scope before local-address check");
		if (captured.has_value())
		{
			Check(
			    captured.value().remoteSockAddr.state == TcpipEventField::State::NotSet,
			    "TCP/IP 1214 unset RemoteSockAddr has State::NotSet");
			CheckEqualWString(
			    RenderTcpipEventConsole(captured.value()),
			    L"\n** TcpipTransportPacketDrops **\n"
			    L"       Protocol UDP (17)\n"
			    L"       AddressFamily IPv6\n"
			    L"       Direction Inbound\n"
			    L"       Local Address [2001:db8::10%5]:8443\n"
			    L"       Remote Address <etw-field-not-set>\n"
			    L"       Reason InetDiscardReceiveInspection\n",
			    "TCP/IP 1214 IPv6 unset RemoteSockAddr renders <etw-field-not-set>");
		}
	}

	// 3. Missing required properties -> <Failed to read '...'>
	{
		const auto missingProto = CaptureTcpipEventFromProperties(meta, MakeMapReader({}), clockRef, alwaysLocal);
		Check(
		    missingProto.has_value() && RenderTcpipEventConsole(missingProto.value()) ==
		                                    L"\n** TcpipTransportPacketDrops **\n"
		                                    L"       <Failed to read 'IPTransportProtocol' from event record>\n",
		    "TCP/IP 1214 missing IPTransportProtocol renders error");

		const auto missingReason = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"IPTransportProtocol", L"6"}}),
		    clockRef,
		    alwaysLocal);
		Check(
		    missingReason.has_value() && RenderTcpipEventConsole(missingReason.value()) ==
		                                     L"\n** TcpipTransportPacketDrops **\n"
		                                     L"       <Failed to read 'Reason' from event record>\n",
		    "TCP/IP 1214 missing Reason renders error");

		const auto missingLocal = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"IPTransportProtocol", L"6"}, {L"Reason", L"4"}}),
		    clockRef,
		    alwaysLocal);
		Check(
		    missingLocal.has_value() && RenderTcpipEventConsole(missingLocal.value()) ==
		                                    L"\n** TcpipTransportPacketDrops **\n"
		                                    L"       <Failed to read 'LocalSockAddr' from event record>\n",
		    "TCP/IP 1214 missing LocalSockAddr renders error");
	}

	// 4. Bad LocalSockAddr -> <Failed to parse 'LocalSockAddr' ...>
	{
		const auto badLocal = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"IPTransportProtocol", L"6"}, {L"Reason", L"4"}, {L"LocalSockAddr", L"not-a-valid-addr"}}),
		    clockRef,
		    alwaysLocal);
		Check(
		    badLocal.has_value() && badLocal.value().localSockAddr.state == TcpipEventField::State::ParseFailed &&
		        FAILED(badLocal.value().localSockAddr.error),
		    "TCP/IP 1214 bad LocalSockAddr records ParseFailed and error HRESULT");
		if (badLocal.has_value())
		{
			CheckEqualWString(
			    RenderTcpipEventConsole(badLocal.value()),
			    L"\n** TcpipTransportPacketDrops **\n"
			    L"       <Failed to parse 'LocalSockAddr' from event record: not-a-valid-addr>\n",
			    "TCP/IP 1214 bad LocalSockAddr renders parse error");
		}
	}

	// 4b. Non-numeric Reason / IPTransportProtocol -> State::ParseFailed while console rendering stays unchanged
	{
		const auto badReason = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader(
		        {{L"IPTransportProtocol", L"6"},
		         {L"Reason", L"not-an-int"},
		         {L"LocalSockAddr", L"192.0.2.10:443"},
		         {L"RemoteSockAddr", L"198.51.100.20:54321"}}),
		    clockRef,
		    alwaysLocal);
		Check(
		    badReason.has_value() && badReason.value().reason.state == TcpipEventField::State::ParseFailed &&
		        badReason.value().reason.rawValue == L"not-an-int" && !badReason.value().reasonValue.has_value() &&
		        FAILED(badReason.value().reason.error),
		    "TCP/IP 1214 non-numeric Reason records State::ParseFailed and error HRESULT");
		if (badReason.has_value())
		{
			CheckEqualWString(
			    RenderTcpipEventConsole(badReason.value()),
			    L"\n** TcpipTransportPacketDrops **\n"
			    L"       Protocol TCP (6)\n"
			    L"       AddressFamily IPv4\n"
			    L"       Direction Inbound\n"
			    L"       Local Address 192.0.2.10:443\n"
			    L"       Remote Address 198.51.100.20:54321\n"
			    L"       Reason Unknown InetDiscardReason\n",
			    "TCP/IP 1214 non-numeric Reason keeps unchanged console rendering");
		}
	}

	// 5. Noise filters: broadcast, multicast (V4 & V6), port 0, non-local unicast excluded; local unicast accepted
	{
		const auto broadcast = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader(
		        {{L"IPTransportProtocol", L"17"}, {L"Reason", L"4"}, {L"LocalSockAddr", L"255.255.255.255:67"}}),
		    clockRef,
		    alwaysLocal);
		Check(!broadcast.has_value(), "TCP/IP 1214 filters broadcast LocalSockAddr");

		const auto multicastV4 = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader(
		        {{L"IPTransportProtocol", L"17"}, {L"Reason", L"4"}, {L"LocalSockAddr", L"224.0.0.251:5353"}}),
		    clockRef,
		    alwaysLocal);
		Check(!multicastV4.has_value(), "TCP/IP 1214 filters IPv4 multicast LocalSockAddr");

		const auto multicastV6 = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"IPTransportProtocol", L"17"}, {L"Reason", L"4"}, {L"LocalSockAddr", L"[ff02::fb]:5353"}}),
		    clockRef,
		    alwaysLocal);
		Check(!multicastV6.has_value(), "TCP/IP 1214 filters IPv6 multicast LocalSockAddr");

		const auto portZeroV4 = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"IPTransportProtocol", L"17"}, {L"Reason", L"4"}, {L"LocalSockAddr", L"192.0.2.10"}}),
		    clockRef,
		    alwaysLocal);
		Check(!portZeroV4.has_value(), "TCP/IP 1214 filters IPv4 port 0");

		const auto portZeroV6 = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"IPTransportProtocol", L"17"}, {L"Reason", L"4"}, {L"LocalSockAddr", L"2001:db8::10"}}),
		    clockRef,
		    alwaysLocal);
		Check(!portZeroV6.has_value(), "TCP/IP 1214 filters IPv6 port 0");

		const auto nonLocalUnicast = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"IPTransportProtocol", L"6"}, {L"Reason", L"4"}, {L"LocalSockAddr", L"192.0.2.10:443"}}),
		    clockRef,
		    neverLocal);
		Check(!nonLocalUnicast.has_value(), "TCP/IP 1214 filters non-local unicast via TcpipLocalAddressChecker");

		const auto localUnicast = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"IPTransportProtocol", L"6"}, {L"Reason", L"4"}, {L"LocalSockAddr", L"192.0.2.10:443"}}),
		    clockRef,
		    alwaysLocal);
		Check(localUnicast.has_value(), "TCP/IP 1214 accepts local unicast via TcpipLocalAddressChecker");
	}
}

void
TestTcpipEvent1215NetworkDrop()
{
	const auto clockRef = MakeTestClockRef();
	TcpipEventMetadata meta{};
	meta.eventId = c_tcpipEventIdNetworkDrop;
	meta.rawTimeStamp = clockRef.qpcCounter;
	meta.clockType = c_etwClockTypeQpc;

	// 1. Noise filter: protocols 0, 6, 17 excluded; 1 and 58 kept
	for (const PCWSTR filteredProto : {L"0", L"6", L"17"})
	{
		const auto res = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader(
		        {{L"IPTransportProtocol", filteredProto},
		         {L"AddressFamily", L"2"},
		         {L"Reason", L"9"},
		         {L"PathDirection", L"1"}}),
		    clockRef);
		Check(!res.has_value(), "TCP/IP 1215 filters noisy protocol (0/6/17)");
	}

	// 2. IPv4 Inbound ICMP (proto 1) happy path
	{
		const auto res = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader(
		        {{L"IPTransportProtocol", L"1"},
		         {L"AddressFamily", L"2"},
		         {L"Reason", L"9"},
		         {L"PathDirection", L"1"},
		         {L"Source IPv4 Address", L"198.51.100.1"},
		         {L"Dest IPv4 Address", L"192.0.2.10"},
		         {L"IfIndex", L"12"}}),
		    clockRef);
		Check(res.has_value(), "TCP/IP 1215 IPv4 ICMP captured");
		if (res.has_value())
		{
			CheckEqualWString(
			    RenderTcpipEventConsole(res.value()),
			    L"\n** TcpipNetworkPacketDrops **\n"
			    L"       Protocol ICMP (1)\n"
			    L"       AddressFamily IPv4\n"
			    L"       Direction Inbound\n"
			    L"       Source Address 198.51.100.1\n"
			    L"       Destination Address 192.0.2.10\n"
			    L"       Reason IpDiscardInspectionDrop\n"
			    L"       IfIndex 12\n",
			    "TCP/IP 1215 IPv4 Inbound console output matches golden");
		}
	}

	// 3. IPv6 Outbound ICMPv6 (proto 58) with unset IfIndex
	{
		const auto res = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader(
		        {{L"IPTransportProtocol", L"58"},
		         {L"AddressFamily", L"23"},
		         {L"Reason", L"7"},
		         {L"PathDirection", L"0"},
		         {L"IPv6 Source Address", L"2001:db8::10"},
		         {L"IPv6 Dest Address", L"2001:db8::20"}}),
		    clockRef);
		Check(res.has_value(), "TCP/IP 1215 IPv6 ICMPv6 captured");
		if (res.has_value())
		{
			CheckEqualWString(
			    RenderTcpipEventConsole(res.value()),
			    L"\n** TcpipNetworkPacketDrops **\n"
			    L"       Protocol ICMPv6 (58)\n"
			    L"       AddressFamily IPv6\n"
			    L"       Direction Outbound\n"
			    L"       Source Address 2001:db8::10\n"
			    L"       Destination Address 2001:db8::20\n"
			    L"       Reason IpDiscardNoRoute\n"
			    L"       IfIndex <etw-field-not-set>\n",
			    "TCP/IP 1215 IPv6 Outbound with unset IfIndex matches golden");
		}
	}

	// 4. Unknown AddressFamily + unknown Direction
	{
		const auto res = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader(
		        {{L"IPTransportProtocol", L"47"},
		         {L"AddressFamily", L"99"},
		         {L"Reason", L"9999"},
		         {L"PathDirection", L"5"},
		         {L"IfIndex", L"3"}}),
		    clockRef);
		Check(res.has_value() && res.value().isNonIpPacket, "TCP/IP 1215 unknown AF marks isNonIpPacket");
		if (res.has_value())
		{
			CheckEqualWString(
			    RenderTcpipEventConsole(res.value()),
			    L"\n** TcpipNetworkPacketDrops **\n"
			    L"       Protocol Unknown Protocol (47)\n"
			    L"       AddressFamily 99\n"
			    L"       Direction 5\n"
			    L"       Source Address <not an IPv4 or IPv6 packet>\n"
			    L"       Destination Address <not an IPv4 or IPv6 packet>\n"
			    L"       Reason <unknown IpDiscardReason>\n"
			    L"       IfIndex 3\n",
			    "TCP/IP 1215 unknown AF and direction console output matches golden");
		}
	}

	// 5. Missing required properties
	{
		const auto m1 = CaptureTcpipEventFromProperties(meta, MakeMapReader({}), clockRef);
		const auto m2 =
		    CaptureTcpipEventFromProperties(meta, MakeMapReader({{L"IPTransportProtocol", L"1"}}), clockRef);
		const auto m3 = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"IPTransportProtocol", L"1"}, {L"AddressFamily", L"2"}}),
		    clockRef);
		const auto m4 = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"IPTransportProtocol", L"1"}, {L"AddressFamily", L"2"}, {L"Reason", L"9"}}),
		    clockRef);
		Check(
		    m1.has_value() && m1.value().failedPropertyName == L"IPTransportProtocol" && m2.has_value() &&
		        m2.value().failedPropertyName == L"AddressFamily" && m3.has_value() &&
		        m3.value().failedPropertyName == L"Reason" && m4.has_value() &&
		        m4.value().failedPropertyName == L"PathDirection" &&
		        RenderTcpipEventConsole(m4.value()) == L"\n** TcpipNetworkPacketDrops **\n"
		                                               L"       <Failed to read 'PathDirection' from event record>\n",
		    "TCP/IP 1215 missing required properties record and render errors");
	}

	// 6. Non-numeric IfIndex / PathDirection -> State::ParseFailed while console rendering stays unchanged
	{
		const auto badNumeric = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader(
		        {{L"IPTransportProtocol", L"1"},
		         {L"AddressFamily", L"2"},
		         {L"Reason", L"9"},
		         {L"PathDirection", L"abc"},
		         {L"Source IPv4 Address", L"198.51.100.1"},
		         {L"Dest IPv4 Address", L"192.0.2.10"},
		         {L"IfIndex", L"xyz"}}),
		    clockRef);
		Check(
		    badNumeric.has_value() && badNumeric.value().direction.state == TcpipEventField::State::ParseFailed &&
		        badNumeric.value().ifIndex.state == TcpipEventField::State::ParseFailed &&
		        FAILED(badNumeric.value().direction.error) && FAILED(badNumeric.value().ifIndex.error),
		    "TCP/IP 1215 non-numeric PathDirection and IfIndex record State::ParseFailed");
		if (badNumeric.has_value())
		{
			CheckEqualWString(
			    RenderTcpipEventConsole(badNumeric.value()),
			    L"\n** TcpipNetworkPacketDrops **\n"
			    L"       Protocol ICMP (1)\n"
			    L"       AddressFamily IPv4\n"
			    L"       Direction abc\n"
			    L"       Source Address 198.51.100.1\n"
			    L"       Destination Address 192.0.2.10\n"
			    L"       Reason IpDiscardInspectionDrop\n"
			    L"       IfIndex xyz\n",
			    "TCP/IP 1215 non-numeric PathDirection/IfIndex keep unchanged console rendering");
		}
	}
}

void
TestTcpipEvent1478FramingDrop()
{
	const auto clockRef = MakeTestClockRef();
	TcpipEventMetadata meta{};
	meta.eventId = c_tcpipEventIdFramingDrop;
	meta.rawTimeStamp = clockRef.qpcCounter;
	meta.clockType = c_etwClockTypeQpc;

	// 1. IPv4 Inbound happy path
	{
		const auto res = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader(
		        {{L"PathDirection", L"1"}, {L"AddressFamily", L"2"}, {L"Reason", L"4"}, {L"Interface", L"Ethernet0"}}),
		    clockRef);
		Check(res.has_value(), "TCP/IP 1478 IPv4 Inbound captured");
		if (res.has_value())
		{
			CheckEqualWString(
			    RenderTcpipEventConsole(res.value()),
			    L"\n** TcpipFramingPacketDrops **\n"
			    L"       AddressFamily IPv4\n"
			    L"       Direction Inbound\n"
			    L"       Interface Ethernet0\n"
			    L"       Reason FlDiscardInvalidPacketLength\n",
			    "TCP/IP 1478 IPv4 Inbound console output matches golden");
		}
	}

	// 2. IPv6 Outbound with unset Interface
	{
		const auto res = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"PathDirection", L"0"}, {L"AddressFamily", L"23"}, {L"Reason", L"1"}}),
		    clockRef);
		Check(res.has_value(), "TCP/IP 1478 IPv6 Outbound captured");
		if (res.has_value())
		{
			CheckEqualWString(
			    RenderTcpipEventConsole(res.value()),
			    L"\n** TcpipFramingPacketDrops **\n"
			    L"       AddressFamily IPv6\n"
			    L"       Direction Outbound\n"
			    L"       Interface <etw-field-not-set>\n"
			    L"       Reason FlDiscardLoopbackPacket\n",
			    "TCP/IP 1478 IPv6 Outbound unset Interface matches golden");
		}
	}

	// 3. Reason 3 noise filter
	{
		const auto filtered = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"PathDirection", L"1"}, {L"AddressFamily", L"2"}, {L"Reason", L"3"}}),
		    clockRef);
		Check(!filtered.has_value(), "TCP/IP 1478 filters Reason 3 (FlDiscardInvalidEthernetType)");
	}

	// 4. Single PathDirection read: 1st succeeds, no 2nd read -> Direction Inbound
	{
		int pathDirectionReads = 0;
		const TcpipPropertyReader flakyReader = [&](PCWSTR name) -> std::optional<std::wstring>
		{
			const std::wstring_view prop{name};
			if (prop == L"PathDirection")
			{
				++pathDirectionReads;
				if (pathDirectionReads == 1)
				{
					return L"1";
				}
				return std::nullopt;
			}
			if (prop == L"AddressFamily")
			{
				return L"2";
			}
			if (prop == L"Reason")
			{
				return L"4";
			}
			return std::nullopt;
		};
		const auto res = CaptureTcpipEventFromProperties(meta, flakyReader, clockRef);
		Check(
		    pathDirectionReads == 1 && res.has_value() && !res.value().failedPropertyName.has_value() &&
		        res.value().direction.rawValue == L"1",
		    "TCP/IP 1478 reads PathDirection once without a redundant second read");
		if (res.has_value())
		{
			CheckEqualWString(
			    RenderTcpipEventConsole(res.value()),
			    L"\n** TcpipFramingPacketDrops **\n"
			    L"       AddressFamily IPv4\n"
			    L"       Direction Inbound\n"
			    L"       Interface <etw-field-not-set>\n"
			    L"       Reason FlDiscardInvalidPacketLength\n",
			    "TCP/IP 1478 single PathDirection read renders exact console output");
		}
	}

	// 5. Missing 1st PathDirection, AddressFamily, Reason
	{
		const auto m1 = CaptureTcpipEventFromProperties(meta, MakeMapReader({}), clockRef);
		const auto m2 = CaptureTcpipEventFromProperties(meta, MakeMapReader({{L"PathDirection", L"1"}}), clockRef);
		const auto m3 = CaptureTcpipEventFromProperties(
		    meta,
		    MakeMapReader({{L"PathDirection", L"1"}, {L"AddressFamily", L"2"}}),
		    clockRef);
		Check(
		    m1.has_value() && m1.value().failedPropertyName == L"PathDirection" && m2.has_value() &&
		        m2.value().failedPropertyName == L"AddressFamily" && m3.has_value() &&
		        m3.value().failedPropertyName == L"Reason",
		    "TCP/IP 1478 missing required properties record exact failedPropertyName");
	}
}

void
TestTcpipSecurityEventsAndUnknown()
{
	const auto clockRef = MakeTestClockRef();
	const std::map<std::wstring, std::wstring> allSecProps{
	    {L"SynAttacksDetected", L"1"},
	    {L"ReassemblyLimitViolations", L"2"},
	    {L"ConnectionRateLimitBacklog", L"3"},
	    {L"ConnectionRateLimitViolations", L"4"},
	    {L"LandAttackSegmentsDropped", L"5"},
	    {L"ConnectionRateLimitDepth", L"6"}};

	const std::array<uint16_t, 6> secEventIds{
	    c_tcpipEventIdSecurityRateLimit,
	    c_tcpipEventIdGlobalSynAttackEntry,
	    c_tcpipEventIdGlobalReassemblyLimitViolation,
	    c_tcpipEventIdGlobalConnectionRateLimitViolation,
	    c_tcpipEventIdGlobalLandAttackSegmentDrop,
	    c_tcpipEventIdGlobalSynAttackExit};

	const std::wstring expectedConsole = L"\n** TcpipSecurityEvent **\n"
	                                     L"       SynAttacksDetected 1\n"
	                                     L"       ReassemblyLimitViolations 2\n"
	                                     L"       ConnectionRateLimitBacklog 3\n"
	                                     L"       ConnectionRateLimitViolations 4\n"
	                                     L"       LandAttackSegmentsDropped 5\n"
	                                     L"       ConnectionRateLimitDepth 6\n";

	for (const uint16_t eventId : secEventIds)
	{
		TcpipEventMetadata meta{};
		meta.eventId = eventId;
		meta.rawTimeStamp = clockRef.qpcCounter;
		meta.clockType = c_etwClockTypeQpc;

		const auto res = CaptureTcpipEventFromProperties(meta, MakeMapReader(allSecProps), clockRef);
		Check(
		    res.has_value() && res.value().kind == TcpipEventRecord::Kind::SecurityEvent &&
		        RenderTcpipEventConsole(res.value()) == expectedConsole,
		    "TCP/IP security event (1025/1055-1058/1063) captures and renders all 6 counters");
	}

	// Missing property error on security event
	{
		TcpipEventMetadata meta{};
		meta.eventId = c_tcpipEventIdSecurityRateLimit;
		auto partial = allSecProps;
		partial.erase(L"ConnectionRateLimitViolations");
		const auto res = CaptureTcpipEventFromProperties(meta, MakeMapReader(partial), clockRef);
		Check(
		    res.has_value() && res.value().failedPropertyName == L"ConnectionRateLimitViolations" &&
		        RenderTcpipEventConsole(res.value()) ==
		            L"\n** TcpipSecurityEvent **\n"
		            L"       <Failed to read 'ConnectionRateLimitViolations' from event record>\n",
		    "TCP/IP security event missing property renders exact error");
	}

	// Unknown event ID and null reader return nullopt
	{
		TcpipEventMetadata meta{};
		meta.eventId = 9999;
		Check(
		    !CaptureTcpipEventFromProperties(meta, MakeMapReader(allSecProps), clockRef).has_value(),
		    "Unknown TCP/IP event ID returns nullopt");
		meta.eventId = c_tcpipEventIdTransportDrop;
		Check(
		    !CaptureTcpipEventFromProperties(meta, TcpipPropertyReader{}, clockRef).has_value(),
		    "Null TcpipPropertyReader returns nullopt");
	}
}

void
TestTcpipDiscardReasonOutOfRangeDoesNotTruncate()
{
	const auto makeTransportDropRecord = [](int reasonValue, std::wstring rawReason) -> TcpipEventRecord
	{
		return TcpipEventRecord{
		    .providerGuid = {},
		    .eventId = c_tcpipEventIdTransportDrop,
		    .eventVersion = 1,
		    .rawTimeStamp = 0,
		    .clockType = c_etwClockTypeQpc,
		    .utcTimeStamp = {},
		    .processId = 0,
		    .threadId = 0,
		    .kind = TcpipEventRecord::Kind::TransportDrop,
		    .protocol = {.state = TcpipEventField::State::Present, .rawValue = L"6"},
		    .protocolValue = 6,
		    .addressFamily = {.state = TcpipEventField::State::Present, .rawValue = L"2"},
		    .addressFamilyValue = static_cast<uint16_t>(AF_INET),
		    .direction = {.state = TcpipEventField::State::Present, .rawValue = L"Inbound"},
		    .localSockAddr = {.state = TcpipEventField::State::Present, .rawValue = L"192.0.2.10:443"},
		    .remoteSockAddr = {.state = TcpipEventField::State::Present, .rawValue = L"198.51.100.20:54321"},
		    .sourceAddress = {},
		    .destinationAddress = {},
		    .isNonIpPacket = false,
		    .ifIndex = {},
		    .interfaceName = {},
		    .reason = {.state = TcpipEventField::State::Present, .rawValue = std::move(rawReason)},
		    .reasonValue = reasonValue};
	};

	const auto makeNetworkDropRecord = [](int reasonValue, std::wstring rawReason) -> TcpipEventRecord
	{
		return TcpipEventRecord{
		    .providerGuid = {},
		    .eventId = c_tcpipEventIdNetworkDrop,
		    .eventVersion = 1,
		    .rawTimeStamp = 0,
		    .clockType = c_etwClockTypeQpc,
		    .utcTimeStamp = {},
		    .processId = 0,
		    .threadId = 0,
		    .kind = TcpipEventRecord::Kind::NetworkDrop,
		    .protocol = {.state = TcpipEventField::State::Present, .rawValue = L"1"},
		    .protocolValue = 1,
		    .addressFamily = {.state = TcpipEventField::State::Present, .rawValue = L"2"},
		    .addressFamilyValue = static_cast<uint16_t>(AF_INET),
		    .direction = {.state = TcpipEventField::State::Present, .rawValue = L"1"},
		    .localSockAddr = {},
		    .remoteSockAddr = {},
		    .sourceAddress = {.state = TcpipEventField::State::Present, .rawValue = L"198.51.100.1"},
		    .destinationAddress = {.state = TcpipEventField::State::Present, .rawValue = L"192.0.2.10"},
		    .isNonIpPacket = false,
		    .ifIndex = {.state = TcpipEventField::State::Present, .rawValue = L"12"},
		    .interfaceName = {},
		    .reason = {.state = TcpipEventField::State::Present, .rawValue = std::move(rawReason)},
		    .reasonValue = reasonValue};
	};

	const auto makeFramingDropRecord = [](int reasonValue, std::wstring rawReason) -> TcpipEventRecord
	{
		return TcpipEventRecord{
		    .providerGuid = {},
		    .eventId = c_tcpipEventIdFramingDrop,
		    .eventVersion = 1,
		    .rawTimeStamp = 0,
		    .clockType = c_etwClockTypeQpc,
		    .utcTimeStamp = {},
		    .processId = 0,
		    .threadId = 0,
		    .kind = TcpipEventRecord::Kind::FramingDrop,
		    .protocol = {},
		    .protocolValue = std::nullopt,
		    .addressFamily = {.state = TcpipEventField::State::Present, .rawValue = L"2"},
		    .addressFamilyValue = static_cast<uint16_t>(AF_INET),
		    .direction = {.state = TcpipEventField::State::Present, .rawValue = L"1"},
		    .localSockAddr = {},
		    .remoteSockAddr = {},
		    .sourceAddress = {},
		    .destinationAddress = {},
		    .isNonIpPacket = false,
		    .ifIndex = {},
		    .interfaceName = {.state = TcpipEventField::State::Present, .rawValue = L"Ethernet0"},
		    .reason = {.state = TcpipEventField::State::Present, .rawValue = std::move(rawReason)},
		    .reasonValue = reasonValue};
	};

	// TransportDrop: reasonValue = 256 (and 257) must not truncate mod 256 to 0 (InetDiscardSourceUnspecified) or 1
	{
		const std::wstring rendered256 = RenderTcpipEventConsole(makeTransportDropRecord(256, L"256"));
		Check(
		    rendered256.find(L"Unknown InetDiscardReason") != std::wstring::npos &&
		        rendered256.find(L"InetDiscardSourceUnspecified") == std::wstring::npos,
		    "TCP/IP TransportDrop reasonValue=256 renders Unknown InetDiscardReason without uint8_t wrap to 0");
		CheckEqualWString(
		    rendered256,
		    L"\n** TcpipTransportPacketDrops **\n"
		    L"       Protocol TCP (6)\n"
		    L"       AddressFamily IPv4\n"
		    L"       Direction Inbound\n"
		    L"       Local Address 192.0.2.10:443\n"
		    L"       Remote Address 198.51.100.20:54321\n"
		    L"       Reason Unknown InetDiscardReason\n",
		    "TCP/IP TransportDrop reasonValue=256 console output matches golden");

		const std::wstring rendered257 = RenderTcpipEventConsole(makeTransportDropRecord(257, L"257"));
		Check(
		    rendered257.find(L"Unknown InetDiscardReason") != std::wstring::npos &&
		        rendered257.find(L"InetDiscardDestinationMulticast") == std::wstring::npos,
		    "TCP/IP TransportDrop reasonValue=257 renders Unknown InetDiscardReason without uint8_t wrap to 1");
	}

	// NetworkDrop: reasonValue = 65536 and 65537 must not truncate mod 65536 to 0 or 1 (IpDiscardBadSourceAddress)
	{
		const std::wstring rendered65536 = RenderTcpipEventConsole(makeNetworkDropRecord(65536, L"65536"));
		Check(
		    rendered65536.find(L"<unknown IpDiscardReason>") != std::wstring::npos,
		    "TCP/IP NetworkDrop reasonValue=65536 renders <unknown IpDiscardReason>");
		CheckEqualWString(
		    rendered65536,
		    L"\n** TcpipNetworkPacketDrops **\n"
		    L"       Protocol ICMP (1)\n"
		    L"       AddressFamily IPv4\n"
		    L"       Direction Inbound\n"
		    L"       Source Address 198.51.100.1\n"
		    L"       Destination Address 192.0.2.10\n"
		    L"       Reason <unknown IpDiscardReason>\n"
		    L"       IfIndex 12\n",
		    "TCP/IP NetworkDrop reasonValue=65536 console output matches golden");

		const std::wstring rendered65537 = RenderTcpipEventConsole(makeNetworkDropRecord(65537, L"65537"));
		Check(
		    rendered65537.find(L"<unknown IpDiscardReason>") != std::wstring::npos &&
		        rendered65537.find(L"IpDiscardBadSourceAddress") == std::wstring::npos,
		    "TCP/IP NetworkDrop reasonValue=65537 renders <unknown IpDiscardReason> without uint16_t wrap to 1");
		CheckEqualWString(
		    rendered65537,
		    L"\n** TcpipNetworkPacketDrops **\n"
		    L"       Protocol ICMP (1)\n"
		    L"       AddressFamily IPv4\n"
		    L"       Direction Inbound\n"
		    L"       Source Address 198.51.100.1\n"
		    L"       Destination Address 192.0.2.10\n"
		    L"       Reason <unknown IpDiscardReason>\n"
		    L"       IfIndex 12\n",
		    "TCP/IP NetworkDrop reasonValue=65537 console output matches golden");
	}

	// FramingDrop: reasonValue = 256 and 257 must not truncate mod 256 to 0 or 1 (FlDiscardLoopbackPacket)
	{
		const std::wstring rendered256 = RenderTcpipEventConsole(makeFramingDropRecord(256, L"256"));
		Check(
		    rendered256.find(L"<unknown FlDiscardReason>") != std::wstring::npos,
		    "TCP/IP FramingDrop reasonValue=256 renders <unknown FlDiscardReason>");
		CheckEqualWString(
		    rendered256,
		    L"\n** TcpipFramingPacketDrops **\n"
		    L"       AddressFamily IPv4\n"
		    L"       Direction Inbound\n"
		    L"       Interface Ethernet0\n"
		    L"       Reason <unknown FlDiscardReason>\n",
		    "TCP/IP FramingDrop reasonValue=256 console output matches golden");

		const std::wstring rendered257 = RenderTcpipEventConsole(makeFramingDropRecord(257, L"257"));
		Check(
		    rendered257.find(L"<unknown FlDiscardReason>") != std::wstring::npos &&
		        rendered257.find(L"FlDiscardLoopbackPacket") == std::wstring::npos,
		    "TCP/IP FramingDrop reasonValue=257 renders <unknown FlDiscardReason> without uint8_t wrap to 1");
		CheckEqualWString(
		    rendered257,
		    L"\n** TcpipFramingPacketDrops **\n"
		    L"       AddressFamily IPv4\n"
		    L"       Direction Inbound\n"
		    L"       Interface Ethernet0\n"
		    L"       Reason <unknown FlDiscardReason>\n",
		    "TCP/IP FramingDrop reasonValue=257 console output matches golden");
	}

	// End-to-end CaptureTcpipEventFromProperties -> RenderTcpipEventConsole for out-of-range ETW Reason strings
	{
		const auto clockRef = MakeTestClockRef();
		const auto alwaysLocal = [](const wil::network::socket_address&) -> bool
		{
			return true;
		};

		const TcpipEventMetadata transportMeta{
		    .providerGuid = {},
		    .eventId = c_tcpipEventIdTransportDrop,
		    .eventVersion = 1,
		    .rawTimeStamp = clockRef.qpcCounter,
		    .clockType = c_etwClockTypeQpc,
		    .processId = 0,
		    .threadId = 0};
		const auto transportCaptured = CaptureTcpipEventFromProperties(
		    transportMeta,
		    MakeMapReader(
		        {{L"IPTransportProtocol", L"6"},
		         {L"Reason", L"256"},
		         {L"LocalSockAddr", L"192.0.2.10:443"},
		         {L"RemoteSockAddr", L"198.51.100.20:54321"}}),
		    clockRef,
		    alwaysLocal);
		Check(
		    transportCaptured.has_value() && transportCaptured.value().reasonValue.has_value() &&
		        transportCaptured.value().reasonValue.value() == 256 &&
		        RenderTcpipEventConsole(transportCaptured.value()).find(L"Unknown InetDiscardReason") !=
		            std::wstring::npos,
		    "CaptureTcpipEventFromProperties 1214 Reason=256 preserves 256 and renders Unknown InetDiscardReason");

		const TcpipEventMetadata networkMeta{
		    .providerGuid = {},
		    .eventId = c_tcpipEventIdNetworkDrop,
		    .eventVersion = 1,
		    .rawTimeStamp = clockRef.qpcCounter,
		    .clockType = c_etwClockTypeQpc,
		    .processId = 0,
		    .threadId = 0};
		const auto networkCaptured = CaptureTcpipEventFromProperties(
		    networkMeta,
		    MakeMapReader(
		        {{L"IPTransportProtocol", L"1"},
		         {L"AddressFamily", L"2"},
		         {L"Reason", L"65537"},
		         {L"PathDirection", L"1"},
		         {L"Source IPv4 Address", L"198.51.100.1"},
		         {L"Dest IPv4 Address", L"192.0.2.10"},
		         {L"IfIndex", L"12"}}),
		    clockRef);
		Check(
		    networkCaptured.has_value() && networkCaptured.value().reasonValue.has_value() &&
		        networkCaptured.value().reasonValue.value() == 65537 &&
		        RenderTcpipEventConsole(networkCaptured.value()).find(L"<unknown IpDiscardReason>") !=
		            std::wstring::npos,
		    "CaptureTcpipEventFromProperties 1215 Reason=65537 preserves 65537 and renders <unknown IpDiscardReason>");

		const TcpipEventMetadata framingMeta{
		    .providerGuid = {},
		    .eventId = c_tcpipEventIdFramingDrop,
		    .eventVersion = 1,
		    .rawTimeStamp = clockRef.qpcCounter,
		    .clockType = c_etwClockTypeQpc,
		    .processId = 0,
		    .threadId = 0};
		const auto framingCaptured = CaptureTcpipEventFromProperties(
		    framingMeta,
		    MakeMapReader(
		        {{L"PathDirection", L"1"},
		         {L"AddressFamily", L"2"},
		         {L"Reason", L"257"},
		         {L"Interface", L"Ethernet0"}}),
		    clockRef);
		Check(
		    framingCaptured.has_value() && framingCaptured.value().reasonValue.has_value() &&
		        framingCaptured.value().reasonValue.value() == 257 &&
		        RenderTcpipEventConsole(framingCaptured.value()).find(L"<unknown FlDiscardReason>") !=
		            std::wstring::npos,
		    "CaptureTcpipEventFromProperties 1478 Reason=257 preserves 257 and renders <unknown FlDiscardReason>");
	}
}

void
TestTcpipEventsLostDiagnostic()
{
	// 1. Query returns std::optional<ULONG>{42} -> enqueues EventDiagnostic with EtwEventsLost, count 42
	{
		std::mutex mutex;
		std::vector<EventItem> written;
		EventSink sink{
		    [&mutex, &written](const EventItem& item) -> HRESULT
		    {
			    std::scoped_lock lock{mutex};
			    written.push_back(item);
			    return S_OK;
		    },
		    16,
		    100};

		std::wstring observedSession;
		EmitTcpipEventsLostDiagnosticIfAny(
		    sink,
		    L"Test-TCPIP-Session",
		    [&observedSession](PCWSTR sessionName) -> std::optional<ULONG>
		    {
			    if (sessionName != nullptr)
			    {
				    observedSession = sessionName;
			    }
			    return ULONG{42};
		    });

		const auto stopResult = sink.Stop();
		Check(
		    observedSession == L"Test-TCPIP-Session" && stopResult.writerQuiesced && !sink.HasWriterFailed() &&
		        SUCCEEDED(stopResult.stats.writerError) && stopResult.stats.diagnosticsWritten == 1 &&
		        written.size() == 1,
		    "EmitTcpipEventsLostDiagnosticIfAny(42) enqueues exactly one diagnostic without failing capture");
		if (written.size() == 1)
		{
			const auto* diag = std::get_if<EventDiagnostic>(&written[0].payload);
			Check(
			    diag != nullptr && diag->code == EventDiagnosticCode::EtwEventsLost && diag->count == 42,
			    "EmitTcpipEventsLostDiagnosticIfAny(42) populates EtwEventsLost and count == 42");
			if (diag != nullptr)
			{
				CheckEqualWString(
				    RenderEventDiagnosticConsole(*diag),
				    L"[FwDiagnose] ETW session 'Test-TCPIP-Session' lost 42 event(s)\n",
				    "EmitTcpipEventsLostDiagnosticIfAny(42) renders expected console diagnostic");
			}
		}
	}

	// 2. Query returns std::optional<ULONG>{0} -> emits NO diagnostic
	{
		std::atomic<size_t> writeCount{0};
		EventSink sink{
		    [&writeCount](const EventItem&) -> HRESULT
		    {
			    writeCount.fetch_add(1, std::memory_order_relaxed);
			    return S_OK;
		    },
		    16,
		    100};

		EmitTcpipEventsLostDiagnosticIfAny(
		    sink,
		    c_tcpipTraceSessionName,
		    [](PCWSTR) -> std::optional<ULONG>
		    {
			    return ULONG{0};
		    });

		const auto stopResult = sink.Stop();
		Check(
		    stopResult.writerQuiesced && !sink.HasWriterFailed() && SUCCEEDED(stopResult.stats.writerError) &&
		        stopResult.stats.diagnosticsWritten == 0 && writeCount.load(std::memory_order_relaxed) == 0,
		    "EmitTcpipEventsLostDiagnosticIfAny(0) emits no diagnostic");
	}

	// 3. Query returns std::nullopt (query error / unavailable) -> emits NO diagnostic and does NOT fail capture
	{
		std::atomic<size_t> writeCount{0};
		EventSink sink{
		    [&writeCount](const EventItem&) -> HRESULT
		    {
			    writeCount.fetch_add(1, std::memory_order_relaxed);
			    return S_OK;
		    },
		    16,
		    100};

		EmitTcpipEventsLostDiagnosticIfAny(
		    sink,
		    c_tcpipTraceSessionName,
		    [](PCWSTR) -> std::optional<ULONG>
		    {
			    return std::nullopt;
		    });

		const auto stopResult = sink.Stop();
		Check(
		    stopResult.writerQuiesced && !sink.HasWriterFailed() && SUCCEEDED(stopResult.stats.writerError) &&
		        stopResult.stats.diagnosticsWritten == 0 && writeCount.load(std::memory_order_relaxed) == 0,
		    "EmitTcpipEventsLostDiagnosticIfAny(nullopt) emits no diagnostic and does not fail capture");
	}

	// 4. Throwing queryFn and empty queryFn are safe no-ops; null/empty sessionName uses default session name
	{
		std::mutex mutex;
		std::vector<EventItem> written;
		EventSink sink{
		    [&mutex, &written](const EventItem& item) -> HRESULT
		    {
			    std::scoped_lock lock{mutex};
			    written.push_back(item);
			    return S_OK;
		    },
		    16,
		    100};

		EmitTcpipEventsLostDiagnosticIfAny(sink, c_tcpipTraceSessionName, TcpipEventsLostQueryFn{});
		EmitTcpipEventsLostDiagnosticIfAny(
		    sink,
		    c_tcpipTraceSessionName,
		    [](PCWSTR) -> std::optional<ULONG>
		    {
			    throw std::runtime_error("ControlTraceW fault");
		    });
		EmitTcpipEventsLostDiagnosticIfAny(
		    sink,
		    nullptr,
		    [](PCWSTR) -> std::optional<ULONG>
		    {
			    return ULONG{5};
		    });

		const auto stopResult = sink.Stop();
		Check(
		    stopResult.writerQuiesced && !sink.HasWriterFailed() && SUCCEEDED(stopResult.stats.writerError) &&
		        stopResult.stats.diagnosticsWritten == 1 && written.size() == 1,
		    "EmitTcpipEventsLostDiagnosticIfAny handles empty/throwing queryFn and falls back to default session name");
		if (written.size() == 1)
		{
			const auto* diag = std::get_if<EventDiagnostic>(&written[0].payload);
			Check(
			    diag != nullptr && RenderEventDiagnosticConsole(*diag) ==
			                           L"[FwDiagnose] ETW session 'FwDiagnose-TCPIP' lost 5 event(s)\n",
			    "EmitTcpipEventsLostDiagnosticIfAny null sessionName renders default FwDiagnose-TCPIP name");
		}
	}
}

void
TestIsLocalUnicastAddressFromTable()
{
	SOCKADDR_INET v4LocalRaw{};
	v4LocalRaw.Ipv4.sin_family = AF_INET;
	v4LocalRaw.Ipv4.sin_addr.S_un.S_un_b = {192, 0, 2, 10};

	SOCKADDR_INET v4OtherRaw{};
	v4OtherRaw.Ipv4.sin_family = AF_INET;
	v4OtherRaw.Ipv4.sin_addr.S_un.S_un_b = {192, 0, 2, 99};

	SOCKADDR_INET v6LocalRaw{};
	v6LocalRaw.Ipv6.sin6_family = AF_INET6;
	const std::array<UCHAR, 16> v6LocalBytes{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
	std::memcpy(v6LocalRaw.Ipv6.sin6_addr.u.Byte, v6LocalBytes.data(), v6LocalBytes.size());

	SOCKADDR_INET v6OtherRaw{};
	v6OtherRaw.Ipv6.sin6_family = AF_INET6;
	const std::array<UCHAR, 16> v6OtherBytes{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99};
	std::memcpy(v6OtherRaw.Ipv6.sin6_addr.u.Byte, v6OtherBytes.data(), v6OtherBytes.size());

	const wil::network::socket_address v4Local{&v4LocalRaw};
	const wil::network::socket_address v4Other{&v4OtherRaw};
	const wil::network::socket_address v6Local{&v6LocalRaw};
	const wil::network::socket_address v6Other{&v6OtherRaw};

	// 1. Query error (e.g. ERROR_NOT_ENOUGH_MEMORY) with nullptr table -> fail-open (returns true)
	Check(
	    IsLocalUnicastAddressFromTable(v4Other, nullptr, ERROR_NOT_ENOUGH_MEMORY),
	    "IsLocalUnicastAddressFromTable fails open on ERROR_NOT_ENOUGH_MEMORY with null table");
	Check(
	    IsLocalUnicastAddressFromTable(v6Other, nullptr, ERROR_ACCESS_DENIED),
	    "IsLocalUnicastAddressFromTable fails open on ERROR_ACCESS_DENIED with null table");

	// 2. NO_ERROR with nullptr table -> fail-open (returns true)
	Check(
	    IsLocalUnicastAddressFromTable(v4Other, nullptr, NO_ERROR),
	    "IsLocalUnicastAddressFromTable fails open on NO_ERROR with null table");

	// 3. Populated MIB_UNICASTIPADDRESS_TABLE with matching and non-matching IPv4 & IPv6 addresses
	alignas(MIB_UNICASTIPADDRESS_TABLE)
	    std::array<std::byte, offsetof(MIB_UNICASTIPADDRESS_TABLE, Table) + 2 * sizeof(MIB_UNICASTIPADDRESS_ROW)>
	        tableStorage{};
	auto* table = reinterpret_cast<MIB_UNICASTIPADDRESS_TABLE*>(tableStorage.data());
	table->NumEntries = 2;
	MIB_UNICASTIPADDRESS_ROW* rows = table->Table;
	rows[0].Address = v4LocalRaw;
	rows[1].Address = v6LocalRaw;

	Check(
	    IsLocalUnicastAddressFromTable(v4Local, table, NO_ERROR),
	    "IsLocalUnicastAddressFromTable matches present IPv4 address");
	Check(
	    !IsLocalUnicastAddressFromTable(v4Other, table, NO_ERROR),
	    "IsLocalUnicastAddressFromTable rejects absent IPv4 address");
	Check(
	    IsLocalUnicastAddressFromTable(v6Local, table, NO_ERROR),
	    "IsLocalUnicastAddressFromTable matches present IPv6 address");
	Check(
	    !IsLocalUnicastAddressFromTable(v6Other, table, NO_ERROR),
	    "IsLocalUnicastAddressFromTable rejects absent IPv6 address");

	// 4. Query error even with a non-null table -> fail-open (returns true)
	Check(
	    IsLocalUnicastAddressFromTable(v4Other, table, ERROR_NOT_ENOUGH_MEMORY),
	    "IsLocalUnicastAddressFromTable fails open on non-NO_ERROR even with non-null table");

	// 5. Empty table (NumEntries == 0) with NO_ERROR -> returns false
	MIB_UNICASTIPADDRESS_TABLE emptyTable{};
	emptyTable.NumEntries = 0;
	Check(
	    !IsLocalUnicastAddressFromTable(v4Local, &emptyTable, NO_ERROR),
	    "IsLocalUnicastAddressFromTable returns false for empty table when queryError == NO_ERROR");
}

// ============================================================================
// Section D: EventSink concurrency, backpressure, sequence monotonicity, failures
// ============================================================================

WfpEventRecord
MakeSynthWfpItem(UINT32 spi)
{
	WfpEventRecord rec{};
	rec.type = FWPM_NET_EVENT_TYPE_LPM_PACKET_ARRIVAL;
	rec.details = WfpLpmPacketArrivalDetail{spi};
	return rec;
}

void
TestEventSinkTwoProducersMonotonicSequences()
{
	std::mutex receivedMutex;
	std::vector<std::pair<uint64_t, UINT32>> received;
	received.reserve(200);

	EventSink sink{
	    [&receivedMutex, &received](const EventItem& item) -> HRESULT
	    {
		    const auto* wfp = std::get_if<WfpEventRecord>(&item.payload);
		    if (wfp == nullptr)
		    {
			    return E_UNEXPECTED;
		    }
		    const auto* lpm = std::get_if<WfpLpmPacketArrivalDetail>(&wfp->details);
		    if (lpm == nullptr)
		    {
			    return E_UNEXPECTED;
		    }
		    std::scoped_lock lock{receivedMutex};
		    received.emplace_back(item.sequence, lpm->spi);
		    return S_OK;
	    },
	    256,
	    250};

	wil::unique_event startGate;
	startGate.create(wil::EventOptions::ManualReset);

	auto runProducer = [&sink, &startGate](UINT32 baseSpi, int& acceptedCount)
	{
		WaitForSingleObject(startGate.get(), INFINITE);
		for (UINT32 i = 0; i < 100; ++i)
		{
			if (sink.Enqueue(MakeSynthWfpItem(baseSpi + i)))
			{
				++acceptedCount;
			}
		}
	};

	int accepted1 = 0;
	int accepted2 = 0;
	std::thread t1(runProducer, 1000U, std::ref(accepted1));
	std::thread t2(runProducer, 2000U, std::ref(accepted2));
	SetEvent(startGate.get());
	t1.join();
	t2.join();

	const auto stopResult = sink.Stop();
	Check(
	    stopResult.writerQuiesced && accepted1 == 100 && accepted2 == 100 && stopResult.stats.enqueued == 200 &&
	        stopResult.stats.written == 200 && stopResult.stats.dropped == 0 &&
	        stopResult.stats.diagnosticsWritten == 0 && SUCCEEDED(stopResult.stats.writerError),
	    "EventSink 2-producer run writes all 200 items with 0 drops");

	bool monotonic = received.size() == 200;
	std::vector<UINT32> spis;
	spis.reserve(received.size());
	for (size_t i = 0; i < received.size(); ++i)
	{
		if (received[i].first != static_cast<uint64_t>(i + 1))
		{
			monotonic = false;
		}
		spis.push_back(received[i].second);
	}
	std::sort(spis.begin(), spis.end());
	const bool uniqueAll200 = spis.size() == 200 && std::unique(spis.begin(), spis.end()) == spis.end() &&
	                          spis.front() == 1000U && spis.back() == 2099U;
	Check(
	    monotonic && uniqueAll200,
	    "EventSink 2-producer items have strictly monotonic gapless sequences 1..200 and all 200 distinct payloads");
}

void
TestEventSinkBackpressureAndDropDiagnostics()
{
	for (const size_t capacity : {size_t{1}, size_t{4}})
	{
		wil::unique_event firstItemEntered;
		firstItemEntered.create(wil::EventOptions::ManualReset);
		wil::unique_event releaseWriter;
		releaseWriter.create(wil::EventOptions::ManualReset);
		wil::unique_event initialBatchDrained;
		initialBatchDrained.create(wil::EventOptions::ManualReset);

		struct RecordedEntry
		{
			uint64_t sequence{0};
			bool isDiag{false};
			uint64_t diagCount{0};
			std::optional<uint64_t> diagGap;
			UINT32 spi{0};
		};
		std::mutex mutex;
		std::vector<RecordedEntry> entries;
		const size_t initialTotal = 1 + capacity;

		EventSink sink{
		    [&](const EventItem& item) -> HRESULT
		    {
			    RecordedEntry entry{};
			    entry.sequence = item.sequence;
			    if (const auto* diag = std::get_if<EventDiagnostic>(&item.payload))
			    {
				    entry.isDiag = true;
				    entry.diagCount = diag->count;
				    entry.diagGap = diag->firstDroppedSequenceGap;
			    }
			    else if (const auto* wfp = std::get_if<WfpEventRecord>(&item.payload))
			    {
				    entry.spi = std::get<WfpLpmPacketArrivalDetail>(wfp->details).spi;
			    }

			    size_t countNow = 0;
			    {
				    std::scoped_lock lock{mutex};
				    entries.push_back(entry);
				    countNow = entries.size();
			    }

			    if (countNow == 1)
			    {
				    SetEvent(firstItemEntered.get());
				    WaitForSingleObject(releaseWriter.get(), INFINITE);
			    }
			    if (countNow == initialTotal)
			    {
				    SetEvent(initialBatchDrained.get());
			    }
			    return S_OK;
		    },
		    capacity,
		    20};

		// Item #1 enters writer and blocks
		Check(sink.Enqueue(MakeSynthWfpItem(1)), "Backpressure item #1 enqueued");
		Check(
		    WaitForSingleObject(firstItemEntered.get(), 2000) == WAIT_OBJECT_0,
		    "Backpressure writer entered item #1");

		// Fill queue to exact capacity
		bool filledOk = true;
		for (size_t i = 0; i < capacity; ++i)
		{
			if (!sink.Enqueue(MakeSynthWfpItem(static_cast<UINT32>(2 + i))))
			{
				filledOk = false;
			}
		}
		Check(filledOk, "Backpressure filled queue to exact capacity");

		// Attempt 5 more pushes while full -> all 5 must be dropped (queue size never exceeds capacity)
		int droppedNow = 0;
		for (int i = 0; i < 5; ++i)
		{
			if (!sink.Enqueue(MakeSynthWfpItem(static_cast<UINT32>(100 + i))))
			{
				++droppedNow;
			}
		}
		const auto midStats = sink.GetStats();
		Check(
		    droppedNow == 5 && midStats.enqueued == initialTotal && midStats.dropped == 5,
		    "Backpressure drops 5 pushes and never exceeds queue capacity");

		// Release writer, wait for initial items to drain, then enqueue one post-drop event
		SetEvent(releaseWriter.get());
		Check(
		    WaitForSingleObject(initialBatchDrained.get(), 2000) == WAIT_OBJECT_0,
		    "Backpressure initial batch drained");
		Check(sink.Enqueue(MakeSynthWfpItem(999)), "Backpressure post-drop item enqueued");

		const auto stopResult = sink.Stop();
		Check(
		    stopResult.writerQuiesced && stopResult.stats.dropped == 5 && stopResult.stats.diagnosticsWritten == 1 &&
		        stopResult.stats.written == initialTotal + 1,
		    "Backpressure stats report exact written, dropped, and diagnostic counts");

		// Verify strict monotonic sequences 1..N and events_dropped immediately before post-drop item (spi 999)
		const size_t expectedEntries = initialTotal + 2; // initial + 1 diag + 1 post-drop item
		bool seqMonotonic = entries.size() == expectedEntries;
		for (size_t i = 0; i < entries.size(); ++i)
		{
			if (entries[i].sequence != static_cast<uint64_t>(i + 1))
			{
				seqMonotonic = false;
			}
		}
		Check(seqMonotonic, "Backpressure sequences are strictly monotonic 1..N without drop gaps");
		if (entries.size() == expectedEntries)
		{
			const auto& diagEntry = entries[initialTotal];
			const auto& postDropEntry = entries[initialTotal + 1];
			Check(
			    diagEntry.isDiag && diagEntry.diagCount == 5 && diagEntry.diagGap.has_value() &&
			        diagEntry.diagGap.value() == diagEntry.sequence && !postDropEntry.isDiag &&
			        postDropEntry.spi == 999 && postDropEntry.sequence == diagEntry.sequence + 1,
			    "Backpressure emits events_dropped diagnostic immediately before next accepted item");
		}
	}

	// RenderEventDiagnosticConsole checks
	{
		EventDiagnostic d1{};
		d1.code = EventDiagnosticCode::EventsDropped;
		d1.count = 7;
		CheckEqualWString(
		    RenderEventDiagnosticConsole(d1),
		    L"[FwDiagnose] Dropped 7 event(s) because the event queue was full\n",
		    "RenderEventDiagnosticConsole default EventsDropped message");

		EventDiagnostic d2{};
		d2.code = EventDiagnosticCode::EtwEventsLost;
		d2.count = 3;
		CheckEqualWString(
		    RenderEventDiagnosticConsole(d2),
		    L"[FwDiagnose] ETW session lost 3 event(s)\n",
		    "RenderEventDiagnosticConsole default EtwEventsLost message");

		EventDiagnostic d3{};
		d3.code = EventDiagnosticCode::WriterFailed;
		d3.error = HRESULT_FROM_WIN32(ERROR_DISK_FULL);
		CheckEqualWString(
		    RenderEventDiagnosticConsole(d3),
		    L"[FwDiagnose] Event writer failed (0x80070070)\n",
		    "RenderEventDiagnosticConsole default WriterFailed message");

		EventDiagnostic d4{};
		d4.code = EventDiagnosticCode::CaptureCallbackError;
		d4.message = L"custom message";
		CheckEqualWString(
		    RenderEventDiagnosticConsole(d4),
		    L"[FwDiagnose] custom message\n",
		    "RenderEventDiagnosticConsole uses explicit diagnostic message");
	}
}

void
TestEventSinkTailDropsOnStop()
{
	wil::unique_event firstEntered;
	firstEntered.create(wil::EventOptions::ManualReset);
	wil::unique_event releaseWriter;
	releaseWriter.create(wil::EventOptions::ManualReset);

	std::mutex mutex;
	std::vector<EventItem> written;

	EventSink sink{
	    [&](const EventItem& item) -> HRESULT
	    {
		    size_t n = 0;
		    {
			    std::scoped_lock lock{mutex};
			    written.push_back(item);
			    n = written.size();
		    }
		    if (n == 1)
		    {
			    SetEvent(firstEntered.get());
			    WaitForSingleObject(releaseWriter.get(), INFINITE);
		    }
		    return S_OK;
	    },
	    1,
	    15};

	Check(sink.Enqueue(MakeSynthWfpItem(1)), "TailDrop item #1 enqueued");
	Check(WaitForSingleObject(firstEntered.get(), 2000) == WAIT_OBJECT_0, "TailDrop writer entered item #1");
	Check(sink.Enqueue(MakeSynthWfpItem(2)), "TailDrop item #2 fills capacity 1");

	// Drop 3 items with NO subsequent accepted enqueue before Stop()
	Check(!sink.Enqueue(MakeSynthWfpItem(3)), "TailDrop drop #1");
	Check(!sink.Enqueue(MakeSynthWfpItem(4)), "TailDrop drop #2");
	Check(!sink.Enqueue(MakeSynthWfpItem(5)), "TailDrop drop #3");

	SetEvent(releaseWriter.get());
	const auto stopResult = sink.Stop();

	Check(
	    stopResult.writerQuiesced && stopResult.stats.written == 2 && stopResult.stats.dropped == 3 &&
	        stopResult.stats.diagnosticsWritten == 1 && written.size() == 3,
	    "TailDrop Stop() drains trailing events_dropped diagnostic");
	if (written.size() == 3)
	{
		const auto* diag = std::get_if<EventDiagnostic>(&written[2].payload);
		Check(
		    written[0].sequence == 1 && written[1].sequence == 2 && written[2].sequence == 3 && diag != nullptr &&
		        diag->code == EventDiagnosticCode::EventsDropped && diag->count == 3,
		    "TailDrop trailing diagnostic has sequence 3 and exact count 3");
	}
}

void
TestEventSinkStopWakesBlockedProducer()
{
	wil::unique_event firstEntered;
	firstEntered.create(wil::EventOptions::ManualReset);
	wil::unique_event releaseWriter;
	releaseWriter.create(wil::EventOptions::ManualReset);
	wil::unique_event producerStarting;
	producerStarting.create(wil::EventOptions::ManualReset);

	EventSink sink{
	    [&](const EventItem&) -> HRESULT
	    {
		    SetEvent(firstEntered.get());
		    WaitForSingleObject(releaseWriter.get(), INFINITE);
		    return S_OK;
	    },
	    1,
	    2000};

	Check(sink.Enqueue(MakeSynthWfpItem(1)), "WakeStop item #1 enqueued");
	Check(WaitForSingleObject(firstEntered.get(), 2000) == WAIT_OBJECT_0, "WakeStop writer blocked on item #1");
	Check(sink.Enqueue(MakeSynthWfpItem(2)), "WakeStop item #2 fills queue");

	bool producerResult = true;
	long long producerElapsedMs = 0;
	std::thread producer(
	    [&]()
	    {
		    SetEvent(producerStarting.get());
		    const auto t0 = std::chrono::steady_clock::now();
		    producerResult = sink.Enqueue(MakeSynthWfpItem(3));
		    const auto t1 = std::chrono::steady_clock::now();
		    producerElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
		    // Once Stop() has woken the blocked producer, release the writer so Stop() can join cleanly.
		    SetEvent(releaseWriter.get());
	    });

	Check(WaitForSingleObject(producerStarting.get(), 2000) == WAIT_OBJECT_0, "WakeStop producer started");
	Sleep(40); // let producer park in notFullCv.wait_for(2000ms)

	const auto stopResult = sink.Stop();
	producer.join();

	Check(
	    !producerResult && producerElapsedMs < 500 && stopResult.writerQuiesced,
	    "EventSink::Stop wakes producer blocked on full queue well under blockTimeoutMs (2000ms)");
}

void
TestEventSinkWriterFailureDiskFull()
{
	wil::unique_event firstEntered;
	firstEntered.create(wil::EventOptions::ManualReset);
	wil::unique_event triggerFailure;
	triggerFailure.create(wil::EventOptions::ManualReset);
	wil::unique_event producerStarting;
	producerStarting.create(wil::EventOptions::ManualReset);
	wil::unique_event callbackInvoked;
	callbackInvoked.create(wil::EventOptions::ManualReset);

	std::atomic<HRESULT> callbackHr{S_OK};
	const HRESULT diskFullHr = HRESULT_FROM_WIN32(ERROR_DISK_FULL);

	EventSink sink{
	    [&](const EventItem&) -> HRESULT
	    {
		    SetEvent(firstEntered.get());
		    WaitForSingleObject(triggerFailure.get(), INFINITE);
		    return diskFullHr;
	    },
	    1,
	    2000,
	    [&](HRESULT hr) noexcept
	    {
		    callbackHr.store(hr, std::memory_order_release);
		    SetEvent(callbackInvoked.get());
	    }};

	Check(sink.Enqueue(MakeSynthWfpItem(1)), "WriterFail item #1 enqueued");
	Check(WaitForSingleObject(firstEntered.get(), 2000) == WAIT_OBJECT_0, "WriterFail writer entered item #1");
	Check(sink.Enqueue(MakeSynthWfpItem(2)), "WriterFail item #2 fills queue");

	bool blockedProducerResult = true;
	long long blockedProducerMs = 0;
	std::thread producer(
	    [&]()
	    {
		    SetEvent(producerStarting.get());
		    const auto t0 = std::chrono::steady_clock::now();
		    blockedProducerResult = sink.Enqueue(MakeSynthWfpItem(3));
		    const auto t1 = std::chrono::steady_clock::now();
		    blockedProducerMs = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
	    });

	Check(WaitForSingleObject(producerStarting.get(), 2000) == WAIT_OBJECT_0, "WriterFail producer started");
	Sleep(40); // let producer park on full queue

	SetEvent(triggerFailure.get());
	producer.join();

	Check(
	    WaitForSingleObject(callbackInvoked.get(), 2000) == WAIT_OBJECT_0 &&
	        callbackHr.load(std::memory_order_acquire) == diskFullHr,
	    "WriterFail invokes onWriterFailed with ERROR_DISK_FULL HRESULT");
	Check(
	    !blockedProducerResult && blockedProducerMs < 500 && sink.HasWriterFailed(),
	    "WriterFail wakes blocked producer immediately and marks sink failed");

	const auto postFailStart = std::chrono::steady_clock::now();
	const bool postFailEnqueue = sink.Enqueue(MakeSynthWfpItem(4));
	const auto postFailMs =
	    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - postFailStart).count();
	Check(!postFailEnqueue && postFailMs < 100, "WriterFail rejects subsequent Enqueue immediately");

	const auto stopResult = sink.Stop();
	Check(
	    stopResult.writerQuiesced && stopResult.stats.writerError == diskFullHr,
	    "WriterFail Stop() returns cleanly without hanging and preserves writerError");
}

void
TestEventSinkStopDeadlineExpiredBlockedWriter()
{
	struct SharedSync
	{
		wil::unique_event writerEntered;
		wil::unique_event unblockWriter;
		wil::unique_event writerFinished;

		SharedSync()
		{
			writerEntered.create(wil::EventOptions::ManualReset);
			unblockWriter.create(wil::EventOptions::ManualReset);
			writerFinished.create(wil::EventOptions::ManualReset);
		}
	};

	auto sync = std::make_shared<SharedSync>();
	EventSinkStopResult stopResult{};
	long long stopElapsedMs = 0;

	{
		EventSink sink{
		    [sync](const EventItem&) -> HRESULT
		    {
			    SetEvent(sync->writerEntered.get());
			    WaitForSingleObject(sync->unblockWriter.get(), INFINITE);
			    SetEvent(sync->writerFinished.get());
			    return S_OK;
		    },
		    4,
		    50,
		    {},
		    20};

		Check(sink.Enqueue(MakeSynthWfpItem(1)), "DeadlineExpired item #1 enqueued");
		Check(
		    WaitForSingleObject(sync->writerEntered.get(), 2000) == WAIT_OBJECT_0,
		    "DeadlineExpired writer entered item #1");
		Check(sink.Enqueue(MakeSynthWfpItem(2)), "DeadlineExpired item #2 queued behind blocked writer");
		Check(sink.Enqueue(MakeSynthWfpItem(3)), "DeadlineExpired item #3 queued behind blocked writer");

		const auto t0 = std::chrono::steady_clock::now();
		stopResult = sink.Stop(t0 + std::chrono::milliseconds(150));
		stopElapsedMs =
		    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		// sink is destroyed here while the detached writer thread is STILL blocked inside WriterLoop!
	}

	Check(
	    !stopResult.writerQuiesced && stopElapsedMs >= 100 && stopElapsedMs < 1500,
	    "EventSink::Stop(deadline) returns writerQuiesced == false near 150ms deadline without hanging");

	// Now wake the detached writer thread after EventSink destruction to verify zero use-after-free
	SetEvent(sync->unblockWriter.get());
	Check(
	    WaitForSingleObject(sync->writerFinished.get(), 2000) == WAIT_OBJECT_0,
	    "Detached writer thread wakes and exits cleanly after EventSink destruction (no UAF)");
}

void
TestEventSinkStopFlushMarginAbandonsQueuedItems()
{
	wil::unique_event firstEntered;
	firstEntered.create(wil::EventOptions::ManualReset);
	wil::unique_event releaseFirst;
	releaseFirst.create(wil::EventOptions::ManualReset);

	// flushMarginMs=200ms with Stop(now + 220ms): once the first item returns after 50ms,
	// now + flushMarginMs >= stopDeadline, so WriterLoop cleanly abandons the 2 queued items.
	EventSink sink{
	    [&](const EventItem&) -> HRESULT
	    {
		    SetEvent(firstEntered.get());
		    WaitForSingleObject(releaseFirst.get(), 2000);
		    return S_OK;
	    },
	    4,
	    50,
	    {},
	    200};

	Check(sink.Enqueue(MakeSynthWfpItem(1)), "FlushMargin item #1 enqueued");
	Check(WaitForSingleObject(firstEntered.get(), 2000) == WAIT_OBJECT_0, "FlushMargin writer entered item #1");
	Check(sink.Enqueue(MakeSynthWfpItem(2)), "FlushMargin item #2 queued");
	Check(sink.Enqueue(MakeSynthWfpItem(3)), "FlushMargin item #3 queued");

	std::thread releaser(
	    [&]()
	    {
		    Sleep(50);
		    SetEvent(releaseFirst.get());
	    });

	const auto stopResult = sink.Stop(std::chrono::steady_clock::now() + std::chrono::milliseconds(220));
	releaser.join();

	Check(
	    stopResult.writerQuiesced && stopResult.stats.written == 1 && stopResult.stats.abandonedOnCloseCount == 2,
	    "EventSink::Stop flush margin abandons 2 queued items cleanly with writerQuiesced == true");
}

void
TestEventSinkStopDeadlineExpiredDelayedWriterFailure()
{
	struct SharedSync
	{
		wil::unique_event writerEntered;
		wil::unique_event unblockWriter;
		wil::unique_event writerFinished;
		wil::unique_event writerStateDestroyed;
		std::atomic<int> failureCallbackCount{0};
		std::atomic<bool> callbackDestroyed{false};

		SharedSync()
		{
			writerEntered.create(wil::EventOptions::ManualReset);
			unblockWriter.create(wil::EventOptions::ManualReset);
			writerFinished.create(wil::EventOptions::ManualReset);
			writerStateDestroyed.create(wil::EventOptions::ManualReset);
		}
	};

	const auto runScenario = [](bool throwException, const char* label)
	{
		auto sync = std::make_shared<SharedSync>();
		EventSinkStopResult stopResult{};
		bool callbackDestroyedBeforeStopReturned = false;

		{
			EventCaptureStopper stopper{1000, {}, false};
			auto stopperErrorCallback = stopper.MakeErrorStopCallback();
			auto writerLifetimeToken = std::shared_ptr<void>(
			    nullptr,
			    [sync](void*) noexcept
			    {
				    SetEvent(sync->writerStateDestroyed.get());
			    });
			auto callbackLifetimeToken = std::shared_ptr<void>(
			    nullptr,
			    [sync](void*) noexcept
			    {
				    sync->callbackDestroyed.store(true, std::memory_order_release);
			    });

			EventSink sink{
			    [sync, throwException, token = std::move(writerLifetimeToken)](const EventItem&) -> HRESULT
			    {
				    (void)token;
				    SetEvent(sync->writerEntered.get());
				    WaitForSingleObject(sync->unblockWriter.get(), INFINITE);
				    SetEvent(sync->writerFinished.get());
				    if (throwException)
				    {
					    throw std::runtime_error("delayed detached writer failure");
				    }
				    return HRESULT_FROM_WIN32(ERROR_DISK_FULL);
			    },
			    4,
			    50,
			    [sync,
			     stopperErrorCallback = std::move(stopperErrorCallback),
			     token = std::move(callbackLifetimeToken)](HRESULT hr) noexcept
			    {
				    (void)token;
				    sync->failureCallbackCount.fetch_add(1, std::memory_order_acq_rel);
				    stopperErrorCallback(hr);
			    },
			    20};

			Check(sink.Enqueue(MakeSynthWfpItem(1)), label);
			Check(
			    WaitForSingleObject(sync->writerEntered.get(), 2000) == WAIT_OBJECT_0,
			    "DelayedWriterFailure writer entered item #1");

			const auto t0 = std::chrono::steady_clock::now();
			stopResult = sink.Stop(t0 + std::chrono::milliseconds(150));
			callbackDestroyedBeforeStopReturned = sync->callbackDestroyed.load(std::memory_order_acquire);
			// Both EventSink and EventCaptureStopper are destroyed here while the detached writer is still blocked.
		}

		Check(
		    !stopResult.writerQuiesced && callbackDestroyedBeforeStopReturned &&
		        sync->failureCallbackCount.load(std::memory_order_acquire) == 0,
		    "DelayedWriterFailure Stop(deadline) expires, drops onWriterFailed before returning, and has 0 callbacks");

		// Unblock the detached writer AFTER both EventSink and EventCaptureStopper are destroyed.
		SetEvent(sync->unblockWriter.get());
		Check(
		    WaitForSingleObject(sync->writerFinished.get(), 2000) == WAIT_OBJECT_0,
		    "DelayedWriterFailure detached writer unblocked and produced delayed failure");
		Check(
		    WaitForSingleObject(sync->writerStateDestroyed.get(), 2000) == WAIT_OBJECT_0,
		    "DelayedWriterFailure detached WriterLoop completed MarkWriterFailed and exited cleanly");
		Check(
		    sync->failureCallbackCount.load(std::memory_order_acquire) == 0,
		    "DelayedWriterFailure never invokes onWriterFailed after Stop(deadline) returns");
	};

	runScenario(false, "DelayedWriterFailure (ERROR_DISK_FULL) item #1 enqueued");
	runScenario(true, "DelayedWriterFailure (thrown exception) item #1 enqueued");

	// Also exercise direct stopper.MakeErrorStopCallback() passed straight to EventSink (production wiring)
	{
		auto sync = std::make_shared<SharedSync>();
		EventSinkStopResult stopResult{};
		{
			EventCaptureStopper stopper{1000, {}, false};
			auto writerLifetimeToken = std::shared_ptr<void>(
			    nullptr,
			    [sync](void*) noexcept
			    {
				    SetEvent(sync->writerStateDestroyed.get());
			    });
			EventSink sink{
			    [sync, token = std::move(writerLifetimeToken)](const EventItem&) -> HRESULT
			    {
				    (void)token;
				    SetEvent(sync->writerEntered.get());
				    WaitForSingleObject(sync->unblockWriter.get(), INFINITE);
				    SetEvent(sync->writerFinished.get());
				    return HRESULT_FROM_WIN32(ERROR_DISK_FULL);
			    },
			    4,
			    50,
			    stopper.MakeErrorStopCallback(),
			    20};

			Check(sink.Enqueue(MakeSynthWfpItem(2)), "DelayedWriterFailure direct MakeErrorStopCallback enqueued");
			Check(
			    WaitForSingleObject(sync->writerEntered.get(), 2000) == WAIT_OBJECT_0,
			    "DelayedWriterFailure direct MakeErrorStopCallback writer entered");
			stopResult = sink.Stop(std::chrono::steady_clock::now() + std::chrono::milliseconds(150));
		}

		Check(!stopResult.writerQuiesced, "DelayedWriterFailure direct MakeErrorStopCallback Stop expired");
		SetEvent(sync->unblockWriter.get());
		Check(
		    WaitForSingleObject(sync->writerStateDestroyed.get(), 2000) == WAIT_OBJECT_0,
		    "DelayedWriterFailure direct MakeErrorStopCallback exits cleanly after sink & stopper destruction");
	}
}

void
TestEventCaptureStopperErrorCallbackAfterDestroy()
{
	// 1. Live stopper: MakeErrorStopCallback() requests stop with EventStopReason::Error
	{
		EventCaptureStopper stopper{500, {}, false};
		const auto callback = stopper.MakeErrorStopCallback();
		Check(!stopper.IsStopping(), "ErrorCallback stopper starts running");
		callback(HRESULT_FROM_WIN32(ERROR_DISK_FULL));
		Check(
		    stopper.IsStopping() && stopper.GetStopReason() == EventStopReason::Error && stopper.WaitForStop(0),
		    "MakeErrorStopCallback requests stop with EventStopReason::Error while stopper is alive");
	}

	// 2. Destroyed stopper: invoking saved callback is a safe no-op (weak_ptr expired)
	std::function<void(HRESULT)> detachedCallback;
	{
		EventCaptureStopper stopper{500, {}, false};
		detachedCallback = stopper.MakeErrorStopCallback();
	}
	Check(static_cast<bool>(detachedCallback), "MakeErrorStopCallback returns callable functor");
	detachedCallback(HRESULT_FROM_WIN32(ERROR_DISK_FULL));
	detachedCallback(E_FAIL);
	Check(true, "MakeErrorStopCallback invoked after EventCaptureStopper destruction is a safe no-op");
}

// ============================================================================
// Section E: EventCaptureStopper & RunEventCapture
// ============================================================================

void
TestEventCaptureStopperRegistrationAndInFlightTeardown()
{
	// 1. Registration on construction, deregistration on destruction, and in-flight callback wait
	int addCalls = 0;
	int removeCalls = 0;
	PHANDLER_ROUTINE registeredRoutine = nullptr;

	wil::unique_event callbackDone;
	callbackDone.create(wil::EventOptions::ManualReset);
	std::thread callbackThread;

	{
		EventCaptureStopper stopper{
		    2000,
		    [&](PHANDLER_ROUTINE handler, BOOL add) -> BOOL
		    {
			    if (add != FALSE)
			    {
				    ++addCalls;
				    registeredRoutine = handler;
			    }
			    else
			    {
				    ++removeCalls;
			    }
			    return TRUE;
		    },
		    true};

		Check(
		    stopper.IsHandlerRegistered() && addCalls == 1 && removeCalls == 0 && registeredRoutine != nullptr,
		    "EventCaptureStopper registers handler on construction via injectable registrar");

		// Launch an in-flight CTRL_CLOSE_EVENT callback that blocks on m_finalizedEvent until dtor runs
		callbackThread = std::thread(
		    [registeredRoutine, &callbackDone]()
		    {
			    (void)registeredRoutine(CTRL_CLOSE_EVENT);
			    SetEvent(callbackDone.get());
		    });

		Check(
		    stopper.WaitForStop(2000) && stopper.IsUrgentClosing(),
		    "In-flight StaticConsoleCtrlHandler entered HandleControlEvent and signaled stop");
		// Destructor must deregister handler, signal m_finalizedEvent, and wait for g_inFlightCtrlCallbacks == 0
	}

	Check(
	    removeCalls == 1 && WaitForSingleObject(callbackDone.get(), 2000) == WAIT_OBJECT_0,
	    "EventCaptureStopper destructor deregisters handler and waits for in-flight callback without UAF");
	callbackThread.join();

	// 2. Failed registration does not mark registered or deregister on destruction
	int failedAddCalls = 0;
	int failedRemoveCalls = 0;
	{
		EventCaptureStopper stopper{
		    100,
		    [&](PHANDLER_ROUTINE, BOOL add) -> BOOL
		    {
			    if (add != FALSE)
			    {
				    ++failedAddCalls;
			    }
			    else
			    {
				    ++failedRemoveCalls;
			    }
			    return FALSE;
		    },
		    true};
		Check(!stopper.IsHandlerRegistered(), "Failed registrar leaves IsHandlerRegistered() == false");
	}
	Check(failedAddCalls == 1 && failedRemoveCalls == 0, "Failed registrar does not call deregister on destruction");
}

void
TestEventCaptureStopperSignalsAndEscalation()
{
	// 1. CTRL_C_EVENT -> GracefulStopping, second CTRL_C ignored, unknown ctrlType returns FALSE
	{
		EventCaptureStopper stopper{500, {}, false};
		Check(
		    stopper.HandleControlEvent(99) == FALSE && !stopper.IsStopping(),
		    "Unknown control event returns FALSE and does not stop");

		Check(stopper.HandleControlEvent(CTRL_C_EVENT) == TRUE, "CTRL_C_EVENT returns TRUE");
		Check(
		    stopper.IsStopping() && !stopper.IsUrgentClosing() && stopper.GetStopReason() == EventStopReason::CtrlC &&
		        !stopper.GetCloseDeadline().has_value() && stopper.WaitForStop(0),
		    "CTRL_C_EVENT transitions to GracefulStopping with CtrlC");

		Check(
		    stopper.HandleControlEvent(CTRL_C_EVENT) == TRUE && stopper.GetStopReason() == EventStopReason::CtrlC &&
		        !stopper.IsUrgentClosing(),
		    "Second CTRL_C_EVENT ignored while stopping");
	}

	// 2. CTRL_BREAK_EVENT -> GracefulStopping with CtrlBreak
	{
		EventCaptureStopper stopper{500, {}, false};
		Check(
		    stopper.HandleControlEvent(CTRL_BREAK_EVENT) == TRUE && stopper.IsStopping() &&
		        !stopper.IsUrgentClosing() && stopper.GetStopReason() == EventStopReason::CtrlBreak,
		    "CTRL_BREAK_EVENT transitions to GracefulStopping with CtrlBreak");
	}

	// 3. CTRL_CLOSE / CTRL_LOGOFF / CTRL_SHUTDOWN fast finalizer (0ms) returns promptly
	const std::array<std::pair<DWORD, EventStopReason>, 3> urgentSignals{
	    {{CTRL_CLOSE_EVENT, EventStopReason::CtrlClose},
	     {CTRL_LOGOFF_EVENT, EventStopReason::Logoff},
	     {CTRL_SHUTDOWN_EVENT, EventStopReason::Shutdown}}};
	for (const auto& [ctrlType, expectedReason] : urgentSignals)
	{
		EventCaptureStopper stopper{2000, {}, false};
		std::thread fastFinalizer(
		    [&stopper]()
		    {
			    if (stopper.WaitForStop(2000))
			    {
				    stopper.SignalFinalized();
			    }
		    });

		const auto t0 = std::chrono::steady_clock::now();
		const BOOL handled = stopper.HandleControlEvent(ctrlType);
		const auto elapsedMs =
		    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		fastFinalizer.join();

		Check(
		    handled == TRUE && elapsedMs < 500 && stopper.IsUrgentClosing() &&
		        stopper.GetStopReason() == expectedReason && stopper.GetCloseDeadline().has_value(),
		    "Urgent control event with fast finalizer returns promptly with expected stopReason and deadline");
	}

	// 4. CTRL_CLOSE_EVENT slow finalizer returns near closeDeadlineMs
	{
		EventCaptureStopper stopper{150, {}, false};
		const auto t0 = std::chrono::steady_clock::now();
		const BOOL handled = stopper.HandleControlEvent(CTRL_CLOSE_EVENT);
		const auto elapsedMs =
		    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		Check(
		    handled == TRUE && elapsedMs >= 100 && elapsedMs < 1500 && stopper.IsUrgentClosing() &&
		        stopper.GetStopReason() == EventStopReason::CtrlClose,
		    "CTRL_CLOSE_EVENT with slow finalizer returns near closeDeadlineMs");
	}

	// 5. Escalation: CTRL_C followed by CTRL_CLOSE upgrades to UrgentClosing
	{
		EventCaptureStopper stopper{1500, {}, false};
		Check(stopper.HandleControlEvent(CTRL_C_EVENT) == TRUE, "Escalation C->Close initial CTRL_C");
		Check(
		    !stopper.IsUrgentClosing() && stopper.GetStopReason() == EventStopReason::CtrlC,
		    "Escalation C->Close starts GracefulStopping");

		stopper.SignalFinalized();
		Check(stopper.HandleControlEvent(CTRL_CLOSE_EVENT) == TRUE, "Escalation C->Close CTRL_CLOSE handled");
		Check(
		    stopper.IsUrgentClosing() && stopper.GetStopReason() == EventStopReason::CtrlClose &&
		        stopper.GetCloseDeadline().has_value(),
		    "CTRL_C followed by CTRL_CLOSE escalates to UrgentClosing with deadline");
	}

	// 6. Reverse order: CTRL_CLOSE followed by CTRL_C stays UrgentClosing + CtrlClose
	{
		EventCaptureStopper stopper{1500, {}, false};
		stopper.SignalFinalized();
		Check(stopper.HandleControlEvent(CTRL_CLOSE_EVENT) == TRUE, "Escalation Close->C initial CTRL_CLOSE");
		Check(stopper.HandleControlEvent(CTRL_C_EVENT) == TRUE, "Escalation Close->C subsequent CTRL_C");
		Check(
		    stopper.IsUrgentClosing() && stopper.GetStopReason() == EventStopReason::CtrlClose &&
		        stopper.GetCloseDeadline().has_value(),
		    "CTRL_CLOSE followed by CTRL_C remains UrgentClosing with CtrlClose");
	}
}

void
TestRunEventCaptureDualSourceConcurrent()
{
	std::mutex receivedMutex;
	std::vector<uint64_t> sequences;
	size_t wfpCount = 0;
	size_t tcpipCount = 0;

	EventSink sink{
	    [&](const EventItem& item) -> HRESULT
	    {
		    std::scoped_lock lock{receivedMutex};
		    sequences.push_back(item.sequence);
		    if (std::holds_alternative<WfpEventRecord>(item.payload))
		    {
			    ++wfpCount;
		    }
		    else if (std::holds_alternative<TcpipEventRecord>(item.payload))
		    {
			    ++tcpipCount;
		    }
		    return S_OK;
	    },
	    1024,
	    250};

	EventCaptureStopper stopper{1000, {}, false};

	std::atomic<bool> stopSource1{false};
	std::atomic<bool> stopSource2{false};
	std::atomic<bool> source1Stopped{false};
	std::atomic<bool> source2Stopped{false};
	std::atomic<size_t> produced1{0};
	std::atomic<size_t> produced2{0};

	wil::unique_event source1Ready;
	source1Ready.create(wil::EventOptions::ManualReset);
	wil::unique_event source2Ready;
	source2Ready.create(wil::EventOptions::ManualReset);

	std::thread source1Thread;
	std::thread source2Thread;

	std::vector<EventCaptureSource> sources;
	sources.push_back(
	    EventCaptureSource{
	        L"wfp-synth",
	        [&]() -> HRESULT
	        {
		        source1Thread = std::thread(
		            [&]()
		            {
			            UINT32 idx = 0;
			            while (!stopSource1.load(std::memory_order_acquire))
			            {
				            if (sink.Enqueue(MakeSynthWfpItem(1000U + idx)))
				            {
					            ++idx;
					            produced1.fetch_add(1, std::memory_order_relaxed);
					            if (idx == 25)
					            {
						            SetEvent(source1Ready.get());
					            }
				            }
				            if (idx >= 50)
				            {
					            Sleep(1);
				            }
			            }
		            });
		        return S_OK;
	        },
	        [&]()
	        {
		        stopSource1.store(true, std::memory_order_release);
		        if (source1Thread.joinable())
		        {
			        source1Thread.join();
		        }
		        source1Stopped.store(true, std::memory_order_release);
	        }});

	sources.push_back(
	    EventCaptureSource{
	        L"tcpip-synth",
	        [&]() -> HRESULT
	        {
		        source2Thread = std::thread(
		            [&]()
		            {
			            uint32_t idx = 0;
			            while (!stopSource2.load(std::memory_order_acquire))
			            {
				            TcpipEventRecord rec{};
				            rec.eventId = c_tcpipEventIdNetworkDrop;
				            rec.kind = TcpipEventRecord::Kind::NetworkDrop;
				            rec.rawTimeStamp = static_cast<int64_t>(2000 + idx);
				            if (sink.Enqueue(std::move(rec)))
				            {
					            ++idx;
					            produced2.fetch_add(1, std::memory_order_relaxed);
					            if (idx == 25)
					            {
						            SetEvent(source2Ready.get());
					            }
				            }
				            if (idx >= 50)
				            {
					            Sleep(1);
				            }
			            }
		            });
		        return S_OK;
	        },
	        [&]()
	        {
		        stopSource2.store(true, std::memory_order_release);
		        if (source2Thread.joinable())
		        {
			        source2Thread.join();
		        }
		        source2Stopped.store(true, std::memory_order_release);
	        }});

	std::thread triggerStopThread(
	    [&]()
	    {
		    HANDLE handles[2]{source1Ready.get(), source2Ready.get()};
		    WaitForMultipleObjects(2, handles, TRUE, 5000);
		    stopper.HandleControlEvent(CTRL_C_EVENT);
	    });

	bool finalizeSawBothSourcesStopped = false;
	const auto result = RunEventCapture(
	    sink,
	    stopper,
	    sources,
	    [&](const EventCaptureResult& captureResult) -> HRESULT
	    {
		    finalizeSawBothSourcesStopped = source1Stopped.load(std::memory_order_acquire) &&
		                                    source2Stopped.load(std::memory_order_acquire) &&
		                                    captureResult.writerQuiesced;
		    return S_OK;
	    });

	triggerStopThread.join();

	const size_t totalProduced = produced1.load(std::memory_order_relaxed) + produced2.load(std::memory_order_relaxed);
	bool monotonic = sequences.size() == totalProduced;
	for (size_t i = 0; i < sequences.size(); ++i)
	{
		if (sequences[i] != static_cast<uint64_t>(i + 1))
		{
			monotonic = false;
		}
	}

	Check(
	    SUCCEEDED(result.status) && result.stopReason == EventStopReason::CtrlC && result.writerQuiesced &&
	        result.finalized && finalizeSawBothSourcesStopped,
	    "RunEventCapture stops and quiesces both concurrent sources before sink drain and finalization");
	Check(
	    wfpCount >= 25 && tcpipCount >= 25 && result.sinkStats.written == totalProduced &&
	        result.sinkStats.dropped == 0 && monotonic,
	    "RunEventCapture dual-source delivers all WFP and TCP/IP items in strictly monotonic sequence order");

	// Source start failure rolls back previously started source cleanly
	{
		EventSink failSink{
		    [](const EventItem&) -> HRESULT
		    {
			    return S_OK;
		    }};
		EventCaptureStopper failStopper{500, {}, false};
		bool firstStopped = false;
		bool secondStopped = false;

		std::vector<EventCaptureSource> failSources;
		failSources.push_back(
		    EventCaptureSource{
		        L"first",
		        []() -> HRESULT
		        {
			        return S_OK;
		        },
		        [&]()
		        {
			        firstStopped = true;
		        }});
		failSources.push_back(
		    EventCaptureSource{
		        L"second",
		        []() -> HRESULT
		        {
			        return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
		        },
		        [&]()
		        {
			        secondStopped = true;
		        }});

		const auto failRes = RunEventCapture(failSink, failStopper, failSources);
		Check(
		    failRes.status == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) && firstStopped && !secondStopped &&
		        failRes.writerQuiesced && failRes.finalized,
		    "RunEventCapture stops only started sources when a later source fails to start");
	}
}
} // namespace

int
wmain()
{
	// Section A: Original 8 WFP escaping checks
	TestNetEventHeaderEscapesEventText();
	TestNetEventHeaderBlobNuls();
	TestIkeExtMmFailureEscapesPrincipalText();
	TestIkeExtEmFailureEscapesPrincipalText();
	Check(g_unexpected_stub_calls == 0, "the original WFP escaping printers never reach the WFP/firewall stubs");

	// Section B: All 11 WFP variants + unknown + header + classify-drop context + interface annotations
	TestWfpAllDetailVariantsCaptureAndRenderGolden();
	TestWfpEventHeaderCoverage();
	TestWfpClassifyDropContext();
	TestFormatInterfaceAnnotation();

	// Section C: TCP/IP capture, timestamp conversion, & console rendering
	TestConvertEtwTimestampToFileTime();
	TestTcpipEvent1214TransportDrop();
	TestTcpipEvent1215NetworkDrop();
	TestTcpipEvent1478FramingDrop();
	TestTcpipSecurityEventsAndUnknown();
	TestTcpipDiscardReasonOutOfRangeDoesNotTruncate();
	TestTcpipEventsLostDiagnostic();
	TestIsLocalUnicastAddressFromTable();

	// Section D: EventSink concurrency, backpressure, sequence monotonicity, & failure handling
	TestEventSinkTwoProducersMonotonicSequences();
	TestEventSinkBackpressureAndDropDiagnostics();
	TestEventSinkTailDropsOnStop();
	TestEventSinkStopWakesBlockedProducer();
	TestEventSinkWriterFailureDiskFull();
	TestEventSinkStopDeadlineExpiredBlockedWriter();
	TestEventSinkStopFlushMarginAbandonsQueuedItems();
	TestEventSinkStopDeadlineExpiredDelayedWriterFailure();

	// Section E: EventCaptureStopper & RunEventCapture
	TestEventCaptureStopperRegistrationAndInFlightTeardown();
	TestEventCaptureStopperSignalsAndEscalation();
	TestEventCaptureStopperErrorCallbackAfterDestroy();
	TestRunEventCaptureDualSourceConcurrent();

	Check(g_unexpected_stub_calls == 0, "no test unexpectedly called an unarmed WFP or firewall stub");

	std::printf("%d checks, %d failures\n", g_checks, g_failures);
	return g_failures == 0 ? 0 : 1;
}
