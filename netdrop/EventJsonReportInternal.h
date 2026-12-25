// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// The JSON report helpers shared between EventJsonReportCore.cpp and EventJsonReportEvents.cpp.

#pragma once

#include "EventJsonReport.h"
#include "NetDrop.h"
#include "TcpipEvents.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <format>
#include <initializer_list>
#include <iterator>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <wil/com.h>
#include <wil/resource.h>

namespace EventJsonReportInternal
{
using namespace winrt::Windows::Data::Json;

inline JsonValue
String(std::wstring_view value)
{
	return JsonValue::CreateStringValue(value);
}

inline JsonValue
JsonCount(uint64_t value)
{
	return JsonValue::CreateNumberValue(static_cast<double>(value));
}

// null for a null string; an empty string is written as ""
inline JsonValue
JsonNullable(PCWSTR value)
{
	return value ? String(value) : JsonValue::CreateNullValue();
}

inline JsonValue
JsonNullable(const std::optional<std::wstring>& value)
{
	return value.has_value() ? String(*value) : JsonValue::CreateNullValue();
}

// null when the string is empty, which is how WFP and the tool report an absent value
inline JsonValue
JsonNullIfEmpty(std::wstring_view value)
{
	return value.empty() ? JsonValue::CreateNullValue() : String(value);
}

inline JsonValue
JsonNullIfEmpty(PCWSTR value)
{
	return value ? JsonNullIfEmpty(std::wstring_view{value}) : JsonValue::CreateNullValue();
}

template <typename Range, typename Write>
JsonArray
ToJsonArray(const Range& items, const Write& write)
{
	JsonArray array;
	for (const auto& item : items)
	{
		array.Append(write(item));
	}
	return array;
}

enum class JsonStatus : uint8_t
{
	Completed,
	Partial,
	Failed
};

inline constexpr PCWSTR c_jsonStatusNames[]{L"completed", L"partial", L"failed"};

inline JsonValue
ToJson(JsonStatus status)
{
	return String(c_jsonStatusNames[static_cast<size_t>(status)]);
}

inline void
SetJsonStatus(const JsonObject& object, JsonStatus status)
{
	object.SetNamedValue(L"status", ToJson(status));
}

inline bool
IsCollected(JsonStatus status) noexcept
{
	return status == JsonStatus::Completed || status == JsonStatus::Partial;
}

inline std::wstring
Timestamp()
{
	SYSTEMTIME time{};
	GetSystemTime(&time);
	return std::format(
	    L"{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
	    time.wYear,
	    time.wMonth,
	    time.wDay,
	    time.wHour,
	    time.wMinute,
	    time.wSecond,
	    time.wMilliseconds);
}

struct JsonCommandTraits
{
	PCWSTR name;
	PCWSTR argument;
};

inline constexpr JsonCommandTraits c_jsonCommands[]{
    {.name = L"wfp_events", .argument = L"-wfp"}, {.name = L"tcpip_events", .argument = L"-tcpip"}};
static_assert(std::size(c_jsonCommands) == static_cast<size_t>(JsonCommand::TcpipEvents) + 1);

inline const JsonCommandTraits&
Traits(JsonCommand command) noexcept
{
	return c_jsonCommands[static_cast<size_t>(command)];
}

std::wstring
PrettifyJson(const IJsonValue& value, size_t depth = 0);

std::wstring
SerializeCompactJson(const IJsonValue& value);

inline JsonObject
GetJsonErrorObject(HRESULT error)
{
	JsonObject details;
	details.SetNamedValue(L"domain", String(L"hresult"));
	details.SetNamedValue(L"code", JsonValue::CreateNumberValue(static_cast<uint32_t>(error)));
	details.SetNamedValue(L"hex", String(std::format(L"0x{:08X}", static_cast<uint32_t>(error))));
	return details;
}

enum class DiagnosticSeverity : uint8_t
{
	Info,
	Warning,
	Error
};

class DiagnosticError
{
  public:
	static DiagnosticError
	Omitted() noexcept
	{
		return {Kind::Omitted, S_OK};
	}

	static DiagnosticError
	Null() noexcept
	{
		return {Kind::Null, S_OK};
	}

	static DiagnosticError
	Of(HRESULT error) noexcept
	{
		return {Kind::Hresult, error};
	}

	static DiagnosticError
	IfFailed(HRESULT error) noexcept
	{
		return FAILED(error) ? Of(error) : Omitted();
	}

	void
	WriteTo(const JsonObject& diagnostic) const
	{
		if (m_kind == Kind::Null)
		{
			diagnostic.SetNamedValue(L"error", JsonValue::CreateNullValue());
		}
		else if (m_kind == Kind::Hresult)
		{
			diagnostic.SetNamedValue(L"error", GetJsonErrorObject(m_error));
		}
	}

  private:
	enum class Kind : uint8_t
	{
		Omitted,
		Null,
		Hresult
	};

	DiagnosticError(Kind kind, HRESULT error) noexcept : m_kind(kind), m_error(error)
	{
	}

	Kind m_kind;
	HRESULT m_error;
};

inline JsonObject
JsonSubject(std::initializer_list<std::pair<PCWSTR, IJsonValue>> members)
{
	JsonObject subject;
	for (const auto& [key, value] : members)
	{
		subject.SetNamedValue(key, value);
	}
	return subject;
}

struct JsonDiagnostic
{
	DiagnosticSeverity severity;
	std::wstring code;
	std::wstring message;
	std::wstring operation;
	JsonObject subject;
	DiagnosticError error;

	JsonObject
	ToJson() const
	{
		JsonObject diagnostic;
		diagnostic.SetNamedValue(
		    L"severity",
		    String(
		        severity == DiagnosticSeverity::Info      ? L"info"
		        : severity == DiagnosticSeverity::Warning ? L"warning"
		                                                  : L"error"));
		diagnostic.SetNamedValue(L"code", String(code));
		diagnostic.SetNamedValue(L"message", String(message));
		diagnostic.SetNamedValue(L"operation", String(operation));
		diagnostic.SetNamedValue(L"subject", subject);
		error.WriteTo(diagnostic);
		return diagnostic;
	}
};

inline JsonArray
ToJsonArray(const std::vector<JsonDiagnostic>& diagnostics)
{
	return ToJsonArray(
	    diagnostics,
	    [](const JsonDiagnostic& diagnostic)
	    {
		    return diagnostic.ToJson();
	    });
}
} // namespace EventJsonReportInternal
