// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <algorithm>
#include <cstdint>
#include <format>
#include <string>
#include <string_view>

#include <Windows.h>
#include <Objbase.h>
#include <wil/result_macros.h>

bool
VerboseOutputEnabled() noexcept;

void
RecordOperationFailure(HRESULT error) noexcept;

HRESULT
FirstOperationFailure() noexcept;

// The API HasWfpAdminAccess calls: its access-denied failure is reported under this name.
inline constexpr PCWSTR c_wfpAdminAccessOperation = L"CheckTokenMembership";

bool
HasWfpAdminAccess();

inline std::wstring
GuidToString(const GUID& guid)
{
	wchar_t buffer[39]{};
	const auto string_length = StringFromGUID2(guid, buffer, static_cast<int>(std::size(buffer)));
	FAIL_FAST_IF(string_length != static_cast<int>(std::size(buffer)));

	// remove trailing null when constructing the std::wstring
	std::wstring return_string;
	return_string.assign(buffer, static_cast<size_t>(string_length - 1));
	return return_string;
}

//
// GetEscapedConsoleText
//
// Escapes control characters (\n, \r, \t, C0/C1 controls, U+2028, U+2029) in externally supplied text before
// printing to the console so untrusted text cannot forge console lines.
//
inline std::wstring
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
				result += std::format(L"\\u{:04X}", static_cast<uint16_t>(ch));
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
