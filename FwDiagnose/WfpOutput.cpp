// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <cstdint>
#include <cstdio>
#include <string>

#include <windows.h>
#include "firewall.h"
#include "WfpAnalysis.h"
#include "WfpCounters.h"
#include "FirewallRules.h"
#include "ProfileJsonReport.h"

#include <wil/stl.h>
#include <wil/resource.h>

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
