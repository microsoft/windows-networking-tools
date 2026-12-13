# ProfileJsonReport.cpp refactor proposal

This proposal combines three read-only assessments. The file is 3861 lines.

## Findings

### Duplication (about 600–750 lines, 15–20% of the file)

- **Diagnostics.**
  - `GetJsonDiagnosticObject` always writes the code `policy_property_read_failed`.
  - About 18 call sites then overwrite `code` or `severity`, remove `error`, or patch `subject`.
  - The three WFP diagnostics are built by hand.
  - `SetJsonRuleText` rebuilds `GetJsonFailedResolutionObject` inline.
- **Value helpers.**
  - 7 `count` lambdas plus `GetJsonCount`.
  - 6 `nullableString` lambdas plus about 14 inline `x.has_value() ? String(*x) : Null` expressions.
  - `GetJsonOptionalString` treats an empty string as null, which is a different rule from the others.
- **Rule entry.** `ruleId`, `name`, `SetJsonPackageIdentity` and `SetJsonRuleText` are written in 12 places.
- **Section rule ("a failed entry makes the section partial").**
  - It is written by hand with `any_of` in 6 writers.
  - It must list the same vectors that the verbose lists write.
- **Status.** Status is a string throughout: about 31 sets and 16 string comparisons. The partial/failed rollup loop appears twice.
- **Command names.**
  - About 30 literals, plus 9 `CleanBrokenRulesEnabled() ? L"clean_rules" : L"analyze_rules"` ternaries in `FirewallRules.cpp`.
  - Shape knowledge (profiles, stores, exclusivity, status rule) is spread across `GetJsonResultObject`, `IsJsonRuleCommand`, `IsJsonResultComplete` and `InitializeProfileJsonReport`.
- **Verbose flag.** 8 writers read `run.verbose` back from the JSON tree. The console uses `VerboseOutputEnabled()`, and WFP passes the flag as a parameter.
- **Operation names, which Batch B touches.** There are three styles:
  - invented step names, in WFP and `derive_app_container_sid`;
  - real API names, in Shields Up;
  - mixed.
  The `AppContainerSidStep` mapping exists 3 times, and the owner API mapping is copied inline.
- **`PrettifyJson` (about 650 lines).**
  - About 50 `else if` branches work out each object's kind by sniffing its keys.
  - The rule-identity and package-identity key prefixes are restated in 4 and 3 tables.
  - Nothing checks the tables against the schemas.

### Risks and bugs

1. **A lookup can create a result.** `GetJsonResultObject` creates a result for any string. A misspelled command silently adds a `partial` result.
2. **Call-order coupling.**
   - Store-level writers throw `E_UNEXPECTED` unless `WriteFirewallRuleStatusJson` ran first.
   - The inbound path writes in the reverse order.
   - `WriteCleanupSkippedStoreJson` reads the `"skipped"` string back from the JSON.
3. **The section rule is kept by hand.** A new verbose list without a matching `any_of` produces a `completed` section that contains a failed entry.
4. **`PrettifyJson` order.** Key sniffing can give an object the wrong order, for example any `{status, diagnostics}` object gets the package-analysis order. An object that matches no branch falls back to `JsonObject`'s own iteration order.
5. **Status is decided in several places.** Writers set it, and `IsJsonResultComplete` recomputes it from the tree, with early returns for WFP and Shields Up. Batch C's status rule would add more special cases.
6. **Bug:** `FirewallRules.cpp:1387` passes `L"analyze_inbound_rules"` as the interrupted `step`, so it is written as the diagnostic's `operation`.
7. **Console/JSON disagreement:** `WfpAnalysis.cpp:556` prints "references a callout that is not present on the system" even when `calloutInventoryComplete` is false. The JSON correctly says the callout may exist.
8. **WFP filtering and sort order are duplicated.** Third-party filtering, counts and sort order are computed separately for the console (`WfpAnalysis.cpp`) and the JSON (`ProfileJsonReport.cpp` 3318-3383 and 3555-3592).

### Rejected ideas

- **Analyses that serialize themselves, or a visitor.** This would pull `Windows.Data.Json` into the analysis headers and the console tests, and would not remove duplication.
- **A class per single-use writer (WFP, Shields Up).** It would only move code.
- **Generating key order from the schemas at build time.** It needs new tooling. A drift test is enough.
- **Splitting the file before the abstractions exist.** It would only move code.

## Target design (all internal unless noted)

```cpp
enum class JsonStatus : uint8_t { Completed, Partial, Failed, NotPresent, NotCollected, Skipped };
// ToJson(JsonStatus), LowersParent(), IsCollected()

struct JsonDiagnostic {                 // one serializer; factories per code
	DiagnosticSeverity severity; PCWSTR code; std::wstring message; PCWSTR operation;
	std::vector<std::pair<PCWSTR, JsonValue>> subject; std::optional<HRESULT> error;
	JsonObject ToJson() const;
};

enum class JsonCommand : uint8_t { AnalyzeRules, CleanRules, AnalyzeInboundRules, ListAppPackages,
	AnalyzeAppPackageRules, AnalyzeWfp, ShieldsUpChange };   // public; traits table internal

class RuleEntry {                       // identity fields once; reports derivation failure
	template <typename Finding> RuleEntry(const Finding&, EntryIdentity);
	JsonObject& Object(); bool HasDerivationFailure() const;
};

class SectionWriter {                   // owns status, diagnostics, count/list pairs, verbose gating
	void SetCount(PCWSTR, size_t);
	template <typename Range, typename Fill>
	void AddRuleList(PCWSTR key, const Range&, ListOutput, Fill&&); // visits all, emits if verbose
	void AddDiagnostic(const JsonDiagnostic&); void Fail(const JsonDiagnostic&); void Commit();
};

class StoreReport { /* one per store: policy + command + verbose; section/load-failure/interrupt/cleanup */ };
class JsonReport  { /* replaces g_output/g_jsonReport/g_jsonResults; Result(JsonCommand) never creates
                       for unrequested commands; FindStore never creates; Finish() */ };

#define API_NAME(fn) (static_cast<void>(&::fn), L"" #fn)   // compile-checked literal API name
```

## Corrections from the rubber-duck review (these supersede the text above)

- **Counts.** There are 15 diagnostic-helper call sites, not about 18. There are 10 package-identity blocks against 12 rule-text blocks, not 12 identical blocks. Savings are scaled down accordingly: about 700 lines in total.
- **`JsonDiagnostic.error` needs three states:** omitted, explicit `null` (WFP warnings), or an HRESULT object. Use `enum class ErrorPresence` plus a value, and add regression tests before migrating.
- **`SectionWriter` must cover the hard writers.**
  - Inbound groups have nested matches, and an owner-resolution failure lowers the status on its own.
  - Duplicate sets are iterator ranges.
  - Unchecked-owner lists are written in summary output too.
  - The local-profile failure lowers the status on its own.

  So it needs nested traversal, `ListOutput::Always/VerboseOnly`, identity variants, and explicit `MarkPartial`/`Fail`/`Skip` inputs. Checking for failures must not depend on building the JSON, so summary output never runs the verbose serializers. Prototype it on inbound, duplicates and user-owner first, and drop the abstraction if those three need escape hatches.
- **`API_NAME`.** `#fn` gives `ConvertStringSidToSid` while `&::fn` resolves to the `...W` function. Overloaded functions need a signature. Use explicit W-suffixed literal names, an optional compile check written separately, and keep the agreed COM labels.
- **Batch B needs failure provenance.** A multi-API step enum cannot say which API failed, and parse or interruption steps call no API. Batch B therefore starts with an operation inventory: each failure site, the exact API that failed (or an agreed API-less representation), and how it reaches both the console and the JSON. This inventory is the main thing that makes Batch B cheap.
- **WFP console and JSON sort orders differ on purpose.** Share the counts and filtering, not the order.
- **The equivalence gate.**
  - The primary gate is a base/head diff of the deterministic conformance captures produced by the test executables, which inject GUIDs and fixtures.
  - The run id and timestamps make a JSON byte comparison of live runs impossible.
  - Back-to-back live console captures are supporting evidence only.
  - Never run cleanup or Shields Up mutations.
- **R7.** Select object kinds explicitly where the key sets are ambiguous. Test the serialized bytes separately from schema coverage.
- **Keep these test seams.** The test override of `CoCreateGuid`, verbosity owned by the report (the test stub of `VerboseOutputEnabled` returns false), and serialization that never throws from destructors or `noexcept` callbacks.

## Phases (revised)

| # | Phase | Before |
|---|---|---|
| R1 | Test seam: `ProfileJsonReportInternal.h`, the shared test harness, and a script that diffs base and head conformance captures (the equivalence gate) | B |
| R2 | Value helpers and `JsonDiagnostic` (error in three states), one factory per code | B |
| R3 | `JsonStatus`, `RuleEntry` and `SectionWriter`, prototyped on inbound, duplicates and user-owner first, then the remaining writers | B |
| B0 | Operation inventory and failure-provenance design (a doc and a user decision) | B |
| B | Batch B: carry the operation from each failure site; delete the step-to-name maps; fix the inbound `step` bug and the WFP console wording | - |
| R4 | `JsonCommand` and its traits table; remove the 9 ternaries | C |
| R6 | `JsonReport`, `StoreReport` and `CommandResult` with an explicit status; no lookup creates an entry; no ordering throw | C |
| R7 | `PrettifyJson` key fragments, explicit kind selection, schema drift test | C (4b) |
| R8 | Shared WFP counts and filtering, file split, `JsonReport::Active()` | after C (done 2026-12-12, before C: `ProfileJsonReport.cpp` is now `ProfileJsonReportInternal.h` plus `ProfileJsonReportCore.cpp`, `...Rules.cpp`, `...Wfp.cpp`, `...ShieldsUp.cpp`) |

**Consolidation:**

- R2 and R3 form one implementation pass.
- B0 runs in parallel with R1–R3 because it is read-only.
- R4 and R6 form one pass, because both change the public signatures and `FirewallRules.cpp`.