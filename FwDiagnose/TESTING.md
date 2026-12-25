# Testing FwDiagnose

All unit tests and schema checks use synthetic data only and do not modify firewall or WFP state.

## Unit tests

From a Visual Studio Developer PowerShell at the repository root (substitute `ARM64` or `x86` for `x64` as needed; `x86` test executables output to `.\Debug\`):

```powershell
nuget restore WindowsNetworkingTools.sln -NonInteractive
msbuild WindowsNetworkingTools.sln /m /p:Configuration=Debug /p:Platform=x64

.\x64\Debug\NormalizedStringTests.exe
.\x64\Debug\FirewallRulePrintTests.exe
.\x64\Debug\ProfileJsonReportTests.exe
.\x64\Debug\EventPrintTests.exe
```

Each executable exits `0` when all checks pass (`NormalizedStringTests` takes about a minute in Debug).

## JSON schema validation

Requires PowerShell 7.4+ (`pwsh`). The validator lints the schemas in `schemas\` and `tests\schema-coverage.json`, runs `ProfileJsonReportTests.exe` to capture synthetic conformance and helper reports, runs negative mutation checks, and verifies schema coverage:

```powershell
# Full validation (default uses .\x64\Debug\ProfileJsonReportTests.exe)
pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1

# Validate against another architecture's test executable
pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -TestExe .\ARM64\Debug\ProfileJsonReportTests.exe

# Validate real -json reports (and optional -jsonl streams) without running unit tests or mutations
pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -ReportsOnly -ReportPath <file-or-folder>

# Black-box self-test for the validator itself
pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -SelfTest
```

## Safe smoke checks

```powershell
.\x64\Debug\FwDiagnose.exe -?
.\x64\Debug\FwDiagnose.exe -list-app-packages
.\x64\Debug\FwDiagnose.exe -analyze-rules -json x64\Debug\analyze-rules.json
.\x64\Debug\FwDiagnose.exe -analyze-wfp -json x64\Debug\analyze-wfp.json
```

Do not run mutating commands (`-clean-rules`, `-enable-shields-up`, `-disable-shields-up`, `-remove-callouts`) on a development machine.

## End-to-end VM harness

`tests\e2e\` contains the Hyper-V end-to-end harness for running live mutating and event-capture scenarios against a dedicated, disposable test VM with checkpoint restore:

- **Non-mutating host self-test** (safe on a dev machine after building `tests\e2e\FwRuleFixture\New-FwRuleAtSchemaVersion.vcxproj`):
  ```powershell
  pwsh -NoProfile -File FwDiagnose\tests\e2e\Test-E2EHarnessSelfTest.ps1 -FixtureExe FwDiagnose\tests\e2e\FwRuleFixture\x64\Debug\New-FwRuleAtSchemaVersion.exe
  ```
- **Dedicated VM run**: see `Get-Help FwDiagnose\tests\e2e\Invoke-FwDiagnoseE2E.ps1 -Detailed`.
