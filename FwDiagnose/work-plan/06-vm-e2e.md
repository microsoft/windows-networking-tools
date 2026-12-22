# 06: end-to-end testing on a dedicated test VM (TESTING-PLAN Phases 3 and 5)

Part of the FwDiagnose work plan: read [WORK-PLAN.md](../WORK-PLAN.md) first, and the gates and working rules in [RESUME.md](../RESUME.md).

Repository `windows-networking-tools` (paths are relative to its root), branch `khorton/FirewallRuleAnalysis`, folder `FwDiagnose\`.
Written by a read-only planning investigator on 2026-12-12; nothing in the repository was changed, built, or run. Section numbers are kept from the combined plan this file was split from (1.x events, 2.x VM, 3.x WOW64).

Executor rules: [05-event-json.md, "Executor rules"](05-event-json.md#executor-rules). The phases this implements are [TESTING-PLAN.md Phase 3](../TESTING-PLAN.md#phase-3---real-firewall-rules-at-each-schema-version-test-machine-only-planned) and [Phase 5](../TESTING-PLAN.md#phase-5---end-to-end-command-and-output-validation-dedicated-test-vm). Needs a disposable, isolated VM and the user's separate approvals (2.1); never run on a working machine. The approvals A1-A8 are decisions (WORK-PLAN.md row 06-A); the open questions are in 2.10.

### 2.1 Roles and approvals

- [F] The Squad roles (defined outside this repository, in the squad-core repository: `.squad\team.md`, `.squad\routing-roles.md` ~80): **vm-deployer** does Hyper-V provisioning with the `create-test-vm` skill and requires approval plus rollback checks. **tester** authors the harness. Vault validates independently.
- [R] User approvals, each a separate dated "yes":
  - A1: create the VM, host, VHD source, switch type.
  - A2: copy build output into the VM.
  - A3: run the **read-only** matrix in the VM.
  - A4: run **mutating** fixture creation (firewall rules, WFP objects).
  - A5: run `-clean-rules` with scripted answers.
  - A6: run Shields Up set/readback.
  - A7: generate traffic for event capture.
  - A8: revert or delete the VM.
  - A4-A7 may be granted together, but never implied by A1.

### 2.2 VM prerequisites

- [R] A Hyper-V Gen2 VM from a current Windows client build VHD (`create-test-vm` skill). 4 vCPU, 8 GB, a dynamic disk.
  - Network: an **Internal** or **Private** virtual switch only (no external switch). A second VM or the host internal adapter is the traffic peer.
  - Guest services are enabled for `Copy-VMFile`. PowerShell Direct (`Invoke-Command -VMName`) is the control channel.
- [R] A checkpoint `fwd-e2e-baseline` is taken after OOBE, PowerShell 7.4+, and the VC runtime (not needed: static CRT [F]), before any fixture.
  - Every mutating suite starts by verifying it is on that checkpoint (`Get-VMSnapshot`) and ends with `Restore-VMSnapshot`.
- [F] Test-signing is **not** needed: FwDiagnose is user mode and loads no driver. The WFP test objects are user-mode FWPM objects with no callout driver.
- [R] Defender/firewall stay on (the firewall must be on to analyze it). Record the `Get-NetFirewallProfile` baseline.

### 2.3 Deployment

- [R] Build x64 Debug and Release (and x86 Debug for the WOW64 suite later) on the host, with the solution commands from `.github\copilot-instructions.md`.
- [R] `Copy-VMFile -FileSource Host` copies `FwDiagnose.exe`, the `.pdb`, the four test exes, `schemas\`, `tests\*.ps1`, `tests\schema-coverage.json` and `tests\e2e\` to `C:\fwd-e2e\bin\<config>\`.
- [R] Record the git commit and the file SHA-256s in the artifact manifest.

### 2.4 Harness

- [R] Location: `FwDiagnose\tests\e2e\`. PowerShell 7.4. Files:
  - `Invoke-FwDiagnoseE2E.ps1`. Host side: checks the checkpoint, copies files, runs the guest suite through PowerShell Direct, collects artifacts, restores the checkpoint.
  - `FwDiagnoseE2E.Guest.ps1`. Guest side: fixtures, scenarios, comparisons, cleanup in `try/finally`.
  - `FwDiagnoseE2E.Fixtures.psm1`. Fixture create/remove functions, all using the group `FwDiagnoseE2E-<runGuid>`.
  - `New-FwRuleAtSchemaVersion.exe`: a small C++ helper project `tests\e2e\FwRuleFixture\` (see 2.5) for schema-versioned rules and WFP objects.
  - `expected\*.json`: expected label sets and findings per scenario.
- [R] Every scenario records: id, command line, exit code, stdout/stderr (UTF-8), the JSON path, the validator result, the agreement check result, and the duration. The output is `artifacts\<runGuid>\results.json` plus the raw files.
- [R] Guards:
  - The guest script refuses to run unless `$env:COMPUTERNAME` matches the approved VM name and a marker file `C:\fwd-e2e\.approved-<runGuid>` (written by the host after approval) exists.
  - The harness contains no `-remove-callouts` or `-signal-restore-callouts` string; a self-check greps its own files and fails if it finds one.

### 2.5 Fixtures

- [R] **Rules at schema versions 2.27 / 2.31 / 2.33** (Phase 3). `New-NetFirewallRule` cannot choose the store schema version, so the helper exe calls `FWOpenPolicyStore(version, nullptr, FW_STORE_TYPE_LOCAL, FW_POLICY_ACCESS_RIGHT_READ_WRITE, FW_POLICY_STORE_FLAGS_NONE, &h)` and `FWAddFirewallRule` ([F] declared in `FwDiagnose\firewall.h` ~1312/1324; FwDiagnose loads them dynamically, `FirewallRules.cpp` `LoadFirewallFunctions` ~114).
  - The helper takes a JSON fixture file and writes rules with the group `FwDiagnoseE2E-<runGuid>` and IDs `FwdE2E-<runGuid>-<n>`. It has a `-remove-group` mode that deletes only rules whose group *and* ID prefix both match.
  - Its fields: service, application (existing, missing, `%ProgramFiles%`, `%USERPROFILE%`, `%HOMEPATH%`, `System`), package SID of an absent package, PFN, owner SID (an existing local user, a deleted user's SID, an invalid SID string), authorized users/apps lists, address keywords (LocalSubnet, DNS, DHCP, ...) and lists, TCP/UDP ports and keywords (RPC, RPC-EPMap, IPHTTPS, Teredo), ICMPv4/v6 type/code, interfaces/interface types, dynamic keywords (2.33 only), and the edge/defer flags.
  - Duplicates: two pairs that differ only in profile, active flag, or LocalSubnet keyword (they exercise the `RuleDetailsComparison` policies), plus exact duplicates.
  - Inbound: rules that make Public/Private/Domain equivalent or different.
- [R] **Per-user rules**: create a local user `fwde2e-<short>`, add rules owned by its SID, then delete the user so the SID cannot be resolved. Cleanup removes the user if it still exists.
- [R] **F-AC, package-shaped non-packaged AppContainers** (A4; the probe that [03](03-clean-rules.md) criterion 6 requires): the helper's `appcontainer` mode calls `CreateAppContainerProfile` with names like `FwdE2E.Sandbox_1234567890abc`, once as the current user and once as a second local user (run as that user, who is then logged off), and adds AppIso rules whose package family name is that name. The probe records whether `NetworkIsolationEnumAppContainers`, called elevated by the first user, returns both containers with the right `userSid`, with flags `0` and `NETISO_FLAG_FORCE_COMPUTE_BINARIES`; the result decides 03 3Q6 and 3Q7 per platform. Cleanup calls `DeleteAppContainerProfile` for each, as its owner.
- [R] **App-package references**: rules with a package SID / PFN for a package that does not exist. For `-list-app-packages`, compare with `Get-AppxPackage -AllUsers` (name, publisher, PFN, count).
- [R] **WFP objects**: the helper's `wfp` mode opens a dynamic-free session (`FwpmEngineOpen0`, non-dynamic, so the objects survive for FwDiagnose to read), adds a provider `FwdE2E-<guid>`, a sublayer, and filters at ALE_AUTH_CONNECT_V4 / ALE_AUTH_RECV_ACCEPT_V4 (block a test port, permit another), and a filter with provider context if `-analyze-wfp` classifies that. `-remove` deletes by provider key (filters first, then the sublayer, then the provider). Record the keys in `fixtures.json`.
  - No callouts are added. No callout driver is involved.
- [R] Record the original state: `Export` of the firewall policy (`netsh advfirewall export C:\fwd-e2e\baseline.wfw`), `Get-NetFirewallProfile | ConvertTo-Json`, the WFP state (`netsh wfp show state file=...`), and the Shields Up registry values that FwDiagnose reads (ShieldsUpChange.cpp: record exactly what the code reads/writes).

### 2.6 Scenario matrix

Read-only scenarios (A3); run each as normal, `-verbose`, and `-json` (and `-verbose -json`):

| Id | Command | Checks |
|---|---|---|
| S-H1 | `-?`, no arguments, unknown option, each invalid combination in COMMAND-LINE.md, and the two removed flags (04) | exit code and message; no JSON file created (item 12, [01](01-item12-command-line.md)) |
| S-R1 | `-analyze-rules` | findings for each fixture class; label sets per schema version; JSON validates; agreement |
| S-R2 | `-analyze-rules` inbound section (was `-analyze-inbound-rules`; see note) | classifications of the inbound fixtures |
| S-R3 | `-analyze-rules` package-reference lines (was `-analyze-app-package-rules`; see note) | absent-package references |
| S-P1 | `-list-app-packages` | equals the `Get-AppxPackage` inventory |
| S-W1 | `-analyze-wfp` | the test provider/sublayer/filters appear with the expected classification; rankings include the test rules |
| S-C1 | supported combinations from the JSON coverage matrix (`schema-coverage.json`) | `results[]` order equals the run order; `requestedCommands` |

- Note: [04-fold-analysis-commands.md](04-fold-analysis-commands.md) removes `-analyze-inbound-rules` and `-analyze-app-package-rules` before this workstream runs, so S-R2 and S-R3 check the folded sections of `-analyze-rules` (`inboundRuleAnalysis`, `packageReferenceAnalysis`, `userAnalysis`), and S-H1 checks the removed-flag message. Also check the issue 3 package phase ([03](03-clean-rules.md)) in S-M1: package-shaped family names of absent packages are offered, non-packaged AppContainer names never are.
- [R] Agreement check (`Compare-ConsoleJson` in the guest module): for each scenario, extract the counts and findings for the test group from the console text with anchored regexes, and from the JSON with property paths. They must be equal. Mismatches are FAIL with both values. Reuse `tests\Compare-JsonCaptures.ps1` for before/after comparisons of JSON between two builds (Phase 4).
- [R] JSON validation: `pwsh -NoProfile -File tests\Test-FwDiagnoseJsonSchemas.ps1 -ReportsOnly -ReportPath artifacts\<runGuid>\json -WorkPath artifacts\<runGuid>\validation`. An empty `-CapturePath` does **not** work [F, `Test-FwDiagnoseJsonSchemas.ps1` ~1358-1362, ~1375-1384 and ~2083: step 3 still runs and fails the capture floors and the required conformance checks, and the mutations and coverage predicates need captures]. So the tester adds a **`-ReportsOnly` switch** (V2, before any VM run; Q1): lint the schemas and the manifest, validate each `-ReportPath` file against the full schema, and skip step 3 and every capture-based check (floors, required conformance, mutations, coverage predicates), printing one `NOTE` line naming what was skipped. SelfTest cases: `-ReportsOnly` with a valid report passes, with an invalid report fails, without `-ReportPath` fails. Deploying a full synthetic capture corpus to the VM instead is rejected: it re-validates host output, not VM output.

Mutating scenarios:
- **S-M1 `-clean-rules`** (A5). Preconditions: the VM has no cleanup candidates outside the test group. Run `-clean-rules` once with all "n" answers and record the candidate list, then FAIL if any candidate is outside the test group. Then run under an **interactive prompt controller**, never with pre-piped answers:
  - The controller (`Invoke-PromptController` in the guest module) starts `FwDiagnose.exe -clean-rules -json …` with redirected stdin and stdout, reads stdout incrementally (a prompt ends with `? ` or `: `, not a newline), and answers each prompt from an **allowlist** built from `fixtures.json`: the identity printed just before a `(y/n/s/a)? ` prompt (rule ID, name and group, or the duplicate set) → `y` or `n`. Matching is by identity, never by position, so the order of phases and rules does not matter.
  - The numeric keep-choice prompt for duplicate sets (`Enter the number of the rule to keep: `, `DuplicateAnalysis.cpp` ~343): the controller finds the listed choice whose rule ID is the allowlisted keeper and answers its number.
  - Fail closed: a prompt whose identity is not on the allowlist is answered `n` (for the keep-choice prompt, stdin is closed, which keeps every rule), the run is marked FAIL, and the controller closes stdin so the tool stops prompting. `a` and `s` are never sent. No prompt within 30 s → close stdin, kill the process after a further 30 s, FAIL.
  - Prerequisite [I]: the CRT fully buffers stdout when it is a pipe, so prompts printed with `printf` would not reach the controller before the tool blocks on `std::getline`. Implemented (Q2): `FlushPromptOutput` (`FwDiagnose.h`) calls `std::fflush(stdout)` before each stdin prompt read (`PromptForDeletion`, the keep-choice prompt, and the Press Enter wait in `WfpCallouts.cpp`), so no pseudo console (ConPTY) is needed. Verify with the first controller run.
  - Read back with `Get-NetFirewallRule -Group` and check that the JSON `clean_rules` actions match the allowlist decisions exactly.
  - Fixture F-AC: rules naming a package-shaped non-packaged AppContainer (the current user's and the logged-off second user's) are never prompted and appear in the `missing_package_not_confirmed` diagnostic.
- **S-M2 Shields Up** (A6). Record the original per-profile values. Run `-enable-shields-up` and verify the readback with FwDiagnose and with `Get-NetFirewallProfile` (or the registry, whichever ShieldsUpChange.cpp uses), plus the JSON `shields_up_change`. Run `-disable-shields-up` and verify. `finally` restores the exact original values and verifies them; on a mismatch, revert to the checkpoint.
- **S-EV1..4 events** (A7, after E3-E5 in [05](05-event-json.md)):
  - EV1: `-wfp-events -jsonl` while the peer connects to the blocked test port. Expect a classify_drop whose filter ID is the test filter, and the context names the test filter.
  - EV2: `-tcpip-events -jsonl` while sending to a closed UDP port on the VM / malformed traffic (`Test-NetConnection` to a closed port; for network drops, send a protocol not 0/6/17 with a raw-socket helper, else a knownGap).
  - EV3: `-json` for both, graceful Ctrl-C. To send Ctrl-C to a child process, start it in a new console with `Start-Process` plus a small `GenerateConsoleCtrlEvent` helper that attaches to that console, or use `-ctrl-break` via `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pgid)` from a process in the same console group [I].
  - EV4: close the console window (`Stop-Process` is NOT a close event; use `CloseMainWindow` on conhost/the terminal window) → JSONL `interrupted`.
  - For each: the console event count equals the JSON event count, and the fields agree for the generated events.
- [R] Cleanup guarantee: everything is in `try/finally` in the guest. Remove the WFP objects by provider key, remove the rules by group+ID prefix, delete the test user, restore Shields Up, and compare with the baseline (`netsh advfirewall export` diff ignoring test-group rules). Then the host always runs `Restore-VMSnapshot fwd-e2e-baseline` after collecting artifacts, even on failure. A cleanup failure is reported FAIL, never hidden.

### 2.7 Artifacts

`artifacts\<runGuid>\` contains:
- `manifest.json`: VM name, guest OS build (`Get-ComputerInfo` OsBuildNumber/UBR), host, checkpoint id, commit, binary hashes, approvals with dates;
- `fixtures.json`: rule IDs, WFP keys, the user SID;
- per scenario: `<id>.stdout.txt`, `<id>.json`/`.jsonl`, `<id>.result.json`;
- `validation\` output;
- `cleanup.json`;
- `summary.md` listing PASS/FAIL/NOT RUN per scenario.

A scenario that did not run is reported "Not run" with its reason, and TESTING-PLAN keeps it as a gap.

### 2.8 Increments for Scope 2

- V1 (vm-deployer, A1): create the VM and the baseline checkpoint. Verify PowerShell Direct and `Copy-VMFile`.
- V2 (tester): the validator `-ReportsOnly` mode and its SelfTest cases (on the host first), the harness skeleton, the guards, deployment, S-H1 and the read-only scenarios against an unmodified VM (A2, A3).
- V3 (tester, A4): the fixture helper exe and the module, S-R1..S-W1 with fixtures. Phase 3 is done here.
- V4 (tester, A5/A6): the prompt controller (after Q2 is resolved), the F-AC probe, S-M1, S-M2.
- V5 (tester, A7, after E5/E6 in [05](05-event-json.md)): S-EV1..4.
- Vault independently re-runs one read-only and one mutating scenario from the artifacts.

### 2.9 Acceptance checks

Added when this file was assembled, from 2.4-2.8:

1. Every scenario in 2.6 that was run is PASS in `summary.md`; every other one is "Not run" with its reason, and TESTING-PLAN.md keeps it as a gap.
2. Console and JSON agree (`Compare-ConsoleJson`) and every JSON file validates, for every scenario run.
3. Cleanup is verified after every mutating suite (baseline diff ignoring test-group rules, Shields Up values restored), and the host restored the `fwd-e2e-baseline` checkpoint.
4. Each approval A1-A8 used is recorded with its date in `manifest.json`.
5. Vault re-ran one read-only and one mutating scenario from the artifacts.

### 2.10 Open questions (with recommended answers)

| # | Question | Recommended |
|---|---|---|
| Q1 | Validating VM reports: add a `-ReportsOnly` validator mode, or deploy a full synthetic capture corpus to the VM? | Add `-ReportsOnly` (tester task, with SelfTest cases; 2.6). |
| Q2 | Prompts are not flushed before reading stdin, so a piped controller may never see them: add `std::fflush(stdout)` before each prompt read (production change), or run the tool under ConPTY? | Decided: flush implemented (`fflush(stdout)` before each stdin prompt read; no visible change at a console). |
