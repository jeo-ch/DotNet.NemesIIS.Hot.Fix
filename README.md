# DotNet.NemesIIS.Hot.Fix

> 🌐 Language: **English** | [Chinese (Simplified)](README.zh-CN.md)

A no-install, portable detection and remediation tool for **CVE-2026-142748 (NemesIIS)** on Windows (works on both servers and clients).

- Vulnerability: code injection in the IIS + classic ASP.NET (.NET Framework) runtime compilation pipeline; CVSS 9.8, unauthenticated remote code execution.
- Affected: .NET Framework 3.5 / 4.6.2 / 4.7 / 4.7.1 / 4.7.2 / 4.8 / 4.8.1.
- **Not affected**: .NET Framework 4.5 / 4.5.1 / 4.5.2, 4.6 / 4.6.1, ASP.NET Core, .NET 5+. See the dedicated section "Out of Patch Scope / Not Affected" below.
- Form factor: a single `DotNet.NemesIIS.Hot.Fix.exe`, WinForms UI, no installer, double-click to run.
- Dependencies: **zero third-party NuGet** (even `Wangcaisoft.DotNet.Util` is not used); only .NET Framework BCL + Win32 P/Invoke.

## ★ Three key principles (read this first)

Before applying any fix, follow these three rules in order:

1. **Prefer Windows Update where available — and update to the latest, i.e. apply ALL patches.** If Windows Update / WSUS offers the update, use method ① one-click install and bring the machine fully up to date. A fully patched system clears this CVE and many others at once; manual download is only a fallback when WUA cannot find the update.
2. **For .NET 2.0 / 3.5 that is installed in IIS but no longer used, remove it from IIS instead of patching it.** Removing an unused legacy component eliminates the attack surface for good. See the step-by-step guide: [Removing unused .NET Framework 2.0 / 3.5 from IIS](docs/remove-dotnet35-from-iis.md). Verify no application depends on it first.
3. **For operating systems Microsoft no longer provides Windows Update security updates for, the only real option is to upgrade the OS.** Windows 11 21H2/22H2/23H2, Server 2008/2012 and other out-of-support versions have no patch in the official matrix. The tool will not offer a wrong KB; perimeter protection (WAF/IPS) is only temporary — upgrading to a supported OS is the permanent fix.

> These three principles are also shown on the tool's **Overview** and **Fix plan** tabs, so they are visible at the point of decision.

**Supplement — web.config temporary mitigation.** When a machine cannot be patched right away, or runs an out-of-support OS, ASP.NET applications in a **CLR 4.0** pool can reduce exposure by setting `<httpRuntime targetFramework="4.6.2" />` (or higher, up to the installed framework) in `web.config`, which turns off legacy path handling. This is a **temporary mitigation, never a patch**, it **does not work for .NET 3.5 / CLR 2.0**, and it must be tested in staging first. Full details: [Temporarily mitigating NemesIIS with Web.Config](docs/web-config-mitigation.md). When one-click fix is pressed on an out-of-support OS, the tool now **lists the branch-specific temporary mitigations** (3.5: `urlLinePragmas` plus removal guidance; 4.x: the `targetFramework` switch) and offers to open the mitigation guide — no official patch does not mean no way forward (Issue #1).

## The correct detection criterion (the core of this tool)

Determining whether a system is patched **must be based on the file version**, not the registry `Version` string (the latter is a runtime version and can mislead — we observed a machine whose registry showed `4.8.10008` while the file version was `4.8.10011.0`).

| Branch | Criterion file | Fixed baseline |
|---|---|---|
| 4.8.1 | `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll` | 4.8.9366.0 (**only Win11 26H2: 4.8.10011.0**) |
| 4.8 | same as above | 4.8.4813.0 |
| 4.6.2~4.7.2 | same as above | 4.7.4152.0 |
| 3.5 | `%WINDIR%\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll` (the vulnerable component; mscorwks.dll is a cross-check warning only) | 2.0.50727.9192 (.9077 for 1809/2019; .8990 for 1607/2016) |

The registry `Release` value is used **only to identify the major branch** (4.6.2/4.7/4.7.2/4.8/4.8.1), never to decide whether a patch is installed. The common `built by: xxxx` suffix in `FileVersion` is stripped automatically before numeric comparison.

**Dual-path / dual-file cross-check** (aligned with the field batch-verification scripts):

- 4.x: `System.Web.dll` is read from **both** the `Framework64` (x64) and `Framework` (x86) pipelines; **the lower version wins**, so a stale file on one side cannot hide a vulnerable system;
- 3.5: the primary criterion file is **`System.Web.dll`** (v2.0.50727 - the vulnerable component hosting the ASP.NET compilation pipeline); `mscorwks.dll` is a cross-check warning item only. Field case: after KB5134786, System.Web=8990 meets the baseline while mscorwks=8987 lags - judging by mscorwks (or by the lower of the two) would false-positive "needs repair"; the report then shows a servicing-inconsistency remediation hint (restorehealth / repair the .NET 3.5 feature) while the verdict stays Safe.

If either file is below the baseline, the branch is judged **Vulnerable** (conservative: false positives preferred over missed detections).

## OS coverage (against Microsoft's official 2026-12-08 matrix)

The tool identifies the OS via `DisplayVersion` (marketing version label, preferred) + `CurrentBuild` (build number, fallback); both clients and servers are covered. Every OS in the official matrix is supported:

| OS covered officially | Profile | 4.8.1 baseline | KB |
|---|---|---|---|
| Windows 11 26H2 | Win11_26H2 | 4.8.10011.0 | 5137299 |
| Windows 11 26H1 | Win11_26H1 | 4.8.9366.0 | 5137297 |
| Windows 11 24H2 / 25H2 / Server 2025 | merged profile | 4.8.9366.0 | 5137282 |
| Windows Server 2022 | Server2022 | 4.8.9366.0 | 5137284 / 5137287 |
| Windows 10 21H2 / 22H2 | individual profiles | 4.8.9366.0 | 5137285 / 5137288 |
| Windows 10 1809 / Server 2019 | merged profile | — (4.8→5137289) | 5137290 |
| Windows 10 1607 / Server 2016 | merged profile | — (4.8→5137295) | 5134786 |

> ⚠️ **Out of patch scope (read this)**: see the dedicated section below. For the following cases the tool **will not offer a patch plan or a wrong KB** — follow the on-screen guidance instead.

**False-negative protection** (from the coverage audit):
- When `DisplayVersion` is missing, build ≥26300 (including the 28000+ range of 26H1) is judged by the **strictest 26H2 baseline** and flagged as "profile uncertain" — better a false positive than a missed detection;
- Windows Server is not overridden by `DisplayVersion` (prevents Server 2025 from being misread as "24H2");
- Client labels shared by 22H2/21H2 are disambiguated by build number to tell Win10 from Win11.

> Note: the observed build number of Windows 11 26H2 (26300) is lower than the "28000+" Microsoft states for 26H1 — version labels and build numbers are not strictly monotonic, which is exactly why `DisplayVersion` must take priority and ambiguous builds be handled conservatively.

## ⚠️ Out of Patch Scope / Not Affected (read this)

The tool **only offers patch plans for environments on the official affected list**. The following cases are outside this vulnerability's remediation scope; the tool will state this clearly and **will not offer another OS's wrong KB or pretend "patched"**.

### 1. .NET versions not affected by this vulnerability

Cross-verified against multiple authoritative sources (Ruijie Security SkyLab, InfoSec Monkey, Decryption Digest, MSRC), the affected list is **3.5** and **4.6.2–4.8.1**. The following versions are **not affected**:

| .NET version | Affected? | How the tool handles it |
|---|---|---|
| **4.5 / 4.5.1 / 4.5.2** | ❌ Not affected | Not reported as an affected branch |
| **4.6 / 4.6.1** | ❌ Not affected | Same as above (the vulnerability starts at 4.6.2) |
| ASP.NET Core / .NET 5 / 6 / 7 / 8 / 9+ | ❌ Not affected | Not applicable (the flaw exists only in the classic ASP.NET / .NET Framework runtime compilation pipeline) |

**Direct answer about .NET Framework 4.5**:

- **The 4.5 family is not affected by CVE-2026-142748.** Official and third-party analyses all give the affected range as "3.5 and 4.6.2 onward" — 4.5/4.5.1/4.5.2 are not in it. The code follows the same rule: `ResolveBranchFromRelease` returns `null` for `Release` values below 4.6.2, so they are not included as affected branches.
- **But "not affected by this CVE" is by no means "secure"**: 4.5 / 4.5.1 reached end of support on 2016-01-12, and 4.5.2 on 2022-04-26; **Microsoft no longer provides any security updates for them**. If a server still runs the 4.5 family, it needs no patch for this CVE specifically, but should be migrated to 4.8 / 4.8.1 as soon as possible.
- Also note: .NET Framework installs **in place** — after installing 4.8, the registry `Release` reflects 4.8 rather than staying at 4.5. So if detection shows 4.5, it is usually an older or un-upgraded environment; verify against the actual machine.

### 2. Affected operating systems with no patch in this update (out of support)

These OSes are within the vulnerability's scope, but Microsoft's 2026-12-08 update **published no patch for them**, so **there is nothing to install**:

| Operating system | Status | How the tool handles it |
|---|---|---|
| Windows 11 21H2 / 22H2 / 23H2 | Out of support, no update in the official matrix | Reports "out of support, no patch available", blocks the fix action, offers no wrong KB, and lists the advisory's temporary mitigations (WAF blocking / reducing IIS exposure / disabling unnecessary runtime compilation). Note on 23H2 (verified): the official advisory **lists 23H2 among affected platforms** (3.5 baseline 9192, 4.8.1 baseline 9366 - the tool applies them and still reports "Vulnerable" below baseline), but neither the official 12-08 matrix nor KB5137282's applicability list (24H2/25H2/Server 2025 only) includes 23H2; its .NET update line ended in Oct 2026 (KB5127692) and no December patch exists. The third-party KB5137286 claim has been verified as not this update's number |
| Windows Server 2008 / 2008 R2 / 2012 / 2012 R2 | Out of support (ESU for Server 2012/2012 R2 ended 2026-10-13) | Same as above; recommends upgrading the OS or adding WAF-style mitigation |
| Early Windows 10 versions (1507 / 1511 / 1703 / 1709 / 1803, etc.) | Out of support | Same as above (note: 1607 / Server 2016 are still covered, see the table above) |
| Unrecognizable build / ambiguous profile | Indeterminate | Judged by the strictest baseline conservatively (false positive over missed detection), flagged "profile uncertain" in the report |

> For these systems, the only permanent fix is **upgrading to a supported OS**; perimeter protection (WAF/IPS signatures) is only a temporary mitigation, not a replacement for upgrading.

### 3. Other cases outside remediation scope

- **IIS not installed or classic ASP.NET not enabled**: no HTTP attack surface. The tool still reports framework version status, but notes the limited exposure in the risk description; patching the framework components is still recommended.
- **ASP.NET Core / .NET 5+ applications**: not affected, no action needed.
- **Not a single-product issue**: Exchange, SharePoint and other products using the same ASP.NET code path are affected too and should be reviewed (this tool covers framework-level detection; product-specific upgrades are handled separately).

## Frequently asked questions (FAQ)

### Q1: The report says .NET Framework 3.5 (2.0.50727) is affected, but we don't run any legacy apps. Do we have to patch it?

Usually **no patching is needed** — on many servers .NET 3.5 was enabled by default or turned on incidentally by some installer, while the business actually runs only 4.6 or later. If you confirm nothing depends on .NET 3.5, the cleanest fix is to **disable/remove the legacy component instead of patching it**:

- GUI: Server Manager → Add roles and features → **Features** → uncheck **.NET Framework 3.5 Features** → Finish (on clients: Control Panel → "Turn Windows features on or off").
- Command line (admin): `dism /online /disable-feature /featurename:NetFx3` (confirm the exact feature name first with `dism /online /get-features | findstr NetFx3`).
- Re-run this tool afterwards; the 3.5 branch should no longer appear. If it still does, check for leftovers under `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v2.0.50727`.

> ⚠️ Before disabling: applications written for .NET 2.0/3.0/3.5 and some legacy management components will stop working. Verify on a test machine first if unsure — or patch it and leave it enabled.

### Q2: "One-click fix" failed or found no update. What now?

One-click fix goes through Windows Update Agent (WUA) and depends on the machine's Windows Update / WSUS policy. It commonly fails on network-isolated servers, when WSUS has not approved the KB, or when the Windows Update components are broken. Fall back to a **manual download and install** — the tool provides the entry points:

1. On the **Fix plan** tab, select the branch and click **Open official page** (or use the catalog search link) to reach the Microsoft Update Catalog and locate that KB.
2. Download the `.msu` (or .NET component installer) matching this machine's OS and architecture.
3. Back on the **Fix** tab, switch to **③ Offline import of a local package**, pick that file — the tool verifies the Microsoft signature and installs it silently. If the server has internet and you have an official direct link, use **② Online download** instead.
4. Reboot, then click **Rescan** to confirm the file version has reached the baseline.

> A manually downloaded `.msu` also carries Microsoft's signature; the tool's Authenticode check will reject a package from an untrusted source. If WSUS is mandatory, ask the administrator to approve the KB there and then retry mode ①.
>
> **Server 2016 / Win10 1607 have two more official prerequisites** (KB5134786 page, "Before you install this update"): (1) a **Windows update released on or after July 8, 2025** (e.g. KB5062560) must be installed - this applies to Catalog/WSUS standalone installs too; a too-old OS baseline is judged "not applicable"; (2) install the latest Servicing Stack Update **SSU KB5134638** (>=10.0.14393.9773) first, otherwise the update "might not be offered / installable". WSUS must approve KB5134638 together with the target KB. **Correct order**: recent 2016 monthly OS cumulative update (>=2025-07) → SSU → restart → KB5134786 (3.5 + 4.6.2-4.7.2 branches) / KB5137295 (4.8 branch) → restart and re-verify. Note KB5137295 officially requires ".NET Framework 4.8 installed" - "not applicable" on machines without 4.8 is correct; do not force it. The tool's Fix Plan page shows both prerequisites for 2016 profiles.

## Features

1. **Environment detection**: OS profile, installed .NET branches (with dual-path / dual-file cross-check), IIS/ASP.NET status, with severity color blocks.
2. **Dynamic plans**: matches the Microsoft 2026-12-08 cumulative-update KB by "OS + .NET version" (including the 26H1/26H2 special cases).
3. **Three remediation modes**:
   - ① **Windows Update one-click install** (recommended): WUA COM late binding, search-and-install by KB, no manual download;
   - ② Online download of the patch → verify Microsoft signature → silent install (paste an official direct link);
   - ③ Offline import of a local package → verify signature → silent install (for network-isolated servers).
4. **Privilege model**: detection needs no elevation; UAC elevation only when installing.
5. **Restart discipline (reboot-pending detection)**: checks the three canonical signals — CBS `RebootPending`, WU `RebootRequired`, and `PendingFileRenameOperations`. When file versions meet the baseline but a reboot is pending, the verdict is downgraded to "pending reboot" instead of "fixed": a running w3wp keeps the old runtime loaded, so skipping the reboot means a fake fix.
6. **KB installation cross-check**: queries the local WUA installed-updates store (`IsInstalled=1`, no network needed) to verify whether the branch KB is installed (including install date). Advisory signal only: baseline met but KB absent → notes possible supersession by a later cumulative update; KB installed but version below baseline → anomaly warning (wrong package / partial install / rollback). The file version always remains the basis for judgment. The check falls back through three channels - WUA, then WMI QFE, then the **CBS component-store registry** (so machines with both WUA and WMI broken still reveal registered installs; the CBS channel is conservative: only `CurrentState=0x70` (Installed) counts as installed, Superseded/Staged etc. are treated as not installed - under-report rather than false-positive). The check runs on a dedicated background thread with a **5-second timeout guard** (auto-degrades to "check failed/timeout" when the WUA/WMI component is unresponsive, never freezing the UI), and the whole scan runs off the UI thread.
7. **ASP.NET configuration posture (exploitation-prerequisite reference)**: read-only check of the machine-level web.config for the `UseLegacyPathHandling` switch and cookieless session settings; when applicationHost.config is readable, application-pool statistics (including No-Managed-Code pools) are included. Degrades gracefully without admin rights. Posture reference only — it never changes the risk verdict.
8. **Related-advisory alerts**: when IIS is detected, the report also covers same-month, independent vulnerabilities — CVE-2026-105519 (IIS access-restriction bypass, 2026-12-10 out-of-band update, **exploited in the wild**; the per-OS out-of-band KB is matched and its installation state checked), CVE-2026-145705 (IIS2Bleed, fixed in the monthly update), and CVE-2026-118158 (same-batch Exchange RCE). Microsoft states explicitly: the 12-08 .NET update and the 12-10 IIS out-of-band update are independent — **both must be installed** for full protection.
9. **Re-verification report**: one-click re-scan and export a text report (including reboot status, KB cross-check, configuration posture, and related advisories). The report conclusion is three-way: Vulnerable → affected; otherwise any Unknown branch → "indeterminate" (an all-Unknown snapshot never claims "safe").
10. **Bilingual (EN/ZH)**: one EXE with two built-in string tables, switchable anytime from the bottom-right corner; default follows the system UI culture. You can also force a language on the command line: `DotNet.NemesIIS.Hot.Fix.exe --lang=en` / `--lang=zh` (case-insensitive, arguments may appear in any order). Switching languages does not lose logs, scan results, or the current step. A `--demo` flag launches the tool with a built-in sample dataset (simulated host WEB-SRV-01 / Windows Server 2022, both .NET 4.8 and 3.5 flagged vulnerable): it auto-scans on load and disables all fix actions — useful for screenshots and documentation. `--tab=N` and `--shot=path` are extra demo helpers that jump to tab N and save a window bitmap; they take effect only together with `--demo` and are silently ignored otherwise.
11. **Install diagnostics & "already installed" guard** (driven by real-machine feedback): wusa/WUA exit codes are mapped to actionable causes - 0x80240017 not applicable (architecture/branch/OS/superseded), 0x240006 already installed (restart-and-verify hint), 0x800F0823 SSU too old (install KB5134638 etc. first). When WUA COM is unavailable (service disabled/broken, surfacing as "TargetInvocationException"), the tool unwraps the real HRESULT and appends the wuauserv service state; the KB cross-check falls back to WMI `Win32_QuickFixEngineering` (same source as the Installed-programs list). When a KB is verified installed but versions stay below baseline, the fix entry blocks duplicate installs and guides "restart → re-verify" (plan page, report, and dialog). Local package import verifies and installs from the original path without copying into the temp directory (avoids session-level TEMP subdirectory gaps and multi-GB copies filling the system drive).
12. **About tab**: a 6th tab describing the tool, showing the assembly version, and linking to the GitHub repos (this tool and Wangcaisoft.DotNet.Util), the NuGet packages, and the Microsoft CVE/advisory pages. The window icon is the Wangcaisoft.DotNet.Util NuGet icon, embedded into the single exe.

## Screenshots

The UI is fully bilingual (EN / Chinese). Below are the English screenshots; the Chinese versions of the same screens are linked under each image. All screenshots show the tool running with `--demo`, the built-in demo dataset that simulates a typical vulnerable host (**WEB-SRV-01 / Windows Server 2022 21H2**, IIS + ASP.NET registered, .NET 4.8 and 3.5 both below the fixed baseline). It is illustrative sample data — not a scan of your own host.

**Step 1 — Overview / what the tool does**

![Overview (EN)](docs/screenshots/01-overview-en.png)
[Chinese version](docs/screenshots/01-overview-zh.png)

**Step 2 — Environment detection**

![Environment detection (EN)](docs/screenshots/02-scan-en.png)
[Chinese version](docs/screenshots/02-scan-zh.png)

The built-in demo dataset (`--demo`): on Windows Server 2022 (21H2), both .NET Framework 3.5 and 4.8 are flagged as **Vulnerable** (file versions below the fixed baselines) — color-coded rows, with the OS profile, IIS/ASP.NET status, and the reason for each verdict. A real scan shows your own machine's data in the same layout.

**Step 3 — Fix plan (matched KB per OS + .NET version)**

![Fix plan (EN)](docs/screenshots/03-fixplan-en.png)
[Chinese version](docs/screenshots/03-fixplan-zh.png)

**Step 4 — Apply fix (one-click Windows Update / online / offline)**

![Apply fix (EN)](docs/screenshots/04-applyfix-en.png)
[Chinese version](docs/screenshots/04-applyfix-zh.png)

**Step 5 — Verification report (re-scan and export)**

![Verification report (EN)](docs/screenshots/05-report-en.png)
[Chinese version](docs/screenshots/05-report-zh.png)

**Step 6 — About (version, license, project links)**

![About (EN)](docs/screenshots/06-about-en.png)
[Chinese version](docs/screenshots/06-about-zh.png)

## Build

Environment: .NET SDK (verified on 10.0.109 locally) + .NET Framework v4.6.2 reference assemblies installed on Windows.

```bash
dotnet build DotNet.NemesIIS.Hot.Fix.sln -c Release
```

Expected: **0 Warning / 0 Error**. Outputs:
- `src/UI/bin/Release/net462/DotNet.NemesIIS.Hot.Fix.exe` (deliver this single file — no `.config` or companion files needed)
- `src/Tests/bin/Release/net462/DotNet.NemesIIS.Hot.Fix.Tests.exe` (self-test)

## Tests

```bash
cd src/Tests/bin/Release/net462
DotNet.NemesIIS.Hot.Fix.Tests.exe                   # 180 unit/logic tests
DotNet.NemesIIS.Hot.Fix.Tests.exe --smoke           # read-only real-machine smoke test (Chinese report)
DotNet.NemesIIS.Hot.Fix.Tests.exe --smoke --lang=en # read-only real-machine smoke test (English report)
```

Coverage: numeric version comparison (including the `built by` suffix, lexicographic-order trap, all threshold boundaries), completeness of every OS×branch combination in the patch matrix, 26H1/26H2 special cases, OS build-number mapping, 32/64-bit registry views, side-by-side versions, conservative handling of file-version read failures, branch correction on in-place upgrade, IIS status, dual-basis ASP.NET registration check (registry + applicationHost.config handler mapping, three-state), wusa/NDP install commands and all exit-code branches (0/3010/1641/1223/5/2359302, including 1223 with the process not started — the real UAC-cancel case — and 2359302 "already installed"), three-branch report conclusion (vulnerable / unknown / safe; an all-Unknown snapshot never reports "safe"), end-to-end scan and plan generation, report output, signature-verification failure paths; **dual-path / dual-file verdicts**: 4.x Framework64/Framework System.Web.dll lower-wins, 3.5 judged by System.Web.dll with mscorwks as a cross-check warning (stale mscorwks yields a servicing-inconsistency note), a missing cross-check file never affects the main verdict; **restart discipline**: any of the three signals means reboot-pending, baseline-met + reboot-pending → `AwaitingReboot` and the report never claims "fixed", the section is omitted when no reader is injected; **KB cross-check**: all four states (not checked / installed / not found / check failed) + three-channel fallback (WUA → WMI QFE → CBS registry) + install date in the report + both anomaly notes + WUA/CBS unavailability never misjudged + 5-second timeout guard; **configuration posture**: switch/cookieless parsing, app-pool counts within the applicationPools section, scope note when unreadable, checked only when ASP.NET is registered; **related advisories**: full-profile out-of-band KB mapping (including the verified KB5143584/KB5143580), no-KB note for out-of-support profiles, end-to-end KB state check; **out-of-support notes**: the 23H2/KB5137286 discrepancy note and the LegacyUnsupported 2012/2012 R2 scope note; **OS coverage audit regression**: builds 26300/28000 without a version label judged by the conservative 26H2 baseline and flagged uncertain, precise judgement when a label is present, Server 2025 not overridden by a 24H2 label, 22H2 disambiguated by build number, Win11 21H2/22H2/23H2 and legacy Windows judged out of support with no KB, conservative baseline for 4.8.1 when the profile is uncertain; **localization**: identical EN/ZH key sets, no `!!key!!` missing-translation placeholders, no Chinese characters in English entries, no Chinese in core verdict/report output under English mode, automatic language selection from the system culture. All core logic is tested via injected fakes and compiled from the same source as the UI.

**Local real-machine smoke test passed**: correctly identified as the 26H2 profile, 4.8.1 file version `4.8.10011.0` judged as safe (this also verified that the misleading registry value `4.8.10008` is correctly avoided).

### Items still requiring real-machine verification (not coverable locally)

1. Run `--smoke` on one machine each of Server 2016 / 2019 / 2022 / 2025 to confirm OS profile and baseline matching.
2. On an **unpatched** IIS+ASP.NET machine, confirm the verdict is "Vulnerable" and test ① WUA one-click install (subject to that machine's Windows Update / WSUS policy).
3. Download a real `.msu` from the Microsoft Update Catalog and use modes ②③ to verify Authenticode signature validation passes and silent install works.
4. Reboot after install and re-verify the file version has reached the baseline.
5. Real-machine verification of the WUA KB cross-check: a machine with the KB installed should show "Installed (with install date)"; under WSUS/network-isolated conditions it should degrade gracefully to "Check failed" without affecting the file-version verdict.
6. Real-machine verification of reboot-pending detection and configuration posture: a machine patched but not yet rebooted should show "pending reboot"; confirm applicationHost.config reading and graceful degradation under both admin and standard-user contexts.
7. Re-verify the out-of-band KB numbers for CVE-2026-105519 per OS: Server 2022 KB5143584 and Server 2025 KB5143580 have been checked against Microsoft support pages; the remaining profiles (1607/1809/21H2-22H2/26H1/26H2) come from consistent third-party compilations — re-verify each against MSRC/Update Catalog before wide rollout.

## Project structure

```
DotNet.NemesIIS.Hot.Fix.sln
src/
  Core/    # detection, version comparison, patch matrix, download, signature, install, report, bilingual string table (pure logic)
  UI/      # WinForms, compiles Core sources directly → single exe
  Tests/   # zero-dependency self-test, compiles Core sources directly → tests the same logic
```

## Versioning & releases

- **Version format**: `MAJOR.MINOR.YEAR.MMDD` (same date-based scheme as NewLife.Core / Wangcaisoft.DotNet.Util), e.g. `1.0.2026.1213`. The version is generated at build time from the UTC date and written into the exe's `AssemblyVersion` / `FileVersion` / `InformationalVersion`; `InformationalVersion` also carries the git commit hash.
- **App icon**: the WinForms icon is the [Wangcaisoft.DotNet.Util](https://www.nuget.org/packages/Wangcaisoft.DotNet.Util) NuGet package icon (`logo.128.png`), converted to a multi-size `.ico` (16/32/48/64/128) and embedded into the single exe — still **zero third-party NuGet dependencies** at build and runtime.
- **Automatic release**: pushing a `v*` tag (e.g. `git tag v1.0.2026.1213 && git push origin v1.0.2026.1213`) triggers `.github/workflows/release.yml`, which builds on a Windows runner, runs the self-tests, and publishes a zip (single exe + both READMEs + `LICENSE` + bilingual screenshots in `docs/screenshots/` + the .NET 3.5 removal guide and web.config mitigation guide + SHA256) to **GitHub Releases**. The tag's version is injected into the exe so the Release name and the binary version always match.
- The local `publish/` directory is no longer committed — official binaries come only from GitHub Releases.

```bash
# Force a specific version at build time (CI injects the tag version the same way)
dotnet build src/UI/DotNet.NemesIIS.Hot.Fix.UI.csproj -c Release -p:AppVersion=1.0.2026.1213
```

## License

[MIT](LICENSE) — Copyright (c) 2026 cuiwenyuan.

This project is fully open source. You are free to review the source code and build it yourself. If you have any doubt about the safety of a pre-built binary, inspect the code and compile from source instead of trusting a distributed package. The full license text is in [LICENSE](LICENSE); the same notice is shown on the tool's **About** tab and in the welcome text.

## Disclaimer

For authorized security hardening only. Patches come from official Microsoft channels. If compromise is suspected after patching, rotate secrets such as database connection strings and API keys, and investigate anomalous files and processes. WAF rules are only a temporary mitigation and are no substitute for patching.
