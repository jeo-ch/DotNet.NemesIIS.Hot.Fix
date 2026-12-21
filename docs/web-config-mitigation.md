# Temporarily mitigating NemesIIS (CVE-2026-142748) with Web.Config

> 🌐 Language: **English** | [Chinese (Simplified)](web-config-mitigation.zh-CN.md)

This guide explains how to **temporarily reduce** exposure to CVE-2026-142748 (NemesIIS) by editing an ASP.NET application's `web.config`. It mainly targets two scenarios: you cannot take the server offline to patch right now, and systems Microsoft no longer updates (for example Windows Server 2008/2012/2012 R2).

> ⚠️ **Read these three points first**
>
> 1. **This is not a patch — it is a temporary mitigation only.** Microsoft's MSRC states there is no official workaround: the only complete fix is the 2026-12-08 .NET Framework security update plus a **server reboot**. This method blocks one link of the attack chain and can be overridden by application configuration or bypassed by exploit variants.
> 2. **It only works for .NET Framework 4.x applications running in CLR 4.0 application pools.** Microsoft explicitly states that legacy path handling **cannot** be disabled for .NET Framework 2.0/3.5 (CLR 2.0 pools), so the two switches below are **completely ineffective for .NET 3.5**.
> 3. **Test in staging before rolling out.** Changing `targetFramework` alters ASP.NET runtime behaviour (request validation, URL handling, TLS defaults, etc.) and may break legacy applications; setting a version higher than the one installed causes an immediate HTTP 500. Validate in a test environment first, roll out host by host, and keep a rollback plan.

## Why it works (the mechanism)

The public exploit chain relies on an old behaviour: when a site's `targetFramework` is below 4.6.2 or unset, ASP.NET keeps "legacy path handling" (`Switch.System.IO.UseLegacyPathHandling` defaults to `true`), so `...` in a URL is treated as `..`. That allows traversal into system folders to reach a Windows-shipped `.aspx` page compiled as VB, ultimately injecting the file name as VB code and executing it.

Starting with **.NET Framework 4.6.2**, the new path normalization is on by default and legacy path handling is off by default, so `...` is no longer collapsed into `..` and this public chain breaks. The goal of this guide is to make sure your application runs under that behaviour.

## Check applicability first (don't waste your time)

Confirm all three points. If any fails, use the other measures (see "When this does not apply" below):

1. **The app runs in a CLR 4.0 application pool**: IIS Manager → Application Pools → check the ".NET CLR version" is `v4.0`. If it is `v2.0` (.NET 3.5), this guide does not apply.
2. **The version you write is actually installed**: the `targetFramework` value must not exceed the installed .NET Framework 4.x (for example, Server 2016/2019 has no 4.8.1; writing `4.8.1` causes HTTP 500). Check the installed version:
   ```bat
   (Get-Item "%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll").VersionInfo.FileVersion
   ```
3. **You can edit the app's web.config**: apply this to every exposed application, including the root application of each IIS site and child applications (not just those under `C:\inetpub`).

## Method 1: raise httpRuntime targetFramework (preferred)

Add or confirm the following in the `<system.web>` section of each ASP.NET application's `web.config`:

```xml
<configuration>
  <system.web>
    <httpRuntime targetFramework="4.6.2" />
  </system.web>
</configuration>
```

- Use **4.6.2 or higher**, but **never higher than the .NET Framework version actually installed** (4.8 installed → use `4.8`).
- It **must be `<httpRuntime targetFramework="…">`, not `<compilation targetFramework="…">`.** Changing only `compilation` does not disable legacy path handling — this is the most common mistake.
- If `targetFramework` is unset, or set to 4.6.1 or lower, legacy path handling remains on by default.

Locate applications that need changes from the command line:

```bat
Get-ChildItem C:\inetpub -Recurse -Filter web.config -ErrorAction SilentlyContinue | Select-String -Pattern 'targetFramework|UseLegacyPathHandling'
```

> Empty output means those applications set neither value, so they are in scope. Also inspect the machine-level `web.config` / `machine.config` and other site roots.

## Method 2: explicitly disable the UseLegacyPathHandling switch

If you cannot change `targetFramework` for compatibility reasons, explicitly set the switch to `false`. Microsoft documents two equivalent forms:

```xml
<!-- Form A: appSettings (note the key name) -->
<configuration>
  <appSettings>
    <add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="false" />
  </appSettings>
</configuration>
```

```xml
<!-- Form B: AppContextSwitchOverrides -->
<configuration>
  <runtime>
    <AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false" />
  </runtime>
</configuration>
```

> ⚠️ **Note the key name**: the correct forms are `AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling` or `AppContextSwitchOverrides`. The `aspnet:UseLegacyPathHandling` key seen online **does not exist and has no effect** — do not use it.

Check everywhere that could set the switch back to `true` and change each to `false`:

- `<runtime><AppContextSwitchOverrides>` in `web.config` / `machine.config`
- the `<appSettings>` key above in `web.config`
- registry: `HKLM\SOFTWARE\Microsoft\.NETFramework\AppContext`
- `AppContext.SetSwitch(...)` in application startup code

## Method 3: disable URL line pragmas (also works for 3.5)

This targets another link of the chain. It runs in parallel with the methods above and **also applies to .NET 3.5**:

```xml
<configuration>
  <system.web>
    <compilation urlLinePragmas="false" />
  </system.web>
</configuration>
```

Also remove or set `LinePragmas="false"` in the `@ Page` / `@ Control` / `@ Master` directives of `.aspx / .ascx / .master` files where it is explicitly `true` (the default is already `false`; only change explicit `true` values).

## After the change

1. Recycle the affected application pools (overlapped recycle), for example:
   ```bat
   %WINDIR%\System32\inetsrv\appcmd.exe recycle apppool /apppool.name:"DefaultAppPool"
   ```
2. Verify the effective configuration: re-read the app config and confirm `targetFramework` ≥ 4.6.2 or the switch is `false`.
   > Note: this completes "configuration mitigation" only — it does **not** mean the patch is installed. Patch status must still be confirmed with this tool by checking the `System.Web.dll` file version.
3. Re-verification of the actual fix is still based on the file version: 4.8 requires ≥ `4.8.4813.0`, 4.8.1 ≥ `4.8.9366.0` (`4.8.10011.0` on Windows 11 26H2), and 4.6.2–4.7.2 ≥ `4.7.4152.0`.

## Rollback

Keep a backup of the original `web.config`; delete or revert the changed lines and recycle the application pool. Automation scripts for IIS normally back up the original `web.config` and write a rollback script — do the same manually if you edit by hand.

## When this does not apply

| Scenario | What to do instead |
|---|---|
| .NET 3.5 / CLR 2.0 application pool | These switches do nothing. Follow [Removing unused .NET Framework 2.0 / 3.5 from IIS](remove-dotnet35-from-iis.md); if it must stay, install the 3.5 security update and add WAF/restricted access. |
| Cannot take the server down to patch | Apply this mitigation plus a WAF (Azure WAF has a custom rule), then schedule a patch-and-reboot window as soon as possible. |
| Out-of-support OS (2012/2012 R2, etc.) | No official patch exists. CLR 4.0 apps can reduce exposure with this guide, but it is not "protection"; migrate to a supported OS as soon as possible and avoid direct internet exposure until then. |
| Suspected compromise | Do not stop at patching or config changes: isolate the host, preserve logs, rotate the machineKey and database credentials/secrets, and hunt for `w3wp.exe → vbc.exe → cmd/powershell` process chains; rebuild from a clean image if compromise is confirmed. |

## References

- Microsoft Security Blog — [Critical ASP.NET and IIS vulnerabilities: exploitation, mitigation and guidance](https://microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance)
- Microsoft Learn — [Mitigation: Path Normalization](https://learn.microsoft.com/en-us/dotnet/framework/migration-guide/mitigation-path-normalization)
- Microsoft MSRC — [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- Searchlight Cyber — [NemesIIS research](https://www.slcyber.io/research/nemesiis)

Related: the [three key principles in the README](../README.md) (a complement to principles 2 and 3).

## Appendix: response checklist for the same-month IIS vulnerabilities (CVE-2026-105519 / CVE-2026-145705)

This document targets CVE-2026-142748 (NemesIIS). Two independent IIS-side vulnerabilities shipped in the same December 2026 batch; the response posture is below (this tool automatically cross-checks the out-of-band KB and the fix baselines when IIS is detected):

1. **CVE-2026-105519** (IIS path/query desynchronization: access-restriction bypass → source/`web.config` disclosure → ViewState forgery and RCE when a static machineKey exists; **exploited in the wild**, CISA KEV 2026-12-10):
   - Fix = the 2026-12-10 out-of-band update (per OS: Win10 1607/Server 2016 → KB5143581; 1809/2019 → KB5143582; 21H2/22H2 → KB5143583; Server 2022 → KB5143584; Server 2025 → KB5143580; Win11 24H2+ → KB5143579/5143578). **A full reboot is required** (recycling app pools does not count).
   - Independent from the 12-08 .NET Framework update (this document's topic): the 12-10 package cumulatively includes the monthly Windows update but **not** the .NET update — install both; one reboot covers both.
   - **If compromise is suspected, rotate the machineKey**: patching cannot retract leaked keys; replace `validationKey` and `decryptionKey` as a pair, consistently across the farm; deleting the `<machineKey>` node is not a rotation.
   - Transitional mitigation: WAF rules for `(X(` + `/..?`, `%2e%2e`, anomalous `WebResource.axd` request shapes; converge managed `*.js` handler mappings and the `WebResource.axd` exposure. IIS logs are the primary evidence source (the exploit leaves no on-disk traces).
   - **When installation reports "not applicable / invalid data / request not supported"** (wusa 0x8007000D, dism 0x80070032 - observed with identical codes on two independent machines in the field): a corrupt component store, a registry/store version drift, or a stuck servicing transaction can each cause it. Three self-checks: compare the "image version" from `dism /online /get-intl` with the system build (**a match does NOT rule out store corruption**); check whether `C:\Windows\WinSxS\pending.xml` exists (present with no installation in progress = stuck transaction); verify the package with `certutil -hashfile <pkg> SHA1` to rule out transfer corruption. Repair order: `dism /online /cleanup-image /restorehealth` → `sfc /scannow` → reboot → install the latest SSU before the out-of-band package; see `C:\Windows\Logs\DISM\dism.log` and `CBS\CBS.log` for the exact cause.

2. **CVE-2026-145705** (IIS2Bleed: HTTP.sys out-of-bounds read on HTTP/2/3 multipart range requests → memory disclosure of `web.config`/connection strings, RCE under specific configurations):
   - No separate KB; fixed by the December 2026 monthly cumulative update (fixed baselines: 17763.9623 / 19044.7940 / 19045.7940 / 20348.6016 / 26100.34029 / 26100.10248 / 26200.10248 / 26300.10248 / 28000.3779; Server 2016 and earlier are not on the affected list). The 12-10 out-of-band cumulative includes the monthly update, so either one suffices.
   - Transitional mitigation: when patching cannot happen immediately, set `EnableHttp2Tls` / `EnableHttp2Cleartext` / `EnableHttp3` to 0 under `HKLM\SYSTEM\CurrentControlSet\Services\Http\Parameters` and reboot; monitor for `WEB~1.CON` 404s followed by 206s from the same client.

## Appendix: the nemesiis-waf mitigation layer (server-level blocking; a stronger option than the web.config switches above)

For **out-of-support OSes with no official patch**, the web.config switches above only cover applications you can reconfigure; [nemesiis-waf](https://github.com/jeo-ch/nemesiis-waf) (native C++ IIS global module, MIT, zero dependencies, ~200KB x2) blocks NemesIIS exploit requests on raw bytes at HTTP.sys **before** they enter the IIS pipeline - one install covers every site and app pool (IIS 7.0-10.0 / Server 2008-2022, including 32-bit pools). This tool auto-detects its install/enable/block status in the [Mitigation layer] report section.

- **Install** (admin cmd): `scripts\install-iis-module.bat` (automatic appcmd snapshot backup + ACL lockdown; `strict` is the recommended mode; use `observe_quotes` for download sites whose filenames contain CJK curly quotes)
- **Verify**: `bin\nemesiis_waf_verify.exe --host 127.0.0.1 --port 80 --domain <site-binding>` (raw-TCP probe - do not use a browser; client-side normalization hides the attack bytes)
- **Audit**: `C:\ProgramData\nemesiis-waf\audit.jsonl` (per-event BLOCK/DETECT JSONL, rotates at 20 MiB) + IIS logs with `sc-status=403`
- **Emergency bypass** (zero downtime): set `enabled=0` in `C:\Program Files\nemesiis-waf\nemesiis_waf.ini` - hot-reloaded within 5 seconds, no iisreset needed
- **Rollback**: `uninstall-iis-module.bat --recycle` (clean uninstall) / `--purge` (full removal) / `--restore <snapshot-name>` (restore the pre-install applicationHost.config)
- **Boundaries (important)**: the WAF is a mitigation, not a patch - rules cover the public exploit shapes and can be bypassed by variants; on machines where the patch can be installed, **the patch always wins**, with the WAF as defense in depth only.
