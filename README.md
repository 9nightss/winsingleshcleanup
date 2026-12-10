# Windows Single-Shot Cleanup

A PowerShell experiment for Windows cleanup and performance-related maintenance operations.

**Status: experimental and destructive. Do not run this script on a daily-use system or any machine whose configuration, recovery data, application state, or diagnostic history must be preserved.**

The repository currently contains one executable script, `powercleanup.ps1`. It performs a fixed sequence of cleanup and system-modification operations with no interactive per-operation confirmation, no dry-run mode, and no rollback mechanism.

The current implementation is substantially more destructive than the phrase "cleanup" may suggest. In particular, it attempts broad registry deletion, removes restore snapshots and installer files, clears event logs, removes third-party drivers, changes service startup configuration, and terminates selected applications.

## What the script currently does

The script is designed for Windows PowerShell and requests elevation at startup. If it is not running as administrator, it launches another PowerShell process with `-ExecutionPolicy Bypass` and the `RunAs` verb, then exits the original process.

It then executes the following operations in a fixed sequence.

### File, cache, and system cleanup

- Deletes contents under the current user's temporary directory and `C:\Windows\Temp`.
- Deletes all Volume Shadow Copies through `vssadmin delete shadows /all /quiet`.
- Deletes Windows Prefetch contents.
- Deletes contents of Windows Update's `SoftwareDistribution\Download` and `DataStore` directories.
- Deletes files under Windows Logs and the Windows Event Log storage directory.
- Deletes `C:\Windows\MEMORY.DMP`.
- Runs Disk Cleanup using `cleanmgr.exe /sagerun:1`.
- Empties the Recycle Bin.
- Deletes cache contents from specific default Chrome, Edge, and Firefox profile paths.
- Deletes files under the Windows Defender Scans directory.
- Deletes files under Windows Installer's directory.
- Clears Windows Error Reporting data, font caches, thumbnail caches, ETL/WMI log files, and Delivery Optimization files.
- Resets Microsoft Store cache with `wsreset.exe`.
- Flushes the DNS resolver cache and deletes queued printer spool files.
- Clears clipboard contents.

### Registry operations

The function named `Clean-Registry` is unsafe and must not be treated as a legitimate registry-cleaning implementation.

It attempts to delete:

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` — the machine-wide uninstall/application registration tree.
- Every immediate subkey enumerated beneath `HKCU:\Software` — a broad set of per-user application configuration and state.

The second operation is not limited to stale or unnecessary entries. It can remove configuration for many installed applications. The first can remove machine-wide application registration information. Both operations can leave Windows and installed software in an inconsistent state.

**Do not execute the current `Clean-Registry` function.**

### Driver removal

The `Clear-OldDrivers` function parses the output of `pnputil /enum-drivers` and invokes:

```powershell
pnputil /delete-driver <published-name> /uninstall /force /reboot
```

for every matching published driver name. The implementation does not establish that a driver is obsolete, unused, superseded, or safe to remove. It is not a targeted stale-driver cleanup routine. It can remove drivers required by connected or installed hardware and may trigger uninstall/reboot behavior.

### Performance and configuration changes

The script also:

- Changes visual-effects registry values for the current user.
- Stops and disables the SysMain service.
- Stops and disables Windows Search.
- Disables hibernation using `powercfg -h off`.
- Sets a High Performance GPU preference for selected application paths if those executables exist.
- Activates the High Performance power plan.
- Attempts to reduce process working sets.
- Downloads and runs Microsoft's Sysinternals RAMMap if it is not already present in the temporary directory, using the `-E` option to empty standby lists.
- Force-terminates processes named Photoshop, Blender, AfterFX, Chrome, and VLC.

These settings are not universally beneficial. Disabling indexing, SysMain, or hibernation changes normal Windows behavior and can reduce functionality or increase power consumption. Terminating applications can cause unsaved work to be lost.

## Important implementation defects

The current script has several correctness and safety problems:

1. **Undefined final function:** the script calls `Optimize-SystemPerformance`, but no function with that name is defined. The performance functions are invoked directly before this call, so the undefined command does not prevent the preceding operations from running.
2. **No dry-run or confirmation:** destructive commands execute without a review stage or operation-level consent.
3. **No rollback:** service startup types, power settings, registry changes, driver removals, and deleted data are not recorded in a restoration plan.
4. **Broad error suppression:** many file and service operations use `-ErrorAction SilentlyContinue`, making it difficult to distinguish success from failure.
5. **Unverified external executable:** RAMMap is downloaded from the Sysinternals download endpoint and executed without an explicit signature or hash verification step in the script.
6. **Fixed application targets:** the process-kill list is hard-coded and is executed as part of the normal sequence, not exposed as a genuinely optional user choice.
7. **Potentially misleading completion message:** the script prints `System Cleanup Complete!` even though individual operations may have failed and the undefined function call may have emitted an error.
8. **No structured audit log:** there is no reliable per-operation record of what changed, what failed, or what needs restoration.

The `Show-GPUUsage` function is defined but is not called by the execution sequence. The script also does not implement the README's claimed general CPU/GPU optimization or a measured performance evaluation.

## Requirements

- Windows 10 or Windows 11.
- Windows PowerShell with administrator privileges for the operations attempted by the script.
- Internet access if RAMMap is not already present in the temporary directory.
- RAMMap is downloaded from the Microsoft Sysinternals distribution endpoint when needed.

The script uses Windows-specific commands and paths. It is not cross-platform.

## Running the script

The script currently attempts to elevate itself automatically. The command below starts it manually:

```powershell
powershell.exe -NoProfile -File .\powercleanup.ps1
```

**This is documentation of the current behavior, not a recommendation to run it.** The script has no safe preview mode. Do not test it on a production machine, a work machine, or a system containing data you cannot afford to lose.

## Safety assessment

The current default execution sequence is unsuitable for routine maintenance. Among the most consequential operations are:

| Operation | Risk |
|---|---|
| Delete all shadow copies | Removes local restore/version recovery points |
| Delete Windows Installer files | Can impair repair, update, or uninstall operations |
| Clear Security and other Event Logs | Destroys diagnostic and audit history |
| Broad registry deletion | Can break application configuration and registration |
| Remove all matched third-party drivers | Can break hardware and require recovery/reinstallation |
| Delete Defender scan data | Removes security-product scan data and history |
| Disable services and hibernation | Changes system behavior and power-management features |
| Force-stop selected applications | Can discard unsaved work |
| Delete update datastore contents | Can disrupt Windows Update state and troubleshooting |

The script is not a secure erasure tool, a validated Windows debloating utility, or a performance benchmark. Deleting files and caches does not by itself demonstrate a performance improvement.

## Recommended engineering direction

Before expanding this project, the execution model should be redesigned around explicit, reversible operations:

1. **Inventory and classification:** distinguish disposable caches from recovery data, security records, installer resources, drivers, and application state.
2. **Dry-run by default:** report exact targets, estimated impact, and commands without modifying the system.
3. **Explicit operation selection:** each cleanup or tuning action should be independently selectable, with destructive categories disabled by default.
4. **Protected exclusions:** never bulk-delete registry hives/trees, Windows Installer resources, driver packages, restore points, or security/audit logs as generic cleanup.
5. **Pre-change snapshots:** record service startup states, power configuration, registry values, and other reversible settings before applying changes.
6. **Targeted maintenance:** use supported Windows servicing and storage-maintenance interfaces instead of broad path deletion.
7. **Verified downloads:** validate the publisher signature of external tools before execution.
8. **Structured logging and exit status:** record each operation's start, result, error, and any required reboot.
9. **Post-operation verification:** confirm actual state changes instead of printing a success message unconditionally.
10. **Testing:** use disposable Windows virtual machines and snapshots to test each operation independently.

A safer successor should separate cleanup, diagnostics, and optional performance tuning into distinct modules. The current one-shot sequence should not be extended by simply adding more destructive commands.

## Repository contents

```text
winsingleshcleanup/
├── powercleanup.ps1   # Single-shot Windows cleanup and tuning experiment
└── README.md
```

## License

No license file is currently present in the repository. Unless a license is added, the source should be treated as having no explicit open-source reuse license.
