# JOCKY Enhancement Package — Complete Working Forensic Tool

## What was broken and why

The linker error batch is a single root cause: the compiled LLVM IR calls
35 external C symbols (`JOCKY_hash_memory_region`, `JOCKY_dump_process`, …)
that had no implementation anywhere.  Clang emitted the object, the linker
couldn't resolve any of the `JOCKY_*` calls, and died.

**Fix:** compile `runtime/jocky_runtime.c` into `build/jocky_runtime.o` and
add it (plus the needed Windows import libs) to the Phase-6a link command.

---

## New file tree (drop into project root)

```
JOCKY/
├── runtime/
│   ├── sha256.h                  SHA-256 header (no external deps)
│   ├── sha256.c                  SHA-256 implementation (public domain)
│   ├── jocky_config.h            Global runtime config struct
│   ├── jocky_runtime.h           All 35 JOCKY_* declarations
│   ├── jocky_runtime.c           All 35 implementations  ← fixes linker
│   └── jocky_main_wrapper.c      Real main() with CLI arg parsing
│
├── reporting/
│   ├── report_generator.py       HTML court-ready report
│   └── ioc_scanner.py            MISP/STIX/plain IOC correlation
│
├── language/grammar/example_scripts/
│   ├── ransomware_triage.jky     New scenario script
│   ├── insider_threat.jky        New scenario script
│   └── network_forensics.jky     New scenario script
│
├── patch_build_pipeline.py       Auto-patches main.py + compiles runtime
└── patch_ir_entry.py             Rewrites IR entry from main→jocky_script_main
```

---

## Step 1 — Copy the runtime files

```powershell
# From project root
New-Item -ItemType Directory -Force runtime, reporting | Out-Null
# Copy all files from this package into their destinations
```

---

## Step 2 — Fix the linker (one command)

```powershell
python patch_build_pipeline.py
```

This does three things automatically:
1. Compiles `runtime/sha256.c`        → `build/sha256.o`
2. Compiles `runtime/jocky_runtime.c` → `build/jocky_runtime.o`
3. Patches Phase-6a in `main.py` to include both objects and the Windows libs

If auto-patching fails (main.py structure differs), the script prints the
exact manual changes needed.

**Windows libs added to the link command:**
```
-lws2_32 -liphlpapi -lgdi32 -lntdll -lole32 -loleaut32
-lwtsapi32 -lpsapi -lshlwapi -ldbghelp -lwlanapi -lnetapi32
-lversion -lbcrypt -lmpr
```

---

## Step 3 — Optional: wire the proper main() wrapper

If you want full CLI argument support (`--output-dir`, `--case-id`, etc.)
and want the runtime to be initialised from argv rather than env vars:

```powershell
# 1. Tell ir_generator to export jocky_script_main instead of main
python patch_ir_entry.py

# 2. Compile the wrapper
clang -c -O2 -target x86_64-w64-windows-gnu -D_WIN32_WINNT=0x0601 `
      -Iruntime runtime/jocky_main_wrapper.c -o build/jocky_main_wrapper.o
```

Then add `build/jocky_main_wrapper.o` to the Phase-6a link command.

**Without the wrapper:** the runtime auto-initialises via a
`__attribute__((constructor))` function using env-var overrides:

```powershell
$env:JOCKY_OUTPUT_DIR = "C:\cases\case42\evidence"
$env:JOCKY_CASE_ID    = "NTRO-2026-042"
$env:JOCKY_ANALYST    = "D. Kumar"
$env:JOCKY_TARGET_PID = "1234"   # optional, for memory ops
.\build_out\intrusion_deep.exe
```

---

## Step 4 — Verify the fix

```powershell
python main.py compile language/grammar/example_scripts/intrusion_deep.jky `
               --obfuscate --output build_out/
# Should now print:
# [jocky] Phase 6a -- compiling -> build_out\intrusion_deep.exe
# (no linker errors)

python main.py run language/grammar/example_scripts/intrusion_deep.jky
# Evidence files appear in evidence_<timestamp>/
```

---

## Step 5 — Generate the court-ready report

```powershell
python reporting/report_generator.py `
    --evidence-dir evidence_20261002_143022 `
    --output       reports/case42.html `
    --case-id      "NTRO-2026-042" `
    --analyst      "D. Kumar" `
    --title        "Intrusion Triage — Target Alpha" `
    --chain-status "VERIFIED 3/3"
# Opens in browser → self-contained HTML with:
#   • Summary cards (CRITICAL/HIGH/MEDIUM/INFO counts)
#   • Suspicious findings table
#   • Cross-artifact timeline
#   • Per-artifact data tables (processes, sockets, drivers…)
#   • Chain-of-custody header
```

---

## Step 6 — IOC correlation (optional)

```powershell
# Export your MISP event as JSON, or use the plain format:
# {"ips":["1.2.3.4"],"domains":["evil.com"],"hashes":["abc123..."]}

python reporting/ioc_scanner.py `
    --evidence-dir evidence_20261002_143022 `
    --ioc-file     iocs/threat_feed.json `
    --ioc-format   misp `
    --output       reports/ioc_hits.json
```

---

## What each JOCKY_* function collects

| Symbol | Output file | Windows API used |
|--------|-------------|------------------|
| `JOCKY_hash_memory_region` | `hash_memory_region_*.json` | `VirtualQueryEx`, `ReadProcessMemory`, SHA-256 |
| `JOCKY_dump_process` | `dump_process_*.json` + `proc_<pid>.dmp` | `Toolhelp32`, `MiniDumpWriteDump` |
| `JOCKY_extract_memory_strings` | `memory_strings_*.json` | `VirtualQueryEx`, `ReadProcessMemory` |
| `JOCKY_acquire_drivers` | `drivers_*.json` | `EnumDeviceDrivers`, `GetDeviceDriverBaseName` |
| `JOCKY_inspect_named_pipes` | `named_pipes_*.json` | `FindFirstFile("\\\\.\\pipe\\*")`, `GetNamedPipeInfo` |
| `JOCKY_inspect_shares` | `shares_*.json` | `NetShareEnum` |
| `JOCKY_list_sessions` | `sessions_*.json` | `WTSEnumerateSessionsA`, `WTSQuerySessionInformation` |
| `JOCKY_list_software` | `software_*.json` | Registry `HKLM\...\Uninstall` (x64 + WoW64 + HKCU) |
| `JOCKY_inspect_installed_apps` | same as above | same |
| `JOCKY_list_patches` | `patches_*.json` | Registry CBS Packages |
| `JOCKY_inspect_usb_history` | `usb_history_*.json` | Registry `HKLM\...\USBSTOR` |
| `JOCKY_inspect_prefetch_history` | `prefetch_history_*.json` | `FindFirstFile("C:\Windows\Prefetch\*.pf")` |
| `JOCKY_inspect_wifi_profiles` | `wifi_profiles_*.json` | `WlanGetProfileList`, `WlanGetProfile` (plaintext key) |
| `JOCKY_inspect_event_log` | `event_log_*.json` | `OpenEventLog`, `GetNumberOfEventLogRecords` |
| `JOCKY_capture_clipboard` | `clipboard_*.json` | `OpenClipboard`, `GetClipboardData` |
| `JOCKY_capture_screen` | `screen_*.json` + `screen_*.bmp` | `BitBlt`, `GetDIBits` |
| `JOCKY_acquire_arp_cache` | `arp_cache_*.json` | `GetIpNetTable` |
| `JOCKY_acquire_route_table` | `route_table_*.json` | `GetIpForwardTable` |
| `JOCKY_acquire_sockets` | `sockets_*.json` | `GetExtendedTcpTable`, `GetExtendedUdpTable` |
| `JOCKY_hash_directory` | `hash_directory_*.json` | Iterative `FindFirstFile` + SHA-256 |
| `JOCKY_inspect_file_tree` | `file_tree_*.json` | Iterative `FindFirstFile` |
| `JOCKY_inspect_ads` | `ads_*.json` | `FindFirstStreamA` / `FindNextStreamA` |
| `JOCKY_extract_mft` | `mft_journal_*.json` | `FSCTL_ENUM_USN_DATA` on `\\.\C:` |
| `JOCKY_dump_mft_raw` | `mft_raw_*.json` + `mft_C.raw` | `CopyFile("\\\\.\\C:\\$MFT")` with backup privilege |
| `JOCKY_dump_pagefile` | `pagefile_*.json` + `pagefile.raw` | `CopyFile("C:\\pagefile.sys")` with backup privilege |
| `JOCKY_extract_evtx` | `evtx_*.json` + `evtx\*.evtx` | `CopyFile` from `winevt\Logs` |
| `JOCKY_extract_prefetch` | `prefetch_files_*.json` + `prefetch\*.pf` | `CopyFile` from `C:\Windows\Prefetch` |
| `JOCKY_extract_registry_hive` | `registry_hives_*.json` + `hives\*.hiv` | `RegSaveKeyA` (backup privilege) |
| `JOCKY_extract_lnk` | `lnk_files_*.json` + `lnk\*.lnk` | `CopyFile` from `%APPDATA%\Recent` + all profiles |
| `JOCKY_inspect_sms` | `sms_*.json` | stub (mobile platform) |
| `JOCKY_inspect_call_log` | `call_log_*.json` | stub (mobile platform) |
| `JOCKY_inspect_location` | `location_*.json` | stub (mobile platform) |
| `JOCKY_inspect_whatsapp_db` | `whatsapp_db_*.json` + `whatsapp\*.db` | `CopyFile` from `AppData\Roaming\WhatsApp` |
| `JOCKY_inspect_telegram_db` | `telegram_db_*.json` + `telegram\*.db` | `CopyFile` from Telegram Desktop tdata |
| `JOCKY_inspect_contacts` | `contacts_*.json` | stub (mobile platform) |

---

## Architecture after enhancement

```
.jky script
    │
    ▼
[Grammar / Parser / Validator]   (unchanged, already working)
    │
    ▼
[IR Generator]  ──────────────→  intrusion_deep.ll  (26 KB obfuscated)
    │                              ↓ exports jocky_script_main()
    ▼
[Clang Phase 6a]
    ├── intrusion_deep.ll
    ├── build/sha256.o               ← NEW (SHA-256 engine)
    ├── build/jocky_runtime.o        ← NEW (35 forensic functions)
    ├── build/jocky_main_wrapper.o   ← NEW (main() with CLI args)
    └── -lws2_32 -liphlpapi …        ← NEW (Windows import libs)
         │
         ▼
    intrusion_deep.exe
         │
         ▼
    evidence_20261002_143022/
    ├── arp_cache_20261002_143022.json
    ├── sockets_20261002_143022.json
    ├── drivers_20261002_143022.json
    ├── … (one JSON per primitive)
    ├── evtx/  (copied .evtx files)
    ├── prefetch/ (copied .pf files)
    ├── hives/  (exported registry hives)
    └── screen_20261002_143022.bmp
         │
         ▼
    [report_generator.py]  →  reports/case42.html  (court-ready)
    [ioc_scanner.py]       →  reports/ioc_hits.json
    [verify_chain_standalone.py]  (already built, Phase 17)
```
