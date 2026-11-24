#pragma once
/*
 * jocky_runtime.h
 * Declares every JOCKY_* symbol referenced in JOCKY-compiled LLVM IR.
 * Include this in any C file that calls them directly.  The IR itself
 * does not #include anything — it uses 'declare i32 @JOCKY_*()' and
 * the linker resolves them against jocky_runtime.o.
 *
 * All functions return 0 on success, a positive Windows error code on
 * failure, and write a JSON evidence file to g_jocky_config.output_dir.
 */
#include "jocky_config.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── memory ─────────────────────────────────────────────────────────── */
int JOCKY_hash_memory_region(void);
int JOCKY_dump_process(void);
int JOCKY_extract_memory_strings(void);

/* ── process / kernel ────────────────────────────────────────────────── */
int JOCKY_acquire_drivers(void);
int JOCKY_inspect_named_pipes(void);
int JOCKY_inspect_shares(void);
int JOCKY_list_patches(void);
int JOCKY_list_software(void);
int JOCKY_list_sessions(void);
int JOCKY_inspect_installed_apps(void);
int JOCKY_inspect_usb_history(void);
int JOCKY_inspect_prefetch_history(void);
int JOCKY_inspect_wifi_profiles(void);

/* ── event / timeline ────────────────────────────────────────────────── */
int JOCKY_inspect_event_log(void);
int JOCKY_capture_clipboard(void);
int JOCKY_capture_screen(void);

/* ── network ─────────────────────────────────────────────────────────── */
int JOCKY_acquire_arp_cache(void);
int JOCKY_acquire_route_table(void);
int JOCKY_acquire_sockets(void);

/* ── filesystem / NTFS ───────────────────────────────────────────────── */
int JOCKY_hash_directory(void);
int JOCKY_inspect_file_tree(void);
int JOCKY_inspect_ads(void);
int JOCKY_extract_mft(void);
int JOCKY_dump_mft_raw(void);
int JOCKY_dump_pagefile(void);
int JOCKY_extract_evtx(void);
int JOCKY_extract_prefetch(void);
int JOCKY_extract_registry_hive(void);
int JOCKY_extract_lnk(void);

/* ── messaging / mobile (Windows stubs, real on Android/iOS agent) ───── */
int JOCKY_inspect_sms(void);
int JOCKY_inspect_call_log(void);
int JOCKY_inspect_location(void);
int JOCKY_inspect_whatsapp_db(void);
int JOCKY_inspect_telegram_db(void);
int JOCKY_inspect_contacts(void);

#ifdef __cplusplus
}
#endif