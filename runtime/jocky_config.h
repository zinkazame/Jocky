#pragma once
/*
 * jocky_config.h
 * Global runtime configuration.  Set once by JOCKY_runtime_init() before
 * any JOCKY_* forensic primitive is called.  All primitives are
 * parameterless from the IR's point of view; they pull target context
 * from this struct instead.
 */
#include <windows.h>

typedef struct {
    char    output_dir[MAX_PATH];   /* where evidence JSON files land      */
    char    case_id[64];            /* chain-of-custody case identifier    */
    DWORD   target_pid;             /* primary target PID (0 = all procs)  */
    char    target_dir[MAX_PATH];   /* directory for file-tree / hash ops  */
    char    volume[8];              /* volume letter for MFT ops, e.g. "C" */
    BOOL    elevated;               /* TRUE if running as admin            */
    BOOL    verbose;                /* TRUE → print progress to stderr     */
    char    analyst[64];            /* examiner name for report header     */
    UINT64  collection_ts;          /* FILETIME of collection start        */
} JOCKY_Config;

/* Single instance, defined in jocky_runtime.c */
extern JOCKY_Config g_jocky_config;

/*
 * Must be called before any JOCKY_* function.
 * output_dir   — path where all .json evidence files will be written
 *                (created if missing).
 * target_pid   — process PID for memory-related primitives; 0 = current
 * target_dir   — root for file_tree / hash_directory; NULL = "C:\\"
 * volume       — drive letter for MFT/pagefile ops; NULL = "C"
 * case_id      — arbitrary string embedded in every evidence file header
 * analyst      — examiner name embedded in every evidence file header
 */
void JOCKY_runtime_init(
    const char *output_dir,
    DWORD        target_pid,
    const char  *target_dir,
    const char  *volume,
    const char  *case_id,
    const char  *analyst
);