/*
 * jocky_main_wrapper.c
 * Real main() for JOCKY-compiled executables.
 *
 * When the IR generator is instructed to export jocky_script_main()
 * instead of main() (set JOCKY_IR_ENTRY = "jocky_script_main" in the
 * ir_generator), this file provides the real entry point, parses CLI
 * arguments, initialises the runtime, then invokes the script.
 *
 * Build (add to the Phase-6a link alongside the IR object):
 *   clang -c -O2 -target x86_64-w64-windows-gnu \
 *         runtime/jocky_main_wrapper.c -o build/jocky_main_wrapper.o
 *
 * Usage (compiled exe):
 *   intrusion_deep.exe [options]
 *
 *   -o, --output-dir  DIR      Evidence output directory (default: evidence_<ts>)
 *   -c, --case-id     ID       Case identifier  (default: JOCKY-001)
 *   -a, --analyst     NAME     Analyst name
 *   -p, --pid         PID      Target process PID for memory ops
 *   -t, --target-dir  DIR      Root for file-tree / hash ops (default: C:\)
 *   -v, --volume      LETTER   Drive letter for MFT ops     (default: C)
 *   -V, --verbose              Print progress to stderr
 *   -h, --help                 This message
 *
 * Environment overrides (lower priority than flags):
 *   JOCKY_OUTPUT_DIR, JOCKY_CASE_ID, JOCKY_ANALYST,
 *   JOCKY_TARGET_PID, JOCKY_TARGET_DIR, JOCKY_VOLUME
 */

#define _WIN32_WINNT  0x0601
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "jocky_config.h"

/* Forward declaration — implemented by the JOCKY-compiled IR object */
extern int jocky_script_main(void);

static void usage(const char *prog) {
    fprintf(stderr,
        "JOCKY Forensic Agent\n"
        "Usage: %s [options]\n\n"
        "  -o, --output-dir  DIR     Evidence output directory\n"
        "  -c, --case-id     ID      Case identifier\n"
        "  -a, --analyst     NAME    Analyst name\n"
        "  -p, --pid         PID     Target process for memory ops\n"
        "  -t, --target-dir  DIR     Root for file-tree / hash ops\n"
        "  -v, --volume      LETTER  Drive letter for MFT ops (e.g. C)\n"
        "  -V, --verbose             Print progress\n"
        "  -h, --help                This message\n",
        prog);
}

int main(int argc, char **argv) {
    /* defaults (fallback to env then hard-coded) */
    const char *out_dir    = getenv("JOCKY_OUTPUT_DIR");
    const char *case_id    = getenv("JOCKY_CASE_ID")    ? getenv("JOCKY_CASE_ID")    : "JOCKY-001";
    const char *analyst    = getenv("JOCKY_ANALYST")    ? getenv("JOCKY_ANALYST")    : "examiner";
    const char *target_dir = getenv("JOCKY_TARGET_DIR") ? getenv("JOCKY_TARGET_DIR") : "C:\\";
    const char *volume     = getenv("JOCKY_VOLUME")     ? getenv("JOCKY_VOLUME")     : "C";
    DWORD pid = 0;
    const char *pid_env = getenv("JOCKY_TARGET_PID");
    if (pid_env) pid = (DWORD)atol(pid_env);
    BOOL verbose = FALSE;

    /* parse argv */
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i],"-h")||!strcmp(argv[i],"--help"))
            { usage(argv[0]); return 0; }
        else if ((!strcmp(argv[i],"-o")||!strcmp(argv[i],"--output-dir")) && i+1<argc)
            out_dir    = argv[++i];
        else if ((!strcmp(argv[i],"-c")||!strcmp(argv[i],"--case-id"))    && i+1<argc)
            case_id    = argv[++i];
        else if ((!strcmp(argv[i],"-a")||!strcmp(argv[i],"--analyst"))    && i+1<argc)
            analyst    = argv[++i];
        else if ((!strcmp(argv[i],"-t")||!strcmp(argv[i],"--target-dir")) && i+1<argc)
            target_dir = argv[++i];
        else if ((!strcmp(argv[i],"-v")||!strcmp(argv[i],"--volume"))     && i+1<argc)
            volume     = argv[++i];
        else if ((!strcmp(argv[i],"-p")||!strcmp(argv[i],"--pid"))        && i+1<argc)
            pid        = (DWORD)atol(argv[++i]);
        else if (!strcmp(argv[i],"-V")||!strcmp(argv[i],"--verbose"))
            verbose    = TRUE;
        else {
            fprintf(stderr,"Unknown flag: %s\n",argv[i]);
            usage(argv[0]); return 1;
        }
    }

    /* build timestamped default output dir if not specified */
    char default_out[MAX_PATH];
    if (!out_dir) {
        SYSTEMTIME st; GetLocalTime(&st);
        snprintf(default_out, sizeof(default_out),
                 "evidence_%04d%02d%02d_%02d%02d%02d",
                 st.wYear,st.wMonth,st.wDay,
                 st.wHour,st.wMinute,st.wSecond);
        out_dir = default_out;
    }

    fprintf(stderr,
        "[jocky] ==============================================\n"
        "[jocky] JOCKY Forensic Agent\n"
        "[jocky] Case    : %s\n"
        "[jocky] Analyst : %s\n"
        "[jocky] Output  : %s\n"
        "[jocky] Target  : dir=%s  vol=%s  pid=%lu\n"
        "[jocky] ==============================================\n",
        case_id, analyst, out_dir, target_dir, volume, (unsigned long)pid);

    JOCKY_runtime_init(out_dir, pid, target_dir, volume, case_id, analyst);
    g_jocky_config.verbose = verbose;

    int rc = jocky_script_main();

    fprintf(stderr,
        "[jocky] Collection complete. Evidence: %s\n"
        "[jocky] Run report generator:\n"
        "[jocky]   python reporting/report_generator.py --evidence-dir %s"
        " --case-id %s --analyst \"%s\"\n",
        out_dir, out_dir, case_id, analyst);

    return rc;
}