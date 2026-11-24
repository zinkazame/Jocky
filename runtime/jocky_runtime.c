/*
 * jocky_runtime.c  —  JOCKY Forensic Runtime Library v1.0
 * Windows x64, MinGW-w64 / Clang 19
 *
 * Resolves every "undefined reference to JOCKY_*" the linker throws when
 * linking JOCKY-compiled LLVM IR against no runtime object.
 *
 * Build (one-time, from project root):
 *   clang -c -O2 -target x86_64-w64-windows-gnu -D_WIN32_WINNT=0x0601    \
 *         -DWIN32_LEAN_AND_MEAN runtime/sha256.c   -o build/sha256.o
 *   clang -c -O2 -target x86_64-w64-windows-gnu -D_WIN32_WINNT=0x0601    \
 *         -DWIN32_LEAN_AND_MEAN runtime/jocky_runtime.c -o build/jocky_runtime.o
 *
 * Link (added to the existing Phase-6a clang command in main.py):
 *   build/jocky_runtime.o build/sha256.o
 *   -lws2_32 -liphlpapi -lgdi32 -lntdll -lwbemuuid -lole32 -loleaut32
 *   -lwtsapi32 -lpsapi -lshlwapi -ldbghelp -lwlanapi -lnetapi32
 *   -lversion -lbcrypt -lmpr
 */

#define _WIN32_WINNT  0x0601
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <wtsapi32.h>
#include <wlanapi.h>
#include <lm.h>
#include <dbghelp.h>
#include <winternl.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

#include "jocky_config.h"
#include "sha256.h"

/* ═══════════════════════════════════════════════════════════════════════
 * GLOBAL CONFIG
 * ═══════════════════════════════════════════════════════════════════════ */
JOCKY_Config g_jocky_config;

/* ═══════════════════════════════════════════════════════════════════════
 * INTERNAL HELPERS
 * ═══════════════════════════════════════════════════════════════════════ */

static void jlog(const char *fmt, ...) {
    if (!g_jocky_config.verbose) return;
    va_list va; va_start(va,fmt);
    fprintf(stderr,"[jocky-rt] "); vfprintf(stderr,fmt,va); fputc('\n',stderr);
    va_end(va);
}

/* Caller's FILETIME → ISO-8601 string "YYYY-MM-DDTHH:MM:SSZ" */
static void ft_to_iso(FILETIME ft, char *buf, size_t blen) {
    SYSTEMTIME st;
    FileTimeToSystemTime(&ft, &st);
    snprintf(buf, blen, "%04d-%02d-%02dT%02d:%02d:%02dZ",
             st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond);
}

static void now_iso(char *buf, size_t blen) {
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    ft_to_iso(ft, buf, blen);
}

static void ts_tag(char *buf, size_t blen) {
    SYSTEMTIME st; GetLocalTime(&st);
    snprintf(buf,blen,"%04d%02d%02d_%02d%02d%02d",
             st.wYear,st.wMonth,st.wDay,st.wHour,st.wMinute,st.wSecond);
}

/* Build evidence output path: "{output_dir}\{name}_{ts}.json" */
static void ev_path(char *buf, size_t blen, const char *name) {
    char ts[32]; ts_tag(ts,sizeof(ts));
    snprintf(buf,blen,"%s\\%s_%s.json",g_jocky_config.output_dir,name,ts);
}

/* JSON string escaping */
static void jesc(char *dst, size_t dsz, const char *src) {
    size_t i=0,o=0;
    if (!src) { if(dsz>0) dst[0]='\0'; return; }
    while (src[i] && o+6<dsz) {
        unsigned char c=(unsigned char)src[i++];
        switch(c){
          case '"':  dst[o++]='\\';dst[o++]='"';  break;
          case '\\': dst[o++]='\\';dst[o++]='\\'; break;
          case '\n': dst[o++]='\\';dst[o++]='n';  break;
          case '\r': dst[o++]='\\';dst[o++]='r';  break;
          case '\t': dst[o++]='\\';dst[o++]='t';  break;
          default:
            if (c<0x20) o+=snprintf(dst+o,dsz-o,"\\u%04x",(unsigned)c);
            else dst[o++]=(char)c;
        }
    }
    dst[o]='\0';
}

/* Wide → narrow UTF-8 (best-fit) */
static void w2a(char *dst, size_t dsz, const WCHAR *src) {
    WideCharToMultiByte(CP_UTF8,0,src,-1,dst,(int)dsz,NULL,NULL);
}

/* Standard evidence header block */
static void ev_header(FILE *fp, const char *artifact) {
    char ts[32]; now_iso(ts,sizeof(ts));
    char cid[128], ana[128];
    jesc(cid,sizeof(cid),g_jocky_config.case_id);
    jesc(ana,sizeof(ana),g_jocky_config.analyst);
    fprintf(fp,"{\n"
               "  \"jocky_version\": \"1.0\",\n"
               "  \"artifact\": \"%s\",\n"
               "  \"case_id\": \"%s\",\n"
               "  \"analyst\": \"%s\",\n"
               "  \"collected_at\": \"%s\",\n"
               "  \"elevated\": %s,\n"
               "  \"host\": \"%s\",\n",
            artifact, cid, ana, ts,
            g_jocky_config.elevated?"true":"false",
            "PLACEHOLDER_HOSTNAME");
    /* fill hostname */
    char host[MAX_COMPUTERNAME_LENGTH+1]={0};
    DWORD hsz=sizeof(host);
    if(GetComputerNameA(host,&hsz)) {
        /* rewind and rewrite the host line */
        fseek(fp,0,SEEK_SET);
        char esc_host[512]; jesc(esc_host,sizeof(esc_host),host);
        fprintf(fp,"{\n"
                   "  \"jocky_version\": \"1.0\",\n"
                   "  \"artifact\": \"%s\",\n"
                   "  \"case_id\": \"%s\",\n"
                   "  \"analyst\": \"%s\",\n"
                   "  \"collected_at\": \"%s\",\n"
                   "  \"elevated\": %s,\n"
                   "  \"host\": \"%s\",\n",
                artifact, cid, ana, ts,
                g_jocky_config.elevated?"true":"false",
                esc_host);
    }
}

/* SHA-256 of a file path → 64-char hex or "error" */
static void file_sha256(const char *path, char out[65]) {
    HANDLE hf=CreateFileA(path,GENERIC_READ,
        FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if (hf==INVALID_HANDLE_VALUE){ strcpy(out,"<open-error>"); return; }
    SHA256_CTX ctx; sha256_init(&ctx);
    BYTE buf[65536]; DWORD rd;
    while(ReadFile(hf,buf,sizeof(buf),&rd,NULL)&&rd>0)
        sha256_update(&ctx,buf,rd);
    CloseHandle(hf);
    BYTE digest[32]; sha256_final(&ctx,digest);
    int i; for(i=0;i<32;i++) snprintf(out+i*2,3,"%02x",digest[i]);
    out[64]='\0';
}

/* Copy a file preserving timestamps; returns 0 on success */
static int backup_file(const char *src, const char *dst_dir,
                       char *out_path, size_t out_len) {
    char fname[MAX_PATH];
    const char *slash=strrchr(src,'\\');
    strncpy(fname, slash?slash+1:src, sizeof(fname)-1);
    snprintf(out_path,out_len,"%s\\%s",dst_dir,fname);
    return CopyFileA(src,out_path,FALSE)?0:(int)GetLastError();
}

/* Acquire SeBackupPrivilege for raw file access */
static BOOL acquire_backup_priv(void) {
    HANDLE hToken; TOKEN_PRIVILEGES tp;
    if(!OpenProcessToken(GetCurrentProcess(),
       TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&hToken)) return FALSE;
    if(!LookupPrivilegeValueA(NULL,"SeBackupPrivilege",&tp.Privileges[0].Luid))
        { CloseHandle(hToken); return FALSE; }
    tp.PrivilegeCount=1;
    tp.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;
    BOOL ok=AdjustTokenPrivileges(hToken,FALSE,&tp,0,NULL,NULL);
    CloseHandle(hToken);
    return ok&&GetLastError()==ERROR_SUCCESS;
}

/* ═══════════════════════════════════════════════════════════════════════
 * JOCKY_runtime_init
 * ═══════════════════════════════════════════════════════════════════════ */
void JOCKY_runtime_init(const char *out_dir,DWORD pid,
                        const char *tgt_dir,const char *vol,
                        const char *case_id,const char *analyst) {
    memset(&g_jocky_config,0,sizeof(g_jocky_config));
    if(out_dir) strncpy(g_jocky_config.output_dir,out_dir,MAX_PATH-1);
    else GetCurrentDirectoryA(MAX_PATH,g_jocky_config.output_dir);
    g_jocky_config.target_pid=pid;
    if(tgt_dir) strncpy(g_jocky_config.target_dir,tgt_dir,MAX_PATH-1);
    else strcpy(g_jocky_config.target_dir,"C:\\");
    strncpy(g_jocky_config.volume,vol?vol:"C",7);
    if(case_id)  strncpy(g_jocky_config.case_id,  case_id,  63);
    if(analyst)  strncpy(g_jocky_config.analyst,  analyst,  63);
    g_jocky_config.verbose=TRUE;
    CreateDirectoryA(g_jocky_config.output_dir,NULL);
    /* check elevation */
    HANDLE hT; TOKEN_ELEVATION el; DWORD sz;
    if(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&hT)){
        if(GetTokenInformation(hT,TokenElevation,&el,sizeof(el),&sz))
            g_jocky_config.elevated=(el.TokenIsElevated!=0);
        CloseHandle(hT);
    }
    WSADATA w; WSAStartup(MAKEWORD(2,2),&w);
    /* record start time */
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    g_jocky_config.collection_ts=((UINT64)ft.dwHighDateTime<<32)|ft.dwLowDateTime;
    jlog("runtime init  out=%s  pid=%lu  vol=%s",
         g_jocky_config.output_dir,pid,g_jocky_config.volume);
}

/* ═══════════════════════════════════════════════════════════════════════
 * MEMORY FORENSICS
 * ═══════════════════════════════════════════════════════════════════════ */

int JOCKY_hash_memory_region(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"hash_memory_region");
    jlog("hash_memory_region pid=%lu",g_jocky_config.target_pid);
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"hash_memory_region");
    fprintf(fp,"  \"regions\": [\n");

    DWORD pid=g_jocky_config.target_pid?g_jocky_config.target_pid:GetCurrentProcessId();
    HANDLE hP=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,pid);
    int first=1;
    if(hP){
        MEMORY_BASIC_INFORMATION mbi;
        BYTE *addr=NULL;
        while(VirtualQueryEx(hP,addr,&mbi,sizeof(mbi))==sizeof(mbi)){
            if(mbi.State==MEM_COMMIT&&mbi.Type!=MEM_IMAGE&&mbi.RegionSize<=64*1024*1024){
                BYTE *buf=(BYTE*)malloc(mbi.RegionSize);
                if(buf){
                    SIZE_T rd=0;
                    if(ReadProcessMemory(hP,mbi.BaseAddress,buf,mbi.RegionSize,&rd)&&rd>0){
                        char hex[65]; sha256_hex(buf,(size_t)rd,hex);
                        const char *prot="?";
                        switch(mbi.Protect&~(PAGE_GUARD|PAGE_NOCACHE)){
                          case PAGE_EXECUTE_READ:      prot="XR";  break;
                          case PAGE_EXECUTE_READWRITE: prot="XRW"; break;
                          case PAGE_READONLY:          prot="R";   break;
                          case PAGE_READWRITE:         prot="RW";  break;
                          case PAGE_EXECUTE:           prot="X";   break;
                          default: prot="?";
                        }
                        fprintf(fp,"%s    {\"base\":\"0x%016llx\","
                                "\"size\":%llu,\"protect\":\"%s\","
                                "\"sha256\":\"%s\"}",
                                first?"":",\n",
                                (unsigned long long)(uintptr_t)mbi.BaseAddress,
                                (unsigned long long)rd,prot,hex);
                        first=0;
                    }
                    free(buf);
                }
            }
            addr=(BYTE*)mbi.BaseAddress+mbi.RegionSize;
        }
        CloseHandle(hP);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_dump_process(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"dump_process");
    jlog("dump_process");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"dump_process");
    fprintf(fp,"  \"processes\": [\n");

    HANDLE hSnap=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    int first=1;
    if(hSnap!=INVALID_HANDLE_VALUE){
        PROCESSENTRY32 pe; pe.dwSize=sizeof(pe);
        if(Process32First(hSnap,&pe)){
            do {
                char name[MAX_PATH]={0};
                jesc(name,sizeof(name),pe.szExeFile);
                /* get full path */
                char full[MAX_PATH]="<unknown>";
                HANDLE hP=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,
                                      FALSE,pe.th32ProcessID);
                if(hP){ GetModuleFileNameExA(hP,NULL,full,MAX_PATH); CloseHandle(hP); }
                char esc_full[MAX_PATH]; jesc(esc_full,sizeof(esc_full),full);
                fprintf(fp,"%s    {\"pid\":%lu,\"ppid\":%lu,\"name\":\"%s\","
                        "\"threads\":%lu,\"path\":\"%s\"}",
                        first?"":",\n",
                        pe.th32ProcessID,pe.th32ParentProcessID,
                        name,pe.cntThreads,esc_full);
                first=0;
            } while(Process32Next(hSnap,&pe));
        }
        CloseHandle(hSnap);
    }
    /* also write minidump if target PID set */
    char dump_path[MAX_PATH]="";
    if(g_jocky_config.target_pid){
        snprintf(dump_path,sizeof(dump_path),"%s\\proc_%lu.dmp",
                 g_jocky_config.output_dir,g_jocky_config.target_pid);
        HANDLE hP=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|
                              PROCESS_ALL_ACCESS,FALSE,g_jocky_config.target_pid);
        if(hP){
            HANDLE hF=CreateFileA(dump_path,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
            if(hF!=INVALID_HANDLE_VALUE){
                MiniDumpWriteDump(hP,g_jocky_config.target_pid,hF,
                    MiniDumpWithFullMemory|MiniDumpWithHandleData,NULL,NULL,NULL);
                CloseHandle(hF);
            }
            CloseHandle(hP);
        }
    }
    char esc_dp[MAX_PATH]; jesc(esc_dp,sizeof(esc_dp),dump_path);
    fprintf(fp,"\n  ],\n  \"minidump\": \"%s\"\n}\n",esc_dp);
    fclose(fp);
    return 0;
}

int JOCKY_extract_memory_strings(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"memory_strings");
    jlog("extract_memory_strings pid=%lu",g_jocky_config.target_pid);
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"memory_strings");
    fprintf(fp,"  \"strings\": [\n");

    DWORD pid=g_jocky_config.target_pid?g_jocky_config.target_pid:GetCurrentProcessId();
    HANDLE hP=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,pid);
    int first=1, total=0;
    const int MIN_LEN=6, MAX_STRINGS=50000;
    if(hP){
        MEMORY_BASIC_INFORMATION mbi; BYTE *addr=NULL;
        while(VirtualQueryEx(hP,addr,&mbi,sizeof(mbi))==sizeof(mbi)&&total<MAX_STRINGS){
            if(mbi.State==MEM_COMMIT&&mbi.RegionSize<=8*1024*1024){
                BYTE *buf=(BYTE*)malloc(mbi.RegionSize+1);
                if(buf){
                    SIZE_T rd=0;
                    if(ReadProcessMemory(hP,mbi.BaseAddress,buf,mbi.RegionSize,&rd)&&rd>0){
                        buf[rd]=0;
                        /* ASCII printable run extraction */
                        int run=0; size_t start=0;
                        for(size_t i=0;i<=rd&&total<MAX_STRINGS;i++){
                            if(i<rd&&buf[i]>=0x20&&buf[i]<=0x7e){
                                if(!run) start=i; run++;
                            } else {
                                if(run>=MIN_LEN){
                                    char s[512]={0};
                                    size_t cplen=run<511?(size_t)run:511;
                                    memcpy(s,buf+start,cplen);
                                    char esc[1024]; jesc(esc,sizeof(esc),s);
                                    fprintf(fp,"%s\"%s\"",first?"":",\n    ",esc);
                                    first=0; total++;
                                }
                                run=0;
                            }
                        }
                    }
                    free(buf);
                }
            }
            addr=(BYTE*)mbi.BaseAddress+mbi.RegionSize;
        }
        CloseHandle(hP);
    }
    fprintf(fp,"\n  ],\n  \"count\": %d\n}\n",total);
    fclose(fp);
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════
 * PROCESS / KERNEL
 * ═══════════════════════════════════════════════════════════════════════ */

int JOCKY_acquire_drivers(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"drivers");
    jlog("acquire_drivers");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"drivers");
    fprintf(fp,"  \"drivers\": [\n");

    DWORD needed=0;
    EnumDeviceDrivers(NULL,0,&needed);
    LPVOID *bases=(LPVOID*)malloc(needed);
    int first=1;
    if(bases&&EnumDeviceDrivers(bases,needed,&needed)){
        int n=(int)(needed/sizeof(LPVOID));
        for(int i=0;i<n;i++){
            char name[MAX_PATH]={0};
            GetDeviceDriverBaseNameA(bases[i],name,sizeof(name));
            char fname[MAX_PATH]={0};
            GetDeviceDriverFileNameA(bases[i],fname,sizeof(fname));
            char en[MAX_PATH],ef[MAX_PATH];
            jesc(en,sizeof(en),name); jesc(ef,sizeof(ef),fname);
            fprintf(fp,"%s    {\"name\":\"%s\",\"base\":\"0x%016llx\","
                    "\"path\":\"%s\"}",
                    first?"":",\n",en,
                    (unsigned long long)(uintptr_t)bases[i],ef);
            first=0;
        }
        free(bases);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_inspect_named_pipes(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"named_pipes");
    jlog("inspect_named_pipes");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"named_pipes");
    fprintf(fp,"  \"pipes\": [\n");

    WIN32_FIND_DATAA fd;
    HANDLE h=FindFirstFileA("\\\\.\\pipe\\*",&fd);
    int first=1;
    if(h!=INVALID_HANDLE_VALUE){
        do {
            char en[MAX_PATH]; jesc(en,sizeof(en),fd.cFileName);
            HANDLE hp=CreateFileA((char[MAX_PATH+12]){0},0,
                FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);
            /* build path inline */
            char ppath[MAX_PATH+12];
            snprintf(ppath,sizeof(ppath),"\\\\.\\pipe\\%s",fd.cFileName);
            DWORD instances=0;
            HANDLE hp2=CreateFileA(ppath,0,
                FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);
            if(hp2!=INVALID_HANDLE_VALUE){
                GetNamedPipeInfo(hp2,NULL,NULL,NULL,&instances);
                CloseHandle(hp2);
            }
            fprintf(fp,"%s    {\"name\":\"%s\",\"instances\":%lu}",
                    first?"":",\n",en,instances);
            first=0;
        } while(FindNextFileA(h,&fd));
        FindClose(h);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_inspect_shares(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"shares");
    jlog("inspect_shares");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"shares");
    fprintf(fp,"  \"shares\": [\n");

    PSHARE_INFO_502 pBuf=NULL; DWORD er=0,tr=0,rh=0;
    NetShareEnum(NULL,502,(LPBYTE*)&pBuf,MAX_PREFERRED_LENGTH,&er,&tr,&rh);
    int first=1;
    if(pBuf){
        for(DWORD i=0;i<er;i++){
            char sname[256]={0},spath[MAX_PATH]={0},sremark[512]={0};
            w2a(sname,sizeof(sname),pBuf[i].shi502_netname);
            w2a(spath,sizeof(spath),pBuf[i].shi502_path?pBuf[i].shi502_path:L"");
            w2a(sremark,sizeof(sremark),pBuf[i].shi502_remark?pBuf[i].shi502_remark:L"");
            char en[256],ep[MAX_PATH],er2[512];
            jesc(en,sizeof(en),sname);jesc(ep,sizeof(ep),spath);jesc(er2,sizeof(er2),sremark);
            fprintf(fp,"%s    {\"name\":\"%s\",\"path\":\"%s\","
                    "\"remark\":\"%s\",\"type\":%lu,\"connections\":%lu}",
                    first?"":",\n",en,ep,er2,
                    pBuf[i].shi502_type,pBuf[i].shi502_current_uses);
            first=0;
        }
        NetApiBufferFree(pBuf);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_list_sessions(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"sessions");
    jlog("list_sessions");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"sessions");
    fprintf(fp,"  \"sessions\": [\n");

    PWTS_SESSION_INFOA pSI=NULL; DWORD count=0;
    int first=1;
    if(WTSEnumerateSessionsA(WTS_CURRENT_SERVER_HANDLE,0,1,&pSI,&count)){
        for(DWORD i=0;i<count;i++){
            LPSTR user=NULL,domain=NULL,client=NULL;
            DWORD usz=0,dsz=0,csz=0;
            WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE,
                pSI[i].SessionId,WTSUserName,&user,&usz);
            WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE,
                pSI[i].SessionId,WTSDomainName,&domain,&dsz);
            WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE,
                pSI[i].SessionId,WTSClientName,&client,&csz);
            const char *state_str;
            switch(pSI[i].State){
              case WTSActive:       state_str="Active";       break;
              case WTSConnected:    state_str="Connected";    break;
              case WTSDisconnected: state_str="Disconnected"; break;
              case WTSIdle:         state_str="Idle";         break;
              case WTSListen:       state_str="Listen";       break;
              default:              state_str="Other";
            }
            char eu[256],ed[256],ec[256],en[256];
            jesc(eu,sizeof(eu),user?user:"");
            jesc(ed,sizeof(ed),domain?domain:"");
            jesc(ec,sizeof(ec),client?client:"");
            jesc(en,sizeof(en),pSI[i].pWinStationName?pSI[i].pWinStationName:"");
            fprintf(fp,"%s    {\"id\":%lu,\"station\":\"%s\","
                    "\"user\":\"%s\",\"domain\":\"%s\","
                    "\"client\":\"%s\",\"state\":\"%s\"}",
                    first?"":",\n",pSI[i].SessionId,en,eu,ed,ec,state_str);
            first=0;
            if(user)  WTSFreeMemory(user);
            if(domain) WTSFreeMemory(domain);
            if(client) WTSFreeMemory(client);
        }
        WTSFreeMemory(pSI);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

static void enum_uninstall_key(FILE *fp, HKEY hRoot, const char *subkey,
                                const char *arch, int *first) {
    HKEY hKey;
    if(RegOpenKeyExA(hRoot,subkey,0,KEY_READ|KEY_ENUMERATE_SUB_KEYS,&hKey)!=ERROR_SUCCESS)
        return;
    char subname[256]; DWORD idx=0,snlen=sizeof(subname);
    while(RegEnumKeyExA(hKey,idx++,subname,&snlen,NULL,NULL,NULL,NULL)==ERROR_SUCCESS){
        HKEY hSub; snlen=sizeof(subname);
        if(RegOpenKeyExA(hKey,subname,0,KEY_READ,&hSub)!=ERROR_SUCCESS) continue;
        char name[512]={0},ver[128]={0},pub[256]={0},inst[MAX_PATH]={0};
        DWORD sz=sizeof(name)-1;
        RegQueryValueExA(hSub,"DisplayName",NULL,NULL,(LPBYTE)name,&sz);
        sz=sizeof(ver)-1;
        RegQueryValueExA(hSub,"DisplayVersion",NULL,NULL,(LPBYTE)ver,&sz);
        sz=sizeof(pub)-1;
        RegQueryValueExA(hSub,"Publisher",NULL,NULL,(LPBYTE)pub,&sz);
        sz=sizeof(inst)-1;
        RegQueryValueExA(hSub,"InstallDate",NULL,NULL,(LPBYTE)inst,&sz);
        if(name[0]){
            char en[512],ev[128],ep[256],ei[32];
            jesc(en,sizeof(en),name);jesc(ev,sizeof(ev),ver);
            jesc(ep,sizeof(ep),pub);jesc(ei,sizeof(ei),inst);
            fprintf(fp,"%s    {\"name\":\"%s\",\"version\":\"%s\","
                    "\"publisher\":\"%s\",\"install_date\":\"%s\","
                    "\"arch\":\"%s\"}",
                    *first?"":",\n",en,ev,ep,ei,arch);
            *first=0;
        }
        RegCloseKey(hSub);
    }
    RegCloseKey(hKey);
}

int JOCKY_list_software(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"software");
    jlog("list_software");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"software");
    fprintf(fp,"  \"software\": [\n");
    int first=1;
    enum_uninstall_key(fp,HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall","x64",&first);
    enum_uninstall_key(fp,HKEY_LOCAL_MACHINE,
        "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall","x86",&first);
    enum_uninstall_key(fp,HKEY_CURRENT_USER,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall","user",&first);
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_inspect_installed_apps(void) { return JOCKY_list_software(); }

int JOCKY_list_patches(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"patches");
    jlog("list_patches");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"patches");
    fprintf(fp,"  \"patches\": [\n");
    /* Enumerate installed updates from WMI history via registry shortcut */
    HKEY hKey;
    const char *path="SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\"
                     "Component Based Servicing\\Packages";
    int first=1;
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,path,0,
       KEY_READ|KEY_ENUMERATE_SUB_KEYS,&hKey)==ERROR_SUCCESS){
        char name[512]; DWORD idx=0,nlen=sizeof(name);
        while(RegEnumKeyExA(hKey,idx++,name,&nlen,NULL,NULL,NULL,NULL)==ERROR_SUCCESS){
            nlen=sizeof(name);
            if(strncmp(name,"Package_",8)!=0) continue;
            char en[512]; jesc(en,sizeof(en),name);
            fprintf(fp,"%s    {\"package\":\"%s\"}",first?"":",\n",en);
            first=0;
        }
        RegCloseKey(hKey);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_inspect_usb_history(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"usb_history");
    jlog("inspect_usb_history");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"usb_history");
    fprintf(fp,"  \"devices\": [\n");
    HKEY hKey;
    const char *path="SYSTEM\\CurrentControlSet\\Enum\\USBSTOR";
    int first=1;
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,path,0,
       KEY_READ|KEY_ENUMERATE_SUB_KEYS,&hKey)==ERROR_SUCCESS){
        char classname[256]; DWORD idx=0,clen=sizeof(classname);
        while(RegEnumKeyExA(hKey,idx++,classname,&clen,NULL,NULL,NULL,NULL)==ERROR_SUCCESS){
            clen=sizeof(classname);
            HKEY hClass;
            if(RegOpenKeyExA(hKey,classname,0,KEY_READ|KEY_ENUMERATE_SUB_KEYS,
               &hClass)!=ERROR_SUCCESS) continue;
            char serial[256]; DWORD sidx=0,slen=sizeof(serial);
            while(RegEnumKeyExA(hClass,sidx++,serial,&slen,NULL,NULL,NULL,NULL)==ERROR_SUCCESS){
                slen=sizeof(serial);
                HKEY hSerial;
                char friendly[512]={0};
                char sub_path[MAX_PATH];
                snprintf(sub_path,sizeof(sub_path),"%s\\%s",classname,serial);
                if(RegOpenKeyExA(hKey,sub_path,0,KEY_READ,&hSerial)==ERROR_SUCCESS){
                    DWORD fsz=sizeof(friendly)-1;
                    RegQueryValueExA(hSerial,"FriendlyName",NULL,NULL,
                                    (LPBYTE)friendly,&fsz);
                    RegCloseKey(hSerial);
                }
                char ec[256],es[256],ef[512];
                jesc(ec,sizeof(ec),classname);jesc(es,sizeof(es),serial);
                jesc(ef,sizeof(ef),friendly);
                fprintf(fp,"%s    {\"class\":\"%s\",\"serial\":\"%s\","
                        "\"friendly\":\"%s\"}",first?"":",\n",ec,es,ef);
                first=0;
            }
            RegCloseKey(hClass);
        }
        RegCloseKey(hKey);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_inspect_prefetch_history(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"prefetch_history");
    jlog("inspect_prefetch_history");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"prefetch_history");
    fprintf(fp,"  \"prefetch\": [\n");
    WIN32_FIND_DATAA fd;
    HANDLE h=FindFirstFileA("C:\\Windows\\Prefetch\\*.pf",&fd);
    int first=1;
    if(h!=INVALID_HANDLE_VALUE){
        do {
            char en[MAX_PATH]; jesc(en,sizeof(en),fd.cFileName);
            char last_run[32]={0};
            ft_to_iso(fd.ftLastWriteTime,last_run,sizeof(last_run));
            LARGE_INTEGER sz; sz.LowPart=fd.nFileSizeLow; sz.HighPart=fd.nFileSizeHigh;
            fprintf(fp,"%s    {\"file\":\"%s\",\"last_run\":\"%s\","
                    "\"size\":%lld}",
                    first?"":",\n",en,last_run,(long long)sz.QuadPart);
            first=0;
        } while(FindNextFileA(h,&fd));
        FindClose(h);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_inspect_wifi_profiles(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"wifi_profiles");
    jlog("inspect_wifi_profiles");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"wifi_profiles");
    fprintf(fp,"  \"profiles\": [\n");
    HANDLE hWlan=NULL; DWORD ver=0;
    int first=1;
    if(WlanOpenHandle(2,NULL,&ver,&hWlan)==ERROR_SUCCESS){
        PWLAN_INTERFACE_INFO_LIST pIfList=NULL;
        if(WlanEnumInterfaces(hWlan,NULL,&pIfList)==ERROR_SUCCESS){
            for(DWORD i=0;i<pIfList->dwNumberOfItems;i++){
                GUID *guid=&pIfList->InterfaceInfo[i].InterfaceGuid;
                PWLAN_PROFILE_INFO_LIST pProfList=NULL;
                if(WlanGetProfileList(hWlan,guid,NULL,&pProfList)==ERROR_SUCCESS){
                    for(DWORD j=0;j<pProfList->dwNumberOfItems;j++){
                        WCHAR *pname=pProfList->ProfileInfo[j].strProfileName;
                        LPWSTR pxml=NULL; DWORD flags=WLAN_PROFILE_GET_PLAINTEXT_KEY;
                        DWORD access=0;
                        WlanGetProfile(hWlan,guid,pname,NULL,&pxml,&flags,&access);
                        char sname[256]={0}; w2a(sname,sizeof(sname),pname);
                        /* extract key from XML */
                        char key[128]="<not-retrieved>";
                        if(pxml){
                            char xmlbuf[8192]={0}; w2a(xmlbuf,sizeof(xmlbuf),pxml);
                            const char *kt=strstr(xmlbuf,"<keyMaterial>");
                            if(kt){
                                kt+=13;
                                const char *ke=strstr(kt,"</keyMaterial>");
                                if(ke){ size_t kl=(size_t)(ke-kt);
                                    if(kl<sizeof(key)){ memcpy(key,kt,kl); key[kl]=0; } }
                            }
                            WlanFreeMemory(pxml);
                        }
                        char en[256],ek[128]; jesc(en,sizeof(en),sname);jesc(ek,sizeof(ek),key);
                        fprintf(fp,"%s    {\"ssid\":\"%s\",\"key\":\"%s\"}",
                                first?"":",\n",en,ek);
                        first=0;
                    }
                    WlanFreeMemory(pProfList);
                }
            }
            WlanFreeMemory(pIfList);
        }
        WlanCloseHandle(hWlan,NULL);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════
 * EVENT LOG / SCREEN / CLIPBOARD
 * ═══════════════════════════════════════════════════════════════════════ */

int JOCKY_inspect_event_log(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"event_log");
    jlog("inspect_event_log");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"event_log");
    fprintf(fp,"  \"channels\": [\n");
    const char *channels[]={"Security","System","Application","Setup"};
    int cn=4, cfirst=1;
    for(int c=0;c<cn;c++){
        HANDLE hLog=OpenEventLogA(NULL,channels[c]);
        DWORD count=0,oldest=0;
        if(hLog){ GetNumberOfEventLogRecords(hLog,&count);
                  GetOldestEventLogRecord(hLog,&oldest);
                  CloseEventLog(hLog); }
        fprintf(fp,"%s    {\"channel\":\"%s\",\"record_count\":%lu,"
                "\"oldest_record\":%lu}",cfirst?"":",\n",channels[c],count,oldest);
        cfirst=0;
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_capture_clipboard(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"clipboard");
    jlog("capture_clipboard");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"clipboard");
    char text[4096]="<empty>";
    if(OpenClipboard(NULL)){
        HANDLE hData=GetClipboardData(CF_TEXT);
        if(hData){
            const char *ptr=(const char*)GlobalLock(hData);
            if(ptr){ strncpy(text,ptr,sizeof(text)-1); GlobalUnlock(hData); }
        }
        CloseClipboard();
    }
    char esc[8192]; jesc(esc,sizeof(esc),text);
    fprintf(fp,"  \"content\": \"%s\"\n}\n",esc);
    fclose(fp);
    return 0;
}

int JOCKY_capture_screen(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"screen");
    jlog("capture_screen");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    /* write BMP alongside the JSON */
    char bmp_path[MAX_PATH];
    char ts[32]; ts_tag(ts,sizeof(ts));
    snprintf(bmp_path,sizeof(bmp_path),"%s\\screen_%s.bmp",
             g_jocky_config.output_dir,ts);

    int W=GetSystemMetrics(SM_CXSCREEN), H=GetSystemMetrics(SM_CYSCREEN);
    HDC hDC=GetDC(NULL), hMemDC=CreateCompatibleDC(hDC);
    HBITMAP hBmp=CreateCompatibleBitmap(hDC,W,H);
    SelectObject(hMemDC,hBmp);
    BitBlt(hMemDC,0,0,W,H,hDC,0,0,SRCCOPY);
    /* save via GetDIBits → raw BMP */
    BITMAPFILEHEADER bfh={0}; BITMAPINFOHEADER bih={0};
    bih.biSize=sizeof(bih); bih.biWidth=W; bih.biHeight=-H;
    bih.biPlanes=1; bih.biBitCount=24; bih.biCompression=BI_RGB;
    DWORD row_bytes=((W*3+3)&~3);
    DWORD img_size=row_bytes*H;
    bfh.bfType=0x4D42; bfh.bfOffBits=sizeof(bfh)+sizeof(bih);
    bfh.bfSize=bfh.bfOffBits+img_size;
    BYTE *pixels=(BYTE*)malloc(img_size);
    if(pixels){
        GetDIBits(hMemDC,hBmp,0,H,pixels,(BITMAPINFO*)&bih,DIB_RGB_COLORS);
        HANDLE hF=CreateFileA(bmp_path,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
        if(hF!=INVALID_HANDLE_VALUE){
            DWORD w;
            WriteFile(hF,&bfh,sizeof(bfh),&w,NULL);
            WriteFile(hF,&bih,sizeof(bih),&w,NULL);
            WriteFile(hF,pixels,img_size,&w,NULL);
            CloseHandle(hF);
        }
        free(pixels);
    }
    DeleteObject(hBmp); DeleteDC(hMemDC); ReleaseDC(NULL,hDC);
    char ebmp[MAX_PATH]; jesc(ebmp,sizeof(ebmp),bmp_path);
    ev_header(fp,"screen");
    fprintf(fp,"  \"width\": %d,\n  \"height\": %d,\n"
               "  \"bmp_file\": \"%s\"\n}\n",W,H,ebmp);
    fclose(fp);
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════
 * NETWORK
 * ═══════════════════════════════════════════════════════════════════════ */

int JOCKY_acquire_arp_cache(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"arp_cache");
    jlog("acquire_arp_cache");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"arp_cache");
    fprintf(fp,"  \"entries\": [\n");
    DWORD sz=0; GetIpNetTable(NULL,&sz,FALSE);
    PMIB_IPNETTABLE tbl=(PMIB_IPNETTABLE)malloc(sz);
    int first=1;
    if(tbl&&GetIpNetTable(tbl,&sz,TRUE)==NO_ERROR){
        for(DWORD i=0;i<tbl->dwNumEntries;i++){
            struct in_addr a; a.s_addr=tbl->table[i].dwAddr;
            char ipstr[INET_ADDRSTRLEN];
            inet_ntop(AF_INET,&a,ipstr,sizeof(ipstr));
            BYTE *m=tbl->table[i].bPhysAddr;
            char mac[24]; snprintf(mac,sizeof(mac),
                "%02x:%02x:%02x:%02x:%02x:%02x",m[0],m[1],m[2],m[3],m[4],m[5]);
            const char *type_str;
            switch(tbl->table[i].dwType){
              case MIB_IPNET_TYPE_STATIC:  type_str="static";  break;
              case MIB_IPNET_TYPE_DYNAMIC: type_str="dynamic"; break;
              case MIB_IPNET_TYPE_OTHER:   type_str="other";   break;
              default:                     type_str="invalid";
            }
            fprintf(fp,"%s    {\"ip\":\"%s\",\"mac\":\"%s\",\"type\":\"%s\","
                    "\"if_index\":%lu}",first?"":",\n",
                    ipstr,mac,type_str,tbl->table[i].dwIndex);
            first=0;
        }
        free(tbl);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_acquire_route_table(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"route_table");
    jlog("acquire_route_table");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"route_table");
    fprintf(fp,"  \"routes\": [\n");
    DWORD sz=0; GetIpForwardTable(NULL,&sz,FALSE);
    PMIB_IPFORWARDTABLE tbl=(PMIB_IPFORWARDTABLE)malloc(sz);
    int first=1;
    if(tbl&&GetIpForwardTable(tbl,&sz,TRUE)==NO_ERROR){
        for(DWORD i=0;i<tbl->dwNumEntries;i++){
            struct in_addr dst,mask,gw;
            dst.s_addr=tbl->table[i].dwForwardDest;
            mask.s_addr=tbl->table[i].dwForwardMask;
            gw.s_addr=tbl->table[i].dwForwardNextHop;
            char sdst[INET_ADDRSTRLEN],smask[INET_ADDRSTRLEN],sgw[INET_ADDRSTRLEN];
            inet_ntop(AF_INET,&dst,sdst,sizeof(sdst));
            inet_ntop(AF_INET,&mask,smask,sizeof(smask));
            inet_ntop(AF_INET,&gw,sgw,sizeof(sgw));
            fprintf(fp,"%s    {\"dest\":\"%s\",\"mask\":\"%s\","
                    "\"gateway\":\"%s\",\"if_index\":%lu,"
                    "\"metric\":%lu}",first?"":",\n",
                    sdst,smask,sgw,tbl->table[i].dwForwardIfIndex,
                    tbl->table[i].dwForwardMetric1);
            first=0;
        }
        free(tbl);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_acquire_sockets(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"sockets");
    jlog("acquire_sockets");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"sockets");
    fprintf(fp,"  \"connections\": [\n");
    DWORD sz=0;
    GetExtendedTcpTable(NULL,&sz,FALSE,AF_INET,TCP_TABLE_OWNER_PID_ALL,0);
    PMIB_TCPTABLE_OWNER_PID pTcp=(PMIB_TCPTABLE_OWNER_PID)malloc(sz);
    int first=1;
    const char *tcp_state[]={"","CLOSED","LISTEN","SYN_SENT","SYN_RCVD",
        "ESTABLISHED","FIN_WAIT1","FIN_WAIT2","CLOSE_WAIT","CLOSING",
        "LAST_ACK","TIME_WAIT","DELETE_TCB"};
    if(pTcp&&GetExtendedTcpTable(pTcp,&sz,TRUE,AF_INET,
       TCP_TABLE_OWNER_PID_ALL,0)==NO_ERROR){
        for(DWORD i=0;i<pTcp->dwNumEntries;i++){
            struct in_addr la,ra;
            la.s_addr=pTcp->table[i].dwLocalAddr;
            ra.s_addr=pTcp->table[i].dwRemoteAddr;
            char sla[INET_ADDRSTRLEN],sra[INET_ADDRSTRLEN];
            inet_ntop(AF_INET,&la,sla,sizeof(sla));
            inet_ntop(AF_INET,&ra,sra,sizeof(sra));
            DWORD state=pTcp->table[i].dwState;
            const char *sstr=(state>=1&&state<=12)?tcp_state[state]:"?";
            fprintf(fp,"%s    {\"proto\":\"TCP\",\"local\":\"%s:%u\","
                    "\"remote\":\"%s:%u\",\"state\":\"%s\","
                    "\"pid\":%lu}",first?"":",\n",
                    sla,ntohs((WORD)pTcp->table[i].dwLocalPort),
                    sra,ntohs((WORD)pTcp->table[i].dwRemotePort),
                    sstr,pTcp->table[i].dwOwningPid);
            first=0;
        }
        free(pTcp);
    }
    /* UDP */
    sz=0; GetExtendedUdpTable(NULL,&sz,FALSE,AF_INET,UDP_TABLE_OWNER_PID,0);
    PMIB_UDPTABLE_OWNER_PID pUdp=(PMIB_UDPTABLE_OWNER_PID)malloc(sz);
    if(pUdp&&GetExtendedUdpTable(pUdp,&sz,TRUE,AF_INET,
       UDP_TABLE_OWNER_PID,0)==NO_ERROR){
        for(DWORD i=0;i<pUdp->dwNumEntries;i++){
            struct in_addr la; la.s_addr=pUdp->table[i].dwLocalAddr;
            char sla[INET_ADDRSTRLEN]; inet_ntop(AF_INET,&la,sla,sizeof(sla));
            fprintf(fp,"%s    {\"proto\":\"UDP\",\"local\":\"%s:%u\","
                    "\"remote\":\"*\",\"state\":\"*\","
                    "\"pid\":%lu}",first?"":",\n",
                    sla,ntohs((WORD)pUdp->table[i].dwLocalPort),
                    pUdp->table[i].dwOwningPid);
            first=0;
        }
        free(pUdp);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════
 * FILESYSTEM / NTFS
 * ═══════════════════════════════════════════════════════════════════════ */

int JOCKY_hash_directory(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"hash_directory");
    jlog("hash_directory %s",g_jocky_config.target_dir);
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"hash_directory");
    fprintf(fp,"  \"root\": \"%s\",\n  \"files\": [\n",g_jocky_config.target_dir);

    /* Iterative BFS via a simple stack of paths */
    char **stack=(char**)malloc(65536*sizeof(char*));
    int sp=0, first=1;
    char *root=(char*)malloc(MAX_PATH);
    strncpy(root,g_jocky_config.target_dir,MAX_PATH-1);
    stack[sp++]=root;
    while(sp>0&&sp<65535){
        char *dir=stack[--sp];
        char pat[MAX_PATH]; snprintf(pat,sizeof(pat),"%s\\*",dir);
        WIN32_FIND_DATAA fd; HANDLE h=FindFirstFileA(pat,&fd);
        if(h!=INVALID_HANDLE_VALUE){
            do {
                if(!strcmp(fd.cFileName,".")||!strcmp(fd.cFileName,"..")) continue;
                char full[MAX_PATH];
                snprintf(full,sizeof(full),"%s\\%s",dir,fd.cFileName);
                if(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){
                    char *child=(char*)malloc(MAX_PATH);
                    strncpy(child,full,MAX_PATH-1); stack[sp++]=child;
                } else {
                    char hex[65]; file_sha256(full,hex);
                    char ef[MAX_PATH]; jesc(ef,sizeof(ef),full);
                    LARGE_INTEGER sz; sz.LowPart=fd.nFileSizeLow; sz.HighPart=fd.nFileSizeHigh;
                    char mt[32]; ft_to_iso(fd.ftLastWriteTime,mt,sizeof(mt));
                    fprintf(fp,"%s    {\"path\":\"%s\",\"size\":%lld,"
                            "\"modified\":\"%s\",\"sha256\":\"%s\"}",
                            first?"":",\n",ef,(long long)sz.QuadPart,mt,hex);
                    first=0;
                }
            } while(FindNextFileA(h,&fd));
            FindClose(h);
        }
        free(dir);
    }
    free(stack);
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_inspect_file_tree(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"file_tree");
    jlog("inspect_file_tree %s",g_jocky_config.target_dir);
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"file_tree");
    char er[MAX_PATH]; jesc(er,sizeof(er),g_jocky_config.target_dir);
    fprintf(fp,"  \"root\": \"%s\",\n  \"entries\": [\n",er);

    char **stack=(char**)malloc(65536*sizeof(char*));
    int sp=0,first=1;
    char *root=(char*)malloc(MAX_PATH); strncpy(root,g_jocky_config.target_dir,MAX_PATH-1);
    stack[sp++]=root;
    while(sp>0&&sp<65535){
        char *dir=stack[--sp];
        char pat[MAX_PATH]; snprintf(pat,sizeof(pat),"%s\\*",dir);
        WIN32_FIND_DATAA fd; HANDLE h=FindFirstFileA(pat,&fd);
        if(h!=INVALID_HANDLE_VALUE){
            do {
                if(!strcmp(fd.cFileName,".")||!strcmp(fd.cFileName,"..")) continue;
                char full[MAX_PATH]; snprintf(full,sizeof(full),"%s\\%s",dir,fd.cFileName);
                BOOL isdir=(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
                char ef[MAX_PATH]; jesc(ef,sizeof(ef),full);
                char ct[32]; ft_to_iso(fd.ftCreationTime,ct,sizeof(ct));
                char mt[32]; ft_to_iso(fd.ftLastWriteTime,mt,sizeof(mt));
                LARGE_INTEGER sz; sz.LowPart=fd.nFileSizeLow; sz.HighPart=fd.nFileSizeHigh;
                fprintf(fp,"%s    {\"path\":\"%s\",\"type\":\"%s\","
                        "\"size\":%lld,\"created\":\"%s\",\"modified\":\"%s\"}",
                        first?"":",\n",ef,isdir?"dir":"file",
                        (long long)sz.QuadPart,ct,mt);
                first=0;
                if(isdir){ char *child=(char*)malloc(MAX_PATH);
                    strncpy(child,full,MAX_PATH-1); stack[sp++]=child; }
            } while(FindNextFileA(h,&fd));
            FindClose(h);
        }
        free(dir);
    }
    free(stack);
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_inspect_ads(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"ads");
    jlog("inspect_ads %s",g_jocky_config.target_dir);
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"ads");
    fprintf(fp,"  \"alternate_data_streams\": [\n");
    /* Walk directory, FindFirstStream on each file */
    char **stack=(char**)malloc(32768*sizeof(char*));
    int sp=0,first=1;
    char *root=(char*)malloc(MAX_PATH); strncpy(root,g_jocky_config.target_dir,MAX_PATH-1);
    stack[sp++]=root;
    /* FindFirstStreamW / FindNextStreamW need Vista+ */
    typedef HANDLE (WINAPI *FFS)(LPCSTR,STREAM_INFO_LEVELS,LPVOID,DWORD);
    typedef BOOL   (WINAPI *FNS)(HANDLE,LPVOID);
    HMODULE hK=GetModuleHandleA("kernel32.dll");
    FFS pFFS=(FFS)GetProcAddress(hK,"FindFirstStreamA");
    FNS pFNS=(FNS)GetProcAddress(hK,"FindNextStreamA");
    while(sp>0&&sp<32767&&pFFS&&pFNS){
        char *dir=stack[--sp];
        char pat[MAX_PATH]; snprintf(pat,sizeof(pat),"%s\\*",dir);
        WIN32_FIND_DATAA fd; HANDLE h=FindFirstFileA(pat,&fd);
        if(h!=INVALID_HANDLE_VALUE){
            do {
                if(!strcmp(fd.cFileName,".")||!strcmp(fd.cFileName,"..")) continue;
                char full[MAX_PATH]; snprintf(full,sizeof(full),"%s\\%s",dir,fd.cFileName);
                if(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){
                    char *child=(char*)malloc(MAX_PATH);
                    strncpy(child,full,MAX_PATH-1); stack[sp++]=child;
                } else {
                    WIN32_FIND_STREAM_DATA sd;
                    HANDLE hs=pFFS(full,FindStreamInfoStandard,&sd,0);
                    if(hs!=INVALID_HANDLE_VALUE){
                        do {
                            /* skip default ::$DATA */
                            char sname[MAX_PATH]; w2a(sname,sizeof(sname),sd.cStreamName);
                            if(strcmp(sname,"::$DATA")==0) continue;
                            char ef[MAX_PATH],es[MAX_PATH];
                            jesc(ef,sizeof(ef),full); jesc(es,sizeof(es),sname);
                            fprintf(fp,"%s    {\"file\":\"%s\",\"stream\":\"%s\","
                                    "\"size\":%lld}",first?"":",\n",
                                    ef,es,(long long)sd.StreamSize.QuadPart);
                            first=0;
                        } while(pFNS(hs,&sd));
                        FindClose(hs);
                    }
                }
            } while(FindNextFileA(h,&fd));
            FindClose(h);
        }
        free(dir);
    }
    free(stack);
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_extract_mft(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"mft_journal");
    jlog("extract_mft vol=%s",g_jocky_config.volume);
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"mft_journal");
    char vol_path[16]; snprintf(vol_path,sizeof(vol_path),"\\\\.\\%s:",g_jocky_config.volume);
    HANDLE hVol=CreateFileA(vol_path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,
                            NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
    fprintf(fp,"  \"volume\": \"%s:\",\n  \"records\": [\n",g_jocky_config.volume);
    int first=1;
    if(hVol!=INVALID_HANDLE_VALUE){
        /* Query USN journal */
        USN_JOURNAL_DATA jd={0}; DWORD br=0;
        if(DeviceIoControl(hVol,FSCTL_QUERY_USN_JOURNAL,NULL,0,&jd,sizeof(jd),&br,NULL)){
            fprintf(fp,"  "); /* placeholder, real enum below */
            MFT_ENUM_DATA med={0,0,jd.NextUsn};
            BYTE buf[65536]; DWORD out_sz=0;
            while(DeviceIoControl(hVol,FSCTL_ENUM_USN_DATA,&med,sizeof(med),
                                  buf,sizeof(buf),&out_sz,NULL)){
                med.StartFileReferenceNumber=*(DWORDLONG*)buf;
                USN_RECORD *rec=(USN_RECORD*)(buf+sizeof(USN));
                while((BYTE*)rec<buf+out_sz){
                    char fname[MAX_PATH]={0};
                    WideCharToMultiByte(CP_UTF8,0,rec->FileName,
                        rec->FileNameLength/sizeof(WCHAR),fname,MAX_PATH-1,NULL,NULL);
                    char ef[MAX_PATH]; jesc(ef,sizeof(ef),fname);
                    char ts[32];
                    FILETIME ft; ft.dwLowDateTime=(DWORD)(rec->TimeStamp.QuadPart);
                    ft.dwHighDateTime=(DWORD)(rec->TimeStamp.QuadPart>>32);
                    ft_to_iso(ft,ts,sizeof(ts));
                    fprintf(fp,"%s    {\"frn\":%llu,\"parent_frn\":%llu,"
                            "\"name\":\"%s\",\"reason\":%lu,"
                            "\"timestamp\":\"%s\",\"usn\":%llu}",
                            first?"":",\n",
                            (unsigned long long)rec->FileReferenceNumber,
                            (unsigned long long)rec->ParentFileReferenceNumber,
                            ef,rec->Reason,ts,
                            (unsigned long long)rec->Usn);
                    first=0;
                    rec=(USN_RECORD*)((BYTE*)rec+rec->RecordLength);
                }
            }
        }
        CloseHandle(hVol);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_dump_mft_raw(void) {
    /* Copy $MFT via backup privilege — requires elevation */
    acquire_backup_priv();
    char out_path[MAX_PATH];
    snprintf(out_path,sizeof(out_path),"%s\\mft_%s.raw",
             g_jocky_config.output_dir,g_jocky_config.volume);
    char mft_src[16];
    snprintf(mft_src,sizeof(mft_src),"%s:\\$MFT",g_jocky_config.volume);
    jlog("dump_mft_raw %s -> %s",mft_src,out_path);
    /* NtCreateFile path for privileged access */
    UNICODE_STRING us; wchar_t wpath[64];
    swprintf(wpath,64,L"\\??\\%hs:\\$MFT",g_jocky_config.volume);
    /* result JSON */
    char out[MAX_PATH]; ev_path(out,sizeof(out),"mft_raw");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"mft_raw");
    int ok=CopyFileA(mft_src,out_path,FALSE);
    char sha[65]="<skipped>";
    if(ok) file_sha256(out_path,sha);
    char eo[MAX_PATH]; jesc(eo,sizeof(eo),out_path);
    fprintf(fp,"  \"file\": \"%s\",\n  \"sha256\": \"%s\",\n"
               "  \"success\": %s\n}\n",
            eo,sha,ok?"true":"false");
    fclose(fp);
    return ok?0:(int)GetLastError();
}

int JOCKY_dump_pagefile(void) {
    acquire_backup_priv();
    char out_path[MAX_PATH];
    snprintf(out_path,sizeof(out_path),"%s\\pagefile.raw",g_jocky_config.output_dir);
    jlog("dump_pagefile -> %s",out_path);
    int ok=CopyFileA("C:\\pagefile.sys",out_path,FALSE);
    char out[MAX_PATH]; ev_path(out,sizeof(out),"pagefile");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"pagefile");
    char sha[65]="<skipped>";
    if(ok) file_sha256(out_path,sha);
    char eo[MAX_PATH]; jesc(eo,sizeof(eo),out_path);
    fprintf(fp,"  \"file\": \"%s\",\n  \"sha256\": \"%s\",\n"
               "  \"success\": %s\n}\n",eo,sha,ok?"true":"false");
    fclose(fp);
    return ok?0:(int)GetLastError();
}

static int copy_dir_files(const char *src_dir, const char *dst_dir,
                          const char *pattern, FILE *fp, int *first) {
    char pat[MAX_PATH]; snprintf(pat,sizeof(pat),"%s\\%s",src_dir,pattern);
    WIN32_FIND_DATAA fd; HANDLE h=FindFirstFileA(pat,&fd);
    if(h==INVALID_HANDLE_VALUE) return 0;
    do {
        char src[MAX_PATH],dst[MAX_PATH];
        snprintf(src,sizeof(src),"%s\\%s",src_dir,fd.cFileName);
        snprintf(dst,sizeof(dst),"%s\\%s",dst_dir,fd.cFileName);
        BOOL ok=CopyFileA(src,dst,FALSE);
        char sha[65]="<err>"; if(ok) file_sha256(dst,sha);
        char es[MAX_PATH],ed[MAX_PATH];
        jesc(es,sizeof(es),src); jesc(ed,sizeof(ed),dst);
        fprintf(fp,"%s    {\"src\":\"%s\",\"dst\":\"%s\",\"sha256\":\"%s\"}",
                *first?"":",\n",es,ed,sha);
        *first=0;
    } while(FindNextFileA(h,&fd));
    FindClose(h);
    return 0;
}

int JOCKY_extract_evtx(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"evtx");
    jlog("extract_evtx");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"evtx");
    char dst[MAX_PATH]; snprintf(dst,sizeof(dst),"%s\\evtx",g_jocky_config.output_dir);
    CreateDirectoryA(dst,NULL);
    fprintf(fp,"  \"files\": [\n");
    int first=1;
    copy_dir_files("C:\\Windows\\System32\\winevt\\Logs",dst,"*.evtx",fp,&first);
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_extract_prefetch(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"prefetch_files");
    jlog("extract_prefetch");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"prefetch_files");
    char dst[MAX_PATH]; snprintf(dst,sizeof(dst),"%s\\prefetch",g_jocky_config.output_dir);
    CreateDirectoryA(dst,NULL);
    fprintf(fp,"  \"files\": [\n");
    int first=1;
    copy_dir_files("C:\\Windows\\Prefetch",dst,"*.pf",fp,&first);
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_extract_registry_hive(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"registry_hives");
    jlog("extract_registry_hive");
    acquire_backup_priv();
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"registry_hives");
    char dst[MAX_PATH]; snprintf(dst,sizeof(dst),"%s\\hives",g_jocky_config.output_dir);
    CreateDirectoryA(dst,NULL);
    fprintf(fp,"  \"hives\": [\n");
    struct { HKEY root; const char *name; const char *sub; } hives[]={
        {HKEY_LOCAL_MACHINE,"SYSTEM",    "SYSTEM\\CurrentControlSet"},
        {HKEY_LOCAL_MACHINE,"SOFTWARE",  "SOFTWARE"},
        {HKEY_LOCAL_MACHINE,"SAM",       "SAM"},
        {HKEY_LOCAL_MACHINE,"SECURITY",  "SECURITY"},
        {HKEY_CURRENT_USER, "NTUSER",    NULL},
    };
    int first=1;
    for(int i=0;i<5;i++){
        char dpath[MAX_PATH]; snprintf(dpath,sizeof(dpath),"%s\\%s.hiv",dst,hives[i].name);
        HKEY hk=hives[i].root;
        LONG r;
        if(hives[i].sub) r=RegOpenKeyExA(hk,hives[i].sub,0,KEY_READ,&hk);
        else r=ERROR_SUCCESS;
        if(r==ERROR_SUCCESS){
            LONG sr=RegSaveKeyA(hives[i].sub?hk:hives[i].root,dpath,NULL);
            if(hives[i].sub) RegCloseKey(hk);
            char sha[65]="<err>"; if(sr==ERROR_SUCCESS) file_sha256(dpath,sha);
            char ed[MAX_PATH]; jesc(ed,sizeof(ed),dpath);
            fprintf(fp,"%s    {\"hive\":\"%s\",\"dst\":\"%s\","
                    "\"sha256\":\"%s\",\"success\":%s}",
                    first?"":",\n",hives[i].name,ed,sha,
                    sr==ERROR_SUCCESS?"true":"false");
            first=0;
        }
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_extract_lnk(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"lnk_files");
    jlog("extract_lnk");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"lnk_files");
    char dst[MAX_PATH]; snprintf(dst,sizeof(dst),"%s\\lnk",g_jocky_config.output_dir);
    CreateDirectoryA(dst,NULL);
    /* Collect from all user profiles */
    fprintf(fp,"  \"files\": [\n");
    int first=1;
    /* %APPDATA%\Microsoft\Windows\Recent */
    char recent[MAX_PATH]={0};
    SHGetFolderPathA(NULL,CSIDL_RECENT,NULL,0,recent);
    if(recent[0]) copy_dir_files(recent,dst,"*.lnk",fp,&first);
    /* Also walk C:\Users\*\AppData\Roaming\Microsoft\Windows\Recent */
    WIN32_FIND_DATAA ufd;
    HANDLE uh=FindFirstFileA("C:\\Users\\*",&ufd);
    if(uh!=INVALID_HANDLE_VALUE){
        do {
            if(!(ufd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) continue;
            if(!strcmp(ufd.cFileName,".")||!strcmp(ufd.cFileName,"..")) continue;
            char upth[MAX_PATH];
            snprintf(upth,sizeof(upth),
                "C:\\Users\\%s\\AppData\\Roaming\\Microsoft\\Windows\\Recent",
                ufd.cFileName);
            copy_dir_files(upth,dst,"*.lnk",fp,&first);
        } while(FindNextFileA(uh,&ufd));
        FindClose(uh);
    }
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════
 * MESSAGING / MOBILE STUBS
 * (Desktop Windows stubs — real implementations run on Android/iOS agent)
 * ═══════════════════════════════════════════════════════════════════════ */

static int mobile_stub(const char *artifact, const char *note) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),artifact);
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,artifact);
    fprintf(fp,"  \"status\": \"platform_not_supported\",\n"
               "  \"note\": \"%s\",\n"
               "  \"platform\": \"windows_x64\"\n}\n",note);
    fclose(fp);
    return 0;
}

int JOCKY_inspect_sms(void) {
    return mobile_stub("sms",
        "SMS collection requires Android/iOS JOCKY agent");
}
int JOCKY_inspect_call_log(void) {
    return mobile_stub("call_log",
        "Call log requires Android/iOS JOCKY agent");
}
int JOCKY_inspect_location(void) {
    return mobile_stub("location",
        "GPS history requires Android/iOS JOCKY agent");
}
int JOCKY_inspect_contacts(void) {
    return mobile_stub("contacts",
        "Contacts require Android/iOS JOCKY agent");
}

/* ═══════════════════════════════════════════════════════════════════════
 * AUTO-INIT CONSTRUCTOR
 *
 * GCC/Clang constructor functions run before main() — the compiled .exe's
 * LLVM IR entry point calls JOCKY_* functions immediately, so this
 * guarantees the runtime is set up even if the IR does not emit an
 * explicit call to JOCKY_runtime_init().
 *
 * Command-line override: set JOCKY_OUTPUT_DIR / JOCKY_CASE_ID /
 * JOCKY_ANALYST / JOCKY_TARGET_PID environment variables before
 * running the compiled exe to customise collection parameters.
 * Alternatively, use jocky_main_wrapper.c as the real main() and let
 * the IR export jocky_script_main() instead.
 * ═══════════════════════════════════════════════════════════════════════ */
static void __attribute__((constructor)) jocky_auto_init(void) {
    const char *out   = getenv("JOCKY_OUTPUT_DIR");
    const char *caseid= getenv("JOCKY_CASE_ID");
    const char *analy = getenv("JOCKY_ANALYST");
    const char *vol   = getenv("JOCKY_VOLUME");
    const char *tdir  = getenv("JOCKY_TARGET_DIR");
    const char *pid_s = getenv("JOCKY_TARGET_PID");
    DWORD pid = pid_s ? (DWORD)atol(pid_s) : 0;

    /* Build a timestamped default output directory beside the exe */
    char default_out[MAX_PATH];
    if (!out) {
        char ts[32]; ts_tag(ts, sizeof(ts));
        snprintf(default_out, sizeof(default_out), "evidence_%s", ts);
        out = default_out;
    }

    JOCKY_runtime_init(
        out,
        pid,
        tdir  ? tdir   : "C:\\",
        vol   ? vol    : "C",
        caseid? caseid : "JOCKY-AUTO",
        analy ? analy  : "JOCKY-RUNTIME"
    );
}

int JOCKY_inspect_whatsapp_db(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"whatsapp_db");
    jlog("inspect_whatsapp_db (Windows desktop)");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"whatsapp_db");
    char dst[MAX_PATH]; snprintf(dst,sizeof(dst),"%s\\whatsapp",g_jocky_config.output_dir);
    CreateDirectoryA(dst,NULL);
    fprintf(fp,"  \"files\": [\n");
    int first=1;
    /* WhatsApp Desktop stores SQLite DBs here */
    WIN32_FIND_DATAA ufd; HANDLE uh=FindFirstFileA("C:\\Users\\*",&ufd);
    if(uh!=INVALID_HANDLE_VALUE){
        do {
            if(!(ufd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||
               !strcmp(ufd.cFileName,".")||!strcmp(ufd.cFileName,"..")) continue;
            char wpath[MAX_PATH];
            snprintf(wpath,sizeof(wpath),
                "C:\\Users\\%s\\AppData\\Roaming\\WhatsApp\\Databases",ufd.cFileName);
            copy_dir_files(wpath,dst,"*.db",fp,&first);
            copy_dir_files(wpath,dst,"*.crypt*",fp,&first);
        } while(FindNextFileA(uh,&ufd));
        FindClose(uh);
    }
    if(first) fprintf(fp,"    {\"status\":\"not_found\"}");
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}

int JOCKY_inspect_telegram_db(void) {
    char out[MAX_PATH]; ev_path(out,sizeof(out),"telegram_db");
    jlog("inspect_telegram_db (Windows desktop)");
    FILE *fp=fopen(out,"w"); if(!fp) return (int)GetLastError();
    ev_header(fp,"telegram_db");
    char dst[MAX_PATH]; snprintf(dst,sizeof(dst),"%s\\telegram",g_jocky_config.output_dir);
    CreateDirectoryA(dst,NULL);
    fprintf(fp,"  \"files\": [\n");
    int first=1;
    WIN32_FIND_DATAA ufd; HANDLE uh=FindFirstFileA("C:\\Users\\*",&ufd);
    if(uh!=INVALID_HANDLE_VALUE){
        do {
            if(!(ufd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||
               !strcmp(ufd.cFileName,".")||!strcmp(ufd.cFileName,"..")) continue;
            char tpath[MAX_PATH];
            snprintf(tpath,sizeof(tpath),
                "C:\\Users\\%s\\AppData\\Roaming\\Telegram Desktop\\tdata",
                ufd.cFileName);
            copy_dir_files(tpath,dst,"*.db",fp,&first);
            /* key_data file holds the local key */
            char kpath[MAX_PATH];
            snprintf(kpath,sizeof(kpath),"%s\\key_data",tpath);
            char kdst[MAX_PATH];
            snprintf(kdst,sizeof(kdst),"%s\\key_data",dst);
            CopyFileA(kpath,kdst,FALSE);
        } while(FindNextFileA(uh,&ufd));
        FindClose(uh);
    }
    if(first) fprintf(fp,"    {\"status\":\"not_found\"}");
    fprintf(fp,"\n  ]\n}\n");
    fclose(fp);
    return 0;
}