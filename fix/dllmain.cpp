// SPDX-License-Identifier: GPL-3.0-or-later
// ACO-LaunchFix — Hybrid CPU Launch Fix for Assassin's Creed Odyssey (wtsapi32.dll proxy)
// Copyright (C) 2026 ACO-LaunchFix Contributors
// Licensed under the GNU General Public License v3.0 or later (see LICENSE).

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <intrin.h>

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <algorithm>

#include "wts_exports.h"

extern "C" void* g_wts_procs[kWtsExportCount] = {};

namespace {

// ============================================================================
// Configuration (zero-config defaults, optional ACO_LaunchFix.ini override)
// ============================================================================

struct Config {
    double postSplashDelaySec   = 8.0;   // Stage 2: keep E-cores after splash closes (5s black screen instead of 25s)
    bool waitForWorldLoad       = true;  // Stage 3: keep E-cores through the 2s Stage 3 Denuvo black screen, then restore P-cores when campfire streaming starts
    uint32_t worldReadTriggerMBs = 120;  // Fast SSD/cache .forge streaming rate (MB/s) that unambiguously marks campfire start
    uint32_t worldPrivDeltaMB   = 350;   // 1-2s Private Commit burst (MB) when engine allocates 3D world heaps
    double safetyTimeoutSec     = 150.0; // Safety timeout if splash never closes
    bool enableLog              = false; // Disabled by default in release builds (no disk writes unless Log=1 in ACO_LaunchFix.ini)
    bool verboseLog             = false; // Log 1s telemetry (Cores, Disk Read MB/s, WS, Priv, PF/s) + all post-1s affinity calls (implies Log=1)
    bool forceAllCoresRestore   = false; // false = restore game/AcGenral mask (e.g. P-cores), true = restore all cores (P+E)
};

Config gCfg;
std::wstring gDllDir;

void LoadConfig(HMODULE hSelf) {
    wchar_t modPath[MAX_PATH * 2]{};
    if (GetModuleFileNameW(hSelf, modPath, _countof(modPath)) > 0) {
        std::wstring p(modPath);
        size_t pos = p.find_last_of(L"\\/");
        gDllDir = (pos != std::wstring::npos) ? p.substr(0, pos + 1) : L"";
    }
    if (gDllDir.empty()) return;

    std::wstring iniPath = gDllDir + L"ACO_LaunchFix.ini";
    if (GetFileAttributesW(iniPath.c_str()) == INVALID_FILE_ATTRIBUTES) return;

    wchar_t buf[64]{};
    if (GetPrivateProfileStringW(L"LaunchFix", L"PostSplashDelaySec", L"", buf, _countof(buf), iniPath.c_str()) > 0) {
        double v = _wtof(buf);
        if (v >= 0.0 && v <= 300.0) gCfg.postSplashDelaySec = v;
    }
    gCfg.waitForWorldLoad = (GetPrivateProfileIntW(L"LaunchFix", L"WaitForWorldLoad", 1, iniPath.c_str()) != 0);
    int rmb = (int)GetPrivateProfileIntW(L"LaunchFix", L"WorldReadTriggerMBs", (INT)gCfg.worldReadTriggerMBs, iniPath.c_str());
    if (rmb >= 30 && rmb <= 2000) gCfg.worldReadTriggerMBs = (uint32_t)rmb;
    int pmb = (int)GetPrivateProfileIntW(L"LaunchFix", L"WorldPrivDeltaMB", (INT)gCfg.worldPrivDeltaMB, iniPath.c_str());
    if (pmb >= 100 && pmb <= 4000) gCfg.worldPrivDeltaMB = (uint32_t)pmb;
    if (GetPrivateProfileStringW(L"LaunchFix", L"SafetyTimeoutSec", L"", buf, _countof(buf), iniPath.c_str()) > 0) {
        double v = _wtof(buf);
        if (v >= 15.0 && v <= 600.0) gCfg.safetyTimeoutSec = v;
    }
    gCfg.enableLog  = (GetPrivateProfileIntW(L"LaunchFix", L"Log", 0, iniPath.c_str()) != 0);
    gCfg.verboseLog = (GetPrivateProfileIntW(L"LaunchFix", L"VerboseLog", 0, iniPath.c_str()) != 0);
    if (gCfg.verboseLog) gCfg.enableLog = true;
    if (GetPrivateProfileStringW(L"LaunchFix", L"RestoreMask", L"auto", buf, _countof(buf), iniPath.c_str()) > 0) {
        if (_wcsicmp(buf, L"all") == 0) gCfg.forceAllCoresRestore = true;
    }
}

// ============================================================================
// Sharing-Safe Atomic Append Logger (Win32 CreateFileW, zero CRT sharing lock)
// ============================================================================

std::mutex gLogMtx;
HANDLE gLogHandle = INVALID_HANDLE_VALUE;
HMODULE gSelfModule = nullptr;
LARGE_INTEGER gQpcFreq{};
LARGE_INTEGER gQpcStart{};

double ElapsedSec() {
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);
    return (gQpcFreq.QuadPart > 0) ? (double)(now.QuadPart - gQpcStart.QuadPart) / (double)gQpcFreq.QuadPart : 0.0;
}

HANDLE OpenLogAppend(const std::wstring& path) {
    return CreateFileW(
        path.c_str(),
        FILE_APPEND_DATA | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
}

void LogInit() {
    QueryPerformanceFrequency(&gQpcFreq);
    QueryPerformanceCounter(&gQpcStart);
    if (!gCfg.enableLog) return;

    if (!gDllDir.empty()) {
        gLogHandle = OpenLogAppend(gDllDir + L"ACO_LaunchFix.log");
    }
    if (gLogHandle == INVALID_HANDLE_VALUE) {
        wchar_t tmpDir[MAX_PATH]{};
        if (GetTempPathW(_countof(tmpDir), tmpDir) > 0) {
            gLogHandle = OpenLogAppend(std::wstring(tmpDir) + L"ACO_LaunchFix.log");
        }
    }
}

void Logf(const char* fmt, ...) {
    if (!gCfg.enableLog) return;
    std::lock_guard<std::mutex> lk(gLogMtx);
    if (gLogHandle == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME st{};
    GetLocalTime(&st);
    char line[1024];
    int n1 = snprintf(line, sizeof(line), "[%02u:%02u:%02u.%03u +%6.2fs pid=%lu] ",
                      st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                      ElapsedSec(), (unsigned long)GetCurrentProcessId());
    if (n1 < 0) return;
    if ((size_t)n1 >= sizeof(line)) n1 = (int)sizeof(line) - 1;

    va_list ap;
    va_start(ap, fmt);
    int n2 = vsnprintf(line + n1, sizeof(line) - (size_t)n1, fmt, ap);
    va_end(ap);

    size_t total = (size_t)n1 + (n2 > 0 ? (size_t)n2 : 0);
    if (total + 2 >= sizeof(line)) total = sizeof(line) - 3;
    line[total++] = '\r';
    line[total++] = '\n';

    DWORD written = 0;
    WriteFile(gLogHandle, line, (DWORD)total, &written, nullptr);
}

// ============================================================================
// Direct PE Export Table Resolver (bypasses apphelp.dll / AcGenral.dll shims!)
// ============================================================================

void* GetExportRaw(HMODULE hMod, const char* funcName) {
    if (!hMod || !funcName) return nullptr;
    auto* base = reinterpret_cast<const uint8_t*>(hMod);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;

    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

    const auto& expDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDir.VirtualAddress == 0 || expDir.Size == 0) return nullptr;

    auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + expDir.VirtualAddress);
    auto* names = reinterpret_cast<const uint32_t*>(base + exp->AddressOfNames);
    auto* ords  = reinterpret_cast<const uint16_t*>(base + exp->AddressOfNameOrdinals);
    auto* funcs = reinterpret_cast<const uint32_t*>(base + exp->AddressOfFunctions);

    for (uint32_t i = 0; i < exp->NumberOfNames; ++i) {
        const char* nm = reinterpret_cast<const char*>(base + names[i]);
        if (std::strcmp(nm, funcName) == 0) {
            uint16_t ord = ords[i];
            if (ord >= exp->NumberOfFunctions) return nullptr;
            uint32_t rva = funcs[ord];
            if (rva >= expDir.VirtualAddress && rva < expDir.VirtualAddress + expDir.Size) {
                return nullptr;
            }
            return const_cast<uint8_t*>(base + rva);
        }
    }
    return nullptr;
}

// Resolves a Win32 export across kernel32.dll -> kernelbase.dll (handles export forwarders
// and 6-byte IAT jump thunks present on Windows 10 and some Windows 11 builds).
void* ResolveHookTarget(HMODULE hK32, HMODULE hKb, const char* funcName) {
    void* fn = GetExportRaw(hK32, funcName);
    if (!fn && hKb) {
        fn = GetExportRaw(hKb, funcName);
    }
    for (int hop = 0; fn && hop < 4; ++hop) {
        auto* p = reinterpret_cast<const uint8_t*>(fn);
        if (p[0] == 0xFF && p[1] == 0x25) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 2, 4);
            auto* slot = reinterpret_cast<void* const*>(p + 6 + disp);
            if (!slot || !*slot) break;
            fn = *slot;
        } else if (p[0] == 0x48 && p[1] == 0xFF && p[2] == 0x25) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 3, 4);
            auto* slot = reinterpret_cast<void* const*>(p + 7 + disp);
            if (!slot || !*slot) break;
            fn = *slot;
        } else if (p[0] == 0xE9) {
            int32_t rel = 0;
            std::memcpy(&rel, p + 1, 4);
            fn = const_cast<uint8_t*>(p + 5 + rel);
        } else {
            break;
        }
    }
    return fn;
}

// ============================================================================
// Real System32\wtsapi32.dll Lazy Loader (never called under DllMain loader lock)
// ============================================================================

std::mutex gRealWtsMtx;
std::atomic<bool> gRealWtsLoaded{ false };
HMODULE gRealWts = nullptr;

static BOOL WINAPI DummyFallback() {
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
}

extern "C" void EnsureRealWtsLoaded() {
    if (gRealWtsLoaded.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> lk(gRealWtsMtx);
    if (gRealWtsLoaded.load(std::memory_order_relaxed)) return;

    wchar_t sysDir[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sysDir, _countof(sysDir));
    if (n > 0 && n < _countof(sysDir)) {
        std::wstring path = std::wstring(sysDir) + L"\\wtsapi32.dll";
        HMODULE h = LoadLibraryW(path.c_str());
        if (h && h != gSelfModule) {
            gRealWts = h;
        }
    }
    for (size_t i = 0; i < kWtsExportCount; ++i) {
        void* fn = gRealWts ? reinterpret_cast<void*>(GetProcAddress(gRealWts, kWtsExportNames[i])) : nullptr;
        g_wts_procs[i] = fn ? fn : reinterpret_cast<void*>(&DummyFallback);
    }
    gRealWtsLoaded.store(true, std::memory_order_release);
}

// ============================================================================
// CPU Topology Detection (uses unshimmed kernelbase!GetLogicalProcessorInformationEx)
// ============================================================================

struct Topology {
    uint32_t logicalCount = 0;
    uint32_t pCoreCount = 0;
    uint32_t eCoreCount = 0;
    uint32_t smtCoreCount = 0;
    bool hybrid = false;
    bool htEnabled = false;
    uint64_t maskAll = 0;
    uint64_t maskPCores = 0;
    uint64_t maskECores = 0;
};

using FnGetLogicalProcInfoEx = BOOL(WINAPI*)(LOGICAL_PROCESSOR_RELATIONSHIP, PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, PDWORD);

Topology DetectTopology() {
    Topology t;
    FnGetLogicalProcInfoEx fnGlpi = nullptr;
    if (HMODULE hKb = GetModuleHandleW(L"kernelbase.dll")) {
        fnGlpi = reinterpret_cast<FnGetLogicalProcInfoEx>(GetExportRaw(hKb, "GetLogicalProcessorInformationEx"));
    }
    if (!fnGlpi) {
        if (HMODULE hK32 = GetModuleHandleW(L"kernel32.dll")) {
            fnGlpi = reinterpret_cast<FnGetLogicalProcInfoEx>(GetExportRaw(hK32, "GetLogicalProcessorInformationEx"));
        }
    }
    if (!fnGlpi) fnGlpi = &GetLogicalProcessorInformationEx;

    DWORD len = 0;
    fnGlpi(RelationProcessorCore, nullptr, &len);
    if (len == 0) return t;
    std::vector<uint8_t> buf(len);
    if (!fnGlpi(RelationProcessorCore,
                reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()), &len)) {
        return t;
    }

    uint8_t minEff = 255, maxEff = 0;
    struct CoreRec { uint8_t eff; uint64_t mask; uint32_t cnt; };
    std::vector<CoreRec> cores;

    size_t off = 0;
    while (off < len) {
        auto* info = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data() + off);
        if (info->Relationship == RelationProcessorCore && info->Processor.GroupCount > 0) {
            uint64_t m = static_cast<uint64_t>(info->Processor.GroupMask[0].Mask);
            uint32_t c = 0;
            for (uint32_t b = 0; b < 64; ++b) {
                if (m & (1ULL << b)) {
                    c++;
                    t.logicalCount = std::max(t.logicalCount, b + 1);
                }
            }
            minEff = std::min(minEff, info->Processor.EfficiencyClass);
            maxEff = std::max(maxEff, info->Processor.EfficiencyClass);
            if (c > 1) t.smtCoreCount++;
            cores.push_back({ info->Processor.EfficiencyClass, m, c });
        }
        off += info->Size;
    }

    t.hybrid = (maxEff > minEff);
    t.htEnabled = (t.smtCoreCount > 0);
    for (const auto& c : cores) {
        t.maskAll |= c.mask;
        bool isP = !t.hybrid || (c.eff == maxEff);
        if (isP) {
            t.pCoreCount++;
            t.maskPCores |= c.mask;
        } else {
            t.eCoreCount++;
            t.maskECores |= c.mask;
        }
    }
    return t;
}

// ============================================================================
// Minimal, Safe x64 Inline Detour (14-byte abs jump + prologue length decoder)
// ============================================================================

struct InlineHook {
    uint8_t* target = nullptr;
    uint8_t* trampoline = nullptr;
    uint8_t origBytes[32]{};
    size_t patchLen = 0;
    bool installed = false;
};

size_t DecodePrologueInsnLen(const uint8_t* p) {
    size_t i = 0;
    bool hasRex = false;
    if ((p[i] & 0xF0) == 0x40) { hasRex = true; ++i; }

    uint8_t op = p[i++];
    if ((op >= 0x50 && op <= 0x5F) || op == 0x90) return i;
    if (op >= 0xB8 && op <= 0xBF) {
        bool rexW = hasRex && ((p[0] & 0x08) != 0);
        return i + (rexW ? 8 : 4);
    }
    if (op == 0x89 || op == 0x8B || op == 0x8D || op == 0x33 || op == 0x31 || op == 0x85 || op == 0x83 || op == 0x81) {
        uint8_t modrm = p[i++];
        uint8_t mod = (modrm >> 6) & 3;
        uint8_t rm = modrm & 7;
        if (mod == 0 && rm == 5) return 0; // RIP-relative
        if (mod != 3 && rm == 4) {
            uint8_t sib = p[i++];
            if (mod == 0 && (sib & 7) == 5) i += 4;
        }
        if (mod == 1) i += 1;
        else if (mod == 2) i += 4;
        if (op == 0x83) i += 1;
        else if (op == 0x81) i += 4;
        return i;
    }
    return 0;
}

uint8_t* gTrampPage = nullptr;
size_t gTrampUsed = 0;

bool InstallHook(const char* name, void* targetFn, void* detourFn, InlineHook& hk) {
    if (!targetFn || !detourFn) {
        Logf("Hook %s failed: null target", name);
        return false;
    }
    auto* p = reinterpret_cast<uint8_t*>(targetFn);

    size_t total = 0;
    while (total < 14) {
        size_t len = DecodePrologueInsnLen(p + total);
        if (len == 0 || total + len > 28) {
            Logf("Hook %s prologue decode failed at +0x%zX (addr=%p, bytes=%02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X)",
                 name, total, targetFn,
                 p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7],
                 p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]);
            return false;
        }
        total += len;
    }

    if (!gTrampPage) {
        gTrampPage = reinterpret_cast<uint8_t*>(
            VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!gTrampPage) return false;
    }

    uint8_t* tramp = gTrampPage + gTrampUsed;
    gTrampUsed += 64;

    std::memcpy(tramp, p, total);
    tramp[total + 0] = 0xFF;
    tramp[total + 1] = 0x25;
    uint32_t zero = 0;
    std::memcpy(tramp + total + 2, &zero, 4);
    uint64_t retAddr = reinterpret_cast<uint64_t>(p + total);
    std::memcpy(tramp + total + 6, &retAddr, 8);

    std::memcpy(hk.origBytes, p, total);
    hk.target = p;
    hk.trampoline = tramp;
    hk.patchLen = total;

    DWORD oldProt = 0;
    if (!VirtualProtect(p, total, PAGE_EXECUTE_READWRITE, &oldProt)) return false;
    p[0] = 0xFF;
    p[1] = 0x25;
    std::memcpy(p + 2, &zero, 4);
    uint64_t dst = reinterpret_cast<uint64_t>(detourFn);
    std::memcpy(p + 6, &dst, 8);
    for (size_t k = 14; k < total; ++k) p[k] = 0x90;
    VirtualProtect(p, total, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), p, total);

    hk.installed = true;
    Logf("Hook %s installed OK at %p (len=%zu)", name, targetFn, total);
    return true;
}

void RemoveHook(InlineHook& hk) {
    if (!hk.installed || !hk.target) return;
    DWORD oldProt = 0;
    if (VirtualProtect(hk.target, hk.patchLen, PAGE_EXECUTE_READWRITE, &oldProt)) {
        std::memcpy(hk.target, hk.origBytes, hk.patchLen);
        VirtualProtect(hk.target, hk.patchLen, oldProt, &oldProt);
        FlushInstructionCache(GetCurrentProcess(), hk.target, hk.patchLen);
    }
    hk.installed = false;
}

void FinalizeTrampolines() {
    if (!gTrampPage) return;
    DWORD oldProt = 0;
    VirtualProtect(gTrampPage, 4096, PAGE_EXECUTE_READ, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), gTrampPage, 4096);
}

// ============================================================================
// Affinity Hook State & Detours (Splash + Stage 2 Post-Splash E-Core Bypass)
// ============================================================================

using FnSetProcessAffinityMask = BOOL(WINAPI*)(HANDLE, DWORD_PTR);
using FnGetProcessAffinityMask = BOOL(WINAPI*)(HANDLE, PDWORD_PTR, PDWORD_PTR);
using FnSetThreadAffinityMask  = DWORD_PTR(WINAPI*)(HANDLE, DWORD_PTR);

InlineHook gHkSetProcAff;
InlineHook gHkGetProcAff;
InlineHook gHkSetThdAff;

Topology gTopo;
std::atomic<bool> gInBypass{ false };
std::atomic<uint64_t> gGameDesiredProcMask{ 0 };
std::atomic<uint64_t> gInitialProcMask{ 0 };
std::atomic<uint32_t> gInterceptedProcCalls{ 0 };
std::atomic<uint32_t> gInterceptedGetCalls{ 0 };
std::atomic<uint32_t> gInterceptedThreadCalls{ 0 };

std::mutex gThdMapMtx;
std::unordered_map<DWORD, DWORD_PTR> gThreadDesiredMask;

inline bool IsCurrentProcessHandle(HANDLE h) {
    return h == GetCurrentProcess() || GetProcessId(h) == GetCurrentProcessId();
}

uint64_t GetRestoreProcMask() {
    if (gCfg.forceAllCoresRestore) return gTopo.maskAll;
    uint64_t m = gGameDesiredProcMask.load(std::memory_order_relaxed);
    if (m == 0) m = gInitialProcMask.load(std::memory_order_relaxed);
    if (m == 0 || m == gTopo.maskECores) m = gTopo.maskPCores ? gTopo.maskPCores : gTopo.maskAll;
    return m;
}

BOOL WINAPI Hook_SetProcessAffinityMask(HANDLE hProcess, DWORD_PTR dwProcessAffinityMask) {
    auto orig = reinterpret_cast<FnSetProcessAffinityMask>(gHkSetProcAff.trampoline);
    if (gInBypass.load(std::memory_order_acquire) && IsCurrentProcessHandle(hProcess)) {
        gGameDesiredProcMask.store(static_cast<uint64_t>(dwProcessAffinityMask), std::memory_order_relaxed);
        uint32_t n = ++gInterceptedProcCalls;
        if (n <= 10) {
            Logf("Intercepted SetProcessAffinityMask(0x%llX) -> keeping E-cores 0x%llX",
                 (unsigned long long)dwProcessAffinityMask, (unsigned long long)gTopo.maskECores);
        }
        orig(hProcess, static_cast<DWORD_PTR>(gTopo.maskECores));
        return TRUE;
    }
    return orig(hProcess, dwProcessAffinityMask);
}

BOOL WINAPI Hook_GetProcessAffinityMask(HANDLE hProcess, PDWORD_PTR lpProcMask, PDWORD_PTR lpSysMask) {
    auto orig = reinterpret_cast<FnGetProcessAffinityMask>(gHkGetProcAff.trampoline);
    BOOL ok = orig(hProcess, lpProcMask, lpSysMask);
    if (ok && gInBypass.load(std::memory_order_acquire) && IsCurrentProcessHandle(hProcess) && lpProcMask) {
        uint64_t spoof = GetRestoreProcMask();
        *lpProcMask = static_cast<DWORD_PTR>(spoof);
        uint32_t n = ++gInterceptedGetCalls;
        if (n <= 10 || (gCfg.verboseLog && ElapsedSec() > 1.0)) {
            Logf("Intercepted GetProcessAffinityMask() [#%u, TID=%lu] -> reported 0x%llX (real=0x%llX)",
                 n, (unsigned long)GetCurrentThreadId(), (unsigned long long)spoof, (unsigned long long)gTopo.maskECores);
        }
    }
    return ok;
}

DWORD_PTR WINAPI Hook_SetThreadAffinityMask(HANDLE hThread, DWORD_PTR dwThreadAffinityMask) {
    auto orig = reinterpret_cast<FnSetThreadAffinityMask>(gHkSetThdAff.trampoline);
    if (gInBypass.load(std::memory_order_acquire) && dwThreadAffinityMask != 0) {
        DWORD tid = 0;
        DWORD pid = 0;
        if (hThread == GetCurrentThread()) {
            tid = GetCurrentThreadId();
            pid = GetCurrentProcessId();
        } else {
            tid = GetThreadId(hThread);
            pid = GetProcessIdOfThread(hThread);
        }
        if (pid == GetCurrentProcessId() || pid == 0) {
            DWORD_PTR prevDesired = static_cast<DWORD_PTR>(GetRestoreProcMask());
            if (tid != 0) {
                std::lock_guard<std::mutex> lk(gThdMapMtx);
                auto it = gThreadDesiredMask.find(tid);
                if (it != gThreadDesiredMask.end()) {
                    prevDesired = it->second;
                }
                gThreadDesiredMask[tid] = dwThreadAffinityMask;
            }
            DWORD_PTR mapped = static_cast<DWORD_PTR>(gTopo.maskECores);
            uint32_t n = ++gInterceptedThreadCalls;
            if (n <= 20 || (gCfg.verboseLog && ElapsedSec() > 1.0)) {
                Logf("Intercepted SetThreadAffinityMask(#%u, callerTID=%lu, targetTID=%lu, req=0x%llX, prev=0x%llX) -> E-cores 0x%llX",
                     n, (unsigned long)GetCurrentThreadId(), (unsigned long)tid,
                     (unsigned long long)dwThreadAffinityMask, (unsigned long long)prevDesired, (unsigned long long)mapped);
            }
            DWORD_PTR prevReal = orig(hThread, mapped);
            // Return exact previous desired mask so CPUID topology probe loops restore 0xFFF cleanly!
            return prevReal ? prevDesired : 0;
        }
    }
    return orig(hThread, dwThreadAffinityMask);
}

// ============================================================================
// Splash + Post-Splash Stage 2 Watcher & Clean P-Core Restore
// ============================================================================

struct WinState {
    DWORD pid = 0;
    bool splashVisible = false;
    bool mainWindowVisible = false;
    int maxW = 0;
    int maxH = 0;
};

BOOL CALLBACK EnumGameWinProc(HWND hwnd, LPARAM lParam) {
    auto* st = reinterpret_cast<WinState*>(lParam);
    DWORD wpid = 0;
    GetWindowThreadProcessId(hwnd, &wpid);
    if (wpid != st->pid) return TRUE;
    if (!IsWindowVisible(hwnd)) return TRUE;

    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) return TRUE;
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w <= 10 || h <= 10) return TRUE;

    wchar_t cls[128]{};
    GetClassNameW(hwnd, cls, _countof(cls));
    for (wchar_t* c = cls; *c; ++c) if (*c >= L'A' && *c <= L'Z') *c = (wchar_t)(*c - L'A' + L'a');
    if (wcsstr(cls, L"splash") != nullptr) {
        st->splashVisible = true;
    } else if (w >= 960 && h >= 540) {
        st->mainWindowVisible = true;
    }
    if ((int64_t)w * h > (int64_t)st->maxW * st->maxH) {
        st->maxW = w;
        st->maxH = h;
    }
    return TRUE;
}

void RestoreAllThreadsToPCores(const char* reason) {
    if (!gInBypass.exchange(false, std::memory_order_acq_rel)) return;

    auto origSetProc = reinterpret_cast<FnSetProcessAffinityMask>(gHkSetProcAff.trampoline);
    auto origSetThd  = reinterpret_cast<FnSetThreadAffinityMask>(gHkSetThdAff.trampoline);
    uint64_t restoreMask = GetRestoreProcMask();

    BOOL pOk = origSetProc(GetCurrentProcess(), static_cast<DWORD_PTR>(restoreMask));

    uint32_t restoredThreads = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        DWORD myPid = GetCurrentProcessId();
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID == myPid) {
                    DWORD_PTR targetMask = static_cast<DWORD_PTR>(restoreMask);
                    {
                        std::lock_guard<std::mutex> lk(gThdMapMtx);
                        auto it = gThreadDesiredMask.find(te.th32ThreadID);
                        if (it != gThreadDesiredMask.end()) {
                            if ((it->second & targetMask) != 0) {
                                targetMask = it->second & targetMask;
                            }
                        }
                    }
                    HANDLE ht = OpenThread(THREAD_SET_INFORMATION | THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
                    if (ht) {
                        if (origSetThd(ht, targetMask) != 0) restoredThreads++;
                        CloseHandle(ht);
                    }
                }
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
    }

    SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS);

    Logf("RESTORED P-cores (mask=0x%llX, procOk=%d, threads=%u) | Reason: %s | Intercepts(SetProc=%u, GetProc=%u, SetThd=%u)",
         (unsigned long long)restoreMask, (int)pOk, restoredThreads, reason,
         gInterceptedProcCalls.load(), gInterceptedGetCalls.load(), gInterceptedThreadCalls.load());
}

std::atomic<bool> gWatcherExit{ false };
HANDLE gWatcherThread = nullptr;

struct ProcTelemetrySnap {
    double wallSec = 0.0;
    uint64_t user100ns = 0;
    uint64_t kern100ns = 0;
    uint64_t readBytes = 0;
    uint64_t readOps = 0;
    uint32_t wsMB = 0;
    uint32_t privMB = 0;
    uint32_t pageFaults = 0;
    uint32_t threads = 0;
};

uint32_t CountProcessThreads() {
    uint32_t cnt = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    DWORD myPid = GetCurrentProcessId();
    if (Thread32First(snap, &te)) {
        do { if (te.th32OwnerProcessID == myPid) cnt++; } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return cnt;
}

ProcTelemetrySnap SampleProcTelemetry(bool full) {
    ProcTelemetrySnap s{};
    s.wallSec = ElapsedSec();
    IO_COUNTERS io{};
    if (GetProcessIoCounters(GetCurrentProcess(), &io)) {
        s.readBytes = io.ReadTransferCount;
        s.readOps   = io.ReadOperationCount;
    }
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    pmc.cb = sizeof(pmc);
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PPROCESS_MEMORY_COUNTERS>(&pmc), sizeof(pmc))) {
        s.wsMB = static_cast<uint32_t>(pmc.WorkingSetSize / (1024ULL * 1024ULL));
        s.privMB = static_cast<uint32_t>(pmc.PrivateUsage / (1024ULL * 1024ULL));
        s.pageFaults = static_cast<uint32_t>(pmc.PageFaultCount);
    }
    if (full) {
        FILETIME ct{}, et{}, kt{}, ut{};
        if (GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt, &ut)) {
            s.user100ns = (uint64_t(ut.dwHighDateTime) << 32) | ut.dwLowDateTime;
            s.kern100ns = (uint64_t(kt.dwHighDateTime) << 32) | kt.dwLowDateTime;
        }
        s.threads = CountProcessThreads();
    }
    return s;
}

void LogTelemetryDelta(const ProcTelemetrySnap& prev, const ProcTelemetrySnap& cur) {
    double dt = cur.wallSec - prev.wallSec;
    if (dt < 0.05) return;
    double uCores = ((double)(cur.user100ns - prev.user100ns) / 1e7) / dt;
    double kCores = ((double)(cur.kern100ns - prev.kern100ns) / 1e7) / dt;
    double readMBs = ((double)(cur.readBytes - prev.readBytes) / (1024.0 * 1024.0)) / dt;
    double readOps = (double)(cur.readOps - prev.readOps) / dt;
    double pfSec = (double)(cur.pageFaults - prev.pageFaults) / dt;
    int32_t dWs = (int32_t)cur.wsMB - (int32_t)prev.wsMB;
    int32_t dPriv = (int32_t)cur.privMB - (int32_t)prev.privMB;
    Logf("[TELEM %s] Cores=%.2f (U=%.2f K=%.2f) | Thds=%2u | WS=%4uMB (%+4d) | Priv=%4uMB (%+4d) | Read=%6.1f MB/s (%5.0f/s) | PF/s=%6.0f",
         gInBypass.load(std::memory_order_relaxed) ? "E-CORE" : "P-CORE",
         uCores + kCores, uCores, kCores, cur.threads,
         cur.wsMB, dWs, cur.privMB, dPriv, readMBs, readOps, pfSec);
}

void RunPostRestoreVerboseLogger(double durationSec) {
    if (!gCfg.verboseLog) return;
    double endSec = ElapsedSec() + durationSec;
    ProcTelemetrySnap prev = SampleProcTelemetry(true);
    while (!gWatcherExit.load(std::memory_order_acquire) && ElapsedSec() < endSec) {
        Sleep(1000);
        ProcTelemetrySnap cur = SampleProcTelemetry(true);
        LogTelemetryDelta(prev, cur);
        prev = cur;
    }
}

DWORD WINAPI SplashWatcherThread(LPVOID) {
    bool seenSplash = false;
    int noSplashTicks = 0;
    uint32_t driftFixes = 0;

    auto origGetProc = reinterpret_cast<FnGetProcessAffinityMask>(gHkGetProcAff.trampoline);
    auto origSetProc = reinterpret_cast<FnSetProcessAffinityMask>(gHkSetProcAff.trampoline);

    const char* stage1Reason = nullptr;
    while (!gWatcherExit.load(std::memory_order_acquire) && gInBypass.load(std::memory_order_acquire)) {
        DWORD_PTR curPm = 0, curSm = 0;
        if (origGetProc(GetCurrentProcess(), &curPm, &curSm) && (uint64_t)curPm != gTopo.maskECores) {
            if (gGameDesiredProcMask.load(std::memory_order_relaxed) == 0 && (uint64_t)curPm != 0) {
                gGameDesiredProcMask.store((uint64_t)curPm, std::memory_order_relaxed);
            }
            origSetProc(GetCurrentProcess(), static_cast<DWORD_PTR>(gTopo.maskECores));
            if (++driftFixes <= 10) {
                Logf("Watchdog snapped drifted affinity 0x%llX -> E-cores 0x%llX",
                     (unsigned long long)curPm, (unsigned long long)gTopo.maskECores);
            }
        }

        WinState ws{};
        ws.pid = GetCurrentProcessId();
        EnumWindows(EnumGameWinProc, reinterpret_cast<LPARAM>(&ws));

        if (ws.splashVisible && !seenSplash) {
            seenSplash = true;
            Logf("Splash screen detected (%dx%d) — running Denuvo Stage 1 on E-cores (0x%llX)",
                 ws.maxW, ws.maxH, (unsigned long long)gTopo.maskECores);
        }

        if (seenSplash && !ws.splashVisible && ws.mainWindowVisible) {
            stage1Reason = "Splash closed + Main window visible";
            break;
        }
        if (seenSplash && !ws.splashVisible) {
            if (++noSplashTicks >= 6) {
                stage1Reason = "Splash closed (1.5s elapsed)";
                break;
            }
        } else {
            noSplashTicks = 0;
        }
        if (ElapsedSec() > gCfg.safetyTimeoutSec) {
            RestoreAllThreadsToPCores("Safety timeout");
            return 0;
        }
        Sleep(250);
    }

    if (gWatcherExit.load(std::memory_order_acquire) || !stage1Reason) return 0;

    // Stage 2: Keep ALL threads on E-cores for PostSplashDelaySec (default 8.0s) so ALL worker-pool
    // threads executing post-splash Denuvo Stage 2 (5s black screen instead of 25s!) finish fast.
    ProcTelemetrySnap prevTelem = gCfg.verboseLog ? SampleProcTelemetry(true) : ProcTelemetrySnap{};
    double lastTelemSec = prevTelem.wallSec;
    auto maybeLogTelem = [&]() {
        if (!gCfg.verboseLog) return;
        double now = ElapsedSec();
        if (now - lastTelemSec >= 1.0) {
            ProcTelemetrySnap cur = SampleProcTelemetry(true);
            LogTelemetryDelta(prevTelem, cur);
            prevTelem = cur;
            lastTelemSec = now;
        }
    };

    if (gCfg.postSplashDelaySec > 0.0) {
        Logf("Main window opened (%s) — keeping E-cores for %.1fs (Denuvo Stage 2)...",
             stage1Reason, gCfg.postSplashDelaySec);
        double waitEnd = ElapsedSec() + gCfg.postSplashDelaySec;
        while (!gWatcherExit.load(std::memory_order_acquire) && ElapsedSec() < waitEnd) {
            Sleep(250);
            maybeLogTelem();
        }
        if (gWatcherExit.load(std::memory_order_acquire)) return 0;
    }

    // Stage 3 (default ON): Precision multi-signal campfire detector!
    // Stays on E-cores through Main Menu, Save List, and the 2s Stage 3 Denuvo black screen (where Disk Read ~5 MB/s).
    // Fires the exact second 3D world streaming starts:
    //   - Sig A: World heap Private Commit burst (dPriv >= +350 MB & Priv >= menu+500 MB & Read >= 30 MB/s)
    //   - Sig B: High-speed .forge asset streaming (Read >= 120 MB/s & [Priv >= menu+300 MB or WS >= menu+300 MB]) or 2s >= 120 MB/s
    //   - Sig C: Sustained HDD streaming (Read >= 40 MB/s for 2s & [Priv >= menu+400 MB or WS >= menu+500 MB]) or WS >= menu+1000 MB
    if (gCfg.waitForWorldLoad) {
        ProcTelemetrySnap base = SampleProcTelemetry(gCfg.verboseLog);
        uint32_t menuPrivMB = base.privMB;
        uint32_t menuWsMB   = base.wsMB;
        ProcTelemetrySnap prev1 = base;
        ProcTelemetrySnap prev2 = base;
        int sustainedReadTicks = 0;
        int sustainedHighReadTicks = 0;

        Logf("Stage 3 arm: Main Menu WS=%u MB, Priv=%u MB — waiting for campfire streaming (Read>=%u MB/s or dPriv>=+%u MB)",
             menuWsMB, menuPrivMB, gCfg.worldReadTriggerMBs, gCfg.worldPrivDeltaMB);

        while (!gWatcherExit.load(std::memory_order_acquire) && gInBypass.load(std::memory_order_acquire)) {
            Sleep(1000);
            ProcTelemetrySnap cur = SampleProcTelemetry(gCfg.verboseLog);
            if (gCfg.verboseLog) {
                LogTelemetryDelta(prev1, cur);
            }

            double dt = cur.wallSec - prev1.wallSec;
            double readMBs = (dt > 0.05 && cur.readBytes >= prev1.readBytes)
                                 ? ((double)(cur.readBytes - prev1.readBytes) / (1024.0 * 1024.0)) / dt
                                 : 0.0;
            int32_t dPriv1s   = (int32_t)cur.privMB - (int32_t)prev1.privMB;
            int32_t dPriv2s   = (int32_t)cur.privMB - (int32_t)prev2.privMB;
            int32_t privAbove = (int32_t)cur.privMB - (int32_t)menuPrivMB;
            int32_t wsAbove   = (int32_t)cur.wsMB   - (int32_t)menuWsMB;

            if (readMBs >= 40.0) sustainedReadTicks++;
            else sustainedReadTicks = 0;

            if (readMBs >= (double)gCfg.worldReadTriggerMBs) sustainedHighReadTicks++;
            else sustainedHighReadTicks = 0;

            bool sigA = (((dPriv1s >= (int32_t)gCfg.worldPrivDeltaMB) ||
                          (dPriv2s >= (int32_t)gCfg.worldPrivDeltaMB && dPriv1s >= 50)) &&
                         privAbove >= 500 && readMBs >= 30.0);
            bool sigB = (readMBs >= (double)gCfg.worldReadTriggerMBs && (privAbove >= 300 || wsAbove >= 300)) ||
                        (sustainedHighReadTicks >= 2);
            bool sigC = (sustainedReadTicks >= 2 && (privAbove >= 400 || wsAbove >= 500)) || (wsAbove >= 1000);

            if (sigA || sigB || sigC) {
                const char* tag = sigB ? "SigB:DiskStream" : (sigA ? "SigA:WorldHeapCommit" : "SigC:SustainedStream");
                char reasonBuf[224];
                snprintf(reasonBuf, sizeof(reasonBuf),
                         "Stage 3 campfire detected [%s] (Read=%.1f MB/s, dPriv1s=%+d, dPriv2s=%+d, Priv=%u[%+d], WS=%u[%+d])",
                         tag, readMBs, dPriv1s, dPriv2s, cur.privMB, privAbove, cur.wsMB, wsAbove);
                RestoreAllThreadsToPCores(reasonBuf);
                RunPostRestoreVerboseLogger(60.0);
                return 0;
            }

            // Track downward settle in Main Menu if memory drops after Stage 2
            if (cur.privMB > 0 && cur.privMB + 100 < menuPrivMB) menuPrivMB = cur.privMB;
            if (cur.wsMB > 0 && cur.wsMB + 100 < menuWsMB) menuWsMB = cur.wsMB;

            prev2 = prev1;
            prev1 = cur;
        }
        return 0;
    }

    char reasonBuf[128];
    snprintf(reasonBuf, sizeof(reasonBuf), "%s + %.1fs Stage 2 window", stage1Reason, gCfg.postSplashDelaySec);
    RestoreAllThreadsToPCores(reasonBuf);
    RunPostRestoreVerboseLogger(60.0);
    return 0;
}

bool IsTargetGameProcess() {
    wchar_t envBuf[16]{};
    if (GetEnvironmentVariableW(L"ACO_LAUNCHFIX_FORCE", envBuf, _countof(envBuf)) > 0 && envBuf[0] == L'1') {
        return true;
    }
    wchar_t path[MAX_PATH * 2]{};
    if (GetModuleFileNameW(nullptr, path, _countof(path)) == 0) return false;
    std::wstring p(path);
    size_t pos = p.find_last_of(L"\\/");
    std::wstring name = (pos != std::wstring::npos) ? p.substr(pos + 1) : p;
    for (auto& c : name) if (c >= L'A' && c <= L'Z') c = (wchar_t)(c - L'A' + L'a');
    return (name == L"acodyssey.exe" || name == L"acorigins.exe" ||
            name == L"farcry5.exe"   || name == L"farcrynewdawn.exe");
}

void DisableEcoQosForFullECoreTurbo() {
    PROCESS_POWER_THROTTLING_STATE pts{};
    pts.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    pts.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    pts.StateMask = 0;
    SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &pts, sizeof(pts));
}

void InitializeLaunchFix(HMODULE hSelf) {
    if (!IsTargetGameProcess()) return;

    LoadConfig(hSelf);
    LogInit();
    gTopo = DetectTopology();
    bool hasAcGenral = (GetModuleHandleW(L"AcGenral.dll") != nullptr);
    Logf("ACO-LaunchFix v1.0.0 loaded | Logical=%u, P=%u (0x%llX), E=%u (0x%llX), HT=%s, AcGenral=%d, PostSplash=%.1fs, WaitWorld=%d(Read>=%uMB/s, dPriv>=+%uMB), Restore=%s",
         gTopo.logicalCount, gTopo.pCoreCount, (unsigned long long)gTopo.maskPCores,
         gTopo.eCoreCount, (unsigned long long)gTopo.maskECores,
         gTopo.htEnabled ? "ON" : "OFF", hasAcGenral ? 1 : 0, gCfg.postSplashDelaySec,
         gCfg.waitForWorldLoad ? 1 : 0, gCfg.worldReadTriggerMBs, gCfg.worldPrivDeltaMB,
         gCfg.forceAllCoresRestore ? "all" : "auto");

    if (!gTopo.htEnabled || gTopo.maskECores == 0) {
        Logf("Bypass not needed (HT=%s, E-cores=%u) — staying passive.",
             gTopo.htEnabled ? "ON" : "OFF", gTopo.eCoreCount);
        return;
    }

    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE hKb  = GetModuleHandleW(L"kernelbase.dll");
    if (!hK32 && !hKb) { Logf("ERROR: kernel32/kernelbase not found"); return; }

    void* fnSetProc = ResolveHookTarget(hK32, hKb, "SetProcessAffinityMask");
    void* fnGetProc = ResolveHookTarget(hK32, hKb, "GetProcessAffinityMask");
    void* fnSetThd  = ResolveHookTarget(hK32, hKb, "SetThreadAffinityMask");

    auto rawSetProc = reinterpret_cast<FnSetProcessAffinityMask>(fnSetProc);
    auto rawGetProc = reinterpret_cast<FnGetProcessAffinityMask>(fnGetProc);

    DWORD_PTR initPm = 0, initSm = 0;
    if (rawGetProc && rawGetProc(GetCurrentProcess(), &initPm, &initSm)) {
        gInitialProcMask.store((uint64_t)initPm, std::memory_order_relaxed);
        if ((uint64_t)initPm != 0 && (uint64_t)initPm != gTopo.maskAll) {
            gGameDesiredProcMask.store((uint64_t)initPm, std::memory_order_relaxed);
        }
    }

    DisableEcoQosForFullECoreTurbo();
    SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS);

    BOOL affOk = rawSetProc ? rawSetProc(GetCurrentProcess(), static_cast<DWORD_PTR>(gTopo.maskECores)) : FALSE;
    Logf("Initial raw SetProcessAffinityMask(0x%llX -> E-cores 0x%llX) -> %s",
         (unsigned long long)initPm, (unsigned long long)gTopo.maskECores, affOk ? "OK" : "FAILED");

    bool ok1 = InstallHook("SetProcessAffinityMask", fnSetProc, reinterpret_cast<void*>(&Hook_SetProcessAffinityMask), gHkSetProcAff);
    bool ok2 = InstallHook("GetProcessAffinityMask", fnGetProc, reinterpret_cast<void*>(&Hook_GetProcessAffinityMask), gHkGetProcAff);
    bool ok3 = InstallHook("SetThreadAffinityMask",  fnSetThd,  reinterpret_cast<void*>(&Hook_SetThreadAffinityMask),  gHkSetThdAff);
    FinalizeTrampolines();
    Logf("Hooks installed: SetProc=%d, GetProc=%d, SetThd=%d", (int)ok1, (int)ok2, (int)ok3);

    if (ok1 && ok2 && ok3) {
        gInBypass.store(true, std::memory_order_release);
        gWatcherThread = CreateThread(nullptr, 0, SplashWatcherThread, nullptr, 0, nullptr);
    } else {
        RemoveHook(gHkSetProcAff);
        RemoveHook(gHkGetProcAff);
        RemoveHook(gHkSetThdAff);
        if (rawSetProc && initPm) rawSetProc(GetCurrentProcess(), initPm);
        Logf("ERROR: Hook setup incomplete — rolled back safely.");
    }
}

} // namespace

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        gSelfModule = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
        InitializeLaunchFix(hinstDLL);
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        gWatcherExit.store(true, std::memory_order_release);
        if (lpvReserved == nullptr && gWatcherThread) {
            CloseHandle(gWatcherThread);
            gWatcherThread = nullptr;
        }
        if (gLogHandle != INVALID_HANDLE_VALUE) {
            Logf("DLL_PROCESS_DETACH (elapsed=%.2fs, procExit=%d)", ElapsedSec(), lpvReserved != nullptr ? 1 : 0);
            CloseHandle(gLogHandle);
            gLogHandle = INVALID_HANDLE_VALUE;
        }
    }
    return TRUE;
}
