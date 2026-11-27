#include "monitor.h"
#include <tlhelp32.h>
#include <psapi.h>
#include <shellapi.h>
#include <powrprof.h>
#include <conio.h>
#include <iostream>
#include <set>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")

namespace aco {

namespace {

// Minimal NT definitions for SystemProcessInformation (context switches & per-thread details)
// and ThreadBasicInformation (per-thread affinity mask)
struct MY_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
};

struct MY_SYSTEM_THREAD_INFORMATION {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    MY_CLIENT_ID ClientId;
    LONG Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG ThreadState;
    ULONG WaitReason;
};

struct MY_SYSTEM_PROCESS_INFORMATION {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
    MY_SYSTEM_THREAD_INFORMATION Threads[1];
};

struct MY_THREAD_BASIC_INFORMATION {
    NTSTATUS ExitStatus;
    PVOID TebBaseAddress;
    MY_CLIENT_ID ClientId;
    KAFFINITY AffinityMask;
    LONG Priority;
    LONG BasePriority;
};

using FnNtQuerySystemInformation = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
using FnNtQueryInformationThread = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

FnNtQuerySystemInformation GetNtQuerySysInfo() {
    static auto fn = reinterpret_cast<FnNtQuerySystemInformation>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    return fn;
}

FnNtQueryInformationThread GetNtQueryInfoThread() {
    static auto fn = reinterpret_cast<FnNtQueryInformationThread>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));
    return fn;
}

struct ProcessThreadStats {
    bool found = false;
    uint32_t threadCount = 0;
    uint64_t totalContextSwitches = 0;
    uint64_t pageFaultCount = 0;
    uint64_t workingSetMB = 0;
    uint64_t privateBytesMB = 0;
    std::vector<uint32_t> threadIds;
    std::unordered_map<uint32_t, uint64_t> threadTime100ns;
};

ProcessThreadStats QueryProcessThreadStats(uint32_t targetPid) {
    ProcessThreadStats out;
    auto fn = GetNtQuerySysInfo();
    if (!fn) return out;

    ULONG bufSize = 1024 * 1024;
    std::vector<uint8_t> buf(bufSize);
    ULONG retLen = 0;
    NTSTATUS st = 0;
    for (int tries = 0; tries < 6; ++tries) {
        st = fn(5 /*SystemProcessInformation*/, buf.data(), bufSize, &retLen);
        if (st == (NTSTATUS)0xC0000004 /*STATUS_INFO_LENGTH_MISMATCH*/) {
            bufSize = std::max(bufSize * 2, retLen + 256 * 1024);
            buf.resize(bufSize);
            continue;
        }
        break;
    }
    if (st < 0) return out;

    size_t offset = 0;
    while (offset < buf.size()) {
        auto* p = reinterpret_cast<const MY_SYSTEM_PROCESS_INFORMATION*>(buf.data() + offset);
        uint32_t pid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(p->UniqueProcessId));
        if (pid == targetPid) {
            out.found = true;
            out.threadCount = p->NumberOfThreads;
            out.pageFaultCount = p->PageFaultCount;
            out.workingSetMB = p->WorkingSetSize / (1024ULL * 1024ULL);
            out.privateBytesMB = p->PrivatePageCount / (1024ULL * 1024ULL);
            for (ULONG i = 0; i < p->NumberOfThreads; ++i) {
                const auto& th = p->Threads[i];
                uint32_t tid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(th.ClientId.UniqueThread));
                out.totalContextSwitches += th.ContextSwitches;
                out.threadIds.push_back(tid);
                out.threadTime100ns[tid] = (uint64_t)th.UserTime.QuadPart + (uint64_t)th.KernelTime.QuadPart;
            }
            break;
        }
        if (p->NextEntryOffset == 0) break;
        offset += p->NextEntryOffset;
    }
    return out;
}

std::vector<uint32_t> FindProcessesByName(const std::wstring& exeNameLower) {
    std::vector<uint32_t> pids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return pids;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (ToLowerWide(pe.szExeFile) == exeNameLower) {
                pids.push_back(pe.th32ProcessID);
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pids;
}

std::string QueryProcessImagePath(HANDLE hProc) {
    wchar_t path[MAX_PATH * 2]{};
    DWORD len = _countof(path);
    if (QueryFullProcessImageNameW(hProc, 0, path, &len)) {
        return WideToUtf8(std::wstring(path, len));
    }
    return {};
}

bool ApplyDisableEcoQos(HANDLE hProc) {
    PROCESS_POWER_THROTTLING_STATE pts{};
    pts.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    pts.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    pts.StateMask = 0; // Explicitly disable EcoQoS / execution speed throttling
    return SetProcessInformation(hProc, ProcessPowerThrottling, &pts, sizeof(pts)) != FALSE;
}

struct WindowProbeResult {
    bool anyVisible = false;
    bool splashVisible = false;
    uint32_t maxWidth = 0;
    uint32_t maxHeight = 0;
    uint32_t visibleCount = 0;
    std::string largestTitle;
    std::string largestClass;
};

struct EnumWinCtx {
    uint32_t pid = 0;
    WindowProbeResult res;
};

BOOL CALLBACK EnumWinProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<EnumWinCtx*>(lParam);
    DWORD wpid = 0;
    GetWindowThreadProcessId(hwnd, &wpid);
    if (wpid != ctx->pid) return TRUE;
    if (!IsWindowVisible(hwnd)) return TRUE;

    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) return TRUE;
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w <= 10 || h <= 10) return TRUE;

    wchar_t cls[128]{};
    GetClassNameW(hwnd, cls, _countof(cls));
    std::string clsUtf8 = WideToUtf8(cls);
    if (ToLowerAscii(clsUtf8).find("splash") != std::string::npos) {
        ctx->res.splashVisible = true;
    }

    ctx->res.anyVisible = true;
    ctx->res.visibleCount++;

    uint64_t area = (uint64_t)w * (uint64_t)h;
    uint64_t bestArea = (uint64_t)ctx->res.maxWidth * (uint64_t)ctx->res.maxHeight;
    if (area > bestArea) {
        ctx->res.maxWidth = (uint32_t)w;
        ctx->res.maxHeight = (uint32_t)h;
        wchar_t title[256]{};
        GetWindowTextW(hwnd, title, _countof(title));
        ctx->res.largestTitle = WideToUtf8(title);
        ctx->res.largestClass = clsUtf8;
    }
    return TRUE;
}

WindowProbeResult ProbeGameWindows(uint32_t pid) {
    EnumWinCtx ctx;
    ctx.pid = pid;
    EnumWindows(EnumWinProc, reinterpret_cast<LPARAM>(&ctx));
    return ctx.res;
}

double SampleApproxCpuMhz(uint32_t logicalCount) {
    struct PPI {
        ULONG Number;
        ULONG MaxMhz;
        ULONG CurrentMhz;
        ULONG MhzLimit;
        ULONG MaxIdleState;
        ULONG CurrentIdleState;
    };
    std::vector<PPI> v(std::max<uint32_t>(1, logicalCount));
    if (CallNtPowerInformation(ProcessorInformation, nullptr, 0,
            v.data(), (ULONG)(v.size() * sizeof(PPI))) != 0) {
        return 0.0;
    }
    double maxCur = 0.0;
    for (const auto& p : v) {
        maxCur = std::max(maxCur, (double)p.CurrentMhz);
    }
    return maxCur;
}

// Helper to manage Job Object on Ubisoft Connect (upc.exe) so child ACOdyssey.exe
// inherits affinity BEFORE its very first user-mode instruction.
struct LauncherAffinityJob {
    HANDLE hJob = nullptr;
    uint64_t activeMask = 0;
    uint64_t fullMask = 0;
    std::set<uint32_t> attachedPids;

    bool Create(uint64_t mask, uint64_t allMask) {
        fullMask = allMask;
        activeMask = mask;
        if (mask == 0 || mask == allMask) return false;

        hJob = CreateJobObjectW(nullptr, nullptr);
        if (!hJob) return false;

        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_AFFINITY;
        jeli.BasicLimitInformation.Affinity = static_cast<ULONG_PTR>(mask);
        if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
            CloseHandle(hJob);
            hJob = nullptr;
            return false;
        }
        return true;
    }

    int AttachToLaunchers() {
        if (!hJob) return 0;
        int newlyAttached = 0;
        const std::wstring targets[] = { L"upc.exe", L"ubisoftconnect.exe", L"uplaylaunch.exe" };
        for (const auto& name : targets) {
            for (uint32_t pid : FindProcessesByName(name)) {
                if (attachedPids.count(pid)) continue;
                HANDLE hp = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                if (!hp) continue;
                if (AssignProcessToJobObject(hJob, hp)) {
                    attachedPids.insert(pid);
                    newlyAttached++;
                    std::cout << "[affinity] Attached pre-launch Job Object (mask="
                              << HexU64(activeMask) << ") to " << WideToUtf8(name)
                              << " (PID " << pid << ")\n";
                }
                CloseHandle(hp);
            }
        }
        return newlyAttached;
    }

    void RestoreAll() {
        if (!hJob) return;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_AFFINITY;
        jeli.BasicLimitInformation.Affinity = static_cast<ULONG_PTR>(fullMask);
        SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
        CloseHandle(hJob);
        hJob = nullptr;
    }

    ~LauncherAffinityJob() {
        RestoreAll();
    }
};

} // namespace

MonitorSummary RunGameMonitor(
    const SystemSnapshot& sys,
    const MonitorOptions& opts,
    std::atomic<bool>& gStopFlag,
    const std::function<void(uint32_t pid)>& onGameDetected) {

    MonitorSummary sum;
    sum.launchMode = opts.launchMode;
    sum.requestedMaskName = opts.maskName;
    sum.requestedMask = opts.affinityMask ? opts.affinityMask : sys.topology.maskAll;
    sum.disableEcoQos = opts.disableEcoQos;
    sum.restoreAfterSplash = opts.restoreAfterSplash;

    const std::wstring targetLower = ToLowerWide(Utf8ToWide(opts.targetExeName));
    const bool needCustomMask = (sum.requestedMask != sys.topology.maskAll);

    // Record any pre-existing game PIDs so we don't accidentally latch onto an old instance
    std::set<uint32_t> ignorePids;
    for (uint32_t p : FindProcessesByName(targetLower)) {
        ignorePids.insert(p);
    }
    if (!ignorePids.empty()) {
        std::cout << "[warn] Found already-running " << opts.targetExeName
                  << " (will ignore existing PIDs and wait for new launch)\n";
    }

    LauncherAffinityJob job;
    HANDLE hGame = nullptr;
    uint32_t gamePid = 0;
    double tStartMonitor = 0.0;

    if (opts.launchMode == "direct") {
        std::wstring wExe = Utf8ToWide(opts.exePath);
        std::wstring wDir = std::filesystem::path(wExe).parent_path().wstring();
        std::wstring cmdLine = L"\"" + wExe + L"\"";

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};

        std::cout << "[launch] Direct CREATE_SUSPENDED: " << opts.exePath << "\n";
        if (!CreateProcessW(wExe.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
                CREATE_SUSPENDED, nullptr, wDir.empty() ? nullptr : wDir.c_str(), &si, &pi)) {
            std::cerr << "[error] CreateProcessW failed, error=" << GetLastError() << "\n";
            return sum;
        }

        gamePid = pi.dwProcessId;
        hGame = pi.hProcess;
        sum.gamePid = gamePid;
        sum.gameExePath = opts.exePath;

        if (needCustomMask) {
            if (SetProcessAffinityMask(hGame, static_cast<DWORD_PTR>(sum.requestedMask))) {
                sum.affinityAppliedBeforeEntry = true;
                sum.affinityMechanism = "CREATE_SUSPENDED";
                sum.affinityApplyDelayMs = 0.0;
                std::cout << "[affinity] SetProcessAffinityMask(" << HexU64(sum.requestedMask)
                          << ") BEFORE entry point!\n";
            }
        } else {
            sum.affinityMechanism = "Default(All)";
        }
        if (opts.disableEcoQos) {
            ApplyDisableEcoQos(hGame);
            std::cout << "[qos] Disabled EcoQoS (ProcessPowerThrottling=0) BEFORE entry point\n";
        }

        tStartMonitor = QpcSecondsNow();
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);

        if (onGameDetected) onGameDetected(gamePid);
    } else {
        // "steam" or "wait" mode
        if (needCustomMask) {
            if (job.Create(sum.requestedMask, sys.topology.maskAll)) {
                job.AttachToLaunchers();
            } else {
                std::cout << "[warn] Could not create pre-launch Job Object (will use fast-attach fallback)\n";
            }
        } else {
            sum.affinityMechanism = "Default(All)";
        }

        if (opts.launchMode == "steam") {
            std::wstring uri = L"steam://rungameid/" + std::to_wstring(opts.steamAppId);
            std::cout << "[launch] Triggering Steam launch: " << WideToUtf8(uri) << "\n";
            ShellExecuteW(nullptr, L"open", uri.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } else {
            std::cout << "[launch] Waiting for you to start " << opts.targetExeName
                      << " (via Steam / Ubisoft Connect)...\n";
        }

        double tWaitStart = QpcSecondsNow();
        while (!gStopFlag.load()) {
            if (needCustomMask) {
                job.AttachToLaunchers();
            }
            auto pids = FindProcessesByName(targetLower);
            for (uint32_t pid : pids) {
                if (!ignorePids.count(pid)) {
                    gamePid = pid;
                    break;
                }
            }
            if (gamePid != 0) break;

            if (QpcSecondsNow() - tWaitStart > opts.waitGameTimeoutSec) {
                std::cerr << "[error] Timed out waiting for " << opts.targetExeName
                          << " (" << opts.waitGameTimeoutSec << "s)\n";
                return sum;
            }
            Sleep(2); // 2ms polling to catch process immediately
        }

        if (gamePid == 0) return sum;

        tStartMonitor = QpcSecondsNow();
        hGame = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE,
                            FALSE, gamePid);
        if (!hGame) {
            hGame = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION | SYNCHRONIZE,
                                FALSE, gamePid);
        }
        if (!hGame) {
            std::cerr << "[error] Found PID " << gamePid << " but OpenProcess failed, error=" << GetLastError() << "\n";
            return sum;
        }

        sum.gamePid = gamePid;
        sum.gameExePath = QueryProcessImagePath(hGame);
        if (sum.gameExePath.empty()) sum.gameExePath = opts.exePath;

        // Check creation time vs now to know how early we caught it
        FILETIME ftCreate{}, ftExit{}, ftKernel{}, ftUser{}, ftNow{};
        double ageMs = 0.0;
        if (GetProcessTimes(hGame, &ftCreate, &ftExit, &ftKernel, &ftUser)) {
            GetSystemTimeAsFileTime(&ftNow);
            uint64_t create100 = FileTimeToU64(ftCreate);
            uint64_t now100 = FileTimeToU64(ftNow);
            if (now100 >= create100) ageMs = (double)(now100 - create100) / 10000.0;
        }

        DWORD_PTR curProcAff = 0, sysAff = 0;
        GetProcessAffinityMask(hGame, &curProcAff, &sysAff);

        if (needCustomMask) {
            if (static_cast<uint64_t>(curProcAff) == sum.requestedMask) {
                sum.affinityAppliedBeforeEntry = true;
                sum.affinityMechanism = "JobObject(InheritedBeforeEntry)";
                sum.affinityApplyDelayMs = 0.0;
                std::cout << "[detect] Caught " << opts.targetExeName << " (PID " << gamePid
                          << ", age=" << FormatDouble(ageMs, 1) << "ms) — affinity "
                          << HexU64(curProcAff) << " ALREADY inherited BEFORE entry point!\n";
            } else {
                bool setOk = SetProcessAffinityMask(hGame, static_cast<DWORD_PTR>(sum.requestedMask)) != FALSE;
                sum.affinityAppliedBeforeEntry = false;
                sum.affinityApplyDelayMs = ageMs;
                sum.affinityMechanism = setOk ? ("EarlyAttach(+" + FormatDouble(ageMs, 1) + "ms)")
                                              : "SetAffinityFailed";
                std::cout << "[detect] Caught " << opts.targetExeName << " (PID " << gamePid
                          << ", age=" << FormatDouble(ageMs, 1) << "ms) — initial affinity was "
                          << HexU64(curProcAff) << ", applied " << HexU64(sum.requestedMask)
                          << (setOk ? " OK\n" : " FAILED\n");
            }
        } else {
            std::cout << "[detect] Caught " << opts.targetExeName << " (PID " << gamePid
                      << ", age=" << FormatDouble(ageMs, 1) << "ms), affinity=" << HexU64(curProcAff) << "\n";
        }

        if (opts.disableEcoQos) {
            if (ApplyDisableEcoQos(hGame)) {
                std::cout << "[qos] Disabled EcoQoS on PID " << gamePid << "\n";
            }
        }

        if (onGameDetected) onGameDetected(gamePid);
    }

    // Monitoring loop
    uint64_t expectedMask = sum.requestedMask;
    bool affinityRestored = false;
    double mainWindowDetectedAt = -1.0;

    FILETIME prevCreate{}, prevExit{}, prevKernel{}, prevUser{};
    GetProcessTimes(hGame, &prevCreate, &prevExit, &prevKernel, &prevUser);
    uint64_t prevUser100 = FileTimeToU64(prevUser);
    uint64_t prevKernel100 = FileTimeToU64(prevKernel);

    auto prevStats = QueryProcessThreadStats(gamePid);
    uint64_t prevPageFaults = prevStats.pageFaultCount;
    uint64_t prevCtxSwitches = prevStats.totalContextSwitches;
    double prevSampleSec = QpcSecondsNow();
    double lastPrintSec = prevSampleSec;

    uint32_t desktopW = (uint32_t)GetSystemMetrics(SM_CXSCREEN);
    uint32_t desktopH = (uint32_t)GetSystemMetrics(SM_CYSCREEN);
    uint32_t mainThreshW = std::min<uint32_t>(1000, desktopW * 7 / 10);
    uint32_t mainThreshH = std::min<uint32_t>(600, desktopH * 6 / 10);

    std::cout << "[monitor] Tracking PID " << gamePid
              << " (press 'q' or Ctrl+C to finish early; auto-stops "
              << FormatDouble(opts.postMainWindowSec, 0) << "s after main window)...\n";
    std::cout << "   t(s) | UserCores | KernCores | Thds(Act) | PF/s     | CSW/s      | WS(MB) | MHz  | Window\n";

    std::set<uint32_t> customAffTids;

    while (!gStopFlag.load()) {
        // Check keyboard shortcut 'q'
        if (_kbhit()) {
            int ch = _getch();
            if (ch == 'q' || ch == 'Q') {
                std::cout << "[monitor] Manual stop requested via 'q'.\n";
                break;
            }
        }

        // Check if process exited
        DWORD waitSt = WaitForSingleObject(hGame, 0);
        if (waitSt == WAIT_OBJECT_0) {
            DWORD ec = 0;
            GetExitCodeProcess(hGame, &ec);
            double elapsed = QpcSecondsNow() - tStartMonitor;

            // Handle Steam -> Ubisoft Connect stub handoff:
            // Steam first spawns ACOdyssey.exe for ~0.5-3s, which launches Ubisoft Connect (upc.exe) and exits with code 0.
            // Ubisoft Connect then takes 15-60s to start/login before launching the REAL ACOdyssey.exe.
            if (elapsed < 20.0 && sum.timeToMainWindowSec < 0.0) {
                double handoffWaitSec = std::max(90.0, opts.waitGameTimeoutSec);
                std::cout << "[monitor] Initial Steam/Uplay stub PID " << gamePid << " exited at +"
                          << FormatDouble(elapsed, 2) << "s (code=" << ec
                          << "). Waiting up to " << FormatDouble(handoffWaitSec, 0)
                          << "s for Ubisoft Connect to launch the real " << opts.targetExeName << "...\n";
                ignorePids.insert(gamePid);
                bool foundNew = false;
                double tRelaunchWait = QpcSecondsNow();
                double lastDotSec = tRelaunchWait;
                while (QpcSecondsNow() - tRelaunchWait < handoffWaitSec && !gStopFlag.load()) {
                    if (_kbhit()) {
                        int ch = _getch();
                        if (ch == 'q' || ch == 'Q') { gStopFlag.store(true); break; }
                    }
                    if (needCustomMask) job.AttachToLaunchers();
                    for (uint32_t np : FindProcessesByName(targetLower)) {
                        if (!ignorePids.count(np)) {
                            CloseHandle(hGame);
                            gamePid = np;
                            hGame = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE,
                                                FALSE, gamePid);
                            if (!hGame) {
                                hGame = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION | SYNCHRONIZE,
                                                    FALSE, gamePid);
                            }
                            if (hGame) {
                                sum.gamePid = gamePid;
                                sum.timeToSplashSec = -1.0;
                                sum.timeToMainWindowSec = -1.0;
                                sum.processAffinityChangedByGame = false;
                                sum.driftEvents.clear();
                                sum.timeline.clear();
                                customAffTids.clear();

                                DWORD_PTR newCurAff = 0, newSysAff = 0;
                                GetProcessAffinityMask(hGame, &newCurAff, &newSysAff);
                                if (needCustomMask && !affinityRestored) {
                                    if (static_cast<uint64_t>(newCurAff) == expectedMask) {
                                        sum.affinityAppliedBeforeEntry = true;
                                        sum.affinityMechanism = "JobObject(InheritedBeforeEntry)";
                                        sum.affinityApplyDelayMs = 0.0;
                                    } else {
                                        SetProcessAffinityMask(hGame, static_cast<DWORD_PTR>(expectedMask));
                                        sum.affinityAppliedBeforeEntry = false;
                                        sum.affinityMechanism = "EarlyAttach(Relaunch)";
                                    }
                                }
                                if (opts.disableEcoQos) ApplyDisableEcoQos(hGame);
                                if (onGameDetected) onGameDetected(gamePid);

                                tStartMonitor = QpcSecondsNow();
                                prevSampleSec = tStartMonitor;
                                lastPrintSec = tStartMonitor;
                                prevStats = QueryProcessThreadStats(gamePid);
                                prevPageFaults = prevStats.pageFaultCount;
                                prevCtxSwitches = prevStats.totalContextSwitches;
                                GetProcessTimes(hGame, &prevCreate, &prevExit, &prevKernel, &prevUser);
                                prevUser100 = FileTimeToU64(prevUser);
                                prevKernel100 = FileTimeToU64(prevKernel);
                                std::cout << "[monitor] Caught REAL " << opts.targetExeName
                                          << " PID " << gamePid << " (initial affinity=" << HexU64(newCurAff)
                                          << ", mechanism=" << sum.affinityMechanism << "). Reset timer to 0.0s!\n";
                                std::cout << "   t(s) | UserCores | KernCores | Thds(Act) | PF/s     | CSW/s      | WS(MB) | MHz  | Window\n";
                                foundNew = true;
                            }
                            break;
                        }
                    }
                    if (foundNew) break;
                    if (QpcSecondsNow() - lastDotSec >= 5.0) {
                        std::cout << "[monitor] ...still waiting for Ubisoft Connect to spawn "
                                  << opts.targetExeName << " (" << FormatDouble(QpcSecondsNow() - tRelaunchWait, 0) << "s)\n";
                        lastDotSec = QpcSecondsNow();
                    }
                    Sleep(5);
                }
                if (foundNew) continue;
            }

            sum.processExitedEarly = true;
            sum.exitCode = ec;
            std::cout << "[monitor] Process PID " << gamePid << " exited at "
                      << FormatDouble(elapsed, 2) << "s (exit code=" << ec << ").\n";
            break;
        }

        double nowSec = QpcSecondsNow();
        double elapsed = nowSec - tStartMonitor;

        // 1. Check window transitions every 200ms
        auto win = ProbeGameWindows(gamePid);
        if ((win.splashVisible || win.anyVisible) && sum.timeToSplashSec < 0.0) {
            sum.timeToSplashSec = elapsed;
            std::cout << "[event] Splash/first window detected at +" << FormatDouble(elapsed, 2)
                      << "s (" << win.maxWidth << "x" << win.maxHeight
                      << ", title=\"" << win.largestTitle << "\", class=\"" << win.largestClass << "\")\n";
        }
        // Only declare main game window once the splash screen has actually closed!
        // (Avoids false trigger if user clicks the hidden 1280x720 gray pre-init window in taskbar)
        bool isMainWindow = win.anyVisible && !win.splashVisible &&
            (win.maxWidth >= mainThreshW && win.maxHeight >= mainThreshH);
        if (isMainWindow && sum.timeToMainWindowSec < 0.0) {
            sum.timeToMainWindowSec = elapsed;
            mainWindowDetectedAt = nowSec;
            std::cout << "[event] >>> MAIN GAME WINDOW detected at +" << FormatDouble(elapsed, 2)
                      << "s (splash closed, " << win.maxWidth << "x" << win.maxHeight
                      << ", title=\"" << win.largestTitle << "\") <<<\n";

            if (opts.restoreAfterSplash && !affinityRestored && needCustomMask) {
                job.RestoreAll();
                // Restore to P-cores (what ACOdyssey prefers in-game) or all cores
                uint64_t restoreMask = sys.topology.maskPCoresAll ? sys.topology.maskPCoresAll : sys.topology.maskAll;
                SetProcessAffinityMask(hGame, static_cast<DWORD_PTR>(restoreMask));
                expectedMask = restoreMask;
                affinityRestored = true;
                std::cout << "[affinity] --restore-after-splash: Restored affinity to P-cores ("
                          << HexU64(restoreMask) << ")!\n";
            }
        }

        // 2. Check process affinity drift every 200ms
        DWORD_PTR curProcAff = 0, sysAff = 0;
        if (GetProcessAffinityMask(hGame, &curProcAff, &sysAff)) {
            if (static_cast<uint64_t>(curProcAff) != expectedMask) {
                if (!sum.processAffinityChangedByGame) {
                    sum.processAffinityChangedByGame = true;
                    AffinityDriftEvent ev;
                    ev.elapsedSec = elapsed;
                    ev.expectedMask = expectedMask;
                    ev.observedMask = static_cast<uint64_t>(curProcAff);
                    ev.detail = "ProcessAffinityMask modified externally/by game";
                    sum.driftEvents.push_back(ev);
                    std::cout << "[drift] Process affinity changed at +" << FormatDouble(elapsed, 2)
                              << "s: expected=" << HexU64(expectedMask)
                              << " observed=" << HexU64(curProcAff) << "\n";
                }
                if (opts.enforceAffinity && !affinityRestored) {
                    SetProcessAffinityMask(hGame, static_cast<DWORD_PTR>(expectedMask));
                }
            }
        }

        // 3. Detailed telemetry every 1.0 second
        if (nowSec - lastPrintSec >= 1.0) {
            double dt = nowSec - prevSampleSec;
            if (dt <= 0.001) dt = 1.0;

            FILETIME ftC{}, ftE{}, ftK{}, ftU{};
            GetProcessTimes(hGame, &ftC, &ftE, &ftK, &ftU);
            uint64_t curUser100 = FileTimeToU64(ftU);
            uint64_t curKernel100 = FileTimeToU64(ftK);

            double dUserSec = (curUser100 >= prevUser100) ? (double)(curUser100 - prevUser100) / 1e7 : 0.0;
            double dKernSec = (curKernel100 >= prevKernel100) ? (double)(curKernel100 - prevKernel100) / 1e7 : 0.0;

            auto curStats = QueryProcessThreadStats(gamePid);

            // Count active threads (>5ms CPU time in last interval) + inspect per-thread affinity
            uint32_t activeThreads = 0;
            auto fnQThread = GetNtQueryInfoThread();
            for (uint32_t tid : curStats.threadIds) {
                uint64_t prevT = 0;
                auto it = prevStats.threadTime100ns.find(tid);
                if (it != prevStats.threadTime100ns.end()) prevT = it->second;
                uint64_t curT = curStats.threadTime100ns[tid];
                if (curT >= prevT && (curT - prevT) > 50000ULL) { // >5ms
                    activeThreads++;
                }

                // Check if thread has a custom narrower ThreadAffinityMask
                if (fnQThread && !customAffTids.count(tid)) {
                    HANDLE ht = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
                    if (ht) {
                        MY_THREAD_BASIC_INFORMATION tbi{};
                        if (fnQThread(ht, 0 /*ThreadBasicInformation*/, &tbi, sizeof(tbi), nullptr) >= 0) {
                            uint64_t tAff = static_cast<uint64_t>(tbi.AffinityMask);
                            if (tAff != 0 && tAff != static_cast<uint64_t>(curProcAff)) {
                                customAffTids.insert(tid);
                                if (sum.driftEvents.size() < 20) {
                                    AffinityDriftEvent ev;
                                    ev.elapsedSec = elapsed;
                                    ev.expectedMask = static_cast<uint64_t>(curProcAff);
                                    ev.observedMask = tAff;
                                    ev.detail = "Thread TID " + std::to_string(tid) + " has custom thread affinity";
                                    sum.driftEvents.push_back(ev);
                                }
                            }
                        }
                        CloseHandle(ht);
                    }
                }
            }

            uint64_t dPf = (curStats.pageFaultCount >= prevPageFaults)
                ? (curStats.pageFaultCount - prevPageFaults) : 0;
            uint64_t dCsw = (curStats.totalContextSwitches >= prevCtxSwitches)
                ? (curStats.totalContextSwitches - prevCtxSwitches) : 0;

            TelemetrySample smp;
            smp.elapsedSec = elapsed;
            smp.userCoreEquiv = dUserSec / dt;
            smp.kernelCoreEquiv = dKernSec / dt;
            double logicalN = (double)std::max<uint32_t>(1, sys.topology.logicalCount);
            smp.userCpuPct = (smp.userCoreEquiv / logicalN) * 100.0;
            smp.kernelCpuPct = (smp.kernelCoreEquiv / logicalN) * 100.0;
            smp.threadCount = curStats.threadCount;
            smp.activeThreadCount = activeThreads;
            smp.pageFaultsPerSec = static_cast<uint64_t>(dPf / dt);
            smp.contextSwitchesPerSec = static_cast<uint64_t>(dCsw / dt);
            smp.workingSetMB = curStats.workingSetMB;
            smp.privateBytesMB = curStats.privateBytesMB;
            smp.processAffinity = static_cast<uint64_t>(curProcAff);
            smp.maxWindowWidth = win.maxWidth;
            smp.maxWindowHeight = win.maxHeight;
            smp.windowTitle = win.largestTitle;
            smp.cpuMhzApprox = SampleApproxCpuMhz(sys.topology.logicalCount);

            sum.timeline.push_back(smp);
            sum.peakThreadCount = std::max(sum.peakThreadCount, smp.threadCount);
            sum.peakWorkingSetMB = std::max(sum.peakWorkingSetMB, smp.workingSetMB);
            sum.totalUserTimeSec = (double)curUser100 / 1e7;
            sum.totalKernelTimeSec = (double)curKernel100 / 1e7;
            sum.totalPageFaults = curStats.pageFaultCount;
            sum.totalContextSwitches = curStats.totalContextSwitches;

            // Print concise 1-line live status
            char line[256];
            snprintf(line, sizeof(line),
                "%6.1f | %9.2f | %9.2f | %4u (%2u) | %8llu | %10llu | %6llu | %4.0f | %ux%u",
                smp.elapsedSec, smp.userCoreEquiv, smp.kernelCoreEquiv,
                smp.threadCount, smp.activeThreadCount,
                (unsigned long long)smp.pageFaultsPerSec,
                (unsigned long long)smp.contextSwitchesPerSec,
                (unsigned long long)smp.workingSetMB,
                smp.cpuMhzApprox,
                smp.maxWindowWidth, smp.maxWindowHeight);
            std::cout << line << "\n";

            prevUser100 = curUser100;
            prevKernel100 = curKernel100;
            prevPageFaults = curStats.pageFaultCount;
            prevCtxSwitches = curStats.totalContextSwitches;
            prevStats = std::move(curStats);
            prevSampleSec = nowSec;
            lastPrintSec = nowSec;
        }

        // Stop conditions
        if (mainWindowDetectedAt > 0.0 && (nowSec - mainWindowDetectedAt) >= opts.postMainWindowSec) {
            std::cout << "[monitor] Main window stable for " << opts.postMainWindowSec
                      << "s — finishing capture.\n";
            break;
        }
        if (elapsed >= opts.maxMonitorSec) {
            std::cout << "[monitor] Reached max monitor duration (" << opts.maxMonitorSec << "s).\n";
            break;
        }

        Sleep(200);
    }

    sum.totalMonitoredSec = QpcSecondsNow() - tStartMonitor;
    sum.customThreadAffinityCount = static_cast<uint32_t>(customAffTids.size());
    double totalCpuSec = sum.totalUserTimeSec + sum.totalKernelTimeSec;
    if (totalCpuSec > 0.001) {
        sum.kernelSharePct = (sum.totalKernelTimeSec / totalCpuSec) * 100.0;
    }
    if (sum.totalMonitoredSec > 0.01) {
        sum.avgActiveCores = totalCpuSec / sum.totalMonitoredSec;
    }

    if (opts.autoCloseGame && hGame) {
        std::cout << "[monitor] --auto-close-game: terminating PID " << gamePid << "...\n";
        HANDLE hTerm = OpenProcess(PROCESS_TERMINATE, FALSE, gamePid);
        if (hTerm) {
            TerminateProcess(hTerm, 0);
            CloseHandle(hTerm);
        }
    }

    if (hGame) CloseHandle(hGame);
    job.RestoreAll();
    return sum;
}

} // namespace aco
