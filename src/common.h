#pragma once

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <intrin.h>

#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <chrono>
#include <filesystem>

namespace aco {

// ============================================================================
// String / Encoding Utilities
// ============================================================================

inline std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out((size_t)len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), out.data(), len, nullptr, nullptr);
    return out;
}

inline std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out((size_t)len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), len);
    return out;
}

inline std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    }
    return s;
}

inline std::wstring ToLowerWide(std::wstring s) {
    for (wchar_t& c : s) {
        if (c >= L'A' && c <= L'Z') c = (wchar_t)(c - L'A' + L'a');
    }
    return s;
}

inline std::string HexU64(uint64_t v) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << v;
    return oss.str();
}

inline std::string HexU32(uint32_t v) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << v;
    return oss.str();
}

inline std::string FormatDouble(double v, int prec = 2) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(prec) << v;
    return oss.str();
}

inline std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back((char)c);
                }
        }
    }
    return out;
}

inline std::string CurrentTimestampCompact() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[32];
    snprintf(buf, sizeof(buf), "%04u%02u%02u_%02u%02u%02u",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

inline std::string CurrentTimestampIso() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[40];
    snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

inline double QpcSecondsNow() {
    static LARGE_INTEGER freq = []() {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        return f;
    }();
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);
    return (double)now.QuadPart / (double)freq.QuadPart;
}

inline bool IsRunningAsAdmin() {
    BOOL isAdmin = FALSE;
    PSID adminGroup = nullptr;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin == TRUE;
}

inline bool EnablePrivilege(const wchar_t* privName) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, privName, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE
             && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}

inline uint64_t FileTimeToU64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

// ============================================================================
// Core Diagnostic Data Structures
// ============================================================================

struct PhysicalCoreInfo {
    uint32_t coreIndex = 0;
    uint8_t efficiencyClass = 0; // On Intel hybrid: 1 = P-core, 0 = E-core
    bool isSmt = false;
    uint64_t mask = 0;
    std::vector<uint32_t> logicalCpus;
};

struct CpuTopologyInfo {
    uint32_t logicalCount = 0;
    uint32_t physicalCount = 0;
    uint32_t pCoreCount = 0;
    uint32_t eCoreCount = 0;
    uint32_t smtCoreCount = 0;
    bool hybridDetected = false;
    bool htEnabled = false;
    uint64_t maskAll = 0;
    uint64_t maskNoSmt = 0;      // 1 logical CPU per physical core (P + E)
    uint64_t maskPCoresNoSmt = 0;// 1 logical CPU per P-core only
    uint64_t maskPCoresAll = 0;  // all logical CPUs on P-cores (including HT)
    uint64_t maskECores = 0;     // all E-cores (no HT)
    uint64_t maskSingleP = 0;    // single P-core logical CPU
    std::vector<PhysicalCoreInfo> cores;
    // Per logical CPU lookup tables (size = logicalCount, up to 64)
    std::vector<bool> cpuIsPCore;
    std::vector<int32_t> cpuSibling; // -1 if no SMT sibling
    std::vector<int32_t> cpuPhysicalCore;
};

struct SystemSnapshot {
    std::string timestampIso;
    bool isAdmin = false;

    // CPU & Microcode
    std::string cpuName;
    std::string cpuIdentifier;
    uint32_t cpuidLeaf1Eax = 0;
    uint32_t cpuidLeaf1Edx = 0;
    uint32_t cpuidLeaf7Sub0Edx = 0;
    uint32_t cpuidLeaf7Sub2Edx = 0;
    uint32_t microcodeCurrent = 0;
    uint32_t microcodePrevious = 0;
    uint32_t platformId = 0;

    // BIOS & Board
    std::string biosVendor;
    std::string biosVersion;
    std::string biosReleaseDate;
    std::string systemProduct;

    // OS
    std::string osProductName;
    std::string osDisplayVersion;
    std::string osBuild;
    uint32_t osUbr = 0;

    // Topology
    CpuTopologyInfo topology;

    // Security / Speculation / VBS
    bool specInfoValid = false;
    uint32_t specFlags1 = 0;
    uint32_t specFlags2 = 0;
    bool kvaInfoValid = false;
    uint32_t kvaFlags = 0;
    uint32_t codeIntegrityOptions = 0;

    bool hasFeatureSettingsOverride = false;
    uint32_t featureSettingsOverride = 0;
    uint32_t featureSettingsOverrideMask = 0;

    uint32_t vbsConfigured = 0; // DeviceGuard EnableVirtualizationBasedSecurity
    uint32_t hvciEnabled = 0;   // HypervisorEnforcedCodeIntegrity Enabled
    bool hypervisorPresent = false; // CPUID leaf 1 ECX bit 31

    // Decoded key speculation flags for easy diffing
    std::map<std::string, bool> decodedMitigations;

    // Power
    std::string activePowerSchemeName;
    std::string activePowerSchemeGuid;
    uint32_t maxCpuMhz = 0;
};

struct PeSectionInfo {
    std::string name;
    uint32_t virtualAddress = 0;
    uint32_t virtualSize = 0;
    uint32_t rawSize = 0;
    uint32_t characteristics = 0;
};

struct PeBinaryInfo {
    bool valid = false;
    std::string path;
    uint64_t fileSize = 0;
    uint32_t timeDateStamp = 0;
    uint32_t sizeOfImage = 0;
    uint32_t entryPointRva = 0;
    std::vector<PeSectionInfo> sections;

    std::string FindSectionForRva(uint64_t rva) const {
        for (const auto& s : sections) {
            uint64_t end = (uint64_t)s.virtualAddress + std::max(s.virtualSize, s.rawSize);
            if (rva >= s.virtualAddress && rva < end) {
                return s.name;
            }
        }
        return "<unknown>";
    }
};

struct TelemetrySample {
    double elapsedSec = 0.0;
    double userCpuPct = 0.0;      // Normalized 0..100*N or % of 1 core (we store % of total CPU AND % of 1 core)
    double kernelCpuPct = 0.0;
    double userCoreEquiv = 0.0;   // 1.0 = 100% of 1 logical CPU
    double kernelCoreEquiv = 0.0;
    uint32_t threadCount = 0;
    uint32_t activeThreadCount = 0;
    uint64_t pageFaultsPerSec = 0;
    uint64_t contextSwitchesPerSec = 0;
    uint64_t workingSetMB = 0;
    uint64_t privateBytesMB = 0;
    uint64_t processAffinity = 0;
    uint32_t maxWindowWidth = 0;
    uint32_t maxWindowHeight = 0;
    std::string windowTitle;
    double cpuMhzApprox = 0.0;
};

struct AffinityDriftEvent {
    double elapsedSec = 0.0;
    uint64_t expectedMask = 0;
    uint64_t observedMask = 0;
    std::string detail;
};

struct MonitorSummary {
    std::string launchMode;
    std::string requestedMaskName;
    uint64_t requestedMask = 0;
    bool disableEcoQos = false;
    bool restoreAfterSplash = false;
    bool affinityAppliedBeforeEntry = false;
    std::string affinityMechanism; // "CREATE_SUSPENDED", "JobObject(upc.exe)", "EarlyAttach(+Xms)", "None"
    double affinityApplyDelayMs = 0.0;

    uint32_t gamePid = 0;
    std::string gameExePath;

    double totalMonitoredSec = 0.0;
    double timeToSplashSec = -1.0;
    double timeToMainWindowSec = -1.0;
    bool processExitedEarly = false;
    uint32_t exitCode = 0;

    double totalUserTimeSec = 0.0;
    double totalKernelTimeSec = 0.0;
    double kernelSharePct = 0.0;
    uint32_t peakThreadCount = 0;
    uint64_t totalPageFaults = 0;
    uint64_t totalContextSwitches = 0;
    uint64_t peakWorkingSetMB = 0;
    double avgActiveCores = 0.0;

    bool processAffinityChangedByGame = false;
    uint32_t customThreadAffinityCount = 0;
    std::vector<AffinityDriftEvent> driftEvents;
    std::vector<TelemetrySample> timeline;
};

struct HotspotEntry {
    std::string label;
    uint64_t samples = 0;
    double pct = 0.0;
};

struct DllLoadEntry {
    double relSec = 0.0;
    std::string name;
    uint64_t baseAddr = 0;
    uint32_t size = 0;
};

struct EtwSummary {
    bool enabled = false;
    bool traceParsed = false;
    std::string etlPath;
    std::string wprpPath;
    std::string errorMessage;
    double traceDurationSec = 0.0;
    uint64_t totalEventsProcessed = 0;

    // Hardware PMC (from CSwitch ExtendedData)
    bool pmcAvailable = false;
    std::vector<std::string> pmcCounterNames;
    uint64_t pmcInstructions = 0;
    uint64_t pmcCoreCycles = 0;
    uint64_t pmcRefCycles = 0;
    uint64_t pmcBranches = 0;
    uint64_t pmcBranchMispredicts = 0;
    uint64_t pmcLlcRefs = 0;
    uint64_t pmcLlcMisses = 0;

    // Split P-core vs E-core PMC
    uint64_t pCoreInstructions = 0;
    uint64_t pCoreCycles = 0;
    uint64_t pCoreBranches = 0;
    uint64_t pCoreBranchMispredicts = 0;
    uint64_t eCoreInstructions = 0;
    uint64_t eCoreCycles = 0;
    uint64_t eCoreBranches = 0;
    uint64_t eCoreBranchMispredicts = 0;

    // Derived Hardware Ratios
    double cpi = 0.0;
    double pCoreCpi = 0.0;
    double eCoreCpi = 0.0;
    double branchMispredictPct = 0.0;
    double pCoreBranchMispredictPct = 0.0;
    double eCoreBranchMispredictPct = 0.0;
    double llcMissPct = 0.0;
    double mpkiBranches = 0.0; // Branch mispredicts per 1000 instructions
    double mpkiLlc = 0.0;      // LLC misses per 1000 instructions
    double effectiveFreqRatio = 0.0; // CoreCycles / RefCycles

    // Scheduling (CSwitch + ReadyThread)
    uint64_t cswitchInCount = 0;
    uint64_t cswitchOutCount = 0;
    double totalCpuRunMs = 0.0;
    double pCoreRunMs = 0.0;
    double eCoreRunMs = 0.0;
    double smtCoSchedSelfMs = 0.0;  // Another ACO thread running on SMT sibling at same instant
    double smtCoSchedOtherMs = 0.0; // Another OS process running on SMT sibling at same instant
    double smtSoloMs = 0.0;         // Sibling logical CPU idle
    double totalReadyDelayMs = 0.0;
    uint64_t readyEventsCount = 0;
    std::vector<double> perCpuRunMs; // length = logicalCount

    // Sampled Profile + StackWalk
    uint64_t totalProfileSamples = 0;
    uint64_t userProfileSamples = 0;
    uint64_t kernelProfileSamples = 0;
    uint64_t stackWalkEvents = 0;
    std::vector<HotspotEntry> topModules;
    std::vector<HotspotEntry> topGameSections;
    std::vector<HotspotEntry> topGameRvas;
    std::vector<HotspotEntry> topStackFrames;

    // PageFaults & VirtualAlloc
    uint64_t pfTransition = 0;
    uint64_t pfDemandZero = 0;
    uint64_t pfCopyOnWrite = 0;
    uint64_t pfGuardPage = 0;
    uint64_t pfHard = 0;
    uint64_t pfAccessViolation = 0;
    uint64_t virtualAllocCount = 0;
    uint64_t virtualFreeCount = 0;

    // FileIO & Registry (ProcMon equivalent)
    uint64_t fileCreateCount = 0;
    uint64_t fileReadCount = 0;
    uint64_t fileWriteCount = 0;
    uint64_t fileReadBytes = 0;
    double longestFileIoGapSec = 0.0;
    std::vector<HotspotEntry> topFiles;
    uint64_t registryOpCount = 0;

    // DLL load timeline
    std::vector<DllLoadEntry> dllLoads;
};

struct DiagnosticReport {
    std::string runTag;
    std::string runDir;
    SystemSnapshot sys;
    PeBinaryInfo pe;
    MonitorSummary mon;
    EtwSummary etw;
};

} // namespace aco
