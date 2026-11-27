#include "etw_wpr.h"
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <fstream>
#include <iostream>
#include <cstring>
#include <cmath>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "tdh.lib")

namespace aco {

namespace {

// ============================================================================
// Classic NT Kernel Logger Provider GUIDs
// ============================================================================

// Process: {3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c}
static const GUID kProcessGuid = { 0x3d6fa8d0, 0xfe05, 0x11d0, { 0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c } };
// Thread: {3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c}
static const GUID kThreadGuid = { 0x3d6fa8d1, 0xfe05, 0x11d0, { 0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c } };
// PerfInfo: {ce1dbfb4-137e-4da6-87b0-3f59aa102cbc}
static const GUID kPerfInfoGuid = { 0xce1dbfb4, 0x137e, 0x4da6, { 0x87, 0xb0, 0x3f, 0x59, 0xaa, 0x10, 0x2c, 0xbc } };
// StackWalk: {def2fe46-7bd6-4b80-bd94-f57fe20d0ce3}
static const GUID kStackWalkGuid = { 0xdef2fe46, 0x7bd6, 0x4b80, { 0xbd, 0x94, 0xf5, 0x7f, 0xe2, 0x0d, 0x0c, 0xe3 } };
// ImageLoad: {2cb15d1d-5fc1-11d2-abe1-00a0c911f518}
static const GUID kImageLoadGuid = { 0x2cb15d1d, 0x5fc1, 0x11d2, { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x11, 0xf5, 0x18 } };
// PageFault: {3d6fa8d3-fe05-11d0-9dda-00c04fd7ba7c}
static const GUID kPageFaultGuid = { 0x3d6fa8d3, 0xfe05, 0x11d0, { 0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c } };
// FileIo: {90cbdc39-4a3e-11d1-84f4-0000f80464e3}
static const GUID kFileIoGuid = { 0x90cbdc39, 0x4a3e, 0x11d1, { 0x84, 0xf4, 0x00, 0x00, 0xf8, 0x04, 0x64, 0xe3 } };
// Registry: {ae53722e-c863-11d2-8659-00c04fa321a1}
static const GUID kRegistryGuid = { 0xae53722e, 0xc863, 0x11d2, { 0x86, 0x59, 0x00, 0xc0, 0x4f, 0xa3, 0x21, 0xa1 } };

inline bool GuidEq(const GUID& a, const GUID& b) {
    return std::memcmp(&a, &b, sizeof(GUID)) == 0;
}

// Run a child command (wpr.exe) and capture stdout/stderr + exit code
int RunHiddenCommand(const std::wstring& cmdLine, std::string& outText) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hRead = nullptr, hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return -1;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi{};
    std::wstring mutableCmd = cmdLine;
    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(hRead);
        CloseHandle(hWrite);
        return -1;
    }
    CloseHandle(hWrite);

    char buf[4096];
    DWORD bytesRead = 0;
    while (ReadFile(hRead, buf, sizeof(buf), &bytesRead, nullptr) && bytesRead > 0) {
        outText.append(buf, bytesRead);
    }
    CloseHandle(hRead);

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (int)ec;
}

// ============================================================================
// On-disk PE Export Resolver (resolves RVA inside system/game DLLs -> Function+Offset)
// ============================================================================

struct ExportSymbol {
    uint32_t rva = 0;
    std::string name;
};

struct DllExportTable {
    bool loaded = false;
    std::vector<ExportSymbol> symbols; // sorted by rva
};

class ExportResolver {
public:
    std::string Resolve(const std::string& ntOrDosPath, uint64_t rva) {
        std::string key = ToLowerAscii(ntOrDosPath);
        auto it = cache_.find(key);
        if (it == cache_.end()) {
            it = cache_.emplace(key, LoadExports(ntOrDosPath)).first;
        }
        const auto& tbl = it->second;
        if (tbl.symbols.empty()) return {};

        auto ub = std::upper_bound(tbl.symbols.begin(), tbl.symbols.end(), (uint32_t)rva,
            [](uint32_t val, const ExportSymbol& sym) { return val < sym.rva; });
        if (ub == tbl.symbols.begin()) return {};
        --ub;
        uint64_t dist = rva - ub->rva;
        if (dist > 0x40000) return {}; // Too far away to be meaningful
        return ub->name + "+" + HexU64(dist);
    }

private:
    std::unordered_map<std::string, DllExportTable> cache_;

    static std::wstring ConvertNtPathToDos(const std::string& p) {
        // Common ETW ImageLoad prefixes: "\Device\HarddiskVolumeX\..." or "\SystemRoot\..."
        std::string low = ToLowerAscii(p);
        if (low.rfind("\\systemroot\\", 0) == 0) {
            wchar_t winDir[MAX_PATH]{};
            GetWindowsDirectoryW(winDir, MAX_PATH);
            return std::wstring(winDir) + L"\\" + Utf8ToWide(p.substr(12));
        }
        if (low.rfind("\\windows\\", 0) == 0) {
            wchar_t winDir[MAX_PATH]{};
            GetWindowsDirectoryW(winDir, MAX_PATH);
            return std::wstring(winDir) + L"\\" + Utf8ToWide(p.substr(9));
        }
        if (low.rfind("\\device\\", 0) == 0) {
            // Map logical drive letters to NT device names once
            static std::vector<std::pair<std::string, std::string>> driveMap = []() {
                std::vector<std::pair<std::string, std::string>> m;
                wchar_t drives[512]{};
                DWORD len = GetLogicalDriveStringsW(_countof(drives), drives);
                for (DWORD i = 0; i < len; ) {
                    std::wstring d(&drives[i]);
                    i += (DWORD)d.size() + 1;
                    if (d.size() >= 2) {
                        std::wstring devName = d.substr(0, 2); // "C:"
                        wchar_t target[512]{};
                        if (QueryDosDeviceW(devName.c_str(), target, _countof(target)) > 0) {
                            m.push_back({ ToLowerAscii(WideToUtf8(target)), WideToUtf8(devName) });
                        }
                    }
                }
                return m;
            }();
            for (const auto& [ntPrefix, dosDrive] : driveMap) {
                if (low.rfind(ntPrefix, 0) == 0 && (low.size() == ntPrefix.size() || low[ntPrefix.size()] == '\\')) {
                    return Utf8ToWide(dosDrive + p.substr(ntPrefix.size()));
                }
            }
        }
        return Utf8ToWide(p);
    }

    static DllExportTable LoadExports(const std::string& ntOrDosPath) {
        DllExportTable tbl;
        tbl.loaded = true;
        std::wstring dosPath = ConvertNtPathToDos(ntOrDosPath);
        if (dosPath.empty()) return tbl;

        HANDLE hFile = CreateFileW(dosPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return tbl;

        LARGE_INTEGER fsz{};
        if (!GetFileSizeEx(hFile, &fsz) || fsz.QuadPart < 256 || fsz.QuadPart > 200LL * 1024 * 1024) {
            CloseHandle(hFile);
            return tbl;
        }

        HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!hMap) { CloseHandle(hFile); return tbl; }
        const uint8_t* base = static_cast<const uint8_t*>(MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
        if (!base) { CloseHandle(hMap); CloseHandle(hFile); return tbl; }

        const size_t fileSize = (size_t)fsz.QuadPart;
        auto rvaToOff = [&](uint32_t rva, const IMAGE_SECTION_HEADER* secs, uint16_t nSec) -> size_t {
            for (uint16_t i = 0; i < nSec; ++i) {
                uint32_t va = secs[i].VirtualAddress;
                uint32_t sz = std::max(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
                if (rva >= va && rva < va + sz) {
                    size_t off = (size_t)secs[i].PointerToRawData + (rva - va);
                    return (off < fileSize) ? off : SIZE_MAX;
                }
            }
            return SIZE_MAX;
        };

        auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 && (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) < fileSize) {
            auto* nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
            if (nt64->Signature == IMAGE_NT_SIGNATURE &&
                nt64->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
                nt64->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {

                uint32_t expRva = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
                uint32_t expSize = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
                auto* secs = IMAGE_FIRST_SECTION(nt64);
                uint16_t nSec = nt64->FileHeader.NumberOfSections;

                if (expRva != 0 && expSize >= sizeof(IMAGE_EXPORT_DIRECTORY)) {
                    size_t expOff = rvaToOff(expRva, secs, nSec);
                    if (expOff != SIZE_MAX && expOff + sizeof(IMAGE_EXPORT_DIRECTORY) <= fileSize) {
                        auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + expOff);
                        size_t namesOff = rvaToOff(exp->AddressOfNames, secs, nSec);
                        size_t ordsOff = rvaToOff(exp->AddressOfNameOrdinals, secs, nSec);
                        size_t funcsOff = rvaToOff(exp->AddressOfFunctions, secs, nSec);
                        uint32_t nNames = std::min<uint32_t>(exp->NumberOfNames, 65536);

                        if (namesOff != SIZE_MAX && ordsOff != SIZE_MAX && funcsOff != SIZE_MAX &&
                            namesOff + nNames * 4 <= fileSize &&
                            ordsOff + nNames * 2 <= fileSize &&
                            funcsOff + (size_t)exp->NumberOfFunctions * 4 <= fileSize) {

                            auto* names = reinterpret_cast<const uint32_t*>(base + namesOff);
                            auto* ords = reinterpret_cast<const uint16_t*>(base + ordsOff);
                            auto* funcs = reinterpret_cast<const uint32_t*>(base + funcsOff);
                            tbl.symbols.reserve(nNames);

                            for (uint32_t i = 0; i < nNames; ++i) {
                                uint16_t ord = ords[i];
                                if (ord >= exp->NumberOfFunctions) continue;
                                uint32_t fnRva = funcs[ord];
                                // Skip forwarded exports pointing inside export dir
                                if (fnRva >= expRva && fnRva < expRva + expSize) continue;
                                size_t nameStrOff = rvaToOff(names[i], secs, nSec);
                                if (nameStrOff == SIZE_MAX || nameStrOff >= fileSize) continue;
                                const char* nm = reinterpret_cast<const char*>(base + nameStrOff);
                                size_t maxLen = std::min<size_t>(256, fileSize - nameStrOff);
                                size_t slen = strnlen(nm, maxLen);
                                if (slen > 0) {
                                    tbl.symbols.push_back({ fnRva, std::string(nm, slen) });
                                }
                            }
                            std::sort(tbl.symbols.begin(), tbl.symbols.end(),
                                [](const ExportSymbol& a, const ExportSymbol& b) { return a.rva < b.rva; });
                        }
                    }
                }
            }
        }

        UnmapViewOfFile(base);
        CloseHandle(hMap);
        CloseHandle(hFile);
        return tbl;
    }
};

// Helper for TdhGetProperty on infrequent events (ImageLoad, FileIo Name/Create, Process Start)
bool TdhReadU32(PEVENT_RECORD ev, const wchar_t* propName, uint32_t& out) {
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(propName);
    desc.ArrayIndex = ULONG_MAX;
    uint32_t val = 0;
    if (TdhGetProperty(ev, 0, nullptr, 1, &desc, sizeof(val), reinterpret_cast<PBYTE>(&val)) == ERROR_SUCCESS) {
        out = val;
        return true;
    }
    return false;
}

bool TdhReadU64(PEVENT_RECORD ev, const wchar_t* propName, uint64_t& out) {
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(propName);
    desc.ArrayIndex = ULONG_MAX;
    ULONG sz = 0;
    if (TdhGetPropertySize(ev, 0, nullptr, 1, &desc, &sz) != ERROR_SUCCESS || sz == 0 || sz > 8)
        return false;
    uint64_t val = 0;
    if (TdhGetProperty(ev, 0, nullptr, 1, &desc, sz, reinterpret_cast<PBYTE>(&val)) == ERROR_SUCCESS) {
        out = val;
        return true;
    }
    return false;
}

bool TdhReadWideString(PEVENT_RECORD ev, const wchar_t* propName, std::string& out) {
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(propName);
    desc.ArrayIndex = ULONG_MAX;
    ULONG sz = 0;
    if (TdhGetPropertySize(ev, 0, nullptr, 1, &desc, &sz) != ERROR_SUCCESS || sz == 0 || sz > 65536)
        return false;
    std::vector<BYTE> buf(sz + 4, 0);
    if (TdhGetProperty(ev, 0, nullptr, 1, &desc, sz, buf.data()) != ERROR_SUCCESS)
        return false;
    // Check if UTF-16 or ANSI
    if (sz >= 2 && buf[1] == 0) {
        std::wstring w(reinterpret_cast<const wchar_t*>(buf.data()));
        out = WideToUtf8(w);
    } else {
        out = std::string(reinterpret_cast<const char*>(buf.data()));
    }
    return !out.empty();
}

std::string BasenameOf(const std::string& path) {
    size_t pos = path.find_last_of("\\/");
    return (pos == std::string::npos) ? path : path.substr(pos + 1);
}

struct LoadedModule {
    uint64_t base = 0;
    uint64_t size = 0;
    std::string fullPath;
    std::string shortName;
    bool isGameExe = false;
};

struct EtlParseContext {
    uint32_t targetPid = 0;
    std::string targetExeLower;
    const CpuTopologyInfo* topo = nullptr;
    const PeBinaryInfo* gamePe = nullptr;
    std::vector<std::string> pmcNames;

    // Counter index mapping inside EVENT_EXTENDED_ITEM_PMC_COUNTERS
    int idxInst = -1;
    int idxCoreCyc = -1;
    int idxRefCyc = -1;
    int idxBrInst = -1;
    int idxBrMisp = -1;
    int idxLlcRef = -1;
    int idxLlcMiss = -1;

    double qpcToMs = 0.0001; // updated from LogfileHeader.PerfFreq
    int64_t firstTs = 0;
    int64_t lastTs = 0;
    int64_t gameStartTs = 0;

    std::unordered_map<uint32_t, uint32_t> tidToPid;
    std::vector<LoadedModule> userModules;
    std::vector<LoadedModule> kernelModules;
    uint64_t gameImageBase = 0;

    // Per-CPU CSwitch tracking (support up to 128 logical CPUs)
    static constexpr size_t kMaxCpus = 128;
    int64_t cpuLastTs[kMaxCpus]{};
    uint32_t cpuRunningTid[kMaxCpus]{};
    bool cpuHasPmc[kMaxCpus]{};
    uint64_t cpuLastPmc[kMaxCpus][16]{};

    std::unordered_map<uint32_t, int64_t> readyTs;

    // FileIO tracking
    std::unordered_map<uint64_t, std::string> fileObjToName;
    std::unordered_map<std::string, uint64_t> fileOpCounts;
    int64_t lastTargetFileIoTs = 0;

    // Sampling & Stack aggregation (deferred IP resolution after ProcessTrace so DCStart/DCEnd modules are always complete!)
    std::unordered_map<uint64_t, uint64_t> rawProfileIps;
    std::unordered_map<uint64_t, uint64_t> rawStackKernelIps;
    std::unordered_map<uint64_t, uint64_t> rawStackUserIps;
    ExportResolver exports;

    EtwSummary summary;

    const LoadedModule* FindModule(uint64_t addr) const {
        const auto& vec = (addr >= 0xFFFF000000000000ULL) ? kernelModules : userModules;
        for (const auto& m : vec) {
            if (addr >= m.base && addr < m.base + m.size) return &m;
        }
        return nullptr;
    }

    bool IsTargetEvent(PEVENT_RECORD ev) const {
        if (targetPid == 0) return false;
        if (ev->EventHeader.ProcessId == targetPid) return true;
        auto it = tidToPid.find(ev->EventHeader.ThreadId);
        return (it != tidToPid.end() && it->second == targetPid);
    }

    uint64_t SafePmcDelta(uint64_t prev, uint64_t curr) const {
        if (curr >= prev) return curr - prev;
        // 48-bit hardware PMC wraparound
        constexpr uint64_t kMask48 = (1ULL << 48);
        if (prev < kMask48 && curr < kMask48) {
            return (kMask48 - prev) + curr;
        }
        return 0;
    }

    void ApplyPmcNameMapping(const std::vector<std::string>& names) {
        pmcNames = names;
        summary.pmcCounterNames = names;
        idxInst = idxCoreCyc = idxRefCyc = idxBrInst = idxBrMisp = idxLlcRef = idxLlcMiss = -1;
        for (size_t i = 0; i < names.size(); ++i) {
            const auto& n = names[i];
            if (n == "InstructionsRetiredFixed" || n == "InstructionRetired") idxInst = (int)i;
            else if (n == "UnhaltedCoreCyclesFixed" || n == "UnhaltedCoreCycles" || n == "TotalCycles") idxCoreCyc = (int)i;
            else if (n == "UnhaltedReferenceCyclesFixed" || n == "UnhaltedReferenceCycles") idxRefCyc = (int)i;
            else if (n == "BranchInstructionRetired" || n == "BranchInstructions") idxBrInst = (int)i;
            else if (n == "BranchMispredictsRetired" || n == "BranchMispredictions") idxBrMisp = (int)i;
            else if (n == "LLCReference") idxLlcRef = (int)i;
            else if (n == "LLCMisses" || n == "CacheMisses") idxLlcMiss = (int)i;
        }
    }

    // Parse PerfInfo PmcCounterConfig (Opcode 73) to confirm exact runtime counter order in ETL
    void TryParsePmcConfigEvent(PEVENT_RECORD ev) {
        if (!ev->UserData || ev->UserDataLength < 8) return;
        // Layout of PmcCounterConfig_V2: uint32 CounterCount, followed by CounterCount null-terminated UTF-16LE strings
        uint32_t count = 0;
        std::memcpy(&count, ev->UserData, 4);
        if (count == 0 || count > 16) return;

        const uint8_t* ptr = static_cast<const uint8_t*>(ev->UserData) + 4;
        const uint8_t* end = static_cast<const uint8_t*>(ev->UserData) + ev->UserDataLength;
        std::vector<std::string> parsed;
        for (uint32_t i = 0; i < count && ptr + 2 <= end; ++i) {
            std::wstring w;
            while (ptr + 2 <= end) {
                wchar_t ch = 0;
                std::memcpy(&ch, ptr, 2);
                ptr += 2;
                if (ch == L'\0') break;
                if (ch < 0x20 || ch > 0x7E) return; // sanity check: PMC names are ASCII
                w.push_back(ch);
            }
            if (w.empty()) return;
            parsed.push_back(WideToUtf8(w));
        }
        if (parsed.size() == count) {
            ApplyPmcNameMapping(parsed);
        }
    }

    void OnEvent(PEVENT_RECORD ev) {
        summary.totalEventsProcessed++;
        int64_t ts = ev->EventHeader.TimeStamp.QuadPart;
        if (firstTs == 0) firstTs = ts;
        if (ts > lastTs) lastTs = ts;

        const GUID& g = ev->EventHeader.ProviderId;
        const UCHAR op = ev->EventHeader.EventDescriptor.Opcode;

        // Keep tidToPid updated from normal event headers
        if (ev->EventHeader.ProcessId != 0xFFFFFFFF && ev->EventHeader.ThreadId != 0xFFFFFFFF &&
            ev->EventHeader.ProcessId != 0 && ev->EventHeader.ThreadId != 0) {
            tidToPid[ev->EventHeader.ThreadId] = ev->EventHeader.ProcessId;
        }

        // 1. Thread events (Start/End/DCStart/DCEnd + CSwitch + ReadyThread)
        if (GuidEq(g, kThreadGuid)) {
            if ((op == 1 || op == 2 || op == 3 || op == 4) && ev->UserDataLength >= 8) {
                uint32_t pid = 0, tid = 0;
                std::memcpy(&pid, (const uint8_t*)ev->UserData, 4);
                std::memcpy(&tid, (const uint8_t*)ev->UserData + 4, 4);
                if (tid != 0) tidToPid[tid] = pid;
                return;
            }
            if (op == 36 /*CSwitch*/ && ev->UserDataLength >= 8) {
                uint32_t newTid = 0, oldTid = 0;
                std::memcpy(&newTid, (const uint8_t*)ev->UserData, 4);
                std::memcpy(&oldTid, (const uint8_t*)ev->UserData + 4, 4);
                uint32_t cpu = GetEventProcessorIndex(ev);
                if (cpu >= kMaxCpus) return;

                // Extract optional PMC counters attached to CSwitch
                const uint64_t* pmcVals = nullptr;
                size_t pmcCount = 0;
                for (USHORT i = 0; i < ev->ExtendedDataCount; ++i) {
                    if (ev->ExtendedData[i].ExtType == EVENT_HEADER_EXT_TYPE_PMC_COUNTERS &&
                        ev->ExtendedData[i].DataPtr != 0) {
                        pmcVals = reinterpret_cast<const uint64_t*>(ev->ExtendedData[i].DataPtr);
                        pmcCount = ev->ExtendedData[i].DataSize / sizeof(uint64_t);
                        if (pmcCount > 0) summary.pmcAvailable = true;
                        break;
                    }
                }

                // Attribute elapsed timeslice + PMC deltas to oldTid
                if (cpuLastTs[cpu] != 0 && ts >= cpuLastTs[cpu]) {
                    auto itOld = tidToPid.find(oldTid);
                    bool oldIsTarget = (targetPid != 0 && itOld != tidToPid.end() && itOld->second == targetPid);
                    if (oldIsTarget) {
                        double dtMs = (double)(ts - cpuLastTs[cpu]) * qpcToMs;
                        if (dtMs > 0.0 && dtMs < 5000.0) {
                            summary.cswitchOutCount++;
                            summary.totalCpuRunMs += dtMs;
                            if (cpu < summary.perCpuRunMs.size()) {
                                summary.perCpuRunMs[cpu] += dtMs;
                            }
                            bool isP = (topo && cpu < topo->cpuIsPCore.size()) ? topo->cpuIsPCore[cpu] : true;
                            if (isP) summary.pCoreRunMs += dtMs;
                            else summary.eCoreRunMs += dtMs;

                            // Check SMT sibling occupancy at this instant
                            if (topo && cpu < topo->cpuSibling.size()) {
                                int32_t sib = topo->cpuSibling[cpu];
                                if (sib >= 0 && (size_t)sib < kMaxCpus) {
                                    uint32_t sibTid = cpuRunningTid[sib];
                                    if (sibTid == 0) {
                                        summary.smtSoloMs += dtMs;
                                    } else {
                                        auto itSib = tidToPid.find(sibTid);
                                        if (itSib != tidToPid.end() && itSib->second == targetPid) {
                                            summary.smtCoSchedSelfMs += dtMs;
                                        } else {
                                            summary.smtCoSchedOtherMs += dtMs;
                                        }
                                    }
                                }
                            }

                            // Attribute PMC counter deltas
                            if (pmcVals && cpuHasPmc[cpu]) {
                                auto addDelta = [&](int idx, uint64_t& dst) -> uint64_t {
                                    if (idx < 0 || (size_t)idx >= pmcCount || idx >= 16) return 0;
                                    uint64_t d = SafePmcDelta(cpuLastPmc[cpu][idx], pmcVals[idx]);
                                    if (d < 50000000000ULL) { // sanity cap (<50B per slice)
                                        dst += d;
                                        return d;
                                    }
                                    return 0;
                                };
                                uint64_t dInst = addDelta(idxInst, summary.pmcInstructions);
                                uint64_t dCyc  = addDelta(idxCoreCyc, summary.pmcCoreCycles);
                                addDelta(idxRefCyc, summary.pmcRefCycles);
                                uint64_t dBr   = addDelta(idxBrInst, summary.pmcBranches);
                                uint64_t dMisp = addDelta(idxBrMisp, summary.pmcBranchMispredicts);
                                addDelta(idxLlcRef, summary.pmcLlcRefs);
                                addDelta(idxLlcMiss, summary.pmcLlcMisses);

                                if (isP) {
                                    summary.pCoreInstructions += dInst;
                                    summary.pCoreCycles += dCyc;
                                    summary.pCoreBranches += dBr;
                                    summary.pCoreBranchMispredicts += dMisp;
                                } else {
                                    summary.eCoreInstructions += dInst;
                                    summary.eCoreCycles += dCyc;
                                    summary.eCoreBranches += dBr;
                                    summary.eCoreBranchMispredicts += dMisp;
                                }
                            }
                        }
                    }
                }

                // Track newTid switching in + ReadyThread latency
                auto itNew = tidToPid.find(newTid);
                if (targetPid != 0 && itNew != tidToPid.end() && itNew->second == targetPid) {
                    summary.cswitchInCount++;
                    auto rit = readyTs.find(newTid);
                    if (rit != readyTs.end() && ts >= rit->second) {
                        double waitMs = (double)(ts - rit->second) * qpcToMs;
                        if (waitMs >= 0.0 && waitMs < 10000.0) {
                            summary.totalReadyDelayMs += waitMs;
                            summary.readyEventsCount++;
                        }
                        readyTs.erase(rit);
                    }
                }

                cpuLastTs[cpu] = ts;
                cpuRunningTid[cpu] = newTid;
                if (pmcVals && pmcCount > 0) {
                    cpuHasPmc[cpu] = true;
                    size_t n = std::min<size_t>(pmcCount, 16);
                    for (size_t k = 0; k < n; ++k) cpuLastPmc[cpu][k] = pmcVals[k];
                }
                return;
            }
            if (op == 50 /*ReadyThread*/ && ev->UserDataLength >= 4) {
                uint32_t tid = 0;
                std::memcpy(&tid, ev->UserData, 4);
                auto it = tidToPid.find(tid);
                if (targetPid != 0 && it != tidToPid.end() && it->second == targetPid) {
                    readyTs[tid] = ts;
                }
                return;
            }
            return;
        }

        // 2. Process events (auto-discover targetPid if 0)
        if (GuidEq(g, kProcessGuid) && (op == 1 || op == 3)) {
            if (targetPid == 0 && !targetExeLower.empty()) {
                std::string img;
                uint32_t pid = 0;
                if (TdhReadWideString(ev, L"ImageFileName", img) && TdhReadU32(ev, L"ProcessId", pid)) {
                    if (ToLowerAscii(BasenameOf(img)) == targetExeLower) {
                        targetPid = pid;
                        gameStartTs = ts;
                    }
                }
            } else if (targetPid != 0 && gameStartTs == 0) {
                uint32_t pid = 0;
                if (TdhReadU32(ev, L"ProcessId", pid) && pid == targetPid) {
                    gameStartTs = ts;
                }
            }
            return;
        }

        // 3. ImageLoad events (Load=10, DCStart=3, DCEnd=4)
        if (GuidEq(g, kImageLoadGuid) && (op == 10 || op == 3 || op == 4)) {
            uint64_t base = 0, sz = 0;
            uint32_t pid = 0;
            std::string fname;
            bool okTdh = TdhReadU64(ev, L"ImageBase", base) && TdhReadU64(ev, L"ImageSize", sz);
            if (okTdh) {
                if (!TdhReadU32(ev, L"ProcessId", pid)) pid = ev->EventHeader.ProcessId;
                TdhReadWideString(ev, L"FileName", fname);
            } else if (ev->UserData && ev->UserDataLength >= 60) {
                // Fast direct x64 ImageLoad_V2/V3 fallback (works even if WMI/TDH is unavailable)
                const uint8_t* p = static_cast<const uint8_t*>(ev->UserData);
                std::memcpy(&base, p + 0, 8);
                std::memcpy(&sz,   p + 8, 8);
                std::memcpy(&pid,  p + 16, 4);
                // Scan UTF-16LE path start (offset 56 on V2, 60/64 on V3)
                size_t strOff = 56;
                for (size_t cand : { (size_t)56, (size_t)60, (size_t)64 }) {
                    if (cand + 4 <= ev->UserDataLength) {
                        wchar_t c0 = 0, c1 = 0;
                        std::memcpy(&c0, p + cand, 2);
                        std::memcpy(&c1, p + cand + 2, 2);
                        if (c0 == L'\\' || (c0 >= L'A' && c0 <= L'Z' && c1 == L':') ||
                            (c0 >= L'a' && c0 <= L'z' && c1 == L':')) {
                            strOff = cand;
                            break;
                        }
                    }
                }
                if (strOff + 2 <= ev->UserDataLength) {
                    std::wstring w;
                    for (size_t off = strOff; off + 2 <= ev->UserDataLength; off += 2) {
                        wchar_t ch = 0;
                        std::memcpy(&ch, p + off, 2);
                        if (ch == L'\0') break;
                        w.push_back(ch);
                    }
                    fname = WideToUtf8(w);
                }
            } else {
                return;
            }
            if (base == 0 || sz == 0) return;
            std::string shortNm = BasenameOf(fname);
            std::string lowShort = ToLowerAscii(shortNm);

            if (targetPid == 0 && !targetExeLower.empty() && lowShort == targetExeLower && pid != 0) {
                targetPid = pid;
                gameStartTs = ts;
            }

            LoadedModule mod;
            mod.base = base;
            mod.size = sz;
            mod.fullPath = fname;
            mod.shortName = shortNm;
            mod.isGameExe = (!targetExeLower.empty() && lowShort == targetExeLower);

            if (base >= 0xFFFF000000000000ULL || pid == 0) {
                // Kernel driver / ntoskrnl
                bool exists = false;
                for (auto& m : kernelModules) {
                    if (m.base == base) { m = mod; exists = true; break; }
                }
                if (!exists) kernelModules.push_back(mod);
            } else if (pid == targetPid) {
                if (mod.isGameExe) gameImageBase = base;
                bool exists = false;
                for (auto& m : userModules) {
                    if (m.base == base) { m = mod; exists = true; break; }
                }
                if (!exists) userModules.push_back(mod);

                if (op == 10 /*Load*/) {
                    DllLoadEntry dle;
                    int64_t refTs = (gameStartTs != 0) ? gameStartTs : firstTs;
                    dle.relSec = (double)(ts - refTs) * qpcToMs / 1000.0;
                    dle.name = shortNm;
                    dle.baseAddr = base;
                    dle.size = (uint32_t)sz;
                    summary.dllLoads.push_back(std::move(dle));
                }
            }
            return;
        }

        // 4. SampledProfile (PerfInfo Opcode 46) & PmcCounterConfig (Opcode 73)
        if (GuidEq(g, kPerfInfoGuid)) {
            if (op == 73 /*PmcCounterConfig*/) {
                TryParsePmcConfigEvent(ev);
                return;
            }
            if (op != 46 || ev->UserDataLength < 12) return;
            uint64_t ip = 0;
            uint32_t tid = 0;
            std::memcpy(&ip, (const uint8_t*)ev->UserData, 8);
            std::memcpy(&tid, (const uint8_t*)ev->UserData + 8, 4);
            auto it = tidToPid.find(tid);
            if (targetPid == 0 || it == tidToPid.end() || it->second != targetPid) return;

            summary.totalProfileSamples++;
            if (ip >= 0xFFFF000000000000ULL) summary.kernelProfileSamples++;
            else summary.userProfileSamples++;
            rawProfileIps[ip]++;
            return;
        }

        // 5. StackWalk (Opcode 32)
        if (GuidEq(g, kStackWalkGuid) && op == 32 && ev->UserDataLength >= 24) {
            uint32_t stackPid = 0;
            std::memcpy(&stackPid, (const uint8_t*)ev->UserData + 8, 4);
            if (targetPid == 0 || stackPid != targetPid) return;

            summary.stackWalkEvents++;
            size_t nFrames = (ev->UserDataLength - 16) / sizeof(uint64_t);
            const uint64_t* frames = reinterpret_cast<const uint64_t*>((const uint8_t*)ev->UserData + 16);

            // Capture top-most 2 kernel frames & top-most 2 user frames (resolved after ProcessTrace completes)
            int kSaved = 0, uSaved = 0;
            for (size_t i = 0; i < nFrames && (kSaved < 2 || uSaved < 2); ++i) {
                uint64_t ip = frames[i];
                if (ip < 0x10000ULL) continue;
                if (ip >= 0xFFFF000000000000ULL) {
                    if (kSaved < 2) { rawStackKernelIps[ip]++; kSaved++; }
                } else {
                    if (uSaved < 2) { rawStackUserIps[ip]++; uSaved++; }
                }
            }
            return;
        }

        // 6. PageFault & VirtualAlloc
        if (GuidEq(g, kPageFaultGuid)) {
            if (!IsTargetEvent(ev)) return;
            switch (op) {
                case 10: summary.pfTransition++; break;
                case 11: summary.pfDemandZero++; break;
                case 12: summary.pfCopyOnWrite++; break;
                case 13: summary.pfGuardPage++; break;
                case 14:
                case 32: summary.pfHard++; break;
                case 15: summary.pfAccessViolation++; break;
                case 98: summary.virtualAllocCount++; break;
                case 99: summary.virtualFreeCount++; break;
                default: break;
            }
            return;
        }

        // 7. FileIO
        if (GuidEq(g, kFileIoGuid)) {
            if (op == 0 || op == 32 || op == 36) {
                // FileObject -> FileName mapping (global rundown/name)
                uint64_t fobj = 0;
                std::string fname;
                if (TdhReadU64(ev, L"FileObject", fobj) && TdhReadWideString(ev, L"FileName", fname)) {
                    fileObjToName[fobj] = BasenameOf(fname);
                }
                return;
            }
            if (!IsTargetEvent(ev)) return;

            if (lastTargetFileIoTs != 0 && ts > lastTargetFileIoTs) {
                double gapSec = (double)(ts - lastTargetFileIoTs) * qpcToMs / 1000.0;
                if (gapSec > summary.longestFileIoGapSec) {
                    summary.longestFileIoGapSec = gapSec;
                }
            }
            lastTargetFileIoTs = ts;

            if (op == 64 /*Create*/) {
                summary.fileCreateCount++;
                uint64_t fobj = 0;
                std::string fname;
                if (TdhReadWideString(ev, L"OpenPath", fname)) {
                    std::string bn = BasenameOf(fname);
                    if (TdhReadU64(ev, L"FileObject", fobj)) fileObjToName[fobj] = bn;
                    fileOpCounts[bn]++;
                }
            } else if (op == 67 /*Read*/) {
                summary.fileReadCount++;
                uint32_t ioSize = 0;
                uint64_t fobj = 0;
                if (TdhReadU32(ev, L"IoSize", ioSize)) summary.fileReadBytes += ioSize;
                if (TdhReadU64(ev, L"FileObject", fobj)) {
                    auto it = fileObjToName.find(fobj);
                    if (it != fileObjToName.end()) fileOpCounts[it->second]++;
                }
            } else if (op == 68 /*Write*/) {
                summary.fileWriteCount++;
            }
            return;
        }

        // 8. Registry
        if (GuidEq(g, kRegistryGuid)) {
            if (IsTargetEvent(ev)) {
                summary.registryOpCount++;
            }
            return;
        }
    }
};

static EtlParseContext* gActiveParseCtx = nullptr;

VOID WINAPI StaticEtwEventCallback(PEVENT_RECORD ev) {
    if (gActiveParseCtx) gActiveParseCtx->OnEvent(ev);
}

std::vector<HotspotEntry> TopNFromMap(const std::unordered_map<std::string, uint64_t>& m,
                                      uint64_t denom, size_t limit) {
    std::vector<HotspotEntry> v;
    v.reserve(m.size());
    for (const auto& [k, cnt] : m) {
        HotspotEntry e;
        e.label = k;
        e.samples = cnt;
        e.pct = (denom > 0) ? (100.0 * (double)cnt / (double)denom) : 0.0;
        v.push_back(std::move(e));
    }
    std::sort(v.begin(), v.end(), [](const HotspotEntry& a, const HotspotEntry& b) {
        return a.samples > b.samples;
    });
    if (v.size() > limit) v.resize(limit);
    return v;
}

} // namespace

// ============================================================================
// WPRP Generation
// ============================================================================

bool WriteCustomWprProfile(const std::string& wprpPath, std::string& outErr) {
    // 3-tier profile:
    //  1) AcoDiagFull     : 7 architectural Hardware PMCs on CSwitch + CPU/Stacks/PageFault/FileIO/Registry
    //  2) AcoDiagBasicPmc : 4 core Hardware PMCs on CSwitch (fallback if HVCI/VBS reserves programmable PMCs)
    //  3) AcoDiagNoPmc    : Pure ETW without Hardware PMCs (fallback for VMs)
    const char* xml = R"WPRP(<?xml version="1.0" encoding="utf-8"?>
<WindowsPerformanceRecorder Version="1.0" Author="ACO-LaunchFix" Copyright="ACO-LaunchFix" Company="ACO-LaunchFix">
  <Profiles>
    <SystemCollector Id="SystemCollector_AcoDiag" Name="NT Kernel Logger">
      <BufferSize Value="1024"/>
      <Buffers Value="128"/>
    </SystemCollector>

    <SystemProvider Id="SystemProvider_AcoDiag">
      <Keywords>
        <Keyword Value="Loader"/>
        <Keyword Value="ProcessThread"/>
        <Keyword Value="CSwitch"/>
        <Keyword Value="ReadyThread"/>
        <Keyword Value="SampledProfile"/>
        <Keyword Value="MemoryInfo"/>
        <Keyword Value="HardFaults"/>
        <Keyword Value="AllFaults"/>
        <Keyword Value="VirtualAllocation"/>
        <Keyword Value="FileIO"/>
        <Keyword Value="FileIOInit"/>
        <Keyword Value="Registry"/>
      </Keywords>
      <Stacks>
        <Stack Value="SampledProfile"/>
        <Stack Value="CSwitch"/>
      </Stacks>
    </SystemProvider>

    <HardwareCounter Id="HardwareCounter_Full" Base="" Strict="true">
      <Counters>
        <Counter Value="BranchInstructionRetired"/>
        <Counter Value="BranchMispredictsRetired"/>
        <Counter Value="InstructionsRetiredFixed"/>
        <Counter Value="LLCMisses"/>
        <Counter Value="LLCReference"/>
        <Counter Value="UnhaltedCoreCyclesFixed"/>
        <Counter Value="UnhaltedReferenceCyclesFixed"/>
      </Counters>
      <Events>
        <Event Value="CSwitch"/>
      </Events>
    </HardwareCounter>

    <HardwareCounter Id="HardwareCounter_Basic" Base="" Strict="true">
      <Counters>
        <Counter Value="BranchInstructions"/>
        <Counter Value="BranchMispredictions"/>
        <Counter Value="InstructionRetired"/>
        <Counter Value="TotalCycles"/>
      </Counters>
      <Events>
        <Event Value="CSwitch"/>
      </Events>
    </HardwareCounter>

    <HardwareCounter Id="HardwareCounter_Min2" Base="" Strict="true">
      <Counters>
        <Counter Value="InstructionRetired"/>
        <Counter Value="TotalCycles"/>
      </Counters>
      <Events>
        <Event Value="CSwitch"/>
      </Events>
    </HardwareCounter>

    <Profile Id="AcoDiagFull.Verbose.File" Name="AcoDiagFull" Description="ACO Launch Diag with 7 Hardware PMCs + Stacks + I/O" LoggingMode="File" DetailLevel="Verbose">
      <Collectors>
        <SystemCollectorId Value="SystemCollector_AcoDiag">
          <SystemProviderId Value="SystemProvider_AcoDiag"/>
          <HardwareCounterId Value="HardwareCounter_Full"/>
        </SystemCollectorId>
      </Collectors>
    </Profile>

    <Profile Id="AcoDiagBasicPmc.Verbose.File" Name="AcoDiagBasicPmc" Description="ACO Launch Diag with 4 Hardware PMCs + Stacks + I/O" LoggingMode="File" DetailLevel="Verbose">
      <Collectors>
        <SystemCollectorId Value="SystemCollector_AcoDiag">
          <SystemProviderId Value="SystemProvider_AcoDiag"/>
          <HardwareCounterId Value="HardwareCounter_Basic"/>
        </SystemCollectorId>
      </Collectors>
    </Profile>

    <Profile Id="AcoDiagMinPmc.Verbose.File" Name="AcoDiagMinPmc" Description="ACO Launch Diag with 2 Hardware PMCs + Stacks + I/O" LoggingMode="File" DetailLevel="Verbose">
      <Collectors>
        <SystemCollectorId Value="SystemCollector_AcoDiag">
          <SystemProviderId Value="SystemProvider_AcoDiag"/>
          <HardwareCounterId Value="HardwareCounter_Min2"/>
        </SystemCollectorId>
      </Collectors>
    </Profile>

    <Profile Id="AcoDiagNoPmc.Verbose.File" Name="AcoDiagNoPmc" Description="ACO Launch Diag without Hardware PMCs" LoggingMode="File" DetailLevel="Verbose">
      <Collectors>
        <SystemCollectorId Value="SystemCollector_AcoDiag">
          <SystemProviderId Value="SystemProvider_AcoDiag"/>
        </SystemCollectorId>
      </Collectors>
    </Profile>
  </Profiles>
</WindowsPerformanceRecorder>
)WPRP";

    std::ofstream f(std::filesystem::path(Utf8ToWide(wprpPath)), std::ios::binary | std::ios::trunc);
    if (!f) {
        outErr = "Failed to write WPRP file: " + wprpPath;
        return false;
    }
    f << xml;
    return f.good();
}

// ============================================================================
// WPR Session Controller
// ============================================================================

WprSession::~WprSession() {
    if (active_) Cancel();
}

bool WprSession::Start(const std::string& wprpPath, std::vector<std::string>& outActivePmcNames, std::string& outErr) {
    if (!IsRunningAsAdmin()) {
        outErr = "ETW/WPR requires Administrator privileges (re-run terminal as Administrator).";
        return false;
    }

    // Cancel any stale WPR session left over from a previous crash
    std::string dummy;
    RunHiddenCommand(L"wpr.exe -cancel", dummy);

    struct Tier {
        const char* profile;
        std::vector<std::string> pmcs;
    };
    const std::vector<Tier> tiers = {
        { "AcoDiagFull", {
            "BranchInstructionRetired", "BranchMispredictsRetired", "InstructionsRetiredFixed",
            "LLCMisses", "LLCReference", "UnhaltedCoreCyclesFixed", "UnhaltedReferenceCyclesFixed"
        }},
        { "AcoDiagBasicPmc", {
            "BranchInstructions", "BranchMispredictions",
            "InstructionRetired", "TotalCycles"
        }},
        { "AcoDiagMinPmc", {
            "InstructionRetired", "TotalCycles"
        }},
        { "AcoDiagNoPmc", {} }
    };

    std::wstring wPath = Utf8ToWide(wprpPath);
    std::string lastOut;
    for (const auto& t : tiers) {
        std::wstring cmd = L"wpr.exe -start \"" + wPath + L"!" + Utf8ToWide(t.profile) + L"\" -filemode";
        std::string out;
        int rc = RunHiddenCommand(cmd, out);
        if (rc == 0) {
            active_ = true;
            activeProfile_ = t.profile;
            outActivePmcNames = t.pmcs;
            std::cout << "[etw] Started WPR profile '" << t.profile
                      << "' (" << t.pmcs.size() << " hardware PMC counters active)\n";
            return true;
        }
        lastOut = out;
        // Print compact reason so user/we can see why PMC tier failed (e.g., Hyper-V)
        std::string compact = out;
        for (char& c : compact) if (c == '\r' || c == '\n') c = ' ';
        if (compact.size() > 220) compact.resize(220);
        std::cout << "[etw] Profile '" << t.profile << "' failed (rc=" << HexU32((uint32_t)rc)
                  << "): " << compact << "\n";
        RunHiddenCommand(L"wpr.exe -cancel", dummy);
    }

    outErr = "All WPR profiles failed. Last wpr.exe output:\n" + lastOut;
    return false;
}

bool WprSession::Stop(const std::string& etlPath, std::string& outErr) {
    if (!active_) return false;
    std::cout << "[etw] Stopping WPR and merging ETL trace -> " << etlPath << " ...\n";
    std::wstring cmd = L"wpr.exe -stop \"" + Utf8ToWide(etlPath) + L"\"";
    std::string out;
    int rc = RunHiddenCommand(cmd, out);
    active_ = false;
    if (rc != 0) {
        outErr = "wpr.exe -stop failed (rc=" + std::to_string(rc) + "):\n" + out;
        return false;
    }
    return true;
}

void WprSession::Cancel() {
    if (!active_) return;
    std::string dummy;
    RunHiddenCommand(L"wpr.exe -cancel", dummy);
    active_ = false;
}

// ============================================================================
// Native ETL Parser
// ============================================================================

EtwSummary ParseEtlTrace(
    const std::string& etlPath,
    uint32_t targetPid,
    const std::string& targetExeName,
    const CpuTopologyInfo& topo,
    const PeBinaryInfo& gamePe,
    const std::vector<std::string>& expectedPmcCounters) {

    EtlParseContext ctx;
    ctx.targetPid = targetPid;
    ctx.targetExeLower = ToLowerAscii(targetExeName);
    ctx.topo = &topo;
    ctx.gamePe = &gamePe;
    ctx.summary.enabled = true;
    ctx.summary.etlPath = etlPath;
    ctx.summary.perCpuRunMs.assign(std::max<uint32_t>(1, topo.logicalCount), 0.0);
    ctx.ApplyPmcNameMapping(expectedPmcCounters);

    std::wstring wEtl = Utf8ToWide(etlPath);
    EVENT_TRACE_LOGFILEW logFile{};
    logFile.LogFileName = wEtl.data();
    logFile.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
    logFile.EventRecordCallback = StaticEtwEventCallback;

    TRACEHANDLE hTrace = OpenTraceW(&logFile);
    if (hTrace == INVALID_PROCESSTRACE_HANDLE) {
        ctx.summary.errorMessage = "OpenTraceW failed, error=" + std::to_string(GetLastError());
        return ctx.summary;
    }

    if (logFile.LogfileHeader.PerfFreq.QuadPart > 0) {
        ctx.qpcToMs = 1000.0 / (double)logFile.LogfileHeader.PerfFreq.QuadPart;
    }

    std::cout << "[etw] Parsing ETL trace (" << etlPath << ") for PID " << targetPid << "...\n";
    gActiveParseCtx = &ctx;
    ULONG status = ProcessTrace(&hTrace, 1, nullptr, nullptr);
    gActiveParseCtx = nullptr;
    CloseTrace(hTrace);

    if (status != ERROR_SUCCESS && status != ERROR_CANCELLED) {
        ctx.summary.errorMessage = "ProcessTrace failed, status=" + std::to_string(status);
        return ctx.summary;
    }

    auto& s = ctx.summary;
    s.traceParsed = true;
    if (ctx.lastTs > ctx.firstTs) {
        s.traceDurationSec = (double)(ctx.lastTs - ctx.firstTs) * ctx.qpcToMs / 1000.0;
    }

    // Derived Hardware PMC ratios
    if (s.pmcInstructions > 0) {
        s.cpi = (double)s.pmcCoreCycles / (double)s.pmcInstructions;
        s.mpkiBranches = (double)s.pmcBranchMispredicts * 1000.0 / (double)s.pmcInstructions;
        s.mpkiLlc = (double)s.pmcLlcMisses * 1000.0 / (double)s.pmcInstructions;
    }
    if (s.pCoreInstructions > 0) {
        s.pCoreCpi = (double)s.pCoreCycles / (double)s.pCoreInstructions;
    }
    if (s.eCoreInstructions > 0) {
        s.eCoreCpi = (double)s.eCoreCycles / (double)s.eCoreInstructions;
    }
    if (s.pmcBranches > 0) {
        s.branchMispredictPct = 100.0 * (double)s.pmcBranchMispredicts / (double)s.pmcBranches;
    }
    if (s.pCoreBranches > 0) {
        s.pCoreBranchMispredictPct = 100.0 * (double)s.pCoreBranchMispredicts / (double)s.pCoreBranches;
    }
    if (s.eCoreBranches > 0) {
        s.eCoreBranchMispredictPct = 100.0 * (double)s.eCoreBranchMispredicts / (double)s.eCoreBranches;
    }
    if (s.pmcLlcRefs > 0) {
        s.llcMissPct = 100.0 * (double)s.pmcLlcMisses / (double)s.pmcLlcRefs;
    }
    if (s.pmcRefCycles > 0) {
        s.effectiveFreqRatio = (double)s.pmcCoreCycles / (double)s.pmcRefCycles;
    }

    // Resolve all collected SampledProfile & StackWalk IPs now that every ImageLoad/DCStart/DCEnd is loaded
    std::unordered_map<std::string, uint64_t> moduleSamples;
    std::unordered_map<std::string, uint64_t> gameSectionSamples;
    std::unordered_map<uint64_t, uint64_t> gameRvaBucketSamples;
    std::unordered_map<std::string, uint64_t> stackFrameSamples;

    for (const auto& [ip, cnt] : ctx.rawProfileIps) {
        const LoadedModule* mod = ctx.FindModule(ip);
        if (mod) {
            moduleSamples[mod->shortName] += cnt;
            if (mod->isGameExe) {
                uint64_t rva = ip - mod->base;
                std::string sec = (gamePe.valid) ? gamePe.FindSectionForRva(rva) : "<no-pe>";
                gameSectionSamples[sec] += cnt;
                gameRvaBucketSamples[rva & ~0xFFFULL] += cnt;
            }
        } else {
            moduleSamples[(ip >= 0xFFFF000000000000ULL) ? "<unknown_kernel>" : "<unmapped_or_jit_user>"] += cnt;
        }
    }

    for (const auto& [ip, cnt] : ctx.rawStackKernelIps) {
        const LoadedModule* m = ctx.FindModule(ip);
        if (m) {
            uint64_t rva = ip - m->base;
            std::string sym = ctx.exports.Resolve(m->fullPath, rva);
            std::string lbl = "[K] " + m->shortName + "!" + (sym.empty() ? HexU64(rva & ~0xFFULL) : sym);
            stackFrameSamples[lbl] += cnt;
        } else {
            stackFrameSamples["[K] <unknown>"] += cnt;
        }
    }
    for (const auto& [ip, cnt] : ctx.rawStackUserIps) {
        const LoadedModule* m = ctx.FindModule(ip);
        if (m) {
            uint64_t rva = ip - m->base;
            if (m->isGameExe) {
                std::string sec = (gamePe.valid) ? gamePe.FindSectionForRva(rva) : "?";
                std::string lbl = "[U] " + m->shortName + " [" + sec + "]+" + HexU64(rva & ~0xFFFULL);
                stackFrameSamples[lbl] += cnt;
            } else {
                std::string sym = ctx.exports.Resolve(m->fullPath, rva);
                std::string lbl = "[U] " + m->shortName + "!" + (sym.empty() ? HexU64(rva & ~0xFFFULL) : sym);
                stackFrameSamples[lbl] += cnt;
            }
        } else {
            stackFrameSamples["[U] <unmapped_or_jit>"] += cnt;
        }
    }

    // Top hotspots
    s.topModules = TopNFromMap(moduleSamples, s.totalProfileSamples, 15);
    uint64_t totalGameSecSamples = 0;
    for (const auto& [_, c] : gameSectionSamples) totalGameSecSamples += c;
    s.topGameSections = TopNFromMap(gameSectionSamples, totalGameSecSamples, 12);

    // Format top game RVA 4KB buckets with PE section annotation
    std::unordered_map<std::string, uint64_t> formattedRvas;
    for (const auto& [bucket, cnt] : gameRvaBucketSamples) {
        std::string sec = (gamePe.valid) ? gamePe.FindSectionForRva(bucket) : "?";
        formattedRvas["ACOdyssey.exe[" + sec + "]+" + HexU64(bucket)] = cnt;
    }
    s.topGameRvas = TopNFromMap(formattedRvas, totalGameSecSamples, 12);
    s.topStackFrames = TopNFromMap(stackFrameSamples, s.stackWalkEvents, 20);

    uint64_t totalFileOps = s.fileCreateCount + s.fileReadCount + s.fileWriteCount;
    s.topFiles = TopNFromMap(ctx.fileOpCounts, totalFileOps, 10);

    std::cout << "[etw] Parsed " << s.totalEventsProcessed << " total ETW events ("
              << s.totalProfileSamples << " CPU samples, " << s.stackWalkEvents << " stacks, "
              << "PMC=" << (s.pmcAvailable ? "YES" : "NO") << ")\n";
    return s;
}

} // namespace aco
