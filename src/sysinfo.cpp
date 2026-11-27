#include "sysinfo.h"
#include <powrprof.h>
#include <iostream>
#include <bitset>

#pragma comment(lib, "powrprof.lib")
#pragma comment(lib, "advapi32.lib")

namespace aco {

namespace {

std::string ReadRegString(HKEY root, const wchar_t* subkey, const wchar_t* valueName) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return {};
    DWORD type = 0, size = 0;
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || size == 0) {
        RegCloseKey(hKey);
        return {};
    }
    std::wstring buf(size / sizeof(wchar_t), L'\0');
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &size) != ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return {};
    }
    RegCloseKey(hKey);
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return WideToUtf8(buf);
}

bool ReadRegDword(HKEY root, const wchar_t* subkey, const wchar_t* valueName, uint32_t& out) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return false;
    DWORD type = 0, val = 0, size = sizeof(val);
    LONG r = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(&val), &size);
    RegCloseKey(hKey);
    if (r == ERROR_SUCCESS && type == REG_DWORD) {
        out = val;
        return true;
    }
    return false;
}

bool ReadRegBinaryU32LE(HKEY root, const wchar_t* subkey, const wchar_t* valueName, uint32_t& out) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return false;
    DWORD type = 0, size = 0;
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, nullptr, &size) != ERROR_SUCCESS || size < 4) {
        RegCloseKey(hKey);
        return false;
    }
    std::vector<uint8_t> buf(size);
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, buf.data(), &size) != ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return false;
    }
    RegCloseKey(hKey);
    // Intel Windows registry Update Revision can be 4 bytes (LE u32) or 8 bytes (high 4 bytes = ucode rev!)
    uint32_t low = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) | ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
    uint32_t high = 0;
    if (size >= 8) {
        high = (uint32_t)buf[4] | ((uint32_t)buf[5] << 8) | ((uint32_t)buf[6] << 16) | ((uint32_t)buf[7] << 24);
    }
    out = (low != 0) ? low : high;
    return true;
}

using FnNtQuerySystemInformation = NTSTATUS(NTAPI*)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

CpuTopologyInfo QueryCpuTopology() {
    CpuTopologyInfo topo;
    DWORD len = 0;
    GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &len);
    if (len == 0) return topo;

    std::vector<uint8_t> buffer(len);
    if (!GetLogicalProcessorInformationEx(RelationProcessorCore,
            reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buffer.data()), &len)) {
        return topo;
    }

    uint8_t minEff = 255, maxEff = 0;
    uint32_t maxCpuIdx = 0;
    uint32_t coreIdx = 0;

    size_t offset = 0;
    while (offset < len) {
        auto* info = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buffer.data() + offset);
        if (info->Relationship == RelationProcessorCore) {
            PhysicalCoreInfo core;
            core.coreIndex = coreIdx++;
            core.efficiencyClass = info->Processor.EfficiencyClass;
            core.isSmt = (info->Processor.Flags & LTP_PC_SMT) != 0;
            minEff = std::min(minEff, core.efficiencyClass);
            maxEff = std::max(maxEff, core.efficiencyClass);

            if (info->Processor.GroupCount > 0) {
                // Group 0 (covers up to 64 logical CPUs)
                uint64_t m = static_cast<uint64_t>(info->Processor.GroupMask[0].Mask);
                core.mask = m;
                for (uint32_t bit = 0; bit < 64; ++bit) {
                    if (m & (1ULL << bit)) {
                        core.logicalCpus.push_back(bit);
                        if (bit + 1 > maxCpuIdx) maxCpuIdx = bit + 1;
                    }
                }
            }
            if (core.logicalCpus.size() > 1) {
                core.isSmt = true;
                topo.smtCoreCount++;
            }
            topo.cores.push_back(std::move(core));
        }
        offset += info->Size;
    }

    topo.physicalCount = static_cast<uint32_t>(topo.cores.size());
    topo.logicalCount = maxCpuIdx;
    topo.hybridDetected = (maxEff > minEff);
    topo.htEnabled = (topo.smtCoreCount > 0);

    topo.cpuIsPCore.assign(topo.logicalCount, true);
    topo.cpuSibling.assign(topo.logicalCount, -1);
    topo.cpuPhysicalCore.assign(topo.logicalCount, -1);

    for (const auto& core : topo.cores) {
        bool isP = !topo.hybridDetected || (core.efficiencyClass == maxEff);
        if (isP) topo.pCoreCount++;
        else topo.eCoreCount++;

        for (size_t i = 0; i < core.logicalCpus.size(); ++i) {
            uint32_t cpu = core.logicalCpus[i];
            uint64_t bit = 1ULL << cpu;
            topo.maskAll |= bit;
            if (cpu < topo.logicalCount) {
                topo.cpuIsPCore[cpu] = isP;
                topo.cpuPhysicalCore[cpu] = static_cast<int32_t>(core.coreIndex);
                if (core.logicalCpus.size() == 2) {
                    topo.cpuSibling[cpu] = static_cast<int32_t>(core.logicalCpus[1 - i]);
                }
            }
            if (i == 0) {
                topo.maskNoSmt |= bit;
                if (isP) {
                    topo.maskPCoresNoSmt |= bit;
                    if (topo.maskSingleP == 0) topo.maskSingleP = bit;
                }
            }
            if (isP) {
                topo.maskPCoresAll |= bit;
            } else {
                topo.maskECores |= bit;
            }
        }
    }

    return topo;
}

void QuerySpeculationAndKernelMitigations(SystemSnapshot& sys) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return;
    auto fnQuery = reinterpret_cast<FnNtQuerySystemInformation>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    if (!fnQuery) return;

    // 1. SystemSpeculationControlInformation (class 201)
    {
        struct SpecInfoV2 {
            ULONG Flags;
            ULONG Flags2;
        } info{};
        ULONG retLen = 0;
        NTSTATUS st = fnQuery(201, &info, sizeof(info), &retLen);
        if (st >= 0) {
            sys.specInfoValid = true;
            sys.specFlags1 = info.Flags;
            sys.specFlags2 = (retLen >= 8) ? info.Flags2 : 0;
        } else {
            ULONG flagsOnly = 0;
            st = fnQuery(201, &flagsOnly, sizeof(flagsOnly), &retLen);
            if (st >= 0) {
                sys.specInfoValid = true;
                sys.specFlags1 = flagsOnly;
                sys.specFlags2 = 0;
            }
        }

        if (sys.specInfoValid) {
            auto bit1 = [&](int b) { return ((sys.specFlags1 >> b) & 1U) != 0; };
            auto bit2 = [&](int b) { return ((sys.specFlags2 >> b) & 1U) != 0; };

            sys.decodedMitigations["BpbEnabled"] = bit1(0);
            sys.decodedMitigations["BpbDisabledSystemPolicy"] = bit1(1);
            sys.decodedMitigations["BpbDisabledNoHardwareSupport"] = bit1(2);
            sys.decodedMitigations["SpecCtrlEnumerated"] = bit1(3);
            sys.decodedMitigations["SpecCmdEnumerated"] = bit1(4);
            sys.decodedMitigations["IbrsPresent"] = bit1(5);
            sys.decodedMitigations["StibpPresent"] = bit1(6);
            sys.decodedMitigations["SmepPresent"] = bit1(7);
            sys.decodedMitigations["SsbdAvailable"] = bit1(8);
            sys.decodedMitigations["SsbdSupported"] = bit1(9);
            sys.decodedMitigations["SsbdDisabledSystemWide"] = bit1(10);
            sys.decodedMitigations["SsbdDisabledKernel"] = bit1(11);
            sys.decodedMitigations["SsbdRequired"] = bit1(12);
            sys.decodedMitigations["BpbDisabledKernelToUser"] = bit1(13);
            sys.decodedMitigations["SpecCtrlRetpolineEnabled"] = bit1(14);
            sys.decodedMitigations["SpecCtrlImportOptEnabled"] = bit1(15);
            sys.decodedMitigations["EnhancedIbrs"] = bit1(16);
            sys.decodedMitigations["HvL1tfStatusAvailable"] = bit1(17);
            sys.decodedMitigations["HvL1tfNotAffected"] = bit1(18);
            sys.decodedMitigations["HvL1tfMitigationEnabled"] = bit1(19);
            sys.decodedMitigations["HvL1tfDisabledCoreScheduler"] = bit1(22);
            sys.decodedMitigations["EnhancedIbrsReported"] = bit1(23);
            sys.decodedMitigations["MdsHardwareProtected"] = bit1(24);
            sys.decodedMitigations["MbClearEnabled"] = bit1(25);
            sys.decodedMitigations["MbClearReported"] = bit1(26);
            sys.decodedMitigations["TaaHardwareImmune"] = bit1(30);

            // Flags2 bits (Windows 11 MMIO / FB_CLEAR / BHI / RRSBA)
            sys.decodedMitigations["F2_SbdrSsdpHwProtected"] = bit2(0);
            sys.decodedMitigations["F2_FbsdpHwProtected"] = bit2(1);
            sys.decodedMitigations["F2_PsdpHwProtected"] = bit2(2);
            sys.decodedMitigations["F2_FbClearEnabled"] = bit2(3);
            sys.decodedMitigations["F2_FbClearReported"] = bit2(4);
            sys.decodedMitigations["F2_Bit5_BhiOrRrsba"] = bit2(5);
            sys.decodedMitigations["F2_Bit6"] = bit2(6);
            sys.decodedMitigations["F2_Bit7"] = bit2(7);
            sys.decodedMitigations["F2_Bit8"] = bit2(8);
            sys.decodedMitigations["F2_Bit9"] = bit2(9);
        }
    }

    // 2. SystemKernelVaShadowInformation (class 196)
    {
        ULONG kvaFlags = 0, retLen = 0;
        if (fnQuery(196, &kvaFlags, sizeof(kvaFlags), &retLen) >= 0) {
            sys.kvaInfoValid = true;
            sys.kvaFlags = kvaFlags;
            sys.decodedMitigations["KvaShadowEnabled"] = (kvaFlags & 0x1) != 0;
            sys.decodedMitigations["KvaShadowUserGlobal"] = (kvaFlags & 0x2) != 0;
            sys.decodedMitigations["KvaShadowPcid"] = (kvaFlags & 0x4) != 0;
            sys.decodedMitigations["KvaShadowRequired"] = (kvaFlags & 0x10) != 0;
            sys.decodedMitigations["L1DataCacheFlushSupported"] = (kvaFlags & 0x1000) != 0;
            sys.decodedMitigations["L1tfMitigationPresent"] = (kvaFlags & 0x2000) != 0;
        }
    }

    // 3. SystemCodeIntegrityInformation (class 103)
    {
        struct SysCi {
            ULONG Length;
            ULONG CodeIntegrityOptions;
        } ci{ sizeof(SysCi), 0 };
        ULONG retLen = 0;
        if (fnQuery(103, &ci, sizeof(ci), &retLen) >= 0) {
            sys.codeIntegrityOptions = ci.CodeIntegrityOptions;
            sys.decodedMitigations["HVCI_CodeIntegrityEnabled"] = (ci.CodeIntegrityOptions & 0x0400) != 0;
        }
    }
}

void QueryPowerInfo(SystemSnapshot& sys) {
    GUID* activeGuid = nullptr;
    if (PowerGetActiveScheme(nullptr, &activeGuid) == ERROR_SUCCESS && activeGuid) {
        char guidStr[64]{};
        snprintf(guidStr, sizeof(guidStr),
            "{%08lX-%04hX-%04hX-%02X%02X-%02X%02X%02X%02X%02X%02X}",
            activeGuid->Data1, activeGuid->Data2, activeGuid->Data3,
            activeGuid->Data4[0], activeGuid->Data4[1], activeGuid->Data4[2], activeGuid->Data4[3],
            activeGuid->Data4[4], activeGuid->Data4[5], activeGuid->Data4[6], activeGuid->Data4[7]);
        sys.activePowerSchemeGuid = guidStr;
        DWORD nameLen = 0;
        if (PowerReadFriendlyName(nullptr, activeGuid, nullptr, nullptr, nullptr, &nameLen) == ERROR_SUCCESS && nameLen > 0) {
            std::vector<BYTE> nameBuf(nameLen);
            if (PowerReadFriendlyName(nullptr, activeGuid, nullptr, nullptr, nameBuf.data(), &nameLen) == ERROR_SUCCESS) {
                std::wstring w(reinterpret_cast<wchar_t*>(nameBuf.data()));
                sys.activePowerSchemeName = WideToUtf8(w);
            }
        }
        LocalFree(activeGuid);
    }

    // Max CPU MHz via CallNtPowerInformation(ProcessorInformation)
    struct PROCESSOR_POWER_INFORMATION_LOCAL {
        ULONG Number;
        ULONG MaxMhz;
        ULONG CurrentMhz;
        ULONG MhzLimit;
        ULONG MaxIdleState;
        ULONG CurrentIdleState;
    };
    uint32_t count = std::max<uint32_t>(1, sys.topology.logicalCount);
    std::vector<PROCESSOR_POWER_INFORMATION_LOCAL> ppi(count);
    if (CallNtPowerInformation(ProcessorInformation, nullptr, 0,
            ppi.data(), (ULONG)(ppi.size() * sizeof(PROCESSOR_POWER_INFORMATION_LOCAL))) == 0) {
        for (const auto& p : ppi) {
            sys.maxCpuMhz = std::max<uint32_t>(sys.maxCpuMhz, p.MaxMhz);
        }
    }
}

} // namespace

SystemSnapshot CollectSystemSnapshot() {
    SystemSnapshot sys;
    sys.timestampIso = CurrentTimestampIso();
    sys.isAdmin = IsRunningAsAdmin();

    // CPUID leaves
    int regs[4]{};
    __cpuid(regs, 0);
    int maxLeaf = regs[0];
    if (maxLeaf >= 1) {
        __cpuid(regs, 1);
        sys.cpuidLeaf1Eax = (uint32_t)regs[0];
        sys.cpuidLeaf1Edx = (uint32_t)regs[3];
        sys.hypervisorPresent = ((uint32_t)regs[2] & (1U << 31)) != 0;
    }
    if (maxLeaf >= 7) {
        __cpuidex(regs, 7, 0);
        int maxSubLeaf = regs[0];
        sys.cpuidLeaf7Sub0Edx = (uint32_t)regs[3];
        if (maxSubLeaf >= 2) {
            __cpuidex(regs, 7, 2);
            sys.cpuidLeaf7Sub2Edx = (uint32_t)regs[3];
        }
    }

    // Registry CPU & Microcode
    const wchar_t* cpuKey = L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0";
    sys.cpuName = ReadRegString(HKEY_LOCAL_MACHINE, cpuKey, L"ProcessorNameString");
    sys.cpuIdentifier = ReadRegString(HKEY_LOCAL_MACHINE, cpuKey, L"Identifier");
    ReadRegBinaryU32LE(HKEY_LOCAL_MACHINE, cpuKey, L"Update Revision", sys.microcodeCurrent);
    ReadRegBinaryU32LE(HKEY_LOCAL_MACHINE, cpuKey, L"Previous Update Revision", sys.microcodePrevious);
    ReadRegDword(HKEY_LOCAL_MACHINE, cpuKey, L"Platform Specific Field 1", sys.platformId);

    // BIOS
    const wchar_t* biosKey = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
    sys.biosVendor = ReadRegString(HKEY_LOCAL_MACHINE, biosKey, L"BIOSVendor");
    sys.biosVersion = ReadRegString(HKEY_LOCAL_MACHINE, biosKey, L"BIOSVersion");
    sys.biosReleaseDate = ReadRegString(HKEY_LOCAL_MACHINE, biosKey, L"BIOSReleaseDate");
    sys.systemProduct = ReadRegString(HKEY_LOCAL_MACHINE, biosKey, L"SystemProductName");

    // OS
    const wchar_t* osKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    sys.osProductName = ReadRegString(HKEY_LOCAL_MACHINE, osKey, L"ProductName");
    sys.osDisplayVersion = ReadRegString(HKEY_LOCAL_MACHINE, osKey, L"DisplayVersion");
    sys.osBuild = ReadRegString(HKEY_LOCAL_MACHINE, osKey, L"CurrentBuild");
    ReadRegDword(HKEY_LOCAL_MACHINE, osKey, L"UBR", sys.osUbr);

    // Topology
    sys.topology = QueryCpuTopology();

    // Speculation & Mitigations
    QuerySpeculationAndKernelMitigations(sys);

    // Registry FeatureSettingsOverride & VBS/HVCI
    const wchar_t* mmKey = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management";
    uint32_t fso = 0, fsom = 0;
    if (ReadRegDword(HKEY_LOCAL_MACHINE, mmKey, L"FeatureSettingsOverride", fso)) {
        sys.hasFeatureSettingsOverride = true;
        sys.featureSettingsOverride = fso;
    }
    if (ReadRegDword(HKEY_LOCAL_MACHINE, mmKey, L"FeatureSettingsOverrideMask", fsom)) {
        sys.featureSettingsOverrideMask = fsom;
    }
    ReadRegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
                 L"EnableVirtualizationBasedSecurity", sys.vbsConfigured);
    ReadRegDword(HKEY_LOCAL_MACHINE,
                 L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                 L"Enabled", sys.hvciEnabled);

    QueryPowerInfo(sys);
    return sys;
}

bool ResolveAffinityMask(const CpuTopologyInfo& topo, const std::string& spec,
                         uint64_t& outMask, std::string& outResolvedName, std::string& outErr) {
    std::string low = ToLowerAscii(spec);
    if (low == "all" || low.empty()) {
        outMask = topo.maskAll;
        outResolvedName = "all";
        return true;
    }
    if (low == "no_smt" || low == "nosmt") {
        outMask = topo.maskNoSmt;
        outResolvedName = "no_smt";
        return true;
    }
    if (low == "p_no_smt" || low == "p_nosmt" || low == "pcores_nosmt") {
        outMask = topo.maskPCoresNoSmt;
        outResolvedName = "p_no_smt";
        return true;
    }
    if (low == "p_smt" || low == "pcores" || low == "p_all") {
        outMask = topo.maskPCoresAll;
        outResolvedName = "p_smt";
        return true;
    }
    if (low == "ecores" || low == "e_cores" || low == "e_only") {
        if (topo.maskECores == 0) {
            outErr = "No E-cores detected on this CPU topology.";
            return false;
        }
        outMask = topo.maskECores;
        outResolvedName = "ecores";
        return true;
    }
    if (low == "single" || low == "1core" || low == "single_p") {
        outMask = topo.maskSingleP ? topo.maskSingleP : 1ULL;
        outResolvedName = "single";
        return true;
    }

    // Parse hex (0x...) or decimal
    try {
        size_t idx = 0;
        uint64_t val = std::stoull(low, &idx, 0);
        if (idx != low.size() || val == 0) {
            outErr = "Invalid affinity mask: " + spec;
            return false;
        }
        uint64_t clamped = val & topo.maskAll;
        if (clamped == 0) {
            outErr = "Mask " + spec + " has no overlap with available CPUs (" + HexU64(topo.maskAll) + ")";
            return false;
        }
        outMask = clamped;
        outResolvedName = HexU64(clamped);
        return true;
    } catch (...) {
        outErr = "Unknown mask preset or invalid hex value: " + spec;
        return false;
    }
}

void PrintSystemSnapshot(const SystemSnapshot& sys) {
    std::cout << "=== System & Hardware Snapshot (" << sys.timestampIso << ") ===\n";
    std::cout << "Admin privileges : " << (sys.isAdmin ? "YES" : "NO (ETW/WPR requires Administrator)") << "\n";
    std::cout << "CPU              : " << sys.cpuName << " [" << sys.cpuIdentifier << "]\n";
    std::cout << "Microcode        : Current=" << HexU32(sys.microcodeCurrent)
              << "  Previous=" << HexU32(sys.microcodePrevious)
              << "  PlatformID=" << HexU32(sys.platformId) << "\n";
    std::cout << "CPUID Leaves     : L1.EAX=" << HexU32(sys.cpuidLeaf1Eax)
              << " L1.EDX=" << HexU32(sys.cpuidLeaf1Edx)
              << " L7.0.EDX=" << HexU32(sys.cpuidLeaf7Sub0Edx)
              << " L7.2.EDX=" << HexU32(sys.cpuidLeaf7Sub2Edx) << "\n";
    std::cout << "BIOS / System    : " << sys.biosVersion << " (" << sys.biosReleaseDate
              << ") | " << sys.systemProduct << "\n";
    std::cout << "OS               : " << sys.osProductName << " " << sys.osDisplayVersion
              << " (Build " << sys.osBuild << "." << sys.osUbr << ")\n";
    std::cout << "Power Plan       : " << sys.activePowerSchemeName
              << " | Max CPU MHz=" << sys.maxCpuMhz << "\n";

    const auto& t = sys.topology;
    std::cout << "\n--- CPU Topology ---\n";
    std::cout << "Physical cores   : " << t.physicalCount
              << " (P-cores=" << t.pCoreCount << ", E-cores=" << t.eCoreCount << ")\n";
    std::cout << "Logical CPUs     : " << t.logicalCount
              << " | Hyper-Threading (SMT): " << (t.htEnabled ? "ENABLED" : "DISABLED")
              << " (" << t.smtCoreCount << " SMT cores)\n";
    std::cout << "Preset Masks     :\n";
    std::cout << "  all            = " << HexU64(t.maskAll) << "\n";
    std::cout << "  no_smt         = " << HexU64(t.maskNoSmt) << " (1 thread/physical core)\n";
    std::cout << "  p_no_smt       = " << HexU64(t.maskPCoresNoSmt) << " (P-cores only, no HT)\n";
    std::cout << "  p_smt          = " << HexU64(t.maskPCoresAll) << " (P-cores only, with HT)\n";
    std::cout << "  ecores         = " << HexU64(t.maskECores) << " (E-cores only, no HT)\n";
    std::cout << "  single         = " << HexU64(t.maskSingleP) << " (single P-core thread)\n";

    std::cout << "\n--- Kernel Mitigations & Security ---\n";
    std::cout << "SpeculationFlags : Flags1=" << HexU32(sys.specFlags1)
              << "  Flags2=" << HexU32(sys.specFlags2)
              << "  KvaShadow=" << HexU32(sys.kvaFlags)
              << "  CI=" << HexU32(sys.codeIntegrityOptions) << "\n";
    std::cout << "VBS / HVCI / Hyp : VBS_Reg=" << sys.vbsConfigured
              << "  HVCI_Reg=" << sys.hvciEnabled
              << "  HypervisorBit=" << (sys.hypervisorPresent ? "1" : "0") << "\n";
    if (sys.hasFeatureSettingsOverride) {
        std::cout << "FeatureOverride  : Value=" << HexU32(sys.featureSettingsOverride)
                  << "  Mask=" << HexU32(sys.featureSettingsOverrideMask) << "\n";
    } else {
        std::cout << "FeatureOverride  : <default / not set>\n";
    }

    std::cout << "Active flags     : ";
    bool first = true;
    for (const auto& [k, v] : sys.decodedMitigations) {
        if (v) {
            if (!first) std::cout << ", ";
            std::cout << k;
            first = false;
        }
    }
    std::cout << "\n";
}

} // namespace aco
