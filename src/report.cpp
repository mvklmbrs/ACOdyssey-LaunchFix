#include "report.h"
#include <fstream>
#include <iostream>
#include <cmath>
#include <variant>

namespace aco {

namespace {

// ============================================================================
// Compact Self-Contained JSON DOM Parser (for loading report.json in `diff`)
// ============================================================================

struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type type = Type::Null;
    bool bVal = false;
    double nVal = 0.0;
    std::string sVal;
    std::vector<JsonValue> arr;
    std::map<std::string, JsonValue> obj;

    const JsonValue* Get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        auto it = obj.find(key);
        return (it != obj.end()) ? &it->second : nullptr;
    }

    double Num(const std::string& key, double def = 0.0) const {
        const auto* v = Get(key);
        return (v && v->type == Type::Number) ? v->nVal : def;
    }

    bool Bool(const std::string& key, bool def = false) const {
        const auto* v = Get(key);
        return (v && v->type == Type::Bool) ? v->bVal : def;
    }

    std::string Str(const std::string& key, const std::string& def = "") const {
        const auto* v = Get(key);
        return (v && v->type == Type::String) ? v->sVal : def;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& src) : s_(src) {}

    bool Parse(JsonValue& out) {
        SkipWs();
        if (!ParseValue(out)) return false;
        SkipWs();
        return pos_ == s_.size();
    }

private:
    const std::string& s_;
    size_t pos_ = 0;

    void SkipWs() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n'))
            ++pos_;
    }

    bool ParseValue(JsonValue& out) {
        SkipWs();
        if (pos_ >= s_.size()) return false;
        char c = s_[pos_];
        if (c == '{') return ParseObject(out);
        if (c == '[') return ParseArray(out);
        if (c == '\"') {
            out.type = JsonValue::Type::String;
            return ParseString(out.sVal);
        }
        if (c == 't' && s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4; out.type = JsonValue::Type::Bool; out.bVal = true; return true;
        }
        if (c == 'f' && s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5; out.type = JsonValue::Type::Bool; out.bVal = false; return true;
        }
        if (c == 'n' && s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4; out.type = JsonValue::Type::Null; return true;
        }
        if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber(out);
        return false;
    }

    bool ParseString(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_] != '\"') return false;
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '\"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
                char e = s_[pos_++];
                switch (e) {
                    case '\"': out.push_back('\"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u':
                        if (pos_ + 4 > s_.size()) return false;
                        pos_ += 4; // ASCII-safe skip for control escapes
                        out.push_back('?');
                        break;
                    default: out.push_back(e); break;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool ParseNumber(JsonValue& out) {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        while (pos_ < s_.size() && ((s_[pos_] >= '0' && s_[pos_] <= '9') ||
               s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E' ||
               s_[pos_] == '+' || s_[pos_] == '-')) {
            ++pos_;
        }
        try {
            out.nVal = std::stod(s_.substr(start, pos_ - start));
            out.type = JsonValue::Type::Number;
            return true;
        } catch (...) {
            return false;
        }
    }

    bool ParseArray(JsonValue& out) {
        out.type = JsonValue::Type::Array;
        ++pos_; // '['
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
        while (pos_ < s_.size()) {
            JsonValue elem;
            if (!ParseValue(elem)) return false;
            out.arr.push_back(std::move(elem));
            SkipWs();
            if (pos_ < s_.size() && s_[pos_] == ',') { ++pos_; continue; }
            if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
            return false;
        }
        return false;
    }

    bool ParseObject(JsonValue& out) {
        out.type = JsonValue::Type::Object;
        ++pos_; // '{'
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
        while (pos_ < s_.size()) {
            SkipWs();
            std::string key;
            if (!ParseString(key)) return false;
            SkipWs();
            if (pos_ >= s_.size() || s_[pos_] != ':') return false;
            ++pos_;
            JsonValue val;
            if (!ParseValue(val)) return false;
            out.obj[key] = std::move(val);
            SkipWs();
            if (pos_ < s_.size() && s_[pos_] == ',') { ++pos_; continue; }
            if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
            return false;
        }
        return false;
    }
};

void WriteHotspotsJson(std::ostream& os, const std::vector<HotspotEntry>& list, int indent) {
    std::string ind(indent, ' ');
    os << "[\n";
    for (size_t i = 0; i < list.size(); ++i) {
        os << ind << "  {\"label\": \"" << JsonEscape(list[i].label)
           << "\", \"samples\": " << list[i].samples
           << ", \"pct\": " << FormatDouble(list[i].pct, 2) << "}";
        if (i + 1 < list.size()) os << ",";
        os << "\n";
    }
    os << ind << "]";
}

bool WriteReportJson(const DiagnosticReport& rep, const std::string& path, std::string& outErr) {
    std::ofstream os(std::filesystem::path(Utf8ToWide(path)), std::ios::binary | std::ios::trunc);
    if (!os) { outErr = "Cannot open " + path; return false; }

    const auto& s = rep.sys;
    const auto& m = rep.mon;
    const auto& e = rep.etw;

    os << "{\n";
    os << "  \"runTag\": \"" << JsonEscape(rep.runTag) << "\",\n";
    os << "  \"runDir\": \"" << JsonEscape(rep.runDir) << "\",\n";

    // system
    os << "  \"system\": {\n";
    os << "    \"timestampIso\": \"" << JsonEscape(s.timestampIso) << "\",\n";
    os << "    \"isAdmin\": " << (s.isAdmin ? "true" : "false") << ",\n";
    os << "    \"cpuName\": \"" << JsonEscape(s.cpuName) << "\",\n";
    os << "    \"cpuIdentifier\": \"" << JsonEscape(s.cpuIdentifier) << "\",\n";
    os << "    \"microcodeCurrent\": " << s.microcodeCurrent << ",\n";
    os << "    \"microcodeCurrentHex\": \"" << HexU32(s.microcodeCurrent) << "\",\n";
    os << "    \"microcodePreviousHex\": \"" << HexU32(s.microcodePrevious) << "\",\n";
    os << "    \"biosVersion\": \"" << JsonEscape(s.biosVersion) << "\",\n";
    os << "    \"biosReleaseDate\": \"" << JsonEscape(s.biosReleaseDate) << "\",\n";
    os << "    \"systemProduct\": \"" << JsonEscape(s.systemProduct) << "\",\n";
    os << "    \"osDisplayVersion\": \"" << JsonEscape(s.osDisplayVersion) << "\",\n";
    os << "    \"osBuild\": \"" << JsonEscape(s.osBuild) << "." << s.osUbr << "\",\n";
    os << "    \"powerScheme\": \"" << JsonEscape(s.activePowerSchemeName) << "\",\n";
    os << "    \"maxCpuMhz\": " << s.maxCpuMhz << ",\n";
    os << "    \"logicalCount\": " << s.topology.logicalCount << ",\n";
    os << "    \"physicalCount\": " << s.topology.physicalCount << ",\n";
    os << "    \"pCoreCount\": " << s.topology.pCoreCount << ",\n";
    os << "    \"eCoreCount\": " << s.topology.eCoreCount << ",\n";
    os << "    \"htEnabled\": " << (s.topology.htEnabled ? "true" : "false") << ",\n";
    os << "    \"cpuidLeaf1EdxHex\": \"" << HexU32(s.cpuidLeaf1Edx) << "\",\n";
    os << "    \"cpuidLeaf7Sub0EdxHex\": \"" << HexU32(s.cpuidLeaf7Sub0Edx) << "\",\n";
    os << "    \"cpuidLeaf7Sub2EdxHex\": \"" << HexU32(s.cpuidLeaf7Sub2Edx) << "\",\n";
    os << "    \"specFlags1\": " << s.specFlags1 << ",\n";
    os << "    \"specFlags1Hex\": \"" << HexU32(s.specFlags1) << "\",\n";
    os << "    \"specFlags2\": " << s.specFlags2 << ",\n";
    os << "    \"specFlags2Hex\": \"" << HexU32(s.specFlags2) << "\",\n";
    os << "    \"kvaFlags\": " << s.kvaFlags << ",\n";
    os << "    \"kvaFlagsHex\": \"" << HexU32(s.kvaFlags) << "\",\n";
    os << "    \"codeIntegrityHex\": \"" << HexU32(s.codeIntegrityOptions) << "\",\n";
    os << "    \"vbsConfigured\": " << s.vbsConfigured << ",\n";
    os << "    \"hvciEnabled\": " << s.hvciEnabled << ",\n";
    os << "    \"hypervisorPresent\": " << (s.hypervisorPresent ? "true" : "false") << ",\n";
    os << "    \"mitigations\": {\n";
    {
        size_t idx = 0;
        for (const auto& [k, v] : s.decodedMitigations) {
            os << "      \"" << JsonEscape(k) << "\": " << (v ? "true" : "false");
            if (++idx < s.decodedMitigations.size()) os << ",";
            os << "\n";
        }
    }
    os << "    }\n";
    os << "  },\n";

    // pe
    os << "  \"pe\": {\n";
    os << "    \"valid\": " << (rep.pe.valid ? "true" : "false") << ",\n";
    os << "    \"path\": \"" << JsonEscape(rep.pe.path) << "\",\n";
    os << "    \"fileSize\": " << rep.pe.fileSize << ",\n";
    os << "    \"timeDateStampHex\": \"" << HexU32(rep.pe.timeDateStamp) << "\",\n";
    os << "    \"sections\": [\n";
    for (size_t i = 0; i < rep.pe.sections.size(); ++i) {
        const auto& sec = rep.pe.sections[i];
        os << "      {\"name\": \"" << JsonEscape(sec.name)
           << "\", \"va\": \"" << HexU32(sec.virtualAddress)
           << "\", \"vsize\": " << sec.virtualSize << "}";
        if (i + 1 < rep.pe.sections.size()) os << ",";
        os << "\n";
    }
    os << "    ]\n";
    os << "  },\n";

    // monitor
    os << "  \"monitor\": {\n";
    os << "    \"launchMode\": \"" << JsonEscape(m.launchMode) << "\",\n";
    os << "    \"requestedMaskName\": \"" << JsonEscape(m.requestedMaskName) << "\",\n";
    os << "    \"requestedMaskHex\": \"" << HexU64(m.requestedMask) << "\",\n";
    os << "    \"disableEcoQos\": " << (m.disableEcoQos ? "true" : "false") << ",\n";
    os << "    \"restoreAfterSplash\": " << (m.restoreAfterSplash ? "true" : "false") << ",\n";
    os << "    \"affinityAppliedBeforeEntry\": " << (m.affinityAppliedBeforeEntry ? "true" : "false") << ",\n";
    os << "    \"affinityMechanism\": \"" << JsonEscape(m.affinityMechanism) << "\",\n";
    os << "    \"affinityApplyDelayMs\": " << FormatDouble(m.affinityApplyDelayMs, 2) << ",\n";
    os << "    \"gamePid\": " << m.gamePid << ",\n";
    os << "    \"totalMonitoredSec\": " << FormatDouble(m.totalMonitoredSec, 2) << ",\n";
    os << "    \"timeToSplashSec\": " << FormatDouble(m.timeToSplashSec, 2) << ",\n";
    os << "    \"timeToMainWindowSec\": " << FormatDouble(m.timeToMainWindowSec, 2) << ",\n";
    os << "    \"processExitedEarly\": " << (m.processExitedEarly ? "true" : "false") << ",\n";
    os << "    \"exitCode\": " << m.exitCode << ",\n";
    os << "    \"totalUserTimeSec\": " << FormatDouble(m.totalUserTimeSec, 3) << ",\n";
    os << "    \"totalKernelTimeSec\": " << FormatDouble(m.totalKernelTimeSec, 3) << ",\n";
    os << "    \"kernelSharePct\": " << FormatDouble(m.kernelSharePct, 2) << ",\n";
    os << "    \"avgActiveCores\": " << FormatDouble(m.avgActiveCores, 3) << ",\n";
    os << "    \"peakThreadCount\": " << m.peakThreadCount << ",\n";
    os << "    \"totalPageFaults\": " << m.totalPageFaults << ",\n";
    os << "    \"totalContextSwitches\": " << m.totalContextSwitches << ",\n";
    os << "    \"peakWorkingSetMB\": " << m.peakWorkingSetMB << ",\n";
    os << "    \"processAffinityChangedByGame\": " << (m.processAffinityChangedByGame ? "true" : "false") << ",\n";
    os << "    \"customThreadAffinityCount\": " << m.customThreadAffinityCount << "\n";
    os << "  },\n";

    // etw
    os << "  \"etw\": {\n";
    os << "    \"enabled\": " << (e.enabled ? "true" : "false") << ",\n";
    os << "    \"traceParsed\": " << (e.traceParsed ? "true" : "false") << ",\n";
    os << "    \"etlPath\": \"" << JsonEscape(e.etlPath) << "\",\n";
    os << "    \"errorMessage\": \"" << JsonEscape(e.errorMessage) << "\",\n";
    os << "    \"traceDurationSec\": " << FormatDouble(e.traceDurationSec, 2) << ",\n";
    os << "    \"totalEventsProcessed\": " << e.totalEventsProcessed << ",\n";
    os << "    \"pmcAvailable\": " << (e.pmcAvailable ? "true" : "false") << ",\n";
    os << "    \"pmcInstructions\": " << e.pmcInstructions << ",\n";
    os << "    \"pmcCoreCycles\": " << e.pmcCoreCycles << ",\n";
    os << "    \"pmcRefCycles\": " << e.pmcRefCycles << ",\n";
    os << "    \"pmcBranches\": " << e.pmcBranches << ",\n";
    os << "    \"pmcBranchMispredicts\": " << e.pmcBranchMispredicts << ",\n";
    os << "    \"pmcLlcRefs\": " << e.pmcLlcRefs << ",\n";
    os << "    \"pmcLlcMisses\": " << e.pmcLlcMisses << ",\n";
    os << "    \"cpi\": " << FormatDouble(e.cpi, 3) << ",\n";
    os << "    \"pCoreCpi\": " << FormatDouble(e.pCoreCpi, 3) << ",\n";
    os << "    \"eCoreCpi\": " << FormatDouble(e.eCoreCpi, 3) << ",\n";
    os << "    \"branchMispredictPct\": " << FormatDouble(e.branchMispredictPct, 3) << ",\n";
    os << "    \"pCoreBranchMispredictPct\": " << FormatDouble(e.pCoreBranchMispredictPct, 3) << ",\n";
    os << "    \"eCoreBranchMispredictPct\": " << FormatDouble(e.eCoreBranchMispredictPct, 3) << ",\n";
    os << "    \"llcMissPct\": " << FormatDouble(e.llcMissPct, 3) << ",\n";
    os << "    \"mpkiBranches\": " << FormatDouble(e.mpkiBranches, 3) << ",\n";
    os << "    \"mpkiLlc\": " << FormatDouble(e.mpkiLlc, 3) << ",\n";
    os << "    \"effectiveFreqRatio\": " << FormatDouble(e.effectiveFreqRatio, 3) << ",\n";
    os << "    \"totalCpuRunMs\": " << FormatDouble(e.totalCpuRunMs, 2) << ",\n";
    os << "    \"pCoreRunMs\": " << FormatDouble(e.pCoreRunMs, 2) << ",\n";
    os << "    \"eCoreRunMs\": " << FormatDouble(e.eCoreRunMs, 2) << ",\n";
    os << "    \"smtCoSchedSelfMs\": " << FormatDouble(e.smtCoSchedSelfMs, 2) << ",\n";
    os << "    \"smtCoSchedOtherMs\": " << FormatDouble(e.smtCoSchedOtherMs, 2) << ",\n";
    os << "    \"smtSoloMs\": " << FormatDouble(e.smtSoloMs, 2) << ",\n";
    os << "    \"totalReadyDelayMs\": " << FormatDouble(e.totalReadyDelayMs, 2) << ",\n";
    os << "    \"totalProfileSamples\": " << e.totalProfileSamples << ",\n";
    os << "    \"userProfileSamples\": " << e.userProfileSamples << ",\n";
    os << "    \"kernelProfileSamples\": " << e.kernelProfileSamples << ",\n";
    os << "    \"stackWalkEvents\": " << e.stackWalkEvents << ",\n";
    os << "    \"pfTransition\": " << e.pfTransition << ",\n";
    os << "    \"pfDemandZero\": " << e.pfDemandZero << ",\n";
    os << "    \"pfCopyOnWrite\": " << e.pfCopyOnWrite << ",\n";
    os << "    \"pfGuardPage\": " << e.pfGuardPage << ",\n";
    os << "    \"pfHard\": " << e.pfHard << ",\n";
    os << "    \"pfAccessViolation\": " << e.pfAccessViolation << ",\n";
    os << "    \"virtualAllocCount\": " << e.virtualAllocCount << ",\n";
    os << "    \"virtualFreeCount\": " << e.virtualFreeCount << ",\n";
    os << "    \"fileCreateCount\": " << e.fileCreateCount << ",\n";
    os << "    \"fileReadCount\": " << e.fileReadCount << ",\n";
    os << "    \"fileWriteCount\": " << e.fileWriteCount << ",\n";
    os << "    \"fileReadBytes\": " << e.fileReadBytes << ",\n";
    os << "    \"longestFileIoGapSec\": " << FormatDouble(e.longestFileIoGapSec, 2) << ",\n";
    os << "    \"registryOpCount\": " << e.registryOpCount << ",\n";
    os << "    \"topModules\": "; WriteHotspotsJson(os, e.topModules, 4); os << ",\n";
    os << "    \"topGameSections\": "; WriteHotspotsJson(os, e.topGameSections, 4); os << ",\n";
    os << "    \"topGameRvas\": "; WriteHotspotsJson(os, e.topGameRvas, 4); os << ",\n";
    os << "    \"topStackFrames\": "; WriteHotspotsJson(os, e.topStackFrames, 4); os << ",\n";
    os << "    \"topFiles\": "; WriteHotspotsJson(os, e.topFiles, 4); os << "\n";
    os << "  }\n";
    os << "}\n";
    return os.good();
}

bool WriteReportMarkdown(const DiagnosticReport& rep, const std::string& path, std::string& outErr) {
    std::ofstream os(std::filesystem::path(Utf8ToWide(path)), std::ios::binary | std::ios::trunc);
    if (!os) { outErr = "Cannot open " + path; return false; }

    const auto& s = rep.sys;
    const auto& m = rep.mon;
    const auto& e = rep.etw;

    os << "# ACO Launch Diagnostic Report — `" << rep.runTag << "`\n\n";
    os << "- **Timestamp:** " << s.timestampIso << "\n";
    os << "- **CPU:** " << s.cpuName << " (`" << s.cpuIdentifier << "`)\n";
    os << "- **Topology:** " << s.topology.physicalCount << " physical ("
       << s.topology.pCoreCount << "P + " << s.topology.eCoreCount << "E), "
       << s.topology.logicalCount << " logical | **Hyper-Threading:** "
       << (s.topology.htEnabled ? "**ON**" : "**OFF**") << "\n";
    os << "- **Microcode / BIOS:** `" << HexU32(s.microcodeCurrent) << "` (prev `"
       << HexU32(s.microcodePrevious) << "`) | BIOS `" << s.biosVersion << "` (" << s.biosReleaseDate << ")\n";
    os << "- **OS:** " << s.osProductName << " " << s.osDisplayVersion << " (Build `"
       << s.osBuild << "." << s.osUbr << "`) | Power: `" << s.activePowerSchemeName << "`\n";
    os << "- **Mitigations Raw:** `SpecFlags1=" << HexU32(s.specFlags1)
       << "`, `SpecFlags2=" << HexU32(s.specFlags2)
       << "`, `KvaFlags=" << HexU32(s.kvaFlags)
       << "`, `VBS=" << s.vbsConfigured << "`, `HVCI=" << s.hvciEnabled
       << "`, `Hypervisor=" << (s.hypervisorPresent ? "1" : "0") << "`\n\n";

    os << "## Stage 1 & 2 — Launch Timing, Affinity & Live Telemetry\n\n";
    os << "| Metric | Value |\n|---|---|\n";
    os << "| Launch Mode | `" << m.launchMode << "` |\n";
    os << "| Requested Mask | `" << m.requestedMaskName << "` (`" << HexU64(m.requestedMask) << "`) |\n";
    os << "| Affinity Mechanism | `" << m.affinityMechanism << "` (before entry: "
       << (m.affinityAppliedBeforeEntry ? "**YES**" : "NO") << ") |\n";
    os << "| Disable EcoQoS / Restore After Splash | `" << (m.disableEcoQos ? "YES" : "NO")
       << "` / `" << (m.restoreAfterSplash ? "YES" : "NO") << "` |\n";
    os << "| Game PID | `" << m.gamePid << "` |\n";
    os << "| **Time to Splash Window** | **" << (m.timeToSplashSec >= 0 ? FormatDouble(m.timeToSplashSec, 2) + " s" : "not detected") << "** |\n";
    os << "| **Time to Main Game Window** | **" << (m.timeToMainWindowSec >= 0 ? FormatDouble(m.timeToMainWindowSec, 2) + " s" : "not reached") << "** |\n";
    os << "| Total Monitored Time | " << FormatDouble(m.totalMonitoredSec, 2) << " s |\n";
    os << "| User CPU Time / Kernel CPU Time | " << FormatDouble(m.totalUserTimeSec, 2) << " s / "
       << FormatDouble(m.totalKernelTimeSec, 2) << " s (**Kernel share: " << FormatDouble(m.kernelSharePct, 1) << "%**) |\n";
    os << "| Avg Active Cores | " << FormatDouble(m.avgActiveCores, 2) << " logical cores |\n";
    os << "| Peak Threads / Working Set | " << m.peakThreadCount << " threads / " << m.peakWorkingSetMB << " MB |\n";
    os << "| Total Page Faults / Context Switches | " << m.totalPageFaults << " / " << m.totalContextSwitches << " |\n";
    os << "| Process Affinity Changed By Game? | " << (m.processAffinityChangedByGame ? "**YES**" : "NO") << " |\n";
    os << "| Threads with Custom `SetThreadAffinityMask` | " << m.customThreadAffinityCount << " |\n\n";

    if (!m.driftEvents.empty()) {
        os << "### Affinity Drift / Custom Thread Pinning Events\n";
        for (const auto& d : m.driftEvents) {
            os << "- `+" << FormatDouble(d.elapsedSec, 2) << "s`: " << d.detail
               << " (expected `" << HexU64(d.expectedMask) << "`, observed `" << HexU64(d.observedMask) << "`)\n";
        }
        os << "\n";
    }

    if (e.enabled) {
        os << "## Stage 3 — Deep ETW Kernel & Hardware PMC Analysis\n\n";
        if (!e.traceParsed) {
            os << "> **ETW Error:** " << e.errorMessage << "\n\n";
        } else {
            double pPct = (e.totalCpuRunMs > 0) ? (100.0 * e.pCoreRunMs / e.totalCpuRunMs) : 0.0;
            double ePct = (e.totalCpuRunMs > 0) ? (100.0 * e.eCoreRunMs / e.totalCpuRunMs) : 0.0;
            double smtTotal = e.smtCoSchedSelfMs + e.smtCoSchedOtherMs + e.smtSoloMs;
            double smtSelfPct = (smtTotal > 0) ? (100.0 * e.smtCoSchedSelfMs / smtTotal) : 0.0;
            double smtOtherPct = (smtTotal > 0) ? (100.0 * e.smtCoSchedOtherMs / smtTotal) : 0.0;

            os << "### Hardware PMC Counters (Exact per-CSwitch Attribution)\n\n";
            if (!e.pmcAvailable) {
                os << "_PMC counters were not present in this trace._\n\n";
            } else {
                os << "| Counter / Ratio | Overall | P-cores | E-cores |\n|---|---:|---:|---:|\n";
                os << "| **Instructions Retired** | " << e.pmcInstructions << " | " << e.pCoreInstructions << " | " << e.eCoreInstructions << " |\n";
                os << "| **Unhalted Core Cycles** | " << e.pmcCoreCycles << " | " << e.pCoreCycles << " | " << e.eCoreCycles << " |\n";
                os << "| **CPI (Cycles / Instruction)** | **" << FormatDouble(e.cpi, 3) << "** | **" << FormatDouble(e.pCoreCpi, 3) << "** | **" << FormatDouble(e.eCoreCpi, 3) << "** |\n";
                os << "| **Branch Mispredict %** | **" << FormatDouble(e.branchMispredictPct, 3) << "%** | " << FormatDouble(e.pCoreBranchMispredictPct, 3) << "% | " << FormatDouble(e.eCoreBranchMispredictPct, 3) << "% |\n";
                os << "| Branch MPKI (per 1K inst) | " << FormatDouble(e.mpkiBranches, 2) << " | — | — |\n";
                os << "| LLC Miss % / MPKI | " << FormatDouble(e.llcMissPct, 2) << "% / " << FormatDouble(e.mpkiLlc, 2) << " | — | — |\n";
                os << "| Effective Freq Ratio (Core/Ref) | " << FormatDouble(e.effectiveFreqRatio, 3) << "x | — | — |\n\n";
            }

            os << "### Scheduling, Core Distribution & SMT Co-Scheduling\n\n";
            os << "| Metric | Value |\n|---|---|\n";
            os << "| Total ETW CPU Run Time | " << FormatDouble(e.totalCpuRunMs / 1000.0, 2) << " s |\n";
            os << "| P-core vs E-core Share | **" << FormatDouble(pPct, 1) << "% P-cores** (" << FormatDouble(e.pCoreRunMs / 1000.0, 2)
               << " s) / **" << FormatDouble(ePct, 1) << "% E-cores** (" << FormatDouble(e.eCoreRunMs / 1000.0, 2) << " s) |\n";
            os << "| SMT Co-Scheduled with ANOTHER ACO Thread | **" << FormatDouble(smtSelfPct, 1) << "%** (" << FormatDouble(e.smtCoSchedSelfMs / 1000.0, 2) << " s) |\n";
            os << "| SMT Co-Scheduled with Other OS Process | " << FormatDouble(smtOtherPct, 1) << "% (" << FormatDouble(e.smtCoSchedOtherMs / 1000.0, 2) << " s) |\n";
            os << "| Total Ready-Queue Wait Delay | " << FormatDouble(e.totalReadyDelayMs / 1000.0, 2) << " s (" << e.readyEventsCount << " ready events) |\n";
            os << "| SampledProfile User / Kernel | " << e.userProfileSamples << " / " << e.kernelProfileSamples
               << " (Kernel: " << FormatDouble(e.totalProfileSamples > 0 ? 100.0 * e.kernelProfileSamples / e.totalProfileSamples : 0.0, 1) << "%) |\n\n";

            os << "### Page Faults, VirtualAlloc, File I/O & Registry\n\n";
            os << "- **PageFaults:** Hard=`" << e.pfHard << "`, DemandZero=`" << e.pfDemandZero
               << "`, Transition=`" << e.pfTransition << "`, CopyOnWrite=`" << e.pfCopyOnWrite
               << "`, **GuardPage=`" << e.pfGuardPage << "`**, **AccessViolation=`" << e.pfAccessViolation << "`**\n";
            os << "- **VirtualAlloc / VirtualFree:** `" << e.virtualAllocCount << "` / `" << e.virtualFreeCount << "`\n";
            os << "- **File I/O:** Create=`" << e.fileCreateCount << "`, Read=`" << e.fileReadCount
               << "` (" << FormatDouble((double)e.fileReadBytes / (1024.0 * 1024.0), 1) << " MB), Write=`" << e.fileWriteCount
               << "`, **Longest Silent File I/O Gap:** `" << FormatDouble(e.longestFileIoGapSec, 2) << " s`\n";
            os << "- **Registry Ops:** `" << e.registryOpCount << "`\n\n";

            auto writeTable = [&](const std::string& title, const std::vector<HotspotEntry>& vec) {
                if (vec.empty()) return;
                os << "### " << title << "\n\n| Target | Samples | Share |\n|---|---:|---:|\n";
                for (const auto& h : vec) {
                    os << "| `" << h.label << "` | " << h.samples << " | " << FormatDouble(h.pct, 2) << "% |\n";
                }
                os << "\n";
            };
            writeTable("Top Hot Modules (SampledProfile)", e.topModules);
            writeTable("Top Hot PE Sections Inside ACOdyssey.exe", e.topGameSections);
            writeTable("Top Hot 4KB RVA Pages Inside ACOdyssey.exe", e.topGameRvas);
            writeTable("Top StackWalk Frames (Ring-0 + Ring-3 Export Resolved)", e.topStackFrames);
            writeTable("Top Accessed Files", e.topFiles);
        }
    }

    if (!m.timeline.empty()) {
        os << "## Condensed Live Timeline (every 5s + transitions)\n\n";
        os << "| t(s) | UserCores | KernCores | Thds(Act) | PF/s | CSW/s | WS(MB) | MHz | Window |\n";
        os << "|---:|---:|---:|---:|---:|---:|---:|---:|---|\n";
        uint32_t lastW = 0, lastH = 0;
        for (size_t i = 0; i < m.timeline.size(); ++i) {
            const auto& tp = m.timeline[i];
            bool winChanged = (tp.maxWindowWidth != lastW || tp.maxWindowHeight != lastH);
            if (i == 0 || i + 1 == m.timeline.size() || (i % 5 == 0) || winChanged) {
                os << "| " << FormatDouble(tp.elapsedSec, 1)
                   << " | " << FormatDouble(tp.userCoreEquiv, 2)
                   << " | " << FormatDouble(tp.kernelCoreEquiv, 2)
                   << " | " << tp.threadCount << "(" << tp.activeThreadCount << ")"
                   << " | " << tp.pageFaultsPerSec
                   << " | " << tp.contextSwitchesPerSec
                   << " | " << tp.workingSetMB
                   << " | " << FormatDouble(tp.cpuMhzApprox, 0)
                   << " | " << tp.maxWindowWidth << "x" << tp.maxWindowHeight << " |\n";
                lastW = tp.maxWindowWidth;
                lastH = tp.maxWindowHeight;
            }
        }
        os << "\n";
    }

    return os.good();
}

std::string ResolveReportJsonPath(const std::string& p) {
    std::filesystem::path fp(Utf8ToWide(p));
    if (std::filesystem::is_directory(fp)) {
        fp /= L"report.json";
    }
    return WideToUtf8(fp.wstring());
}

bool LoadJsonFile(const std::string& path, JsonValue& out, std::string& outErr) {
    std::ifstream f(std::filesystem::path(Utf8ToWide(path)), std::ios::binary);
    if (!f) { outErr = "Cannot open file: " + path; return false; }
    std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    JsonParser parser(content);
    if (!parser.Parse(out)) {
        outErr = "Failed to parse JSON: " + path;
        return false;
    }
    return true;
}

std::string RatioStr(double a, double b) {
    if (a <= 0.0001 || b <= 0.0001) return "n/a";
    return FormatDouble(b / a, 2) + "x";
}

} // namespace

bool SaveDiagnosticReport(const DiagnosticReport& rep, std::string& outErr) {
    std::filesystem::create_directories(std::filesystem::path(Utf8ToWide(rep.runDir)));
    std::string jsonPath = rep.runDir + "\\report.json";
    std::string mdPath = rep.runDir + "\\report.md";
    if (!WriteReportJson(rep, jsonPath, outErr)) return false;
    if (!WriteReportMarkdown(rep, mdPath, outErr)) return false;
    return true;
}

bool DiffDiagnosticRuns(const std::string& pathA, const std::string& pathB,
                        const std::string& outMarkdownPath, std::string& outErr) {
    JsonValue ja, jb;
    if (!LoadJsonFile(ResolveReportJsonPath(pathA), ja, outErr)) return false;
    if (!LoadJsonFile(ResolveReportJsonPath(pathB), jb, outErr)) return false;

    const auto* sa = ja.Get("system");
    const auto* sb = jb.Get("system");
    const auto* ma = ja.Get("monitor");
    const auto* mb = jb.Get("monitor");
    const auto* ea = ja.Get("etw");
    const auto* eb = jb.Get("etw");
    if (!sa || !sb || !ma || !mb || !ea || !eb) {
        outErr = "Invalid report.json format (missing required sections).";
        return false;
    }

    std::string tagA = ja.Str("runTag", "RunA");
    std::string tagB = jb.Str("runTag", "RunB");

    std::ostringstream out;
    out << "# ACO Launch Diff: `" << tagA << "` vs `" << tagB << "`\n\n";

    // 1. System & Mitigations Diff
    out << "## 1. System, Topology & Kernel Mitigations Diff\n\n";
    out << "| Parameter | " << tagA << " | " << tagB << " |\n|---|---|---|\n";
    out << "| Hyper-Threading | " << (sa->Bool("htEnabled") ? "ON" : "OFF") << " (" << (int)sa->Num("logicalCount") << " logical) | "
        << (sb->Bool("htEnabled") ? "ON" : "OFF") << " (" << (int)sb->Num("logicalCount") << " logical) |\n";
    out << "| Microcode / BIOS | `" << sa->Str("microcodeCurrentHex") << "` / `" << sa->Str("biosVersion") << "` | `"
        << sb->Str("microcodeCurrentHex") << "` / `" << sb->Str("biosVersion") << "` |\n";
    out << "| Mask / Mechanism | `" << ma->Str("requestedMaskName") << "` (`" << ma->Str("requestedMaskHex") << "`) / " << ma->Str("affinityMechanism")
        << " | `" << mb->Str("requestedMaskName") << "` (`" << mb->Str("requestedMaskHex") << "`) / " << mb->Str("affinityMechanism") << " |\n";
    out << "| SpecFlags1 / SpecFlags2 | `" << sa->Str("specFlags1Hex") << "` / `" << sa->Str("specFlags2Hex")
        << "` | `" << sb->Str("specFlags1Hex") << "` / `" << sb->Str("specFlags2Hex") << "` |\n";
    out << "| KvaFlags / VBS / HVCI | `" << sa->Str("kvaFlagsHex") << "` / " << (int)sa->Num("vbsConfigured") << " / " << (int)sa->Num("hvciEnabled")
        << " | `" << sb->Str("kvaFlagsHex") << "` / " << (int)sb->Num("vbsConfigured") << " / " << (int)sb->Num("hvciEnabled") << " |\n\n";

    // Highlight every flipped mitigation flag!
    const auto* mitA = sa->Get("mitigations");
    const auto* mitB = sb->Get("mitigations");
    std::vector<std::string> flippedBits;
    if (mitA && mitB && mitA->type == JsonValue::Type::Object && mitB->type == JsonValue::Type::Object) {
        for (const auto& [k, va] : mitA->obj) {
            auto it = mitB->obj.find(k);
            if (it != mitB->obj.end() && va.bVal != it->second.bVal) {
                flippedBits.push_back(k + ": " + (va.bVal ? "1 -> 0" : "0 -> 1"));
            }
        }
    }
    if (!flippedBits.empty()) {
        out << "**Flipped Decoded Kernel Mitigation Flags:**\n";
        for (const auto& fb : flippedBits) out << "- `" << fb << "`\n";
        out << "\n";
    } else {
        out << "_No decoded kernel mitigation bits changed between runs._\n\n";
    }

    // Raw 32-bit XOR check for any undocumented Windows 11 SpecFlags1/SpecFlags2/KvaFlags bits
    auto checkRawXor = [&](const std::string& label, uint32_t va, uint32_t vb) {
        uint32_t x = va ^ vb;
        if (x == 0) return;
        out << "- **Raw `" << label << "` XOR diff:** `" << HexU32(va) << "` -> `" << HexU32(vb)
            << "` (XOR=`" << HexU32(x) << "`, changed bits: ";
        bool first = true;
        for (int b = 0; b < 32; ++b) {
            if ((x >> b) & 1U) {
                if (!first) out << ", ";
                out << "bit" << b << "(" << ((va >> b) & 1U) << "->" << ((vb >> b) & 1U) << ")";
                first = false;
            }
        }
        out << ")\n";
    };
    uint32_t sf1A = (uint32_t)sa->Num("specFlags1"), sf1B = (uint32_t)sb->Num("specFlags1");
    uint32_t sf2A = (uint32_t)sa->Num("specFlags2"), sf2B = (uint32_t)sb->Num("specFlags2");
    uint32_t kvA  = (uint32_t)sa->Num("kvaFlags"),   kvB  = (uint32_t)sb->Num("kvaFlags");
    if ((sf1A ^ sf1B) || (sf2A ^ sf2B) || (kvA ^ kvB)) {
        out << "**Raw Bitfield Changes (including undocumented Windows 11 26H2 bits):**\n";
        checkRawXor("SpecFlags1", sf1A, sf1B);
        checkRawXor("SpecFlags2", sf2A, sf2B);
        checkRawXor("KvaFlags", kvA, kvB);
        out << "\n";
    }

    // 2. Timing & Telemetry Diff
    double tMainA = ma->Num("timeToMainWindowSec", -1);
    double tMainB = mb->Num("timeToMainWindowSec", -1);
    double tMonA = ma->Num("totalMonitoredSec");
    double tMonB = mb->Num("totalMonitoredSec");
    double uSecA = ma->Num("totalUserTimeSec"), uSecB = mb->Num("totalUserTimeSec");
    double kSecA = ma->Num("totalKernelTimeSec"), kSecB = mb->Num("totalKernelTimeSec");
    double kPctA = ma->Num("kernelSharePct"), kPctB = mb->Num("kernelSharePct");
    double pfA = ma->Num("totalPageFaults"), pfB = mb->Num("totalPageFaults");
    double cswA = ma->Num("totalContextSwitches"), cswB = mb->Num("totalContextSwitches");

    out << "## 2. Launch Time & Live Telemetry Diff\n\n";
    out << "| Metric | " << tagA << " | " << tagB << " | Ratio (B/A) |\n|---|---:|---:|---:|\n";
    out << "| **Time to Main Window (s)** | " << FormatDouble(tMainA, 2) << " | " << FormatDouble(tMainB, 2) << " | **" << RatioStr(tMainA, tMainB) << "** |\n";
    out << "| Time to Splash (s) | " << FormatDouble(ma->Num("timeToSplashSec", -1), 2) << " | " << FormatDouble(mb->Num("timeToSplashSec", -1), 2) << " | " << RatioStr(ma->Num("timeToSplashSec", -1), mb->Num("timeToSplashSec", -1)) << " |\n";
    out << "| Total Monitored (s) | " << FormatDouble(tMonA, 2) << " | " << FormatDouble(tMonB, 2) << " | " << RatioStr(tMonA, tMonB) << " |\n";
    out << "| User CPU Time (s) | " << FormatDouble(uSecA, 2) << " | " << FormatDouble(uSecB, 2) << " | " << RatioStr(uSecA, uSecB) << " |\n";
    out << "| Kernel CPU Time (s) | " << FormatDouble(kSecA, 2) << " | " << FormatDouble(kSecB, 2) << " | " << RatioStr(kSecA, kSecB) << " |\n";
    out << "| Kernel Share (%) | " << FormatDouble(kPctA, 1) << "% | " << FormatDouble(kPctB, 1) << "% | " << RatioStr(kPctA, kPctB) << " |\n";
    out << "| Avg Active Cores | " << FormatDouble(ma->Num("avgActiveCores"), 2) << " | " << FormatDouble(mb->Num("avgActiveCores"), 2) << " | " << RatioStr(ma->Num("avgActiveCores"), mb->Num("avgActiveCores")) << " |\n";
    out << "| Total Page Faults | " << (uint64_t)pfA << " | " << (uint64_t)pfB << " | " << RatioStr(pfA, pfB) << " |\n";
    out << "| Total Context Switches | " << (uint64_t)cswA << " | " << (uint64_t)cswB << " | " << RatioStr(cswA, cswB) << " |\n";
    out << "| Custom Thread Affinities | " << (int)ma->Num("customThreadAffinityCount") << " | " << (int)mb->Num("customThreadAffinityCount") << " | — |\n\n";

    // 3. Hardware PMC & ETW Diff
    bool pmcBoth = ea->Bool("pmcAvailable") && eb->Bool("pmcAvailable");
    if (ea->Bool("traceParsed") && eb->Bool("traceParsed")) {
        out << "## 3. Deep ETW & Hardware PMC Diff\n\n";
        out << "| Metric | " << tagA << " | " << tagB << " | Ratio (B/A) |\n|---|---:|---:|---:|\n";
        if (pmcBoth) {
            double instA = ea->Num("pmcInstructions"), instB = eb->Num("pmcInstructions");
            double cycA = ea->Num("pmcCoreCycles"), cycB = eb->Num("pmcCoreCycles");
            double cpiA = ea->Num("cpi"), cpiB = eb->Num("cpi");
            double pcpiA = ea->Num("pCoreCpi"), pcpiB = eb->Num("pCoreCpi");
            double ecpiA = ea->Num("eCoreCpi"), ecpiB = eb->Num("eCoreCpi");
            double brA = ea->Num("branchMispredictPct"), brB = eb->Num("branchMispredictPct");
            double mpkiBrA = ea->Num("mpkiBranches"), mpkiBrB = eb->Num("mpkiBranches");
            double llcA = ea->Num("llcMissPct"), llcB = eb->Num("llcMissPct");
            double freqA = ea->Num("effectiveFreqRatio"), freqB = eb->Num("effectiveFreqRatio");

            out << "| **Instructions Retired** | " << (uint64_t)instA << " | " << (uint64_t)instB << " | **" << RatioStr(instA, instB) << "** |\n";
            out << "| **Unhalted Core Cycles** | " << (uint64_t)cycA << " | " << (uint64_t)cycB << " | **" << RatioStr(cycA, cycB) << "** |\n";
            out << "| **CPI (Overall)** | **" << FormatDouble(cpiA, 3) << "** | **" << FormatDouble(cpiB, 3) << "** | **" << RatioStr(cpiA, cpiB) << "** |\n";
            out << "| CPI (P-cores / E-cores) | " << FormatDouble(pcpiA, 3) << " / " << FormatDouble(ecpiA, 3)
                << " | " << FormatDouble(pcpiB, 3) << " / " << FormatDouble(ecpiB, 3) << " | — |\n";
            out << "| **Branch Mispredict %** | " << FormatDouble(brA, 3) << "% | " << FormatDouble(brB, 3) << "% | **" << RatioStr(brA, brB) << "** |\n";
            out << "| Branch MPKI | " << FormatDouble(mpkiBrA, 2) << " | " << FormatDouble(mpkiBrB, 2) << " | " << RatioStr(mpkiBrA, mpkiBrB) << " |\n";
            out << "| LLC Miss % | " << FormatDouble(llcA, 2) << "% | " << FormatDouble(llcB, 2) << "% | " << RatioStr(llcA, llcB) << " |\n";
            out << "| Effective Freq Ratio | " << FormatDouble(freqA, 3) << "x | " << FormatDouble(freqB, 3) << "x | " << RatioStr(freqA, freqB) << " |\n";
        }
        out << "| P-core Run Time (s) | " << FormatDouble(ea->Num("pCoreRunMs") / 1000.0, 2) << " | " << FormatDouble(eb->Num("pCoreRunMs") / 1000.0, 2) << " | " << RatioStr(ea->Num("pCoreRunMs"), eb->Num("pCoreRunMs")) << " |\n";
        out << "| E-core Run Time (s) | " << FormatDouble(ea->Num("eCoreRunMs") / 1000.0, 2) << " | " << FormatDouble(eb->Num("eCoreRunMs") / 1000.0, 2) << " | " << RatioStr(ea->Num("eCoreRunMs"), eb->Num("eCoreRunMs")) << " |\n";
        out << "| SMT Self Co-Sched (s) | " << FormatDouble(ea->Num("smtCoSchedSelfMs") / 1000.0, 2) << " | " << FormatDouble(eb->Num("smtCoSchedSelfMs") / 1000.0, 2) << " | — |\n";
        out << "| Ready-Queue Wait (s) | " << FormatDouble(ea->Num("totalReadyDelayMs") / 1000.0, 2) << " | " << FormatDouble(eb->Num("totalReadyDelayMs") / 1000.0, 2) << " | " << RatioStr(ea->Num("totalReadyDelayMs"), eb->Num("totalReadyDelayMs")) << " |\n";
        out << "| GuardPage / AccessViol PF | " << (uint64_t)ea->Num("pfGuardPage") << " / " << (uint64_t)ea->Num("pfAccessViolation")
            << " | " << (uint64_t)eb->Num("pfGuardPage") << " / " << (uint64_t)eb->Num("pfAccessViolation") << " | — |\n";
        out << "| VirtualAlloc Calls | " << (uint64_t)ea->Num("virtualAllocCount") << " | " << (uint64_t)eb->Num("virtualAllocCount") << " | " << RatioStr(ea->Num("virtualAllocCount"), eb->Num("virtualAllocCount")) << " |\n";
        out << "| Longest File I/O Gap (s) | " << FormatDouble(ea->Num("longestFileIoGapSec"), 2) << " | " << FormatDouble(eb->Num("longestFileIoGapSec"), 2) << " | — |\n\n";
    }

    // 4. Automated Diagnostic Verdict
    out << "## 4. Automated Diagnostic Verdict\n\n";
    if (tMainA > 0 && tMainB > 0) {
        double slowdown = tMainB / tMainA;
        if (slowdown > 1.8) {
            out << "- **Regression confirmed:** `" << tagB << "` was **" << FormatDouble(slowdown, 2) << "x slower** than `" << tagA << "`.\n";
        } else if (slowdown < 0.6) {
            out << "- **Major speedup confirmed:** `" << tagB << "` was **" << FormatDouble(1.0 / slowdown, 2) << "x faster** than `" << tagA << "`!\n";
        } else {
            out << "- Launch times were similar (`" << FormatDouble(tMainA, 1) << "s` vs `" << FormatDouble(tMainB, 1) << "s`).\n";
        }
    }

    if (kPctB > 35.0 && kSecB > kSecA * 2.0) {
        out << "- **[H4 Strong Signal — Kernel Transition / Mitigation Overhead]:** Kernel CPU time jumped significantly ("
            << FormatDouble(kSecA, 1) << "s -> " << FormatDouble(kSecB, 1) << "s, " << FormatDouble(kPctB, 1)
            << "% of total CPU). Check Top StackWalk `[K]` frames, PageFaults/GuardPages, and flipped SpeculationFlags.\n";
    }

    if (pmcBoth) {
        double instRatio = (ea->Num("pmcInstructions") > 0) ? (eb->Num("pmcInstructions") / ea->Num("pmcInstructions")) : 1.0;
        double cpiRatio = (ea->Num("cpi") > 0) ? (eb->Num("cpi") / ea->Num("cpi")) : 1.0;
        double brRatio = (ea->Num("branchMispredictPct") > 0) ? (eb->Num("branchMispredictPct") / ea->Num("branchMispredictPct")) : 1.0;
        double freqRatio = (ea->Num("effectiveFreqRatio") > 0) ? (eb->Num("effectiveFreqRatio") / ea->Num("effectiveFreqRatio")) : 1.0;

        if (instRatio > 2.5 && cpiRatio < 1.8) {
            out << "- **[H1/H2 Strong Signal — Software Loop / Contention / Spinlock]:** Retired instructions grew **"
                << FormatDouble(instRatio, 2) << "x** while CPI barely changed (" << FormatDouble(cpiRatio, 2)
                << "x). The CPU is executing far MORE work (spin-wait / livelock / different code path), NOT running instructions slower.\n";
            out << "  -> **Fixability:** High! Test early affinity masks (`no_smt`, `p_no_smt`, `single`) and inspect top `ACOdyssey.exe` PE sections & custom thread affinities.\n";
        } else if (cpiRatio > 1.8) {
            out << "- **[H3 Strong Signal — Hardware / Microcode Stall]:** CPI jumped **"
                << FormatDouble(cpiRatio, 2) << "x** (" << FormatDouble(ea->Num("cpi"), 2) << " -> " << FormatDouble(eb->Num("cpi"), 2)
                << "). Instructions are stalling inside the core!\n";
            if (brRatio > 1.5) {
                out << "  -> **Branch Misprediction spike (" << FormatDouble(brRatio, 2)
                    << "x):** Directly points to Branch Predictor / `INTEL-SA-01247` / `ITS` / VMProtect indirect jumps under SMT.\n";
            } else {
                out << "  -> Branch mispredicts did NOT explain the CPI spike -> **Run Intel VTune Microarchitecture Exploration** to inspect `MACHINE_CLEARS.SMC`, `SPLIT_LOCK`, and `PAUSE` stalls!\n";
            }
            out << "  -> **Next test:** Run with `--mask ecores` (`0xFF000`) while HT is ON. If E-cores (which lack HT) stay fast, a temporary E-core splash bypass (`--mask ecores --restore-after-splash`) is a viable user-mode fix!\n";
        } else if (freqRatio < 0.7) {
            out << "- **[Frequency / Power Throttling Signal]:** Effective frequency ratio dropped to "
                << FormatDouble(freqRatio, 2) << "x — test `--no-ecoqos` and check power/C-state throttling.\n";
        }
    }

    if (mb->Num("totalUserTimeSec") + mb->Num("totalKernelTimeSec") < std::max(1.0, tMainB) * 0.15 && tMainB > 60.0) {
        out << "- **[Wait / Idle Hang Signal]:** Process consumed very little CPU during the long startup ("
            << FormatDouble(mb->Num("totalUserTimeSec") + mb->Num("totalKernelTimeSec"), 1) << "s CPU over "
            << FormatDouble(tMainB, 1) << "s wall time). Check File I/O silent gap, Ready-Queue wait, and Top `[U]` StackWalk wait calls.\n";
    }

    std::string reportStr = out.str();
    std::cout << "\n" << reportStr << "\n";

    if (!outMarkdownPath.empty()) {
        std::ofstream f(std::filesystem::path(Utf8ToWide(outMarkdownPath)), std::ios::binary | std::ios::trunc);
        if (f) {
            f << reportStr;
            std::cout << "[diff] Saved markdown diff -> " << outMarkdownPath << "\n";
        }
    }
    return true;
}

} // namespace aco
