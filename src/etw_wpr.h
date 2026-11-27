#pragma once
#include "common.h"

namespace aco {

// Generates our custom .wprp XML profile (with 3 fallback profiles: Full 7-PMC, Basic 4-PMC, No-PMC)
bool WriteCustomWprProfile(const std::string& wprpPath, std::string& outErr);

// RAII / controller for an active WPR tracing session
class WprSession {
public:
    ~WprSession();

    // Starts wpr.exe recording into file mode. Automatically falls back if PMC counters are restricted.
    bool Start(const std::string& wprpPath, std::vector<std::string>& outActivePmcNames, std::string& outErr);

    // Stops recording and writes the .etl file to etlPath.
    bool Stop(const std::string& etlPath, std::string& outErr);

    // Cancels recording without saving (e.g., on error/abort).
    void Cancel();

    bool IsActive() const { return active_; }
    const std::string& ActiveProfileName() const { return activeProfile_; }

private:
    bool active_ = false;
    std::string activeProfile_;
};

// Parses an .etl trace natively via OpenTraceW / ProcessTrace.
// If targetPid == 0, attempts to auto-locate PID matching targetExeName (e.g. "ACOdyssey.exe").
EtwSummary ParseEtlTrace(
    const std::string& etlPath,
    uint32_t targetPid,
    const std::string& targetExeName,
    const CpuTopologyInfo& topo,
    const PeBinaryInfo& gamePe,
    const std::vector<std::string>& expectedPmcCounters);

} // namespace aco
