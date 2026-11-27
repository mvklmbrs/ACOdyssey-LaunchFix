#pragma once
#include "common.h"
#include <atomic>
#include <functional>

namespace aco {

struct MonitorOptions {
    std::string exePath = R"(C:\Program Files (x86)\Steam\steamapps\common\Assassins Creed Odyssey\ACOdyssey.exe)";
    std::string targetExeName = "ACOdyssey.exe";
    std::string launchMode = "steam"; // "steam", "wait", "direct"
    uint32_t steamAppId = 812140;

    std::string maskName = "all";
    uint64_t affinityMask = 0;
    bool disableEcoQos = false;
    bool restoreAfterSplash = false;
    bool enforceAffinity = false;
    bool autoCloseGame = false;

    double waitGameTimeoutSec = 120.0;
    double maxMonitorSec = 420.0;   // 7 minutes max by default
    double postMainWindowSec = 10.0; // keep recording 10s after main window opens
};

// Runs Stage 1 + Stage 2:
// - Sets up early affinity (Job Object on upc.exe or CREATE_SUSPENDED)
// - Launches or waits for ACOdyssey.exe
// - Monitors live User/Kernel CPU, PageFaults, ContextSwitches, Threads, Affinity Drift, Splash->Main Window
// - Calls onStopRequested check so Ctrl+C cleanly stops monitoring & WPR
MonitorSummary RunGameMonitor(
    const SystemSnapshot& sys,
    const MonitorOptions& opts,
    std::atomic<bool>& gStopFlag,
    const std::function<void(uint32_t pid)>& onGameDetected = nullptr);

} // namespace aco
