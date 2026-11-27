// SPDX-License-Identifier: GPL-3.0-or-later
// aco-diag — 4-Stage Windows Hybrid CPU / ETW / PMC Launch Diagnostic Tool
// Copyright (C) 2026 ACO-LaunchFix Contributors
// Licensed under the GNU General Public License v3.0 or later (see LICENSE).

#include "common.h"
#include "sysinfo.h"
#include "pe_info.h"
#include "monitor.h"
#include "etw_wpr.h"
#include "report.h"

#include <atomic>
#include <iostream>
#include <csignal>

namespace {

std::atomic<bool> gStopRequested{ false };

BOOL WINAPI ConsoleCtrlHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
        gStopRequested.store(true);
        std::cout << "\n[signal] Stop requested — cleaning up gracefully (stopping WPR & releasing Job Object)...\n";
        return TRUE;
    }
    return FALSE;
}

void PrintUsage() {
    std::cout << R"(ACO-LaunchFix Diagnostic Suite (Stages 1-4 Unified)
====================================================
Usage:
  aco-diag.exe info [--exe <path>]
      Stage 4 snapshot right now: CPU/HT topology, microcode, BIOS, OS,
      kernel speculation mitigations (STIBP/IBRS/IBPB/BHI/KVA/VBS/HVCI),
      preset affinity masks, and PE sections of ACOdyssey.exe.

  aco-diag.exe run [options]
      Runs full diagnostic capture (Stages 1 + 2 + 3 + 4):
        --tag <name>            Label for this run (e.g. ht_off, ht_on_all, ht_on_ecores)
        --mask <preset|hex>     Affinity mask applied BEFORE game entry point:
                                  all | no_smt | p_no_smt | p_smt | ecores | single | 0x...
        --etw                   Enable WPR/ETW Kernel + Hardware PMC + StackWalk + I/O trace
                                (requires Administrator privileges!)
        --launch <mode>         steam (default: steam://rungameid/812140)
                                wait  (you click Play in Steam/Ubisoft Connect manually)
                                direct (CreateProcess CREATE_SUSPENDED on ACOdyssey.exe)
        --exe <path>            Path to ACOdyssey.exe
                                (default: C:\Program Files (x86)\Steam\steamapps\common\Assassins Creed Odyssey\ACOdyssey.exe)
        --no-ecoqos             Disable Windows EcoQoS (ProcessPowerThrottling=0) on game
        --restore-after-splash  Restore full CPU affinity automatically when main game window opens
        --enforce-affinity      Re-apply requested mask if game overrides ProcessAffinityMask
        --auto-close            Terminate game after post-main-window stabilization (for matrix runs)
        --max-sec <N>           Max monitoring duration in seconds (default: 420)
        --post-main-sec <N>     Seconds to keep recording after main window opens (default: 10)
        --out <dir>             Output root folder (default: .\runs)

  aco-diag.exe matrix [options]
      Guided Stage 2 affinity matrix runner (all -> no_smt -> p_no_smt -> p_smt -> single -> ecores).
      Accepts --prefix <name>, --etw, --launch <mode>, --exe <path>, --no-ecoqos,
      --restore-after-splash, --auto-close, --max-sec <N>, --baseline <run_dir_to_diff>.

  aco-diag.exe parse <trace.etl> [--pid <pid>] [--exe <path>] [--out <dir>]
      Re-parse any existing .etl trace offline into report.json + report.md.

  aco-diag.exe diff <runA_dir_or_json> <runB_dir_or_json> [--out <diff.md>]
      Side-by-side comparison of two runs + automated root-cause verdict.
)";
}

int RunSingleCapture(const aco::SystemSnapshot& sys,
                     const aco::MonitorOptions& monOpts,
                     const std::string& tag,
                     bool enableEtw,
                     const std::string& outRoot,
                     std::string& outRunDir) {
    gStopRequested.store(false);

    std::string runName = aco::CurrentTimestampCompact() + "_" + (tag.empty() ? monOpts.maskName : tag);
    std::string runDir = outRoot + "\\" + runName;
    std::filesystem::create_directories(std::filesystem::path(aco::Utf8ToWide(runDir)));
    outRunDir = runDir;

    aco::DiagnosticReport rep;
    rep.runTag = tag.empty() ? monOpts.maskName : tag;
    rep.runDir = runDir;
    rep.sys = sys;
    rep.pe = aco::ParsePeBinaryInfo(monOpts.exePath);

    std::cout << "\n============================================================\n";
    std::cout << "Starting Diagnostic Run: " << rep.runTag << "\n";
    std::cout << "Output Folder          : " << runDir << "\n";
    std::cout << "HT Status              : " << (sys.topology.htEnabled ? "ON" : "OFF")
              << " (" << sys.topology.logicalCount << " logical CPUs)\n";
    std::cout << "Affinity Mask          : " << monOpts.maskName << " (" << aco::HexU64(monOpts.affinityMask) << ")\n";
    std::cout << "Launch Mode            : " << monOpts.launchMode << "\n";
    std::cout << "ETW / Hardware PMC     : " << (enableEtw ? "ENABLED" : "OFF (add --etw as Admin)") << "\n";
    std::cout << "============================================================\n";

    aco::WprSession wpr;
    std::vector<std::string> activePmcs;
    std::string wprpPath = runDir + "\\aco_profile.wprp";
    std::string etlPath = runDir + "\\trace.etl";

    if (enableEtw) {
        std::string err;
        if (!aco::WriteCustomWprProfile(wprpPath, err)) {
            std::cerr << "[etw error] " << err << "\n";
            rep.etw.enabled = true;
            rep.etw.errorMessage = err;
        } else if (!wpr.Start(wprpPath, activePmcs, err)) {
            std::cerr << "[etw error] " << err << "\n";
            rep.etw.enabled = true;
            rep.etw.errorMessage = err;
        } else {
            rep.etw.enabled = true;
            rep.etw.wprpPath = wprpPath;
        }
    }

    rep.mon = aco::RunGameMonitor(sys, monOpts, gStopRequested);

    if (wpr.IsActive()) {
        std::string err;
        if (wpr.Stop(etlPath, err)) {
            if (rep.mon.gamePid != 0) {
                rep.etw = aco::ParseEtlTrace(etlPath, rep.mon.gamePid, monOpts.targetExeName,
                                             sys.topology, rep.pe, activePmcs);
                rep.etw.wprpPath = wprpPath;
            } else {
                rep.etw.errorMessage = "Game PID was not detected; ETL saved at " + etlPath;
                rep.etw.etlPath = etlPath;
            }
        } else {
            std::cerr << "[etw error] " << err << "\n";
            rep.etw.errorMessage = err;
        }
    }

    std::string saveErr;
    if (aco::SaveDiagnosticReport(rep, saveErr)) {
        std::cout << "\n[done] Saved report:\n"
                  << "  -> " << runDir << "\\report.md\n"
                  << "  -> " << runDir << "\\report.json\n";
        if (rep.etw.traceParsed) {
            std::cout << "  -> " << etlPath << "\n";
        }
    } else {
        std::cerr << "[error] Failed to save report: " << saveErr << "\n";
        return 1;
    }

    return 0;
}

} // namespace

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);
    aco::EnablePrivilege(SE_DEBUG_NAME);

    if (argc < 2) {
        PrintUsage();
        return 0;
    }

    std::string cmd = aco::ToLowerAscii(argv[1]);
    std::string exePath = R"(C:\Program Files (x86)\Steam\steamapps\common\Assassins Creed Odyssey\ACOdyssey.exe)";
    std::string targetExeName = "ACOdyssey.exe";
    std::string outRoot = ".\\runs";

    if (cmd == "-h" || cmd == "--help" || cmd == "help") {
        PrintUsage();
        return 0;
    }

    if (cmd == "info") {
        for (int i = 2; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--exe" && i + 1 < argc) exePath = argv[++i];
        }
        auto sys = aco::CollectSystemSnapshot();
        aco::PrintSystemSnapshot(sys);
        auto pe = aco::ParsePeBinaryInfo(exePath);
        std::cout << "\n--- Target PE Binary ---\n";
        if (pe.valid) {
            std::cout << "Path             : " << pe.path << " (" << (pe.fileSize / (1024 * 1024)) << " MB)\n";
            std::cout << "TimeDateStamp    : " << aco::HexU32(pe.timeDateStamp)
                      << " | EntryRVA=" << aco::HexU32(pe.entryPointRva) << "\n";
            std::cout << "Sections         : ";
            for (size_t i = 0; i < pe.sections.size(); ++i) {
                if (i > 0) std::cout << ", ";
                std::cout << pe.sections[i].name << "(" << aco::HexU32(pe.sections[i].virtualAddress) << ")";
            }
            std::cout << "\n";
        } else {
            std::cout << "Path             : " << exePath << " (not accessible / not found)\n";
        }
        return 0;
    }

    if (cmd == "diff") {
        if (argc < 4) {
            std::cerr << "Usage: aco-diag.exe diff <runA> <runB> [--out <diff.md>]\n";
            return 1;
        }
        std::string a = argv[2], b = argv[3], outMd;
        for (int i = 4; i < argc; ++i) {
            if (std::string(argv[i]) == "--out" && i + 1 < argc) outMd = argv[++i];
        }
        std::string err;
        if (!aco::DiffDiagnosticRuns(a, b, outMd, err)) {
            std::cerr << "[error] " << err << "\n";
            return 1;
        }
        return 0;
    }

    if (cmd == "parse") {
        if (argc < 3) {
            std::cerr << "Usage: aco-diag.exe parse <trace.etl> [--pid <pid>] [--exe <path>] [--out <dir>]\n";
            return 1;
        }
        std::string etlPath = argv[2];
        uint32_t pid = 0;
        std::string tag = "parsed";
        for (int i = 3; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--pid" && i + 1 < argc) pid = (uint32_t)std::stoul(argv[++i]);
            else if (a == "--exe" && i + 1 < argc) exePath = argv[++i];
            else if (a == "--tag" && i + 1 < argc) tag = argv[++i];
            else if (a == "--out" && i + 1 < argc) outRoot = argv[++i];
        }
        auto sys = aco::CollectSystemSnapshot();
        auto pe = aco::ParsePeBinaryInfo(exePath);
        std::vector<std::string> defaultPmcs = {
            "BranchInstructionRetired", "BranchMispredictsRetired", "InstructionsRetiredFixed",
            "LLCMisses", "LLCReference", "UnhaltedCoreCyclesFixed", "UnhaltedReferenceCyclesFixed"
        };
        aco::DiagnosticReport rep;
        rep.runTag = tag;
        rep.runDir = outRoot + "\\" + aco::CurrentTimestampCompact() + "_" + tag;
        rep.sys = sys;
        rep.pe = pe;
        rep.mon.gamePid = pid;
        rep.mon.gameExePath = exePath;
        rep.etw = aco::ParseEtlTrace(etlPath, pid, targetExeName, sys.topology, pe, defaultPmcs);

        std::string err;
        if (!aco::SaveDiagnosticReport(rep, err)) {
            std::cerr << "[error] " << err << "\n";
            return 1;
        }
        std::cout << "[done] Saved parsed report -> " << rep.runDir << "\\report.md\n";
        return 0;
    }

    if (cmd == "run" || cmd == "matrix") {
        aco::MonitorOptions opts;
        opts.exePath = exePath;
        opts.targetExeName = targetExeName;
        std::string tag;
        std::string maskSpec = "all";
        std::string baselineDir;
        bool enableEtw = false;

        for (int i = 2; i < argc; ++i) {
            std::string a = argv[i];
            if ((a == "--tag" || a == "--prefix") && i + 1 < argc) tag = argv[++i];
            else if (a == "--mask" && i + 1 < argc) maskSpec = argv[++i];
            else if (a == "--etw") enableEtw = true;
            else if (a == "--launch" && i + 1 < argc) opts.launchMode = aco::ToLowerAscii(argv[++i]);
            else if (a == "--exe" && i + 1 < argc) {
                opts.exePath = argv[++i];
                opts.targetExeName = std::filesystem::path(aco::Utf8ToWide(opts.exePath)).filename().string();
            }
            else if (a == "--no-ecoqos") opts.disableEcoQos = true;
            else if (a == "--restore-after-splash") opts.restoreAfterSplash = true;
            else if (a == "--enforce-affinity") opts.enforceAffinity = true;
            else if (a == "--auto-close") opts.autoCloseGame = true;
            else if (a == "--max-sec" && i + 1 < argc) opts.maxMonitorSec = std::stod(argv[++i]);
            else if (a == "--post-main-sec" && i + 1 < argc) opts.postMainWindowSec = std::stod(argv[++i]);
            else if (a == "--out" && i + 1 < argc) outRoot = argv[++i];
            else if (a == "--baseline" && i + 1 < argc) baselineDir = argv[++i];
        }

        auto sys = aco::CollectSystemSnapshot();

        if (cmd == "run") {
            std::string err;
            if (!aco::ResolveAffinityMask(sys.topology, maskSpec, opts.affinityMask, opts.maskName, err)) {
                std::cerr << "[error] " << err << "\n";
                return 1;
            }
            std::string runDir;
            int rc = RunSingleCapture(sys, opts, tag, enableEtw, outRoot, runDir);
            if (rc == 0 && !baselineDir.empty()) {
                std::string derr;
                aco::DiffDiagnosticRuns(baselineDir, runDir, runDir + "\\diff_vs_baseline.md", derr);
            }
            return rc;
        }

        // Guided matrix mode
        std::vector<std::string> presets = { "all", "no_smt", "p_no_smt", "p_smt", "single" };
        if (sys.topology.maskECores != 0) presets.push_back("ecores");

        std::string prefix = tag.empty() ? (sys.topology.htEnabled ? "ht_on" : "ht_off") : tag;
        std::vector<std::string> completedDirs;

        std::cout << "=== Guided Stage 2 Affinity Matrix (" << presets.size() << " presets) ===\n";
        for (size_t idx = 0; idx < presets.size(); ++idx) {
            const auto& p = presets[idx];
            std::string err;
            if (!aco::ResolveAffinityMask(sys.topology, p, opts.affinityMask, opts.maskName, err)) continue;

            std::cout << "\n[" << (idx + 1) << "/" << presets.size() << "] Next preset: '" << p
                      << "' (" << aco::HexU64(opts.affinityMask)
                      << "). Make sure AC Odyssey is closed.\n"
                      << "Press ENTER to run, 's' + ENTER to skip, or 'q' + ENTER to quit: ";
            std::string ans;
            std::getline(std::cin, ans);
            if (!ans.empty() && (ans[0] == 'q' || ans[0] == 'Q')) break;
            if (!ans.empty() && (ans[0] == 's' || ans[0] == 'S')) continue;

            std::string runDir;
            int rc = RunSingleCapture(sys, opts, prefix + "_" + p, enableEtw, outRoot, runDir);
            if (rc == 0) {
                completedDirs.push_back(runDir);
                if (!baselineDir.empty()) {
                    std::string derr;
                    aco::DiffDiagnosticRuns(baselineDir, runDir, runDir + "\\diff_vs_baseline.md", derr);
                }
            }
        }

        std::cout << "\n=== Matrix Complete (" << completedDirs.size() << " runs saved) ===\n";
        for (const auto& d : completedDirs) std::cout << "  - " << d << "\n";
        return 0;
    }

    std::cerr << "Unknown command: " << cmd << "\n";
    PrintUsage();
    return 1;
}
