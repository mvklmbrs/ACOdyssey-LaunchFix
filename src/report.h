#pragma once
#include "common.h"

namespace aco {

// Writes report.json and report.md into rep.runDir
bool SaveDiagnosticReport(const DiagnosticReport& rep, std::string& outErr);

// Compares two saved runs (either folder paths containing report.json or direct report.json paths).
// Prints side-by-side comparison + automated diagnostic verdict, and optionally saves markdown diff.
bool DiffDiagnosticRuns(const std::string& pathA, const std::string& pathB,
                        const std::string& outMarkdownPath, std::string& outErr);

} // namespace aco
