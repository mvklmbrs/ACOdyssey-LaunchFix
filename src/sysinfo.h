#pragma once
#include "common.h"

namespace aco {

// Collects full Stage 4 system snapshot (CPU, topology, BIOS, microcode, OS, mitigations, VBS, power)
SystemSnapshot CollectSystemSnapshot();

// Parses a mask preset ("all", "no_smt", "p_no_smt", "p_smt", "ecores", "single") or hex ("0xFF555")
bool ResolveAffinityMask(const CpuTopologyInfo& topo, const std::string& spec,
                         uint64_t& outMask, std::string& outResolvedName, std::string& outErr);

// Pretty-prints system snapshot to stdout
void PrintSystemSnapshot(const SystemSnapshot& sys);

} // namespace aco
