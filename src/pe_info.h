#pragma once
#include "common.h"

namespace aco {

// Parses PE headers & sections of ACOdyssey.exe on disk (read-only, zero modification)
PeBinaryInfo ParsePeBinaryInfo(const std::string& exePath);

} // namespace aco
