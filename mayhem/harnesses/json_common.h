#pragma once
#include "common.h"

#include "nlohmann/json.hpp"

#include <cstdlib>

namespace phasar_fuzz {
// The fixed module every JSON harness deserializes against; built once and only read afterwards.
inline psr::LLVMProjectIRDB &fixedIRDB() {
  static auto IRDB = parseFixedIR();
  if (!IRDB) {
    abort(); // the embedded module is valid; failing here is a harness bug
  }
  return *IRDB;
}
} // namespace phasar_fuzz
