// Persisted type hierarchy / vtables (the JSON DIBasedTypeHierarchy::printAsJson and
// LLVMVFTable::printAsJson write) -> DIBasedTypeHierarchyData::loadJsonString /
// LLVMVFTableData::loadJsonString, then re-serialization. The first byte picks the loader.
// Loader-only on purpose: DIBasedTypeHierarchy(&IRDB, Data) resolves every type name through the
// module's debug info and report_fatal_error()s ("DIType doesn't exist") on a name it lacks, so
// without a C++ debug-info module it would abort on every input that names a type.
#include "json_common.h"

#include "phasar/PhasarLLVM/TypeHierarchy/DIBasedTypeHierarchyData.h"
#include "phasar/PhasarLLVM/TypeHierarchy/LLVMVFTableData.h"

#include "llvm/Support/raw_ostream.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size < 1) {
    return -1;
  }
  llvm::StringRef Json(reinterpret_cast<const char *>(Data + 1), Size - 1);
  try {
    if (Data[0] & 1) {
      auto VFT = psr::LLVMVFTableData::loadJsonString(Json);
      VFT.printAsJson(llvm::nulls());
    } else {
      auto THData = psr::DIBasedTypeHierarchyData::loadJsonString(Json);
      THData.printAsJson(llvm::nulls());
    }
  } catch (const nlohmann::json::exception &) {
    // malformed / wrongly-typed JSON: nlohmann's documented error path, not a bug
    return -1;
  }
  return 0;
}
