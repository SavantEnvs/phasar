// Persisted alias sets (phasar-cli --load-pta-from-json) -> LLVMAliasSetData::loadJsonString ->
// LLVMAliasSet(&IRDB, Data) over a fixed module, then queries + re-serialization.
#include "json_common.h"

#include "phasar/PhasarLLVM/Pointer/LLVMAliasSet.h"
#include "phasar/PhasarLLVM/Pointer/LLVMAliasSetData.h"

#include "llvm/IR/InstIterator.h"
#include "llvm/Support/raw_ostream.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  auto &IRDB = phasar_fuzz::fixedIRDB();
  llvm::StringRef Json(reinterpret_cast<const char *>(Data), Size);
  try {
    auto PTSData = psr::LLVMAliasSetData::loadJsonString(Json);
    psr::LLVMAliasSet AS(&IRDB, PTSData);
    for (const llvm::Function *F : IRDB.getAllFunctions()) {
      for (const llvm::Instruction &I : llvm::instructions(F)) {
        if (I.getType()->isPointerTy()) {
          (void)AS.getAliasSet(&I);
        }
      }
    }
    AS.printAsJson(llvm::nulls());
  } catch (const nlohmann::json::exception &) {
    // malformed / wrongly-typed JSON: nlohmann's documented error path, not a bug
    return -1;
  }
  return 0;
}
