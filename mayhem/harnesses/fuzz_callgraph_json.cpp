// Persisted call graph (phasar-cli --load-cg-from-json) -> CallGraphData::loadJsonString ->
// LLVMBasedICFG(&IRDB, Data) over a fixed module, then caller/callee walks + re-serialization.
#include "json_common.h"

#include "phasar/ControlFlow/CallGraphData.h"
#include "phasar/PhasarLLVM/ControlFlow/LLVMBasedICFG.h"

#include "llvm/IR/InstIterator.h"
#include "llvm/Support/raw_ostream.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  auto &IRDB = phasar_fuzz::fixedIRDB();
  llvm::StringRef Json(reinterpret_cast<const char *>(Data), Size);
  try {
    auto CGData = psr::CallGraphData::loadJsonString(Json);
    psr::LLVMBasedICFG ICFG(&IRDB, CGData);
    for (const llvm::Function *F : IRDB.getAllFunctions()) {
      for (const auto *CS : ICFG.getCallersOf(F)) {
        (void)CS;
      }
      for (const llvm::Instruction &I : llvm::instructions(F)) {
        if (llvm::isa<llvm::CallBase>(I)) {
          for (const auto *Callee : ICFG.getCalleesOfCallAt(&I)) {
            (void)Callee;
          }
        }
      }
    }
    ICFG.printAsJson(llvm::nulls());
  } catch (const nlohmann::json::exception &) {
    return -1;
  }
  return 0;
}
