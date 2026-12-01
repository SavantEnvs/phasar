// IR module (.ll/.bc) -> LLVMProjectIRDB -> LLVMAliasSet (eager, CFL-Anders) -> queries + JSON.
// Reaches lib/PhasarLLVM/Pointer/LLVMAliasSet.cpp (ex LLVMPointsToSet, upstream fix b834bd2).
#include "common.h"

#include "phasar/PhasarLLVM/Pointer/LLVMAliasSet.h"

#include "llvm/IR/InstIterator.h"
#include "llvm/Support/raw_ostream.h"

#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  auto IRDB = phasar_fuzz::parseIR(Data, Size);
  if (!IRDB) {
    return -1;
  }
  psr::LLVMAliasSet AS(&*IRDB, /*UseLazyEvaluation=*/false);
  std::vector<const llvm::Value *> Ptrs;
  for (const llvm::Function *F : IRDB->getAllFunctions()) {
    for (const llvm::Instruction &I : llvm::instructions(F)) {
      if (I.getType()->isPointerTy()) {
        Ptrs.push_back(&I);
      }
    }
  }
  for (size_t Idx = 0; Idx < Ptrs.size(); ++Idx) {
    (void)AS.getAliasSet(Ptrs[Idx]);
    (void)AS.getReachableAllocationSites(Ptrs[Idx]);
    if (Idx + 1 < Ptrs.size()) {
      (void)AS.alias(Ptrs[Idx], Ptrs[Idx + 1]);
    }
  }
  AS.printAsJson(llvm::nulls());
  return 0;
}
