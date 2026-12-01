// IR module -> DIBasedTypeHierarchy + LLVMAliasSet + LLVMBasedICFG; the first byte selects the
// call-graph algorithm (NORESOLVE/CHA/RTA/DTA/VTA/OTF/...), the rest is the module.
#include "common.h"

#include "phasar/ControlFlow/CallGraphAnalysisType.h"
#include "phasar/PhasarLLVM/ControlFlow/LLVMBasedICFG.h"
#include "phasar/PhasarLLVM/Pointer/LLVMAliasSet.h"
#include "phasar/PhasarLLVM/TypeHierarchy/DIBasedTypeHierarchy.h"

#include "llvm/Support/raw_ostream.h"

#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size < 1) {
    return -1;
  }
  static const psr::CallGraphAnalysisType Types[] = {
#define CALL_GRAPH_ANALYSIS_TYPE(NAME, CMDFLAG, DESC) psr::CallGraphAnalysisType::NAME,
#include "phasar/ControlFlow/CallGraphAnalysisType.def"
  };
  constexpr size_t NumTypes = sizeof(Types) / sizeof(Types[0]);

  auto CGType = Types[Data[0] % NumTypes];
  auto IRDB = phasar_fuzz::parseIR(Data + 1, Size - 1);
  if (!IRDB) {
    return -1;
  }
  psr::DIBasedTypeHierarchy TH(*IRDB);
  psr::LLVMAliasSet AS(&*IRDB);
  std::string Entry = IRDB->getFunctionDefinition("main") ? "main" : "__ALL__";
  psr::LLVMBasedICFG ICFG(&*IRDB, CGType, {Entry}, &TH, &AS);
  ICFG.printAsJson(llvm::nulls());
  (void)ICFG.exportICFGAsJson(/*WithSourceCodeInfo=*/true);
  TH.printAsJson(llvm::nulls());
  return 0;
}
