// IR module -> LLVMAliasSet + LLVMBasedICFG(OTF) -> PhASAR's IFDS/IDE solvers (phasar-cli -D):
// IDELinearConstantAnalysis and IFDSTaintAnalysis (sources: calls to @source, sinks: arguments of
// calls to @sink) from "main", then the results are dumped. Same IR input format as fuzz_alias_ir.
#include "common.h"

#include "phasar/ControlFlow/CallGraphAnalysisType.h"
#include "phasar/DataFlow/IfdsIde/Solver/IDESolver.h"
#include "phasar/DataFlow/IfdsIde/Solver/IFDSSolver.h"
#include "phasar/PhasarLLVM/ControlFlow/LLVMBasedICFG.h"
#include "phasar/PhasarLLVM/DataFlow/IfdsIde/Problems/IDELinearConstantAnalysis.h"
#include "phasar/PhasarLLVM/DataFlow/IfdsIde/Problems/IFDSTaintAnalysis.h"
#include "phasar/PhasarLLVM/Pointer/LLVMAliasSet.h"
#include "phasar/PhasarLLVM/TaintConfig/LLVMTaintConfig.h"

#include "llvm/IR/InstrTypes.h"
#include "llvm/Support/raw_ostream.h"

#include <set>

static const llvm::Function *calleeNamed(const llvm::Instruction *I, llvm::StringRef Name) {
  const auto *CB = llvm::dyn_cast<llvm::CallBase>(I);
  if (!CB) {
    return nullptr;
  }
  const auto *F = CB->getCalledFunction();
  return F && F->getName() == Name ? F : nullptr;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  auto IRDB = phasar_fuzz::parseIR(Data, Size);
  if (!IRDB) {
    return -1;
  }
  // The solvers' entry points must be function definitions in the module (phasar-cli checks
  // this the same way before running an analysis: "does not contain a 'main' function").
  if (!IRDB->getFunctionDefinition("main")) {
    return -1;
  }
  psr::LLVMAliasSet AS(&*IRDB);
  psr::LLVMBasedICFG ICFG(&*IRDB, psr::CallGraphAnalysisType::OTF, {"main"}, nullptr, &AS);

  psr::IDELinearConstantAnalysis LCA(&*IRDB, &ICFG, {"main"});
  auto LCAResults = psr::solveIDEProblem(LCA, ICFG);
  LCAResults.dumpResults(ICFG, llvm::nulls());

  psr::LLVMTaintConfig TC(
      [](const llvm::Instruction *I) {
        std::set<const llvm::Value *> Ret;
        if (calleeNamed(I, "source")) {
          Ret.insert(I);
        }
        return Ret;
      },
      [](const llvm::Instruction *I) {
        std::set<const llvm::Value *> Ret;
        if (calleeNamed(I, "sink")) {
          for (const auto &Arg : llvm::cast<llvm::CallBase>(I)->args()) {
            Ret.insert(Arg.get());
          }
        }
        return Ret;
      });
  psr::IFDSTaintAnalysis Taint(&*IRDB, &AS, &TC, {"main"});
  auto TaintResults = psr::solveIFDSProblem(Taint, ICFG);
  TaintResults.dumpResults(ICFG, llvm::nulls());
  (void)Taint.Leaks.size();
  return 0;
}
