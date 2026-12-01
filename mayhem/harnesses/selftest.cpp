// Known-answer checks over PhASAR's alias, call-graph, (de)serialization and taint-config APIs on
// the fixed module. Prints "PASS <name>" / "FAIL <name>" per check; mayhem/test.sh counts them.
// With `--emit-seeds <dir>` it also writes the JSON the harness seeds were generated from.
#include "json_common.h"

#include "phasar/ControlFlow/CallGraphData.h"
#include "phasar/PhasarLLVM/ControlFlow/LLVMBasedICFG.h"
#include "phasar/PhasarLLVM/Pointer/LLVMAliasSet.h"
#include "phasar/PhasarLLVM/Pointer/LLVMAliasSetData.h"
#include "phasar/PhasarLLVM/TaintConfig/LLVMTaintConfig.h"
#include "phasar/PhasarLLVM/TaintConfig/TaintConfigBase.h"
#include "phasar/PhasarLLVM/TypeHierarchy/DIBasedTypeHierarchy.h"

#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdio>
#include <fstream>
#include <set>
#include <string>

static int Failed = 0;
static void check(bool Ok, const char *Name) {
  std::printf("%s %s\n", Ok ? "PASS" : "FAIL", Name);
  Failed += !Ok;
}

static const llvm::Value *named(const llvm::Function *F, llvm::StringRef N) {
  for (const auto &I : llvm::instructions(F)) {
    if (I.getName() == N) {
      return &I;
    }
  }
  return nullptr;
}

static std::set<std::string> calleesAtIndirect(const psr::LLVMBasedICFG &ICFG,
                                               const llvm::Function *Apply) {
  std::set<std::string> Out;
  for (const auto &I : llvm::instructions(Apply)) {
    if (const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I); CB && CB->isIndirectCall()) {
      for (const auto *F : ICFG.getCalleesOfCallAt(&I)) {
        Out.insert(F->getName().str());
      }
    }
  }
  return Out;
}

int main(int Argc, char **Argv) {
  auto &IRDB = phasar_fuzz::fixedIRDB();
  const auto *Main = IRDB.getFunctionDefinition("main");
  const auto *Apply = IRDB.getFunctionDefinition("apply");
  check(Main && Apply, "irdb_functions");
  if (!Main || !Apply) {
    return 1;
  }
  const auto *M = named(Main, "m"), *L = named(Main, "l"), *A = named(Main, "a");

  psr::LLVMAliasSet AS(&IRDB, /*UseLazyEvaluation=*/false);
  check(AS.alias(M, L) != psr::AliasResult::NoAlias, "alias_heap_via_stackslot");
  check(AS.alias(M, A) == psr::AliasResult::NoAlias, "noalias_heap_vs_stackslot");
  auto MSet = AS.getAliasSet(M);
  check(MSet && MSet->count(L) && !MSet->count(A), "aliasset_contents");

  std::string PtaJson;
  {
    llvm::raw_string_ostream OS(PtaJson);
    AS.printAsJson(OS);
  }
  psr::LLVMAliasSet AS2(&IRDB, psr::LLVMAliasSetData::loadJsonString(PtaJson));
  check(AS2.alias(M, L) != psr::AliasResult::NoAlias &&
            AS2.alias(M, A) == psr::AliasResult::NoAlias,
        "aliasset_json_roundtrip");

  psr::DIBasedTypeHierarchy TH(IRDB);
  psr::LLVMBasedICFG Nores(&IRDB, psr::CallGraphAnalysisType::NORESOLVE, {"main"}, &TH, &AS);
  check(calleesAtIndirect(Nores, Apply).empty(), "cg_noresolve_indirect_empty");
  psr::LLVMBasedICFG Otf(&IRDB, psr::CallGraphAnalysisType::OTF, {"main"}, &TH, &AS);
  auto OtfCallees = calleesAtIndirect(Otf, Apply);
  check(OtfCallees == std::set<std::string>{"inc", "dec"}, "cg_otf_resolves_fnptr");
  check(Otf.getCallersOf(Apply).size() == 2, "cg_callers_of_apply");

  std::string CgJson;
  {
    llvm::raw_string_ostream OS(CgJson);
    Otf.printAsJson(OS);
  }
  psr::LLVMBasedICFG Loaded(&IRDB, psr::CallGraphData::loadJsonString(CgJson));
  check(calleesAtIndirect(Loaded, Apply) == OtfCallees, "cg_json_roundtrip");

  // Taint config: source() generates its return value, sink() leaks its argument.
  const char *TaintJson = R"({"name":"selftest","version":1.0,"functions":[
      {"name":"source","ret":"source"},{"name":"sink","params":{"sink":[0]}}]})";
  std::string TPath = std::string(std::getenv("TMPDIR") ? std::getenv("TMPDIR") : "/tmp") +
                      "/phasar-selftest-taint.json";
  { std::ofstream(TPath) << TaintJson; }
  auto TCData = psr::parseTaintConfigOrNull(TPath);
  check(TCData.has_value(), "taintconfig_parse_valid");
  if (TCData) {
    psr::LLVMTaintConfig TC(IRDB, *TCData);
    const auto *S = named(Main, "s");
    check(S && TC.isSource(S), "taintconfig_source_ret");
    check(!TC.isSource(M), "taintconfig_nonsource");
    bool SinkLeaks = false;
    for (const auto &I : llvm::instructions(Main)) {
      if (const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I);
          CB && CB->getCalledFunction() && CB->getCalledFunction()->getName() == "sink") {
        TC.forAllLeakCandidatesAt(&I, CB->getCalledFunction(), [&](const llvm::Value *V) {
          SinkLeaks |= V == named(Main, "r2");
        });
      }
    }
    check(SinkLeaks, "taintconfig_sink_param");
  }
  { std::ofstream(TPath) << R"({"name":"bad","version":1.0,"functions":[{"name":7}]})"; }
  check(!psr::parseTaintConfigOrNull(TPath).has_value(), "taintconfig_schema_rejects");
  std::remove(TPath.c_str());

  if (Argc == 3 && std::string(Argv[1]) == "--emit-seeds") {
    std::string D = Argv[2];
    std::ofstream(D + "/pta.json") << PtaJson;
    std::ofstream(D + "/cg.json") << CgJson;
    std::ofstream(D + "/taint.json") << TaintJson;
    std::ofstream(D + "/fixed.ll") << phasar_fuzz::FixedIR;
  }
  std::printf("SELFTEST %s failed=%d\n", Failed ? "FAILED" : "OK", Failed);
  return Failed ? 1 : 0;
}
