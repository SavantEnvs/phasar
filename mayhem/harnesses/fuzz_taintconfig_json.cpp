// Taint configuration (phasar-cli --analysis-config) -> parseTaintConfigOrNull (nlohmann parse +
// JSON-schema validation) -> LLVMTaintConfig(IRDB, Config) over a fixed module -> per-instruction
// source/sink/sanitizer queries. The loader is path-based, so the input is written to a temp file.
#include "json_common.h"

#include "phasar/PhasarLLVM/TaintConfig/LLVMTaintConfig.h"
#include "phasar/PhasarLLVM/TaintConfig/TaintConfigBase.h"

#include "llvm/IR/InstIterator.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

static std::string writeTemp(const uint8_t *Data, size_t Size) {
  const char *Dir = getenv("TMPDIR");
  std::string Path = std::string(Dir && *Dir ? Dir : "/tmp") + "/phasar-taint-XXXXXX";
  int Fd = mkstemp(Path.data());
  if (Fd < 0) {
    return {};
  }
  size_t Off = 0;
  while (Off < Size) {
    ssize_t N = write(Fd, Data + Off, Size - Off);
    if (N <= 0) {
      break;
    }
    Off += size_t(N);
  }
  close(Fd);
  return Path;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  auto &IRDB = phasar_fuzz::fixedIRDB();
  std::string Path = writeTemp(Data, Size);
  if (Path.empty()) {
    return 0;
  }
  auto Config = psr::parseTaintConfigOrNull(Path);
  unlink(Path.c_str());
  if (!Config) {
    return -1;
  }
  psr::LLVMTaintConfig TC(IRDB, *Config);
  for (const llvm::Function *F : IRDB.getAllFunctions()) {
    for (const llvm::Instruction &I : llvm::instructions(F)) {
      (void)TC.isSource(&I);
      (void)TC.isSink(&I);
      const llvm::Function *Callee = nullptr;
      if (const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
        Callee = CB->getCalledFunction();
      }
      TC.forAllGeneratedValuesAt(&I, Callee, [](const llvm::Value *) {});
      TC.forAllLeakCandidatesAt(&I, Callee, [](const llvm::Value *) {});
      TC.forAllSanitizedValuesAt(&I, Callee, [](const llvm::Value *) {});
    }
  }
  TC.print(llvm::nulls());
  return 0;
}
