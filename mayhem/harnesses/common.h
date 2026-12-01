// Shared helpers for the PhASAR fuzz harnesses (mayhem/ layer, not upstream code).
#pragma once
#include "phasar/PhasarLLVM/DB/LLVMProjectIRDB.h"

#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/MemoryBuffer.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>

namespace phasar_fuzz {

// A small fixed module (LLVM >= 15 opaque pointers): heap object reached through a stack slot
// and a global, an indirect call through a function pointer, and source()/sink() calls.
inline constexpr const char *FixedIR = R"IR(
@gp = global ptr null
declare ptr @malloc(i64)
declare void @free(ptr)
declare i32 @source()
declare void @sink(i32)
define internal i32 @inc(i32 %x) {
  %r = add i32 %x, 1
  ret i32 %r
}
define internal i32 @dec(i32 %x) {
  %r = sub i32 %x, 1
  ret i32 %r
}
define i32 @apply(ptr %fp, i32 %v) {
  %r = call i32 %fp(i32 %v)
  ret i32 %r
}
define i32 @main() {
entry:
  %a = alloca ptr
  %m = call ptr @malloc(i64 4)
  store ptr %m, ptr %a
  store ptr %m, ptr @gp
  %l = load ptr, ptr %a
  %s = call i32 @source()
  store i32 %s, ptr %l
  %v = load i32, ptr %m
  %r1 = call i32 @apply(ptr @inc, i32 %v)
  %r2 = call i32 @apply(ptr @dec, i32 %r1)
  call void @sink(i32 %r2)
  call void @free(ptr %m)
  ret i32 0
}
)IR";

// Parses + verifies IR (textual .ll or bitcode) via PhASAR's own non-exiting loader.
// Returns nullopt when LLVM rejects the module (invalid input, not a bug).
// The bytes are copied into a MemoryBuffer first: LLVM's .ll lexer relies on the MemoryBuffer
// invariant Buffer[Size] == '\0', which libFuzzer's input does not satisfy. PhASAR's own path
// (getParsedIRModuleOrErr(const Twine &) -> MemoryBuffer::getFile) always has the terminator.
// The buffer is kept alive until the next parse (by then the caller has dropped the previous
// module); it is replaced, never read, across inputs.
inline std::optional<psr::LLVMProjectIRDB> parseIR(const uint8_t *Data, size_t Size) {
  static std::unique_ptr<llvm::MemoryBuffer> LastBuf;
  auto Ctx = std::make_unique<llvm::LLVMContext>();
  LastBuf = llvm::MemoryBuffer::getMemBufferCopy(
      llvm::StringRef(reinterpret_cast<const char *>(Data), Size), "fuzz-input");
  auto ModOrErr = psr::LLVMProjectIRDB::getParsedIRModuleOrErr(LastBuf->getMemBufferRef(), *Ctx);
  if (!ModOrErr) {
    return std::nullopt;
  }
  psr::LLVMProjectIRDB IRDB(std::move(*ModOrErr), std::move(Ctx));
  if (!IRDB.isValid()) {
    return std::nullopt;
  }
  return std::optional<psr::LLVMProjectIRDB>(std::move(IRDB));
}

inline std::optional<psr::LLVMProjectIRDB> parseFixedIR() {
  llvm::StringRef S(FixedIR);
  return parseIR(reinterpret_cast<const uint8_t *>(S.data()), S.size());
}

} // namespace phasar_fuzz
