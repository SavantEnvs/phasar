#!/usr/bin/env bash
# mayhem/test.sh — run the known-answer PhASAR selftest built by mayhem/build.sh (alias results,
# call-graph resolution of a function pointer, JSON round trips, taint-config semantics) and
# report per-check PASS/FAIL counts as CTRF.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

BIN="$SRC/phasar_selftest"
[ -x "$BIN" ] || { echo "missing $BIN — run mayhem/build.sh" >&2; emit_ctrf phasar-selftest 0 1; exit 1; }
OUT=$("$BIN" 2>&1); RC=$?
echo "$OUT"
EXPECTED=14
passed=$(grep -c '^PASS ' <<<"$OUT")
failed=$(grep -c '^FAIL ' <<<"$OUT")
grep -q '^SELFTEST OK failed=0$' <<<"$OUT" || failed=$((failed + 1))
[ "$RC" -eq 0 ] || failed=$((failed + 1))
[ $((passed + failed)) -ge "$EXPECTED" ] || failed=$((failed + EXPECTED - passed - failed))
emit_ctrf phasar-selftest "$passed" "$failed"
