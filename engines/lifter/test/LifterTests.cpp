// Minimal self-contained test harness for the lifter (no gtest dependency).
#include "meru_lifter/Lifter.hpp"

#include <cstdio>
#include <vector>

using namespace meru::lifter;

static int g_failures = 0;

#define CHECK(cond)                                                      \
  do {                                                                   \
    if (!(cond)) {                                                       \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      ++g_failures;                                                      \
    }                                                                    \
  } while (0)

// A tiny synthetic function: xor eax,eax ; ret
static std::vector<std::uint8_t> tiny_func() {
  return {0x31, 0xC0, 0xC3};
}

static void test_lift_buffer_ok() {
  LiftOptions opts;
  opts.entry_va = 0x140001000;
  LiftResult r = lift_buffer(tiny_func(), 0x140001000, opts);
  CHECK(r.ok);
  CHECK(r.instructions_lifted >= 1);
  CHECK(r.basic_blocks >= 1);
  CHECK(r.ir_hash != 0);
  CHECK(r.devirtualized);
}

static void test_empty_buffer_fails() {
  LiftOptions opts;
  LiftResult r = lift_buffer({}, 0, opts);
  CHECK(!r.ok);
  CHECK(!r.error.empty());
}

static void test_determinism() {
  LiftOptions opts;
  opts.entry_va = 0x1000;
  LiftResult a = lift_buffer(tiny_func(), 0x1000, opts);
  LiftResult b = lift_buffer(tiny_func(), 0x1000, opts);
  CHECK(a.ir_hash == b.ir_hash);  // deterministic IR summary hash
}

static void test_hash_only_mode() {
  LiftOptions opts;
  opts.emit_ir_text = false;
  LiftResult r = lift_buffer(tiny_func(), 0x1000, opts);
  CHECK(r.ok);
  CHECK(r.ir_text.empty());
  CHECK(r.ir_hash != 0);
}

int main() {
  test_lift_buffer_ok();
  test_empty_buffer_fails();
  test_determinism();
  test_hash_only_mode();
  if (g_failures == 0) {
    std::printf("meru_lifter_tests: all passed\n");
    return 0;
  }
  std::fprintf(stderr, "meru_lifter_tests: %d failure(s)\n", g_failures);
  return 1;
}
