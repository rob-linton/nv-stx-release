// S0.9 task 4: the UCX process-pin verifier's checks (src/process_pins.cpp), in every build configuration, with
// injected environments and files; the process-state checks run against this test process itself. The path through
// the real library (NVSTX_UCX_NIXL=ON, UCX loaded) is tests/pins_ctx_test.c. Each refusal is paired with the allowed
// case on the same path. A run with zero cases exits 2 (NO DATA).
#include <signal.h>

#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>

#include "process_pins.hpp"

namespace nvstx::pins {
// The table the library compiles in comes from vendor-pins.toml (process_pins_table.cpp, NVSTX_UCX_NIXL builds);
// this executable carries its own, so the checks are tested in builds without UCX.
const Pin *table(size_t *n) noexcept {
  static const Pin kTest[] = {{"UCX_HANDLE_ERRORS", "none"}, {"UCX_ERROR_SIGNALS", ""}};
  *n = 2;
  return kTest;
}
}  // namespace nvstx::pins

namespace {

int g_cases = 0;
int g_failures = 0;

#define CHECK(cond)                                              \
  do {                                                           \
    ++g_cases;                                                   \
    if (!(cond)) {                                               \
      ++g_failures;                                              \
      std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); \
    }                                                            \
  } while (0)

using nvstx::pins::Pin;
using nvstx::pins::Verdict;

std::map<std::string, std::string> g_env;
std::set<std::string> g_files;

const char *fake_getenv(const char *name) {
  const auto it = g_env.find(name);
  return it == g_env.end() ? nullptr : it->second.c_str();
}
bool fake_exists(const char *path) { return g_files.count(path) != 0; }

bool refused_with(const Verdict &v, const char *text) { return !v.ok && std::strstr(v.text, text) != nullptr; }

const Pin kPins[] = {{"UCX_HANDLE_ERRORS", "none"}, {"UCX_ERROR_SIGNALS", ""}, {"UCX_DEBUG_SIGNO", "0"}};

void test_env() {
  g_env = {{"UCX_HANDLE_ERRORS", "none"}, {"UCX_ERROR_SIGNALS", ""}, {"UCX_DEBUG_SIGNO", "0"}, {"UCX_TLS", "rc"}};
  CHECK(nvstx::pins::check_env(kPins, 3, fake_getenv).ok);  // ALLOW: all pinned; an unpinned UCX_* is not checked
  g_env["UCX_HANDLE_ERRORS"] = "bt";
  CHECK(refused_with(nvstx::pins::check_env(kPins, 3, fake_getenv), "UCX pin differs: UCX_HANDLE_ERRORS"));
  g_env["UCX_HANDLE_ERRORS"] = "none";
  g_env.erase("UCX_ERROR_SIGNALS");  // "" is a value: unset is not the same as set and empty
  CHECK(refused_with(nvstx::pins::check_env(kPins, 3, fake_getenv), "UCX pin unset: UCX_ERROR_SIGNALS"));
  g_env["UCX_ERROR_SIGNALS"] = "SIGSEGV";
  CHECK(refused_with(nvstx::pins::check_env(kPins, 3, fake_getenv), "UCX pin differs: UCX_ERROR_SIGNALS"));
  CHECK(refused_with(nvstx::pins::check_env(kPins, 0, fake_getenv), "the pin table is empty"));
  CHECK(refused_with(nvstx::pins::check_env(nullptr, 3, fake_getenv), "the pin table is empty"));
}

void test_config_files() {
  g_env = {{"HOME", "/home/svc"}};
  g_files = {"/etc/ucx/ucx.conf"};  // an install-relative file is not one of the refused places
  CHECK(nvstx::pins::check_config_files(fake_getenv, fake_exists).ok);  // ALLOW
  g_files.insert("./ucx.conf");
  CHECK(refused_with(nvstx::pins::check_config_files(fake_getenv, fake_exists), "ucx.conf in the working directory"));
  g_files.erase("./ucx.conf");
  g_files.insert("/home/svc/ucx.conf");
  CHECK(refused_with(nvstx::pins::check_config_files(fake_getenv, fake_exists), "ucx.conf in $HOME"));
  g_env.erase("HOME");  // no HOME: UCX skips that place, and so does the check
  CHECK(nvstx::pins::check_config_files(fake_getenv, fake_exists).ok);
  g_env["UCX_CONFIG_DIR"] = "/nowhere";  // set at all, with or without a file there
  CHECK(refused_with(nvstx::pins::check_config_files(fake_getenv, fake_exists), "UCX_CONFIG_DIR is set"));
  g_env["UCX_CONFIG_DIR"] = "";
  CHECK(refused_with(nvstx::pins::check_config_files(fake_getenv, fake_exists), "UCX_CONFIG_DIR is set"));
}

void test_hup_handler(int) {}

void test_process_state() {
  nvstx::pins::Snapshot a;
  nvstx::pins::Snapshot b;
  CHECK(nvstx::pins::take_snapshot(&a));
  CHECK(nvstx::pins::take_snapshot(&b));
  CHECK(nvstx::pins::compare(a, b).ok);  // ALLOW: nothing changed
  for (size_t k = 0; k < nvstx::pins::kHooked; ++k) CHECK(a.code_read[k]);
  // No UCX in this process: no handler is UCX's, and libc's code equals its file. The second is the oracle for the
  // address-to-file-offset mapping: a wrong offset would read other bytes and refuse here.
  CHECK(nvstx::pins::check_handlers_not_ucx(a).ok);
  const Verdict disk = nvstx::pins::check_libc_code_matches_disk(a);
  if (!disk.ok) std::printf("libc check: %s\n", disk.text);
  CHECK(disk.ok);

  // DENY: one changed code byte (what a bistro patch does) is seen both against the file and against a snapshot.
  nvstx::pins::Snapshot patched = a;
  patched.code[0][0] = static_cast<uint8_t>(patched.code[0][0] ^ 0xFFu);
  CHECK(refused_with(nvstx::pins::check_libc_code_matches_disk(patched), "libc code differs from its file"));
  CHECK(refused_with(nvstx::pins::compare(a, patched), "libc code changed since ctx_create: mmap"));
  nvstx::pins::Snapshot unread = a;
  unread.code_read[7] = false;  // fail closed: unread code is never a pass
  CHECK(refused_with(nvstx::pins::check_libc_code_matches_disk(unread), "cannot read libc sbrk"));

  // ALLOW: a SIGHUP handler the process itself installs after ctx_create is neither UCX's nor a change compare()
  // refuses (XO ruling of 20 Nov 2026 (c): no signal re-check after the NIXL engine opens).
  struct sigaction sa;
  struct sigaction old;
  std::memset(&sa, 0, sizeof sa);
  std::memset(&old, 0, sizeof old);
  sa.sa_handler = test_hup_handler;
  CHECK(::sigaction(SIGHUP, &sa, &old) == 0);
  nvstx::pins::Snapshot c;
  CHECK(nvstx::pins::take_snapshot(&c));
  CHECK(nvstx::pins::compare(a, c).ok);
  CHECK(nvstx::pins::check_handlers_not_ucx(c).ok);  // this executable's handler is not UCX's
  CHECK(::sigaction(SIGHUP, &old, nullptr) == 0);
}

void test_verify_entry_points() {
  // verify_after_nixl_open before any ctx_create snapshot fails closed (the env here holds this file's table).
  ::setenv("UCX_HANDLE_ERRORS", "none", 1);
  ::setenv("UCX_ERROR_SIGNALS", "", 1);
  CHECK(refused_with(nvstx::pins::verify_after_nixl_open(), "no ctx_create snapshot"));
  ::unsetenv("UCX_CONFIG_DIR");
  const Verdict v = nvstx::pins::verify_at_ctx_create();  // ALLOW when the working directory and HOME hold no ucx.conf
  if (!v.ok) std::printf("verify_at_ctx_create: %s\n", v.text);
  CHECK(v.ok);
  CHECK(nvstx::pins::verify_after_nixl_open().ok);
  {  // ALLOW: a non-UCX handler installed after ctx_create does not refuse the engine open (ruling (c))
    struct sigaction sa;
    struct sigaction old;
    std::memset(&sa, 0, sizeof sa);
    std::memset(&old, 0, sizeof old);
    sa.sa_handler = test_hup_handler;
    CHECK(::sigaction(SIGHUP, &sa, &old) == 0);
    CHECK(nvstx::pins::verify_after_nixl_open().ok);
    CHECK(::sigaction(SIGHUP, &old, nullptr) == 0);
  }
  ::setenv("UCX_HANDLE_ERRORS", "bt", 1);
  CHECK(refused_with(nvstx::pins::verify_after_nixl_open(), "UCX pin differs: UCX_HANDLE_ERRORS"));
  CHECK(refused_with(nvstx::pins::verify_at_ctx_create(), "UCX pin differs: UCX_HANDLE_ERRORS"));
  ::unsetenv("UCX_HANDLE_ERRORS");
  ::unsetenv("UCX_ERROR_SIGNALS");
}

}  // namespace

int main() {
  test_env();
  test_config_files();
  test_process_state();
  test_verify_entry_points();
  std::printf("process_pins_tests cases=%d failures=%d\n", g_cases, g_failures);
  if (g_cases == 0) return 2;
  return g_failures == 0 ? 0 : 1;
}
