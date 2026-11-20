// UCX process-global pins: the read-only verifier (S0.9 task 4, WP-M0-09; XO rulings of 20 Nov 2026 (a), (b)).
//
// UCX 1.22.0 changes process-wide state when libucs/libucm load and when UCP initialises, unless its environment says
// otherwise (probe A, 20 Nov 2026, s09t4/probeA/run2): at defaults it installs a SIGHUP handler and bistro-patches
// libc's mmap family at LOAD, and UCX_HANDLE_ERRORS=bt replaces Rust's SIGSEGV/SIGBUS guard-page handler (F45). The
// pins live in native/nvidia-shim/vendor-pins.toml [profile.<p>.process_env]; the role units set them with
// Environment= (primary, ruling (a)); this module only checks, at ctx_create and after a NIXL engine opens, that the
// process really runs under them. It never calls setenv, sigaction(set) or mprotect: every check is a read.
//
// Built into libnvstx_nvidia_shim.so only when CMake's NVSTX_UCX_NIXL=ON links UCX and NIXL (it then defines
// NVSTX_UCX_PROCESS_PINS=1); the null, DOCA and cuObject builds compile none of it into the library. The pure checks
// are unit-tested in every configuration (tests/process_pins_tests.cpp) with injected inputs.
#pragma once
#include <cstddef>
#include <cstdint>

namespace nvstx::pins {

struct Pin {
  const char *name;
  const char *value;
};

// The vendor-pins.toml process_env table, generated at configure time (process_pins_table.cpp, NVSTX_UCX_NIXL builds).
const Pin *table(size_t *n) noexcept;

// A refusal reason, as the 96-byte detail message: no address, path or value, only variable and function names.
struct Verdict {
  bool ok;
  char text[96];
};

using GetenvFn = const char *(*)(const char *name);
using ExistsFn = bool (*)(const char *path);

// Every pin is set, to exactly its value ("" is a value: set and empty). An unpinned UCX_* variable is not checked.
Verdict check_env(const Pin *pins, size_t n, GetenvFn get) noexcept;

// UCX 1.22.0 reads ucx.conf from five places and has no switch to stop it (src/ucs/config/parser.c:2001-2039,
// ucs_config_parse_config_files; the file is read once, at the first config fill). A set variable outranks the file
// (parser.c:1935-1939), so the pins stay in force over any ucx.conf; the other keys a stray file sets would be
// honoured. Refused here: UCX_CONFIG_DIR set at all, and a ucx.conf in the working directory or in $HOME. The two
// install-relative files (<sysconfdir>/ucx and <libdir>/../etc/ucx) belong to the pinned UCX build and are not
// checked here: make-sysroot.sh installs none and fails the build when one is present (check_no_ucx_conf, XO ruling
// of 20 Nov 2026 (c)).
Verdict check_config_files(GetenvFn get, ExistsFn exists) noexcept;

// The process state UCX can change without our code running: three signal dispositions and the first bytes of the
// libc functions UCX's bistro hooks rewrite.
constexpr size_t kSignals = 3;    // SIGSEGV, SIGBUS, SIGHUP
constexpr size_t kHooked = 8;     // mmap munmap mremap madvise shmat shmdt brk sbrk
constexpr size_t kCodeBytes = 16;
struct Snapshot {
  uintptr_t handler[kSignals];    // sa_handler or sa_sigaction, as an integer (never printed)
  uint64_t flags[kSignals];
  uint8_t code[kHooked][kCodeBytes];
  bool code_read[kHooked];
};
extern const char *const kHookedNames[kHooked];
extern const char *const kSignalNames[kSignals];

// Reads the current state; false only when a sigaction query fails.
bool take_snapshot(Snapshot *out) noexcept;
// Any libc code byte that differs between two snapshots. Signal dispositions are not compared (XO ruling of 20 Nov
// 2026 (c)): they are checked once, at ctx_create (check_handlers_not_ucx).
Verdict compare(const Snapshot &before, const Snapshot &now) noexcept;
// No SIGSEGV/SIGBUS/SIGHUP handler lives in libucs or libucm (dladdr of the handler address).
Verdict check_handlers_not_ucx(const Snapshot &now) noexcept;
// libc's own copy (dlsym on the libc handle) of each hooked function begins with the bytes of the libc file on disk
// (dl_iterate_phdr maps the address to its file offset). A bistro patch made at UCX's load, before any ctx_create,
// shows here. Fails closed: a function or file that cannot be read is a refusal.
Verdict check_libc_code_matches_disk(const Snapshot &now) noexcept;

// The entry points api_v1.cpp calls in NVSTX_UCX_PROCESS_PINS builds, inside its NVSTX_GUARD (they take a mutex, so
// they are not noexcept: a std::system_error from it becomes a status there, never a terminate).
// ctx_create: env, config files, then the load-time state (handlers, libc code); stores the snapshot on success.
Verdict verify_at_ctx_create();
// After a NIXL engine opened (UCP is initialised then): env again, and no libc code changed since the ctx_create
// snapshot. No signal re-check here (XO ruling of 20 Nov 2026 (c)).
Verdict verify_after_nixl_open();

}  // namespace nvstx::pins
