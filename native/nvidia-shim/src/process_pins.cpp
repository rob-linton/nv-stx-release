// UCX process-global pins: the read-only verifier (see process_pins.hpp). S0.9 task 4, WP-M0-09.
#include "process_pins.hpp"

#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

namespace nvstx::pins {

const char *const kHookedNames[kHooked] = {"mmap", "munmap", "mremap", "madvise", "shmat", "shmdt", "brk", "sbrk"};
const char *const kSignalNames[kSignals] = {"SIGSEGV", "SIGBUS", "SIGHUP"};

namespace {

constexpr int kSignalNumbers[kSignals] = {SIGSEGV, SIGBUS, SIGHUP};
constexpr uint64_t kSaRestorer = 0x04000000u;  // SA_RESTORER, Linux asm-generic/signal-defs.h (not in <signal.h>)

Verdict pass() noexcept {
  Verdict v;
  v.ok = true;
  v.text[0] = '\0';
  return v;
}

// `what` and `name` are fixed strings or pin/function names: never an address, a path or a value.
Verdict refuse(const char *what, const char *name) noexcept {
  Verdict v;
  v.ok = false;
  std::snprintf(v.text, sizeof v.text, "%s%s", what, name);
  return v;
}

const char *env_get(const char *name) noexcept { return std::getenv(name); }

bool path_exists(const char *path) noexcept {
  struct stat st;
  return ::stat(path, &st) == 0;
}

uintptr_t disposition(int value) noexcept {
  // SIG_DFL and SIG_IGN as the integers sigaction reports
  return value == 0 ? reinterpret_cast<uintptr_t>(SIG_DFL) : reinterpret_cast<uintptr_t>(SIG_IGN);
}

bool is_ucx_object(const char *fname) noexcept {
  if (fname == nullptr) return false;
  const char *slash = std::strrchr(fname, '/');
  const char *base = slash != nullptr ? slash + 1 : fname;
  return std::strncmp(base, "libucs.so", 9) == 0 || std::strncmp(base, "libucm.so", 9) == 0;
}

struct FileSpot {
  uintptr_t addr;
  const char *path;
  uint64_t offset;
  bool found;
  bool fits;
};

int find_spot(struct dl_phdr_info *info, size_t, void *data) noexcept {
  auto *s = static_cast<FileSpot *>(data);
  for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) &ph = info->dlpi_phdr[i];
    if (ph.p_type != PT_LOAD) continue;
    const uintptr_t start = static_cast<uintptr_t>(info->dlpi_addr + ph.p_vaddr);
    if (s->addr < start || s->addr - start >= ph.p_memsz) continue;
    const uint64_t delta = s->addr - start;
    s->found = true;
    s->path = info->dlpi_name;
    s->offset = ph.p_offset + delta;
    s->fits = delta + kCodeBytes <= ph.p_filesz;
    return 1;
  }
  return 0;
}

// The libc handle (already loaded: NOLOAD never loads it). dlclose of a NOLOAD handle drops only its own reference.
struct Libc {
  void *h = ::dlopen("libc.so.6", RTLD_NOW | RTLD_NOLOAD);
  ~Libc() {
    if (h != nullptr) ::dlclose(h);
  }
  Libc() = default;
  Libc(const Libc &) = delete;
  Libc &operator=(const Libc &) = delete;
};

std::mutex g_mu;
Snapshot g_snapshot;
bool g_have_snapshot = false;

}  // namespace

Verdict check_env(const Pin *pins, size_t n, GetenvFn get) noexcept {
  if (pins == nullptr || n == 0) return refuse("UCX process pins: the pin table is empty", "");
  for (size_t i = 0; i < n; ++i) {
    const char *v = get(pins[i].name);
    if (v == nullptr) return refuse("UCX pin unset: ", pins[i].name);
    if (std::strcmp(v, pins[i].value) != 0) return refuse("UCX pin differs: ", pins[i].name);
  }
  return pass();
}

Verdict check_config_files(GetenvFn get, ExistsFn exists) noexcept {
  // ucs_config_parse_config_files (UCX 1.22.0 src/ucs/config/parser.c:2001-2039): $UCX_CONFIG_DIR/ucx.conf (:2032),
  // ./ucx.conf (:2038) and $HOME/ucx.conf (:2026), each "%s/%s" of the directory and "ucx.conf".
  if (get("UCX_CONFIG_DIR") != nullptr) return refuse("UCX_CONFIG_DIR is set: UCX would read its ucx.conf", "");
  if (exists("./ucx.conf")) return refuse("ucx.conf in the working directory: UCX would read it", "");
  const char *home = get("HOME");
  if (home != nullptr) {
    char path[4096];
    const int len = std::snprintf(path, sizeof path, "%s/ucx.conf", home);
    if (len < 0 || static_cast<size_t>(len) >= sizeof path) return refuse("HOME is too long to check for ucx.conf", "");
    if (exists(path)) return refuse("ucx.conf in $HOME: UCX would read it", "");
  }
  return pass();
}

bool take_snapshot(Snapshot *out) noexcept {
  std::memset(out, 0, sizeof *out);
  for (size_t i = 0; i < kSignals; ++i) {
    struct sigaction sa;
    std::memset(&sa, 0, sizeof sa);
    if (::sigaction(kSignalNumbers[i], nullptr, &sa) != 0) return false;  // query only: the new action is null
    out->handler[i] = (sa.sa_flags & SA_SIGINFO) != 0 ? reinterpret_cast<uintptr_t>(sa.sa_sigaction)
                                                      : reinterpret_cast<uintptr_t>(sa.sa_handler);
    // SA_RESTORER is libc's own bit (x86_64 glibc adds it to every action it installs, a restored SIG_DFL included),
    // never a disposition change: masked so a restore compares equal.
    out->flags[i] = static_cast<uint64_t>(static_cast<unsigned int>(sa.sa_flags)) & ~kSaRestorer;
  }
  const Libc libc;
  for (size_t k = 0; k < kHooked; ++k) {
    void *fn = libc.h != nullptr ? ::dlsym(libc.h, kHookedNames[k]) : nullptr;
    if (fn == nullptr) continue;
    std::memcpy(out->code[k], fn, kCodeBytes);
    out->code_read[k] = true;
  }
  return true;
}

Verdict compare(const Snapshot &before, const Snapshot &now) noexcept {
  for (size_t i = 0; i < kSignals; ++i)
    if (before.handler[i] != now.handler[i] || before.flags[i] != now.flags[i])
      return refuse("signal disposition changed since ctx_create: ", kSignalNames[i]);
  for (size_t k = 0; k < kHooked; ++k)
    if (before.code_read[k] != now.code_read[k] || std::memcmp(before.code[k], now.code[k], kCodeBytes) != 0)
      return refuse("libc code changed since ctx_create: ", kHookedNames[k]);
  return pass();
}

Verdict check_handlers_not_ucx(const Snapshot &now) noexcept {
  for (size_t i = 0; i < kSignals; ++i) {
    const uintptr_t h = now.handler[i];
    if (h == disposition(0) || h == disposition(1)) continue;
    Dl_info info;
    std::memset(&info, 0, sizeof info);
    if (::dladdr(reinterpret_cast<void *>(h), &info) != 0 && is_ucx_object(info.dli_fname))
      return refuse("UCX owns the handler of ", kSignalNames[i]);
  }
  return pass();
}

Verdict check_libc_code_matches_disk(const Snapshot &now) noexcept {
  const Libc libc;
  if (libc.h == nullptr) return refuse("cannot verify libc: no libc.so.6 handle", "");
  for (size_t k = 0; k < kHooked; ++k) {
    void *fn = ::dlsym(libc.h, kHookedNames[k]);
    if (fn == nullptr || !now.code_read[k]) return refuse("cannot read libc ", kHookedNames[k]);
    FileSpot spot{reinterpret_cast<uintptr_t>(fn), nullptr, 0, false, false};
    ::dl_iterate_phdr(find_spot, &spot);
    if (!spot.found || !spot.fits || spot.path == nullptr || spot.path[0] != '/')
      return refuse("cannot map libc code to its file: ", kHookedNames[k]);
    const int fd = ::open(spot.path, O_RDONLY | O_CLOEXEC);  // SEAM-10 INV-FFI-27: no inheritable descriptor
    if (fd < 0) return refuse("cannot open the libc file for ", kHookedNames[k]);
    uint8_t disk[kCodeBytes];
    const ssize_t got = ::pread(fd, disk, kCodeBytes, static_cast<off_t>(spot.offset));
    ::close(fd);
    if (got != static_cast<ssize_t>(kCodeBytes)) return refuse("cannot read the libc file for ", kHookedNames[k]);
    if (std::memcmp(disk, now.code[k], kCodeBytes) != 0)
      return refuse("libc code differs from its file (a UCX hook): ", kHookedNames[k]);
  }
  return pass();
}

Verdict verify_at_ctx_create() {
  size_t n = 0;
  const Pin *p = table(&n);
  Verdict v = check_env(p, n, env_get);
  if (!v.ok) return v;
  v = check_config_files(env_get, path_exists);
  if (!v.ok) return v;
  Snapshot now;
  if (!take_snapshot(&now)) return refuse("cannot query the signal dispositions", "");
  // Load-time state: UCX's constructors ran when the shim's DT_NEEDED UCX loaded, before this call; an environment
  // that was unpinned then (and pinned since) shows here, not in the env check above.
  v = check_handlers_not_ucx(now);
  if (!v.ok) return v;
  v = check_libc_code_matches_disk(now);
  if (!v.ok) return v;
  const std::lock_guard<std::mutex> lock(g_mu);
  g_snapshot = now;
  g_have_snapshot = true;
  return pass();
}

Verdict verify_after_nixl_open() {
  size_t n = 0;
  const Pin *p = table(&n);
  Verdict v = check_env(p, n, env_get);
  if (!v.ok) return v;
  Snapshot now;
  if (!take_snapshot(&now)) return refuse("cannot query the signal dispositions", "");
  {
    const std::lock_guard<std::mutex> lock(g_mu);
    if (!g_have_snapshot) return refuse("no ctx_create snapshot to compare with", "");
    v = compare(g_snapshot, now);
  }
  if (!v.ok) return v;
  return check_handlers_not_ucx(now);
}

}  // namespace nvstx::pins
