# nv-stx NVIDIA native adapter shim (SEAM-10). WP-M0-09 task 1 part A: ABI v1.0 header, guard, F48 handle tables,
# null build, vendor header pins and the aarch64 compile-and-link qualification probe.
#
# Configure:
#   cmake -S native/nvidia-shim -B build/shim [-DNVSTX_SANITIZER=asan-ubsan|tsan]
#         [-DNVSTX_VENDOR_SYSROOT=/path/to/sysroot [-DNVSTX_QUALIFY_PROBE=ON]]
# Build and test: cmake --build build/shim -j 8 && ctest --test-dir build/shim --output-on-failure
cmake_minimum_required(VERSION 3.22)
project(nvstx_nvidia_shim VERSION 1.0.0 LANGUAGES C CXX)

include(CTest)
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/HeaderDigest.cmake)

option(NVSTX_NULL_BACKEND "Build the null backend (part A builds only the null backend)" ON)
set(NVSTX_SANITIZER "" CACHE STRING "Sanitizer build: empty, asan-ubsan or tsan")
set(NVSTX_VENDOR_SYSROOT "" CACHE PATH "Scratch vendor sysroot from tools/make-sysroot.sh (enables the digest check)")
set(NVSTX_VENDOR_PROFILE "dev-bf3-b3220-doca-3_5_0098" CACHE STRING "vendor-pins.toml profile")
option(NVSTX_QUALIFY_PROBE "Build the vendor compile-and-link probe (needs NVSTX_VENDOR_SYSROOT, aarch64)" OFF)
# Fault injection (SEAM-10 §3.19; design §2.4 option (a)): NVSTX_FAULT_PLAN read at ctx_create. Production admission
# rejects FAULT_INJECTION builds (CT-FFI-25).
option(NVSTX_FAULT_INJECTION "Build with fault-injection points" OFF)
set(NVSTX_MAX_GLIBC "2.35" CACHE STRING "Highest GLIBC_ symbol version the shim may require (SEAM-10 §3.13)")

# Task 2a (plan D1): the DOCA discovery backend. Exactly one backend per library: the null backend (default, every
# host) or DOCA (aarch64 builder, pinned sysroot). A library without the null backend must have a real one.
option(NVSTX_DOCA_BACKEND "Build the DOCA discovery backend instead of the null backend (aarch64, needs the sysroot)" OFF)
# SEAM-10 INV-FFI-21: the null backend sets NULL_BACKEND, which production admission rejects (§3.2 step 4, §3.19;
# CT-FFI-25). Switching it off is allowed only together with a real backend.
if(NOT NVSTX_NULL_BACKEND AND NOT NVSTX_DOCA_BACKEND)
  message(FATAL_ERROR "nvstx: NVSTX_NULL_BACKEND=OFF needs a real backend (-DNVSTX_DOCA_BACKEND=ON); a library "
                      "without any backend is not built (SEAM-10 §3.19)")
endif()
if(NVSTX_NULL_BACKEND AND NVSTX_DOCA_BACKEND)
  message(FATAL_ERROR "nvstx: one backend per library: -DNVSTX_DOCA_BACKEND=ON needs -DNVSTX_NULL_BACKEND=OFF")
endif()
if(NVSTX_DOCA_BACKEND)
  if(NVSTX_VENDOR_SYSROOT STREQUAL "")
    message(FATAL_ERROR "nvstx: NVSTX_DOCA_BACKEND needs NVSTX_VENDOR_SYSROOT (the pinned DOCA headers and libraries)")
  endif()
  if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
    message(FATAL_ERROR "nvstx: NVSTX_DOCA_BACKEND links the arm64 DOCA libraries; build it on the aarch64 builder")
  endif()
endif()

# S0.9 task 3: the cuObject server engine (CUOBJ_SERVER, kind 7) over libcuobjserver.so.2 (vendor-pins.toml
# cuobject_server 2.0.0.109). Part of the real (DOCA) library only, and on by default there when the pinned cuobj
# headers are in the sysroot (make-sysroot.sh puts them in usr/include); the null build and x86 developer builds never
# include or link it (their CUOBJ_SERVER is the null backend's SIMULATED engine).
set(nvstx_cuobj_default OFF)
if(NVSTX_DOCA_BACKEND AND EXISTS "${NVSTX_VENDOR_SYSROOT}/usr/include/cuobjserver.h")
  set(nvstx_cuobj_default ON)
endif()
option(NVSTX_CUOBJ_BACKEND "Build the cuObject server engine into the DOCA library (needs the pinned cuobj headers)"
       ${nvstx_cuobj_default})
if(NVSTX_CUOBJ_BACKEND)
  if(NOT NVSTX_DOCA_BACKEND)
    message(FATAL_ERROR "nvstx: NVSTX_CUOBJ_BACKEND is part of the real library: it needs -DNVSTX_DOCA_BACKEND=ON")
  endif()
  if(NOT EXISTS "${NVSTX_VENDOR_SYSROOT}/usr/include/cuobjserver.h")
    message(FATAL_ERROR "nvstx: NVSTX_CUOBJ_BACKEND needs the pinned cuobj headers in NVSTX_VENDOR_SYSROOT/usr/include")
  endif()
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

# ---- build flags recorded in build_info (SEAM-10 §3.13) ----
set(build_flags 0)
if(NVSTX_NULL_BACKEND)
  set(build_flags 2)  # NVSTX_BUILD_NULL_BACKEND (task 2a: a DOCA build does not carry it)
endif()
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
  math(EXPR build_flags "${build_flags} | 8")  # NVSTX_BUILD_DEBUG
endif()
if(NVSTX_FAULT_INJECTION)
  math(EXPR build_flags "${build_flags} | 1")  # NVSTX_BUILD_FAULT_INJECTION
endif()

# ---- SEAM-10 §3.13 compile and link flag set ----
set(nvstx_warn -Wall -Wextra -Werror -Wshadow -Wconversion)
set(nvstx_cflags -O2 -g -fexceptions -fstack-protector-strong)
set(nvstx_ldflags -Wl,-z,relro,-z,now)
set(nvstx_san_cflags "")
set(nvstx_san_ldflags "")
if(NVSTX_SANITIZER STREQUAL "asan-ubsan")
  set(nvstx_san_cflags -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  set(nvstx_san_ldflags -fsanitize=address,undefined)
elseif(NVSTX_SANITIZER STREQUAL "tsan")
  set(nvstx_san_cflags -fsanitize=thread -fno-omit-frame-pointer)
  set(nvstx_san_ldflags -fsanitize=thread)
elseif(NOT NVSTX_SANITIZER STREQUAL "")
  message(FATAL_ERROR "nvstx: NVSTX_SANITIZER must be empty, asan-ubsan or tsan")
endif()
if(NVSTX_SANITIZER STREQUAL "")
  list(APPEND nvstx_cflags -D_FORTIFY_SOURCE=2)   # fortify conflicts with the sanitizer interceptors
  # --no-undefined is kept for plain builds only: sanitizer runtimes are not linked into shared objects by every
  # toolchain (clang), and the plain build is the one that ships.
  list(APPEND nvstx_ldflags -Wl,--no-undefined)
else()
  math(EXPR build_flags "${build_flags} | 4")  # NVSTX_BUILD_SANITIZER
endif()

# ---- digests recorded in build_info ----
file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/vendor-pins.toml" vendor_pins_digest)
set(tree_digest "")
find_package(Git QUIET)
if(GIT_FOUND)
  execute_process(COMMAND "${GIT_EXECUTABLE}" status --porcelain -- .
                  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" OUTPUT_VARIABLE dirty RESULT_VARIABLE git_rc
                  OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
  if(git_rc EQUAL 0 AND dirty STREQUAL "")
    execute_process(COMMAND "${GIT_EXECUTABLE}" rev-parse HEAD:./
                    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" OUTPUT_VARIABLE tree_digest
                    OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
  endif()
endif()
if(tree_digest STREQUAL "")
  message(STATUS "nvstx: source tree is not a clean git checkout; build_info.tree_digest is all zero (unknown)")
else()
  message(STATUS "nvstx: tree digest (git tree of native/nvidia-shim) ${tree_digest}")
endif()
message(STATUS "nvstx: vendor-pins digest sha256:${vendor_pins_digest}; build_flags ${build_flags}")

# ---- vendor header pins (CT-FFI-13 build half) ----
if(NOT NVSTX_VENDOR_SYSROOT STREQUAL "")
  set(pin_keys doca cuobj nixl)  # nixl: public headers extracted by make-sysroot.sh (part B2)
  if(EXISTS "${NVSTX_VENDOR_SYSROOT}/opt/ucx/include")
    list(APPEND pin_keys ucx)    # only in sysroots built with --with-ucx (aarch64 builder)
  endif()
  foreach(key IN LISTS pin_keys)
    nvstx_check_header_pin("${CMAKE_CURRENT_SOURCE_DIR}/vendor-pins.toml" "${NVSTX_VENDOR_PROFILE}" ${key}
                           "${NVSTX_VENDOR_SYSROOT}")
  endforeach()
elseif(NVSTX_QUALIFY_PROBE)
  message(FATAL_ERROR "nvstx: NVSTX_QUALIFY_PROBE needs NVSTX_VENDOR_SYSROOT")
endif()

if(NVSTX_DOCA_BACKEND)
  set(backend_source src/backend_doca.cpp)
  if(NVSTX_CUOBJ_BACKEND)
    list(APPEND backend_source src/backend_cuobj.cpp)  # S0.9 task 3
  endif()
else()
  set(backend_source src/backend_null.cpp)
endif()
set(shim_common_sources src/api_v1.cpp src/guard.cpp src/objects.cpp src/engine.cpp
                        src/cuobj.cpp                                               # S0.9 task 3 pure cuObject rules
                        src/doca_caps.cpp                                           # task 2a pure mapping (every build)
                        src/doca_ec_plan.cpp                                        # task 2b-ii pure EC task plan
                        src/debug_snapshot.cpp src/fault.cpp
                        src/codec_ec.cpp src/codec_lz4.cpp src/codec_inflate.cpp)  # part B3a reference codecs
set(shim_sources ${shim_common_sources} ${backend_source})
set(fi_def "")
if(NVSTX_FAULT_INJECTION)
  set(fi_def NVSTX_FAULT_INJECTION=1)
endif()
set(shim_defs ${fi_def} NVSTX_BUILD_FLAGS=${build_flags}u
              NVSTX_TREE_DIGEST_HEX="${tree_digest}"
              NVSTX_VENDOR_PINS_DIGEST_HEX="${vendor_pins_digest}"
              NVSTX_VENDOR_PROFILE="${NVSTX_VENDOR_PROFILE}")

function(nvstx_shim_compile_options tgt)
  target_include_directories(${tgt} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_definitions(${tgt} PRIVATE ${shim_defs})
  target_compile_options(${tgt} PRIVATE ${nvstx_warn} ${nvstx_cflags} ${nvstx_san_cflags})
endfunction()

# ---- the shared library: libnvstx_nvidia_shim.so.1 ----
add_library(nvstx_nvidia_shim SHARED ${shim_sources})
nvstx_shim_compile_options(nvstx_nvidia_shim)
set_target_properties(nvstx_nvidia_shim PROPERTIES OUTPUT_NAME nvstx_nvidia_shim VERSION 1.0.0 SOVERSION 1
                      LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/nvstx_shim.map)
target_link_options(nvstx_nvidia_shim PRIVATE ${nvstx_ldflags} ${nvstx_san_ldflags}
                    -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/nvstx_shim.map -Wl,--build-id)

if(NVSTX_DOCA_BACKEND)
  # Task 2a: DOCA headers and libraries from the pinned sysroot only (digest-checked above), linked by soname.
  set(sr "${NVSTX_VENDOR_SYSROOT}")
  set(doca_lib "${sr}/opt/mellanox/doca/lib/aarch64-linux-gnu")
  target_include_directories(nvstx_nvidia_shim SYSTEM PRIVATE "${sr}/opt/mellanox/doca/include")
  # DOCA marks some discovery queries experimental (deprecated-declarations, doca_compat.h; the EC queries in 3.5.0098).
  # As for the qualification probe, those stay warnings so the build log lists them; every other warning is an error.
  set_source_files_properties(src/backend_doca.cpp PROPERTIES COMPILE_OPTIONS "-Wno-error=deprecated-declarations")
  set(doca_libs "")
  foreach(l common erasure_coding compress aes_gcm dma)
    list(APPEND doca_libs "${doca_lib}/libdoca_${l}.so.2")
  endforeach()
  target_link_libraries(nvstx_nvidia_shim PRIVATE ${doca_libs})
  target_link_options(nvstx_nvidia_shim PRIVATE "-Wl,-rpath-link,${doca_lib}"
                      "-Wl,-rpath-link,${sr}/usr/lib/aarch64-linux-gnu" "-Wl,-rpath-link,${sr}/lib/aarch64-linux-gnu")
  if(NVSTX_CUOBJ_BACKEND)
    # S0.9 task 3: the cuobj headers (digest-checked above) for backend_cuobj.cpp only, as system headers so their
    # warnings never meet -Werror; libcuobjserver.so.2 by soname from the pinned sysroot (vendor-pins.toml libs).
    target_compile_definitions(nvstx_nvidia_shim PRIVATE NVSTX_HAVE_CUOBJ=1)
    set_source_files_properties(src/backend_cuobj.cpp PROPERTIES COMPILE_OPTIONS "-isystem;${sr}/usr/include")
    target_link_libraries(nvstx_nvidia_shim PRIVATE "${sr}/usr/lib/aarch64-linux-gnu/libcuobjserver.so.2")
  endif()
endif()

# Task 2a (plan D6): the capability probe (C11, public header only), built with every backend.
add_executable(nvstx_capability_probe tools/capability_probe.c)
target_include_directories(nvstx_capability_probe PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(nvstx_capability_probe PRIVATE -std=c11 -Wall -Wextra -Werror ${nvstx_cflags} ${nvstx_san_cflags})
target_link_options(nvstx_capability_probe PRIVATE ${nvstx_san_ldflags})
target_link_libraries(nvstx_capability_probe PRIVATE ${CMAKE_DL_LIBS})
add_dependencies(nvstx_capability_probe nvstx_nvidia_shim)

# Task 2a (plan V1): the DOCA-to-caps mapping tests need no backend, so they build in every configuration.
if(BUILD_TESTING)
  add_executable(nvstx_doca_caps_tests tests/doca_caps_tests.cpp src/doca_caps.cpp)
  target_include_directories(nvstx_doca_caps_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
                             ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_options(nvstx_doca_caps_tests PRIVATE ${nvstx_warn} -O1 -g ${nvstx_san_cflags})
  target_link_options(nvstx_doca_caps_tests PRIVATE ${nvstx_san_ldflags})
  add_test(NAME doca_caps_tests COMMAND nvstx_doca_caps_tests)

  # Task 2b-ii (plan E1, V1): the DOCA EC task plan against the reference codec, on every host.
  add_executable(nvstx_doca_ec_plan_tests tests/doca_ec_plan_tests.cpp src/doca_ec_plan.cpp src/codec_ec.cpp)
  target_include_directories(nvstx_doca_ec_plan_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
                             ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_options(nvstx_doca_ec_plan_tests PRIVATE ${nvstx_warn} -O1 -g ${nvstx_san_cflags})
  target_link_options(nvstx_doca_ec_plan_tests PRIVATE ${nvstx_san_ldflags})
  add_test(NAME doca_ec_plan_tests COMMAND nvstx_doca_ec_plan_tests)
endif()

# Task 2b-ii (plan E7, V2): the DOCA EC engine glue (src/backend_doca.cpp) against the test-only fake DOCA. It needs
# only the pinned DOCA headers, so it builds on any host given NVSTX_VENDOR_SYSROOT (both backends' configurations).
# The fake is compiled into this test executable alone: never into libnvstx_nvidia_shim.so, whose exports and
# NEEDED set check_artifact.sh proves. It proves control flow only, not DOCA's arithmetic (tests/fake_doca/).
if(BUILD_TESTING AND NOT NVSTX_VENDOR_SYSROOT STREQUAL "")
  set(doca_inc "${NVSTX_VENDOR_SYSROOT}/opt/mellanox/doca/include")
  add_library(nvstx_shim_doca_testlib STATIC ${shim_common_sources} src/backend_doca.cpp)
  nvstx_shim_compile_options(nvstx_shim_doca_testlib)
  target_include_directories(nvstx_shim_doca_testlib SYSTEM PRIVATE "${doca_inc}")
  target_compile_definitions(nvstx_shim_doca_testlib PUBLIC NVSTX_SHIM_TESTING=1)
  # As for the shipped DOCA build: DOCA's experimental-API deprecation warnings stay warnings.
  target_compile_options(nvstx_shim_doca_testlib PRIVATE -Wno-error=deprecated-declarations)
  add_executable(nvstx_doca_engine_tests tests/doca_engine_tests.cpp tests/fake_doca/fake_doca.cpp)
  target_include_directories(nvstx_doca_engine_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
                             ${CMAKE_CURRENT_SOURCE_DIR}/tests/fake_doca)
  target_include_directories(nvstx_doca_engine_tests SYSTEM PRIVATE "${doca_inc}")
  target_compile_options(nvstx_doca_engine_tests PRIVATE ${nvstx_warn} -O1 -g ${nvstx_san_cflags})
  target_link_options(nvstx_doca_engine_tests PRIVATE ${nvstx_san_ldflags})
  target_link_libraries(nvstx_doca_engine_tests PRIVATE nvstx_shim_doca_testlib)
  add_test(NAME doca_engine_tests COMMAND nvstx_doca_engine_tests)
endif()

# S0.9 task 3: the cuObject server glue (src/backend_cuobj.cpp) against a test-only fake cuObjServer that defines the
# pinned cuobjserver.h class (tests/fake_cuobj/). Like the fake DOCA it needs only the pinned headers, so it builds
# on any host given a sysroot that has them, in every variant; the fake is compiled into this test executable alone,
# never into libnvstx_nvidia_shim.so. It proves the glue's control flow, not the vendor library's behaviour.
if(BUILD_TESTING AND NOT NVSTX_VENDOR_SYSROOT STREQUAL "" AND EXISTS "${NVSTX_VENDOR_SYSROOT}/usr/include/cuobjserver.h")
  add_executable(nvstx_cuobj_backend_tests tests/cuobj_backend_tests.cpp tests/fake_cuobj/fake_cuobj.cpp
                 src/backend_cuobj.cpp src/cuobj.cpp)
  target_include_directories(nvstx_cuobj_backend_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
                             ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/tests/fake_cuobj)
  target_include_directories(nvstx_cuobj_backend_tests SYSTEM PRIVATE "${NVSTX_VENDOR_SYSROOT}/usr/include")
  target_compile_options(nvstx_cuobj_backend_tests PRIVATE ${nvstx_warn} -O1 -g ${nvstx_san_cflags})
  target_link_options(nvstx_cuobj_backend_tests PRIVATE ${nvstx_san_ldflags})
  add_test(NAME cuobj_backend_tests COMMAND nvstx_cuobj_backend_tests)
endif()

# The null-backend suites (unit, backend, codec, dlopen, ...) assume the null device; a DOCA build runs only the
# artifact check below and the card probe (plan 2a-run).
if(BUILD_TESTING AND NVSTX_DOCA_BACKEND)
  set(nvstx_artifact_kind doca)
  if(NVSTX_CUOBJ_BACKEND)
    set(nvstx_artifact_kind doca-cuobj)  # S0.9 task 3: the DOCA sonames plus libcuobjserver.so.2
  endif()
  add_test(NAME artifact_check
           COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_artifact.sh $<TARGET_FILE:nvstx_nvidia_shim>
                   ${NVSTX_MAX_GLIBC} "${NVSTX_SANITIZER}" ${nvstx_artifact_kind})
endif()

if(BUILD_TESTING AND NVSTX_NULL_BACKEND)
  # Unit-test copy of the sources with the NVSTX_SHIM_TESTING hooks (never linked into the shared library).
  add_library(nvstx_shim_testlib STATIC ${shim_sources})
  nvstx_shim_compile_options(nvstx_shim_testlib)
  target_compile_definitions(nvstx_shim_testlib PUBLIC NVSTX_SHIM_TESTING=1 ${fi_def})

  add_executable(nvstx_unit_tests tests/unit_tests.cpp)
  target_include_directories(nvstx_unit_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_options(nvstx_unit_tests PRIVATE ${nvstx_warn} -O1 -g ${nvstx_san_cflags})
  target_link_options(nvstx_unit_tests PRIVATE ${nvstx_san_ldflags})
  find_package(Threads REQUIRED)
  target_link_libraries(nvstx_unit_tests PRIVATE nvstx_shim_testlib Threads::Threads)
  add_test(NAME unit_tests COMMAND nvstx_unit_tests)

  # Part B1 behaviour tests over the null backend (plan §3); the FI cases compile only in FAULT_INJECTION builds.
  add_executable(nvstx_backend_tests tests/backend_tests.cpp)
  target_include_directories(nvstx_backend_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_definitions(nvstx_backend_tests PRIVATE ${fi_def})
  target_compile_options(nvstx_backend_tests PRIVATE ${nvstx_warn} -O1 -g ${nvstx_san_cflags})
  target_link_options(nvstx_backend_tests PRIVATE ${nvstx_san_ldflags})
  target_link_libraries(nvstx_backend_tests PRIVATE nvstx_shim_testlib Threads::Threads)
  add_test(NAME backend_tests COMMAND nvstx_backend_tests)

  # Part B3a codec tests (plan E8). The vectors come from independent oracles (Python zlib, the LZ4 block spec,
  # shift-and-add GF(2^8)) and are generated into the build tree, never committed (the file is ~0.6 MB).
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  set(codec_vectors ${CMAKE_CURRENT_BINARY_DIR}/gen/codec_vectors.inc)
  add_custom_command(OUTPUT ${codec_vectors}
                     COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_CURRENT_BINARY_DIR}/gen
                     COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_codec_vectors.py ${codec_vectors}
                     DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_codec_vectors.py
                     COMMENT "nvstx: generating codec test vectors")
  add_custom_target(nvstx_codec_vectors DEPENDS ${codec_vectors})
  foreach(t nvstx_codec_tests nvstx_backend_tests)
    if(t STREQUAL nvstx_codec_tests)
      add_executable(nvstx_codec_tests tests/codec_tests.cpp)
      target_compile_options(nvstx_codec_tests PRIVATE ${nvstx_warn} -O1 -g ${nvstx_san_cflags})
      target_link_options(nvstx_codec_tests PRIVATE ${nvstx_san_ldflags})
      target_link_libraries(nvstx_codec_tests PRIVATE nvstx_shim_testlib)
      target_include_directories(nvstx_codec_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
      add_test(NAME codec_tests COMMAND nvstx_codec_tests)
    endif()
    add_dependencies(${t} nvstx_codec_vectors)
    target_include_directories(${t} PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/gen)
  endforeach()

  # The header compiles as strict C11 with -Wpadded (no implicit padding) and its layout holds from C.
  add_executable(nvstx_c11_header_test tests/c11_header_test.c)
  target_include_directories(nvstx_c11_header_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  target_compile_options(nvstx_c11_header_test PRIVATE -std=c11 -pedantic -Wall -Wextra -Wpadded -Werror ${nvstx_san_cflags})
  target_link_options(nvstx_c11_header_test PRIVATE ${nvstx_san_ldflags})
  add_test(NAME c11_header_test COMMAND nvstx_c11_header_test)

  # dlopen the real shared library from C: only nvstx_shim_query_api resolves; the table works (CT-FFI-01 shape).
  add_executable(nvstx_dlopen_test tests/dlopen_test.c)
  target_include_directories(nvstx_dlopen_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  target_compile_options(nvstx_dlopen_test PRIVATE -Wall -Wextra -Werror ${nvstx_san_cflags})
  target_link_options(nvstx_dlopen_test PRIVATE ${nvstx_san_ldflags})
  target_link_libraries(nvstx_dlopen_test PRIVATE ${CMAKE_DL_LIBS})
  add_dependencies(nvstx_dlopen_test nvstx_nvidia_shim)
  add_test(NAME dlopen_test COMMAND nvstx_dlopen_test $<TARGET_FILE:nvstx_nvidia_shim>
                                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/internal_symbols.txt)
  # Paired positive for dlopen_test's negative: every listed internal symbol is a real definition in the archive.
  add_test(NAME internal_symbols_defined
           COMMAND bash -c "set -e; n=0; while read -r s; do [ -n \"$s\" ] || continue; nm --defined-only \"$1\" | grep -qE \" T $s$\" || { echo \"not defined: $s\"; exit 1; }; n=$((n+1)); done < \"$2\"; echo \"defined=$n\"; [ $n -ge 3 ]"
                   _ $<TARGET_FILE:nvstx_shim_testlib> ${CMAKE_CURRENT_SOURCE_DIR}/tests/internal_symbols.txt)

  # Task 2a: the probe against the null library. The null device is reported with SIMULATED engines; the paired run
  # with only mlx5_0 allowlisted reports no device (the allowlist is honoured, nothing is invented).
  add_test(NAME capability_probe_null
           COMMAND bash -c "set -euo pipefail; o=$($1 $2 nvstx_null0); echo \"$o\"; grep -q '\"null_backend\":true' <<<\"$o\"; grep -q '\"name\":\"nvstx_null0\"' <<<\"$o\"; grep -q '\"support\":\"SIMULATED\"' <<<\"$o\"; p=$($1 $2 mlx5_0); grep -q '\"devices\":\\[\\]' <<<\"$p\""
                   _ $<TARGET_FILE:nvstx_capability_probe> $<TARGET_FILE:nvstx_nvidia_shim>)

  # S0.9: the probe's process block (registration budget) is present and typed: a memlock value (a number or
  # "unlimited"), the locked bytes, CAP_IPC_LOCK as a boolean and the page size, each read, never defaulted to 0.
  add_test(NAME capability_probe_process
           COMMAND bash -c "set -euo pipefail; o=$($1 $2 nvstx_null0); grep -qE '\"process\":\\{\"memlock_soft\":([0-9]+|\"unlimited\"),\"memlock_hard\":([0-9]+|\"unlimited\"),\"locked_bytes\":[0-9]+,\"cap_ipc_lock\":(true|false),\"page_size\":[1-9][0-9]*\\}' <<<\"$o\""
           _ $<TARGET_FILE:nvstx_capability_probe> $<TARGET_FILE:nvstx_nvidia_shim>)

  # Artifact checks: exports, NEEDED, glibc ceiling, build-id, RELRO/BIND_NOW.
  set(max_glibc "${NVSTX_MAX_GLIBC}")
  if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
    set(max_glibc "none")  # the glibc ceiling is meaningful only on the 22.04 aarch64 builder
  endif()
  add_test(NAME artifact_check
           COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_artifact.sh $<TARGET_FILE:nvstx_nvidia_shim>
                   ${max_glibc} "${NVSTX_SANITIZER}")
endif()

# ---- vendor compile-and-link qualification probe (plan A8): linked, never executed ----
if(NVSTX_QUALIFY_PROBE)
  if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
    message(FATAL_ERROR "nvstx: the probe links the arm64 vendor libraries; run it on the aarch64 builder")
  endif()
  set(sr "${NVSTX_VENDOR_SYSROOT}")
  set(doca_lib "${sr}/opt/mellanox/doca/lib/aarch64-linux-gnu")
  set(sys_lib "${sr}/usr/lib/aarch64-linux-gnu")
  # Part B2: Ubuntu's libnl-3 lives in lib/ (not usr/lib); without this the linker could resolve libdoca_common's
  # NEEDED libnl-3.so.200 from the builder's own system instead of the pinned sysroot copy.
  set(root_lib "${sr}/lib/aarch64-linux-gnu")
  add_library(nvstx_vendor_probe SHARED tests/qualify/probe_vendor.cpp)
  # The vendor headers are not ours: no -Werror on their warnings (-isystem), but our own code stays strict.
  # DOCA_ALLOW_EXPERIMENTAL_API is deliberately not defined: DOCA marks experimental functions deprecated
  # ("Symbol is defined as experimental", doca_compat.h), so the build log records which engine entry points are
  # experimental in the pinned release. Those warnings stay warnings; every other warning is an error.
  target_include_directories(nvstx_vendor_probe SYSTEM PRIVATE "${sr}/opt/mellanox/doca/include" "${sr}/usr/include")
  target_compile_options(nvstx_vendor_probe PRIVATE -Wall -Wextra -Werror -Wno-error=deprecated-declarations
                         ${nvstx_cflags})
  set(probe_libs "")
  foreach(l common dma erasure_coding compress aes_gcm rdma)
    list(APPEND probe_libs "${doca_lib}/libdoca_${l}.so.2")
  endforeach()
  list(APPEND probe_libs "${sys_lib}/libcuobjserver.so.2")
  target_link_libraries(nvstx_vendor_probe PRIVATE ${probe_libs})
  target_link_options(nvstx_vendor_probe PRIVATE ${nvstx_ldflags} -Wl,--no-undefined
                      "-Wl,-rpath-link,${doca_lib}" "-Wl,-rpath-link,${sys_lib}" "-Wl,-rpath-link,${root_lib}")

  # Part B2 (plan P5): UCX 1.22.0 (built into the sysroot) linked, NIXL 1.5.2 public headers compiled. Never executed.
  if(EXISTS "${sr}/opt/ucx/lib/libucp.so.0")
    add_library(nvstx_ucx_probe SHARED tests/qualify/probe_ucx.cpp)
    set_target_properties(nvstx_ucx_probe PROPERTIES CXX_STANDARD 20)
    target_include_directories(nvstx_ucx_probe SYSTEM PRIVATE "${sr}/opt/ucx/include" "${sr}/opt/nixl-src/src/api/cpp")
    target_compile_options(nvstx_ucx_probe PRIVATE -Wall -Wextra -Werror ${nvstx_cflags})
    target_link_libraries(nvstx_ucx_probe PRIVATE "${sr}/opt/ucx/lib/libucp.so.0" "${sr}/opt/ucx/lib/libucs.so.0")
    target_link_options(nvstx_ucx_probe PRIVATE ${nvstx_ldflags} -Wl,--no-undefined "-Wl,-rpath-link,${sr}/opt/ucx/lib"
                        "-Wl,-rpath-link,${sys_lib}" "-Wl,-rpath-link,${root_lib}")
  else()
    message(STATUS "nvstx: no UCX in the sysroot (make-sysroot.sh --with-ucx); UCX/NIXL probe not built")
  endif()
endif()

# ---- libFuzzer targets (SEAM-10 §3.19; part B3a, plan E10). clang only; ASan+UBSan; never shipped. ----
option(NVSTX_FUZZ "Build the libFuzzer targets in fuzz/ (clang, -fsanitize=fuzzer,address,undefined)" OFF)
if(NVSTX_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "nvstx: NVSTX_FUZZ needs clang (libFuzzer); configure with -DCMAKE_CXX_COMPILER=clang++")
  endif()
  set(fuzz_flags -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g -O1)
  add_library(nvstx_shim_fuzzlib STATIC ${shim_sources})
  nvstx_shim_compile_options(nvstx_shim_fuzzlib)
  target_compile_options(nvstx_shim_fuzzlib PRIVATE -fsanitize=fuzzer-no-link ${fuzz_flags})
  foreach(f fuzz_decompress fuzz_ec fuzz_op_validate fuzz_handle_table)
    add_executable(${f} fuzz/${f}.cpp)
    target_include_directories(${f} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_options(${f} PRIVATE ${nvstx_warn} -fsanitize=fuzzer ${fuzz_flags})
    target_link_options(${f} PRIVATE -fsanitize=fuzzer ${fuzz_flags})
    target_link_libraries(${f} PRIVATE nvstx_shim_fuzzlib)
  endforeach()
endif()
