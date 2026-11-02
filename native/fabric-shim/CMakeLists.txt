# nv-stx fabric shim (SEAM-10 §3.24; D35 item 4): the vendor-neutral RDMA boundary, ABI v0.1, null backend only.
#
# Configure:  cmake -S native/fabric-shim -B build/fabric [-DNVSTX_FABRIC_BACKEND=null]
# Build/test: cmake --build build/fabric -j 2 && ctest --test-dir build/fabric --output-on-failure
cmake_minimum_required(VERSION 3.22)
project(nvstx_fabric_shim VERSION 0.1.0 LANGUAGES C CXX)

include(CTest)

# SEAM-10 §3.24: exactly one backend per library. The identifiers are null, nixl (NIXL's LIBFABRIC backend, tried
# first) and libfabric (direct libfabric, the fallback). nixl and libfabric are each added by their own PR; until then
# they are configure-time errors, so no build can claim a backend it does not contain.
set(NVSTX_FABRIC_BACKEND "null" CACHE STRING "Fabric shim backend: null, nixl or libfabric (only null builds here)")
if(NVSTX_FABRIC_BACKEND STREQUAL "nixl" OR NVSTX_FABRIC_BACKEND STREQUAL "libfabric")
  message(FATAL_ERROR "nvstx-fabric: the ${NVSTX_FABRIC_BACKEND} backend is not implemented in this version "
                      "(SEAM-10 §3.24); only NVSTX_FABRIC_BACKEND=null builds")
elseif(NOT NVSTX_FABRIC_BACKEND STREQUAL "null")
  message(FATAL_ERROR "nvstx-fabric: NVSTX_FABRIC_BACKEND must be null, nixl or libfabric "
                      "(got '${NVSTX_FABRIC_BACKEND}')")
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

# The SEAM-10 §3.13 compile and link flag set, as the NVIDIA shim uses it.
set(nvstx_warn -Wall -Wextra -Werror -Wshadow -Wconversion)
set(nvstx_cflags -O2 -g -fexceptions -fstack-protector-strong -D_FORTIFY_SOURCE=2)
set(nvstx_ldflags -Wl,-z,relro,-z,now -Wl,--no-undefined -Wl,--build-id)

set(fabric_sources src/api.cpp src/backend_${NVSTX_FABRIC_BACKEND}.cpp)

# ---- the shared library: libnvstx_fabric_shim.so.0 ----
add_library(nvstx_fabric_shim SHARED ${fabric_sources})
target_include_directories(nvstx_fabric_shim PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
                           PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_options(nvstx_fabric_shim PRIVATE ${nvstx_warn} ${nvstx_cflags})
set_target_properties(nvstx_fabric_shim PROPERTIES OUTPUT_NAME nvstx_fabric_shim VERSION 0.1.0 SOVERSION 0
                      LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/nvstx_fabric_shim.map)
target_link_options(nvstx_fabric_shim PRIVATE ${nvstx_ldflags}
                    -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/nvstx_fabric_shim.map)

if(BUILD_TESTING)
  # The header compiles as C11 with its static assertions (the §3.24 layout oracle on the C side).
  add_library(nvstx_fabric_header_c11 OBJECT tests/header_c11.c)
  target_include_directories(nvstx_fabric_header_c11 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  target_compile_options(nvstx_fabric_header_c11 PRIVATE -std=c11 -Wall -Wextra -Werror -pedantic)

  # ABI, layout, null probe and guard tests; the library is reached through dlopen, as Rust reaches it.
  add_executable(nvstx_fabric_tests tests/fabric_tests.cpp)
  target_include_directories(nvstx_fabric_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
                             ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_options(nvstx_fabric_tests PRIVATE ${nvstx_warn} -O1 -g)
  target_link_libraries(nvstx_fabric_tests PRIVATE ${CMAKE_DL_LIBS})
  add_dependencies(nvstx_fabric_tests nvstx_fabric_shim)
  add_test(NAME fabric_tests COMMAND nvstx_fabric_tests $<TARGET_FILE:nvstx_fabric_shim>)

  # The library exports exactly nvstx_fabric_query_api (nm -D).
  add_test(NAME fabric_exports COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_exports.sh
                                       $<TARGET_FILE:nvstx_fabric_shim>)
endif()
