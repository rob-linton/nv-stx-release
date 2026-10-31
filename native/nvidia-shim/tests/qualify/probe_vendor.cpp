// Vendor compile-and-link qualification probe (WP-M0-09 task 1 plan A8; SEAM-10 §3.13).
//
// Proves, on the aarch64 builder and against the pinned DOCA 3.5.0098 and cuObject server 2.0.0.109 headers and
// libraries from the scratch sysroot, that the shim's future real backends can include the vendor headers and that
// every referenced symbol resolves with -Wl,--no-undefined. It is linked into a shared object and NEVER executed:
// the builder has no BlueField device, and nothing here touches one. It says nothing about runtime behaviour.
#include <doca_aes_gcm.h>
#include <doca_compress.h>
#include <doca_dev.h>
#include <doca_dma.h>
#include <doca_erasure_coding.h>
#include <doca_error.h>
#include <doca_rdma.h>

#include <cuobjserver.h>  // C++ class; library built without CUOBJ_USE_OPENTELEMETRY (no OTel symbols, no OTel NEEDED)

extern "C" {

// One reference per library: the symbol must exist in the pinned .so and be resolvable at link time. Not a const
// object: a namespace-scope const has internal linkage in C++, and g++ 11 then rejects the visibility attribute.
__attribute__((visibility("default"))) const void *nvstx_vendor_probe_refs[] = {
    reinterpret_cast<const void *>(&doca_error_get_name),       // libdoca_common
    reinterpret_cast<const void *>(&doca_devinfo_create_list),  // libdoca_common
    reinterpret_cast<const void *>(&doca_dma_create),           // libdoca_dma
    reinterpret_cast<const void *>(&doca_ec_create),            // libdoca_erasure_coding (experimental in 3.5.0098)
    reinterpret_cast<const void *>(&doca_compress_create),      // libdoca_compress (experimental in 3.5.0098)
    reinterpret_cast<const void *>(&doca_aes_gcm_create),       // libdoca_aes_gcm (experimental in 3.5.0098)
    reinterpret_cast<const void *>(&doca_rdma_create),          // libdoca_rdma (experimental in 3.5.0098)
    reinterpret_cast<const void *>(&cuObjServer::setTelemFlags),  // libcuobjserver (static member)
};

// References the cuObjServer constructor and destructor (out-of-line members of libcuobjserver). Never called.
__attribute__((visibility("default"))) void *nvstx_vendor_probe_make_server(const char *ip, unsigned short port,
                                                                            unsigned proto) {
  return new cuObjServer(ip, port, proto);
}
__attribute__((visibility("default"))) void nvstx_vendor_probe_drop_server(void *s) {
  delete static_cast<cuObjServer *>(s);
}

}  // extern "C"
