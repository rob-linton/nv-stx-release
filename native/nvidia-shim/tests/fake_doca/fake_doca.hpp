// Test-only fake DOCA (WP-M0-09 task 2b-ii, plan E7): controls for the tests. Never linked into the shim library.
#pragma once
#include <cstdint>
#include <vector>

namespace fake_doca {

struct Controls {
  int error_next = 0;        // the next N completions are error completions
  int hold = 0;              // while nonzero, doca_pe_progress completes nothing (the task stays in the device)
  int mmap_stop_fail = 0;    // doca_mmap_stop fails while nonzero
  int submit_fail = 0;       // doca_task_submit fails while nonzero
  int alloc_fail = 0;        // doca_ec_task_*_allocate_init fails with DOCA_ERROR_NO_MEMORY while nonzero
  int batch = 0;             // while nonzero, one doca_pe_progress call completes every pending task (several callbacks)
};

Controls &controls() noexcept;
void reset() noexcept;
int live_buffers() noexcept;  // buffers taken from inventories and not yet released
int live_tasks() noexcept;    // tasks allocated and not yet freed
int devices_opened() noexcept;  // doca_dev_open calls
int live_mmaps() noexcept;      // doca_mmap objects created and not yet destroyed
int live_contexts() noexcept;   // doca_ec contexts created and not yet destroyed
// The raw coding-matrix bytes the backend passed to the last doca_ec_matrix_create_from_raw (k * m bytes).
const std::vector<uint8_t> &last_raw_matrix() noexcept;

}  // namespace fake_doca
