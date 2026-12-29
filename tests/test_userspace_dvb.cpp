/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "adapter.h"
#include "dvb_handle/dvb_handle.h"
#include "minisatip.h"
#include "userspace_dvb.h"
#include "utils/testing.h"

#include <stdint.h>
#include <string.h>

int userspace_dvb_test_register(dvb_frontend_handle_t *handle, uint16_t vid,
                                uint16_t pid);
void userspace_dvb_test_left(uint8_t bus, uint8_t devaddr);

namespace {
int g_foreign_closed;

int foreign_close(adapter *) {
    g_foreign_closed++;
    return 0;
}

dvb_frontend_handle_t make_handle(uint8_t devaddr) {
    dvb_frontend_handle_t h = {};
    h.display_name = "fake tuner";
    h.bus_number = 1;
    h.device_address = devaddr;
    return h;
}
} // namespace

// A kernel or SAT>IP adapter with fn 0 must not be taken for our own slot.
int test_slot_not_shared() {
    adapter *foreign = get_or_alloc_adapter(0);
    foreign->pa = 0;
    foreign->fn = 0;
    foreign->close = foreign_close;
    foreign->enabled = 1;

    dvb_frontend_handle_t first = make_handle(3), second = make_handle(4);
    ASSERT_EQUAL(userspace_dvb_test_register(&first, 0x2040, 0xb123), 1,
                 "first tuner needs its own slot");
    ASSERT_EQUAL(userspace_dvb_test_register(&second, 0x2040, 0xb123), 2,
                 "second tuner needs its own slot");
    adapter *own = get_adapter_slot(1);
    ASSERT(own && own->open && own->is_present, "callbacks not set");
    ASSERT_EQUAL(own->is_present(own), 1, "tuner should be present");

    own->sys[0] = SYS_ATSC;
    userspace_dvb_test_left(1, 3);
    ASSERT_EQUAL(own->is_present(own), 0, "tuner should be gone");
    ASSERT_EQUAL(own->sys[0], 0, "delivery system should be cleared");
    ASSERT_EQUAL(g_foreign_closed, 0, "unrelated adapter was closed");
    ASSERT_EQUAL(foreign->enabled, 1, "unrelated adapter was disabled");
    adapter *other = get_adapter_slot(2);
    ASSERT_EQUAL(other->is_present(other), 1, "second tuner was removed");

    dvb_frontend_handle_t again = make_handle(9);
    ASSERT_EQUAL(userspace_dvb_test_register(&again, 0x2040, 0xb123), 1,
                 "re-plugged tuner should return to its slot");
    ASSERT_EQUAL(own->is_present(own), 1, "tuner should be back");
    ASSERT(!get_adapter_slot(3), "re-plug must not use a new slot");
    foreign->enabled = 0;
    return 0;
}

int main() {
    opts.log = 255;
    opts.adapter_buffer = 1024;
    strcpy(thread_info[thread_index].thread_name, "test_userspace_dvb");
    TEST_FUNC(test_slot_not_shared(), "slot handling failed");
    return 0;
}
