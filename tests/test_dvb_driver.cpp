/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "dvb_driver.h"
#include "minisatip.h"
#include "userspace_dvb.h"
#include "utils/testing.h"

#include <initializer_list>
#include <string.h>

int test_parse_dvb_driver() {
    ASSERT(parse_dvb_driver("auto") == dvb_driver_t::AUTO, "auto");
    ASSERT(parse_dvb_driver("kernel") == dvb_driver_t::KERNEL, "kernel");
    ASSERT(parse_dvb_driver("userspace") == dvb_driver_t::USERSPACE,
           "userspace");
    ASSERT(!parse_dvb_driver(""), "empty must be rejected");
    ASSERT(!parse_dvb_driver("Kernel"), "values are case sensitive");
    ASSERT(!parse_dvb_driver("kernel "), "trailing text must be rejected");
    return 0;
}

int test_kernel_tuner_registered() {
    ASSERT(!kernel_tuner_registered(), "no adapters at all");
    // Per-adapter options such as -d allocate a slot before any scan
    adapter *ad = get_or_alloc_adapter(0);
    ASSERT(!kernel_tuner_registered(), "slot without a device");
    for (char type : std::initializer_list<char>{
             ADAPTER_SATIP, ADAPTER_NETCV, ADAPTER_CI}) {
        ad->type = type;
        ASSERT(!kernel_tuner_registered(), "not a kernel tuner");
    }
    get_or_alloc_adapter(2)->type = ADAPTER_DVB;
    ASSERT(kernel_tuner_registered(), "kernel tuner in a later slot");
    return 0;
}

int test_select_dvb_driver() {
    using enum dvb_driver_t;
    ASSERT(select_dvb_driver(AUTO, true) == KERNEL, "auto, kernel tuner");
    ASSERT(select_dvb_driver(AUTO, false) == USERSPACE, "auto, no tuner");
    ASSERT(select_dvb_driver(KERNEL, true) == KERNEL, "kernel, tuner");
    ASSERT(select_dvb_driver(KERNEL, false) == KERNEL,
           "kernel must not fall back to userspace");
    ASSERT(select_dvb_driver(USERSPACE, true) == USERSPACE,
           "userspace, kernel tuner");
    ASSERT(select_dvb_driver(USERSPACE, false) == USERSPACE,
           "userspace, no tuner");
    return 0;
}

int main() {
    opts.log = 255;
    opts.adapter_buffer = 1024;
    strcpy(thread_info[thread_index].thread_name, "test_dvb_driver");
    TEST_FUNC(test_parse_dvb_driver(), "parse_dvb_driver() failed");
    TEST_FUNC(test_kernel_tuner_registered(), "tuner detection failed");
    TEST_FUNC(test_select_dvb_driver(), "driver selection failed");
    return 0;
}
