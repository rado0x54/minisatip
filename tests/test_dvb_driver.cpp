/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "dvb_driver.h"
#include "minisatip.h"
#include "utils/testing.h"

#include <filesystem>
#include <fstream>
#include <string>
#include <string.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {
fs::path g_root;

void add_node(const char *adapter, const char *node) {
    fs::create_directories(g_root / adapter);
    std::ofstream(g_root / adapter / node).put('x');
}

void reset_root() {
    fs::remove_all(g_root);
    fs::create_directories(g_root);
}
} // namespace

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

int test_kernel_frontend_present() {
    fs::remove_all(g_root);
    ASSERT(!kernel_frontend_present(g_root), "missing /dev/dvb");
    reset_root();
    ASSERT(!kernel_frontend_present(g_root), "empty /dev/dvb");
    add_node("adapter0", "ca0");
    add_node("other", "frontend0");
    std::ofstream(g_root / "adapter1").put('x');
    ASSERT(!kernel_frontend_present(g_root), "no frontend node");
    add_node("adapter2", "frontend1");
    ASSERT(kernel_frontend_present(g_root), "frontend on a later adapter");
    return 0;
}

int test_select_dvb_driver() {
    using enum dvb_driver_t;
    reset_root();
    ASSERT(select_dvb_driver(AUTO, false, g_root) == USERSPACE,
           "auto without a kernel frontend");
    ASSERT(select_dvb_driver(KERNEL, false, g_root) == KERNEL,
           "kernel is kept without a frontend");
    add_node("adapter0", "frontend0");
    ASSERT(select_dvb_driver(AUTO, false, g_root) == KERNEL,
           "auto with a kernel frontend");
    ASSERT(select_dvb_driver(AUTO, true, g_root) == USERSPACE,
           "auto with -N ignores the kernel frontend");
    ASSERT(select_dvb_driver(USERSPACE, true, g_root) == USERSPACE,
           "userspace with a kernel frontend");
    ASSERT(select_dvb_driver(KERNEL, true, g_root) == KERNEL,
           "kernel with -N must not fall back to userspace");
    return 0;
}

int main() {
    opts.log = 255;
    strcpy(thread_info[thread_index].thread_name, "test_dvb_driver");
    g_root = fs::temp_directory_path() /
             ("minisatip_dvb_driver_" + std::to_string(getpid()));
    TEST_FUNC(test_parse_dvb_driver(), "parse_dvb_driver() failed");
    TEST_FUNC(test_kernel_frontend_present(), "frontend detection failed");
    TEST_FUNC(test_select_dvb_driver(), "driver selection failed");
    fs::remove_all(g_root);
    return 0;
}
