/* SPDX-License-Identifier: GPL-2.0-or-later */
// Chooses between the kernel and the userspace DVB driver (fork only).

#ifndef MINISATIP_DVB_DRIVER_H
#define MINISATIP_DVB_DRIVER_H

#include <optional>
#include <string_view>

// AUTO is 0: opts is zeroed before the options are parsed.
enum class dvb_driver_t { AUTO = 0, KERNEL, USERSPACE };

inline std::optional<dvb_driver_t> parse_dvb_driver(std::string_view arg) {
    if (arg == "auto")
        return dvb_driver_t::AUTO;
    if (arg == "kernel")
        return dvb_driver_t::KERNEL;
    if (arg == "userspace")
        return dvb_driver_t::USERSPACE;
    return std::nullopt;
}

// AUTO prefers the kernel, but only if its scan registered a tuner.
constexpr dvb_driver_t select_dvb_driver(dvb_driver_t requested,
                                         bool kernel_tuner) {
    if (requested != dvb_driver_t::AUTO)
        return requested;
    return kernel_tuner ? dvb_driver_t::KERNEL : dvb_driver_t::USERSPACE;
}

#endif
