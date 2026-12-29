/* SPDX-License-Identifier: GPL-2.0-or-later */
// Chooses between the kernel and the userspace DVB driver (fork only).

#ifndef MINISATIP_DVB_DRIVER_H
#define MINISATIP_DVB_DRIVER_H

#include <filesystem>
#include <optional>
#include <string_view>
#include <system_error>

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

// True when <root>/adapter*/frontend* exists; a missing root is not an error.
inline bool kernel_frontend_present(const std::filesystem::path &root) {
    namespace fs = std::filesystem;
    std::error_code ec;
    for (fs::directory_iterator ad(root, ec), end; !ec && ad != end;
         ad.increment(ec)) {
        if (!ad->path().filename().string().starts_with("adapter"))
            continue;
        std::error_code fe_ec;
        for (fs::directory_iterator fe(ad->path(), fe_ec);
             !fe_ec && fe != end; fe.increment(fe_ec)) {
            if (fe->path().filename().string().starts_with("frontend"))
                return true;
        }
    }
    return false;
}

// Resolves AUTO. With -N the kernel scan is off, so AUTO means userspace.
inline dvb_driver_t select_dvb_driver(dvb_driver_t requested, bool disable_dvb,
                                      const std::filesystem::path &root) {
    if (requested != dvb_driver_t::AUTO)
        return requested;
    return !disable_dvb && kernel_frontend_present(root)
               ? dvb_driver_t::KERNEL
               : dvb_driver_t::USERSPACE;
}

#endif
