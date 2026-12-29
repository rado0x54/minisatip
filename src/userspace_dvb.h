/*
 * Userspace DVB adapter backend (libusb-based).
 *
 * Discovery and shutdown entry points for the in-tree adapter backend
 * that talks to USB DVB tuners via dvb-libusb. Compiled and linked
 * only when -DUSERSPACE_DVB=ON; the call sites in adapter.cpp are
 * gated by DISABLE_USERSPACE_DVB.
 */

#ifndef MINISATIP_USERSPACE_DVB_H
#define MINISATIP_USERSPACE_DVB_H

#include "adapter.h"

// Call before userspace tuners register: they use ADAPTER_DVB as well.
inline bool kernel_tuner_registered() {
    for (int i = 0; i < MAX_ADAPTERS; i++) {
        const adapter *ad = get_adapter_slot(i);
        if (ad && ad->type == ADAPTER_DVB)
            return true;
    }
    return false;
}

void find_userspace_dvb_adapter();
void userspace_dvb_shutdown(void);

#endif
