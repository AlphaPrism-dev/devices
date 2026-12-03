"""Sony ILCE-6100 (a6100) offline-sourced target profile."""
from __future__ import annotations

from src.a6400.targets.bodies._common import E0707, E9106, ref
from src.a6400.targets.profile import (
    STATUS_REFERENCE,
    TargetProfile,
)

_DUMP = "ILCE-6100 Ver.1.00 dump (E0707 set)"
_VMLINUX = f"{_DUMP}, nflasha3 vmlinux.bin 3cbbac35..."

ILCE_6100 = TargetProfile(
    target_id="ilce_6100",
    model_name="Sony ILCE-6100 (a6100)",
    status=STATUS_REFERENCE,
    soc_verified=False,
    firmware_version="1.00",
    kernel_version="3.0.27_nl-rt106+ SMP preempt mod_unload ARMv7",
    kallsyms={
        "usb_gadgetcore_ioctl": 0x602B8844,
        "usb_gadgetcore_register_driver": 0x602B8610,
        "usb_gadgetcore_unregister_driver": 0x602B8560,
        "usb_gcw_start": 0x602BD7F8,
        "usb_gcw_stop": 0x602BD834,
        "setup_req": 0x602B94A4,
        "make_config_desc": 0x602BBC54,
    },
    uipc_queues={},
    modules={},
    sources={
        "firmware_version": ref(E0707, f"{_DUMP}: nflasha7 /version.txt 38115_03.2021040601, Ver.1.00"),
        "kernel_version": ref(E9106, f"{_DUMP}: vermagic in nflasha7 and nflasha15 kmod (Sony CE Linux 8.2.6.0)"),
        "kallsyms.usb_gadgetcore_ioctl": ref(E9106, f"decoded from {_VMLINUX}"),
        "kallsyms.usb_gadgetcore_register_driver": ref(E9106, f"decoded from {_VMLINUX}"),
        "kallsyms.usb_gadgetcore_unregister_driver": ref(E9106, f"decoded from {_VMLINUX}"),
        "kallsyms.usb_gcw_start": ref(E9106, f"decoded from {_VMLINUX}"),
        "kallsyms.usb_gcw_stop": ref(E9106, f"decoded from {_VMLINUX}"),
        "kallsyms.setup_req": ref(E9106, f"decoded from {_VMLINUX}"),
        "kallsyms.make_config_desc": ref(E9106, f"decoded from {_VMLINUX}"),
    },
    boundaries=(
        "Offline, from one camera's Ver.1.00 flash dump (E0707): a body in the field may run "
        "another build. Sony published no updater for the original ILCE-6100 (E9102).",
        "A resolved kallsyms symbol is presence evidence, not loadability or callability proof.",
        "uipc_queues is empty: queue handles are per-boot, so no offline value is claimed.",
        "soc_verified is False: the earlier CXD90045 statement came from the ILCE-6100A 1.01 "
        "updater's crypterName (E0482), a different model; nothing in the 1.00 dump states it.",
        "usb is unknown: the 12 stock PID pairs previously listed came from the ILCE-6100A "
        "config.yaml (E0482); no descriptor list was found in the 1.00 dump (E9106).",
    ),
    notes=(
        "Offline-sourced from the ILCE-6100 Ver.1.00 dump (E0707, E9106). Supersedes the values "
        "taken from the ILCE-6100A 1.01 updater (E0482), which describe a different model (E9102)."
    ),
)
