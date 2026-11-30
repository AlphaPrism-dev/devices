"""Sony ILCE-7M3 (a7 III) offline-sourced target profile with a host-observed USB identity."""
from __future__ import annotations

from src.a6400.targets.bodies._common import E0482, E0789, E0809, ILCE_6XXX_BOUNDARIES, ref
from src.a6400.targets.profile import (
    EvidenceRef,
    PID_TIER_OBSERVED,
    PID_TIER_STOCK,
    STATUS_REFERENCE,
    TargetProfile,
    UsbIdentity,
    UsbPid,
)

ILCE_7M3 = TargetProfile(
    target_id="ilce_7m3",
    model_name="Sony ILCE-7M3 (a7 III)",
    status=STATUS_REFERENCE,
    soc_verified=True,
    firmware_version="4.04",
    kernel_version="3.0.27_nl-rt106+ SMP preempt mod_unload ARMv7",
    kallsyms={
        "usb_gadgetcore_ioctl": 0x602BC864,
        "usb_gadgetcore_register_driver": 0x602BC630,
        "usb_gadgetcore_unregister_driver": 0x602BC584,
        "usb_gcw_start": 0x602C1818,
        "usb_gcw_stop": 0x602C1854,
        "setup_req": 0x602BD4C4,
        "make_config_desc": 0x602BFC74,
    },
    uipc_queues={},
    usb=UsbIdentity(
        vid=0x054C,
        pids={
            "stock_0448": UsbPid(0x0448, PID_TIER_STOCK),
            "stock_047d": UsbPid(0x047D, PID_TIER_STOCK),
            "stock_07c7": UsbPid(0x07C7, PID_TIER_STOCK),
            "stock_07c8": UsbPid(0x07C8, PID_TIER_STOCK),
            "stock_0bee": UsbPid(0x0BEE, PID_TIER_STOCK),
            "stock_0bef": UsbPid(0x0BEF, PID_TIER_STOCK),
            "stock_0bfe": UsbPid(0x0BFE, PID_TIER_STOCK),
            "stock_0bff": UsbPid(0x0BFF, PID_TIER_STOCK),
            "stock_0c01": UsbPid(0x0C01, PID_TIER_STOCK),
            "stock_0c02": UsbPid(0x0C02, PID_TIER_STOCK),
            "mass_storage": UsbPid(0x0C02, PID_TIER_OBSERVED),
            "usb_auto": UsbPid(0x0C01, PID_TIER_OBSERVED),
        },
        bcd_device=0x0100,
    ),
    modules={},
    sources={
        "firmware_version": ref(E0482, "packaged updater 4.04; config.yaml model 0x71030014"),
        "kernel_version": (
            EvidenceRef(E0482, "vermagic in this body's own vmlinux.bin 175df4fc... (build Sony CE Linux 8.2.7.6)"),
            EvidenceRef(E0789, "same vmlinux.bin from the macOS 4.04 package; banner build date 2026-02-09 JST, "
                               "correcting E0482's 2026-05-02"),
        ),
        "kallsyms.usb_gadgetcore_ioctl": ref(E0482, "decoded from this body's vmlinux.bin 175df4fc..."),
        "kallsyms.usb_gadgetcore_register_driver": ref(E0482, "decoded from this body's vmlinux.bin 175df4fc..."),
        "kallsyms.usb_gadgetcore_unregister_driver": ref(E0482, "decoded from this body's vmlinux.bin 175df4fc..."),
        "kallsyms.usb_gcw_start": ref(E0482, "decoded from this body's vmlinux.bin 175df4fc..."),
        "kallsyms.usb_gcw_stop": ref(E0482, "decoded from this body's vmlinux.bin 175df4fc..."),
        "kallsyms.setup_req": ref(E0482, "decoded from this body's vmlinux.bin 175df4fc..."),
        "kallsyms.make_config_desc": ref(E0482, "decoded from this body's vmlinux.bin 175df4fc..."),
        "usb": (
            EvidenceRef(E0482, "normalUsbDescriptors in this body's config.yaml; 10 pairs, vid 0x54C"),
            EvidenceRef(E0789, "host-observed on macOS, owner-reported 4.04: Mass Storage 054C:0C02, "
                               "bcdDevice 0x0100, bcdUSB 0x0310, class 08/06/50, three LUNs"),
            EvidenceRef(E0809, "host-observed on macOS, menu-read 4.04: USB Connection Auto enumerates as "
                               "054C:0C01 and Mass Storage as 054C:0C02, each with and without SD cards; same "
                               "bcdDevice and three LUNs"),
        ),
    },
    boundaries=ILCE_6XXX_BOUNDARIES + (
        "devno.ko (3,988 B, 65933cda...) publishes 17 /dev/usb nodes and no video/audio row, so a "
        "kernel-side UVC node does not exist on this body (E0482 section 3, E0479).",
        "The stock id set does not include 0x0CA8, which the a6400 records as its mass-storage "
        "identity; E0789 confirms on the body that Mass Storage is 0x0C02.",
        "E0789's physical facts come from the host's device registry and from reads of the read-only "
        "Mass Storage LUN 2 only. No Sony vendor command, /proc, module or partition read inside the "
        "camera was performed, so the live kernel and module bytes are not established.",
        "LUN 2 (2 MiB, FAT12, read-only) carries the package's 0650_prfile/PMBP files byte for byte; "
        "that it is backed by /dev/nflasha23 is an inference, not an attestation (E0789, E0674).",
        "libusbcmd.so matches the ZV-E10 value, but the metadata-normalized usb_extcmd.ko does not match "
        "any verified debugger target (E0789), so the existing native-debugger installer does not apply.",
        "The host-visible PID follows Setup > USB Connection: Auto gives 0x0C01 and Mass Storage 0x0C02, "
        "both with three mass-storage LUNs, with or without SD cards (E0809). Observed on one macOS host; the "
        "Auto identity on other hosts, the internal device-id mapping and the other eight stock pairs are "
        "not established.",
    ),
    notes=(
        "Offline-sourced from its own packaged updater. This is the model the owner's issue #7 "
        "named; the a7 III page exposes ten per-version changelog entries (E0481). E0789 adds the "
        "first host-observed identity from an owner's body on 4.04."
    ),
)
