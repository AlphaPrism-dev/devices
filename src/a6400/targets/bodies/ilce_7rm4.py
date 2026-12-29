"""Sony ILCE-7RM4 (a7R IV, FW 1.20) target profile (packaged firmware metadata + verified RAM launch)."""
from __future__ import annotations

from src.a6400.targets.bodies._common import ref
from src.a6400.targets.profile import (
    EvidenceRef,
    PID_TIER_STOCK,
    STATUS_REFERENCE,
    TargetProfile,
    UsbIdentity,
    UsbPid,
)

ILCE_7RM4_PROFILE_SOURCE = "src/a6400/targets/bodies/ilce_7rm4.py"

ILCE_7RM4 = TargetProfile(
    target_id="ilce_7rm4",
    model_name="Sony ILCE-7RM4 (a7R IV)",
    status=STATUS_REFERENCE,
    soc_verified=True,
    firmware_version="1.20",
    kernel_version="3.0.27_nl-rt106+ SMP preempt mod_unload ARMv7",
    kallsyms={
        "usb_gadgetcore_ioctl": 0x602BB810,
        "usb_gadgetcore_register_driver": 0x602BB5DC,
        "usb_gadgetcore_unregister_driver": 0x602BB52C,
        "usb_gcw_start": 0x602C07C4,
        "usb_gcw_stop": 0x602C0800,
        "setup_req": 0x602BC470,
        "make_config_desc": 0x602BEC20,
    },
    uipc_queues={},
    usb=UsbIdentity(
        vid=0x054C,
        pids={
            "stock_03e2": UsbPid(0x03E2, PID_TIER_STOCK),
            "stock_0448": UsbPid(0x0448, PID_TIER_STOCK),
            "stock_047d": UsbPid(0x047D, PID_TIER_STOCK),
            "stock_0bee": UsbPid(0x0BEE, PID_TIER_STOCK),
            "stock_0bef": UsbPid(0x0BEF, PID_TIER_STOCK),
            "stock_0bfe": UsbPid(0x0BFE, PID_TIER_STOCK),
            "stock_0bff": UsbPid(0x0BFF, PID_TIER_STOCK),
            "stock_0c13": UsbPid(0x0C13, PID_TIER_STOCK),
            "stock_0c14": UsbPid(0x0C14, PID_TIER_STOCK),
            "stock_0ca7": UsbPid(0x0CA7, PID_TIER_STOCK),
            "stock_0ca8": UsbPid(0x0CA8, PID_TIER_STOCK),
            "stock_0cc9": UsbPid(0x0CC9, PID_TIER_STOCK),
            "stock_0cca": UsbPid(0x0CCA, PID_TIER_STOCK),
            "stock_0d0d": UsbPid(0x0D0D, PID_TIER_STOCK),
            "stock_0d0e": UsbPid(0x0D0E, PID_TIER_STOCK),
            "stock_0d11": UsbPid(0x0D11, PID_TIER_STOCK),
            "stock_0d12": UsbPid(0x0D12, PID_TIER_STOCK),
        },
    ),
    modules={},
    sources={
        "firmware_version": ref(
            ILCE_7RM4_PROFILE_SOURCE,
            "packaged updater 1.20 (Update_ILCE7RM4V120.exe, 358542344 B, sha256 0eccb51bf15e8c58...); "
            "config.yaml fdat.version '1.20', fdat.model 0x91030010, /version.txt 39110_04.2020071501",
        ),
        "kernel_version": ref(
            ILCE_7RM4_PROFILE_SOURCE,
            "banner in nflasha3/vmlinux.bin (4109440 B, sha256 a2cf963b25e69a08..., "
            "Sony CE Linux 8.2.6.0, jp10239@dic-build-scm-353, 2020-07-15)",
        ),
        "kallsyms.usb_gadgetcore_ioctl": ref(
            ILCE_7RM4_PROFILE_SOURCE, "decoded from nflasha3/vmlinux.bin a2cf963b25e69a08..."
        ),
        "kallsyms.usb_gadgetcore_register_driver": ref(
            ILCE_7RM4_PROFILE_SOURCE, "decoded from nflasha3/vmlinux.bin a2cf963b25e69a08..."
        ),
        "kallsyms.usb_gadgetcore_unregister_driver": ref(
            ILCE_7RM4_PROFILE_SOURCE, "decoded from nflasha3/vmlinux.bin a2cf963b25e69a08..."
        ),
        "kallsyms.usb_gcw_start": ref(
            ILCE_7RM4_PROFILE_SOURCE, "decoded from nflasha3/vmlinux.bin a2cf963b25e69a08..."
        ),
        "kallsyms.usb_gcw_stop": ref(
            ILCE_7RM4_PROFILE_SOURCE, "decoded from nflasha3/vmlinux.bin a2cf963b25e69a08..."
        ),
        "kallsyms.setup_req": ref(
            ILCE_7RM4_PROFILE_SOURCE, "decoded from nflasha3/vmlinux.bin a2cf963b25e69a08..."
        ),
        "kallsyms.make_config_desc": ref(
            ILCE_7RM4_PROFILE_SOURCE, "decoded from nflasha3/vmlinux.bin a2cf963b25e69a08..."
        ),
        "usb": (
            EvidenceRef(
                ILCE_7RM4_PROFILE_SOURCE,
                "normalUsbDescriptors + updaterUsbDescriptors in 1.20 config.yaml (17 pairs, vid 0x054C)",
            ),
            EvidenceRef(
                ILCE_7RM4_PROFILE_SOURCE,
                "usb_did_pid_trace on libInfraUsbCmn.so 0c76cfc8... + 28 BK4 presets: DID 0x00 -> unit 0x00E7002E = 0x0CCA "
                "(Mass Storage candidate), DID 0x3B -> unit 0x00E70035 = 0x0CCC (PC Remote candidate)",
            ),
        ),
    },
    boundaries=(
        "All kernel, kallsyms, devno, stock USB descriptor, and BK4 preset claims in this profile come from the "
        "packaged 1.20 firmware image (exact for build 39110_04.2020071501, not an arbitrary boot). No live /proc, "
        "kernel memory, or module inventory read was performed for this profile.",
        "This is the original ILCE-7RM4 (fdat.model 0x91030010, Sony CE Linux 8.2.6.0, 2020-07-15), distinct from "
        "the ILCE-7RM4A (0x91030003, 8.2.7.6, E0570). Do not copy addresses between the two bodies.",
        "A resolved kallsyms symbol is presence evidence, not loadability or callability proof.",
        "soc_verified rests on the package's own crypterName: CXD90045 statement, stronger than a model name and "
        "weaker than reading /proc/cpuinfo on the body.",
        "product_code is unknown until a physical GetModelInfo read is recorded for an ILCE-7RM4 body.",
        "No host-observed USB PID is claimed in this profile: DID 0x00 = 0x0CCA and DID 0x3B = 0x0CCC come from "
        "offline BK4 preset decoding (usb_did_pid_trace) rather than a recorded host USB descriptor capture.",
        "uipc_queues is empty because queue handles come from a live /proc/osal/uipc read and are per-boot.",
        "devno.ko (4308 B, sha256 d8115717d7596760...) publishes 17 /dev/usb nodes and no usb/video or usb/audio "
        "row (no kernel UVC node).",
        "No modules are claimed: the module set was not inventoried against a live load.",
    ),
    notes=(
        "Packaged-updater-sourced profile for the original ILCE-7RM4 (firmware 1.20, build 39110_04.2020071501). "
        "libJiritsu.so (166616 B, sha256 e25d58df79e4f6eb...) implements the AdjustControl command map "
        "(MOUNT 0x02, SET_FILE_PATH 0x0F, SET_FILE2 0x10 -> dlopen(/tmp/jiritsu/libJit.so), GET_FILE2 0x11, "
        "FILE_DELETE2 0x12) and cmd_mask 0x4000. Volatile USB-chunk RAM launch, Mods tab injection, and stock "
        "cold-restart rollback have been verified on a physical ILCE-7RM4 FW 1.20 (39110_04.2020071501) body."
    ),
)
