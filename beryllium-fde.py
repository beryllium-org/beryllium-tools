#!/usr/bin/env python3
# beryllium-fde: Full Disk Encryption for Beryllium OS.
#
# Two phases:
#   beryllium-fde prepare   (run on the unencrypted system, read-only audit + handoff)
#   beryllium-fde live      (run from the live ISO: picks the disk, converts it)
#
# Target layout (the endorsed Beryllium OS FDE design):
#   p1 ESP (vfat) holds ONLY EFI/BOOT/BOOTAA64.EFI (or BOOTX64.EFI)
#   p2 LUKS2:
#     slot 0: user passphrase, pbkdf2/sha256
#     slot 1: random 64-byte keyfile for silent initramfs unlock; pbkdf2
#             when enrolled, without converting a working legacy slot
#   keyfile lives at /etc/cryptsetup-keys.d/cryptroot.key and is embedded
#   into the (encrypted) initramfs via dracut install_items.
#   Result: exactly one passphrase prompt, at GRUB.

import argparse, fcntl, getpass, json, os, re, platform, shutil, signal, subprocess, sys, time
import ctypes
import hashlib
import stat

from uuid import uuid4

HANDOFF_DIR = "/var/lib/beryllium-fde"
HANDOFF_FILE = HANDOFF_DIR + "/handoff.json"
WORKDIR = "/run/beryllium-fde"
ROOT_MNT = WORKDIR + "/root"
# single-instance lock for the destructive live phase; it deliberately
# lives OUTSIDE WORKDIR so cleanup()'s rmtree can never delete it
LOCK_FILE = "/run/beryllium-fde.lock"
MAPPER_NAME = "cryptroot"  # Don't change this.
MAPPER_DEV = "/dev/mapper/" + MAPPER_NAME
PASSFILE = WORKDIR + "/passphrase"
KEYFILE = WORKDIR + "/cryptroot.key"
KEYFILE_INSTALLED = "/etc/cryptsetup-keys.d/cryptroot.key"
TAIL_SHRINK_BYTES = 64 * 1024 * 1024
REDUCE_SIZE = "32M"
MIN_FREE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
RETRY_DELAY = 2  # seconds between retries of operations that may stall

# partition classification for the strict target-layout checks
ESP_FSTYPES = ("vfat", "fat32")
# Known types that hold data: the endorsed layout has exactly one ESP and
# exactly one btrfs root, so any *other* partition with one of these types
# is an extra data partition and blocks the conversion. Everything not
# listed here is either a system/non-data role or of unknown type and
# stays out of the data-role decision (see partition_role). Swap has its
# own independent gate, including inactive swap on the selected disk.
DATA_FSTYPES = frozenset(
    {
        "ext2",
        "ext3",
        "ext4",
        "xfs",
        "f2fs",
        "jfs",
        "reiserfs",
        "nilfs2",
        "bcachefs",
        "ntfs",
        "exfat",
        "udf",
        "hfs",
        "hfsplus",
        "zfs",
        "LVM2_member",
        "linux_raid_member",
        "squashfs",
    }
)

# Stage numbers, handoff["stage_completed"] holds the last FINISHED one
ST_BACKUP = 0
ST_TAIL = 1
ST_ENCRYPT = 2
ST_RECLAIM = 3
ST_KEYGEN = 4
ST_KEYNOTICE = 5  # Informational keyfile-path pause (no automatic backup)
ST_ENROLL = 6
ST_CONFIG = 7
ST_DRACUTCONF = 8
ST_CHROOT = 9
# Neither of these stages is checkpointed; resume reruns the boot rebuild
# and verification before it can prune or finalize the ESP.
ST_VERIFY = 10
ST_PRUNE = 11
ST_DONE = 12

REQUIRED_BINS = [
    "cryptsetup",
    "dracut",
    "grub-install",
    "grub-mkconfig",
    "grub-script-check",
    "btrfs",
    "arch-chroot",
    "lsblk",
    "findmnt",
    "mount",
    "umount",
]


def flush_stdin() -> None:
    # Discard any buffered input so stale Enter presses cannot
    # answer the next prompt. Harmless when stdin is not a tty.
    try:
        import termios

        fd = sys.stdin.fileno()
        termios.tcflush(fd, termios.TCIFLUSH)
    except Exception:
        pass


def _aborted() -> None:
    print("\nAborted.")
    raise SystemExit(130)


def ask(prompt: str) -> str:
    flush_stdin()
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        # Ctrl+D and Ctrl+C both abort instead of answering the prompt
        _aborted()
        raise AssertionError("unreachable: _aborted() exits the process")


def ask_yes_no(prompt: str, default: bool | None = None) -> bool:
    while True:
        suffix = ""
        if default is True:
            suffix = " [Y/n]"
        elif default is False:
            suffix = " [y/N]"
        answer = ask(prompt + suffix + " ").strip().lower()
        if answer == "" and default is not None:
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("Please answer y or n.")


def press_enter(prompt: str = "Press Enter to continue...") -> None:
    ask(prompt)


def ask_passphrase(prompt: str) -> str:
    flush_stdin()
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        # Ctrl+D and Ctrl+C both abort instead of answering the prompt
        _aborted()
        raise AssertionError("unreachable: _aborted() exits the process")


def run_command(
    cmd: list[str], capture_output: bool = False
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            cmd, text=True, capture_output=capture_output, check=False
        )
    except OSError as error:
        print(f"Error running command: {' '.join(cmd)}")
        print(error)
        sys.exit(1)


def run_required(
    cmd: list[str], capture_output: bool = False
) -> subprocess.CompletedProcess[str]:
    result = run_command(cmd, capture_output=capture_output)
    if result.returncode != 0:
        if result.stdout:
            print(result.stdout.strip())
        if result.stderr:
            print(result.stderr.strip())
        print(f"Command failed: {' '.join(cmd)}")
        sys.exit(result.returncode or 1)
    return result


STOP_SIGNALS = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}


def run_reencrypt(
    cmd: list[str], *, before_start=None, cancel_before_start=None
) -> int:
    """Supervise in a separate foreground tty group, without a kill fallback."""
    with open("/dev/tty", "rb", buffering=0) as tty:
        fd = tty.fileno()
        group = os.getpgrp()
        if os.tcgetpgrp(fd) != group or not os.isatty(0):
            die("reencryption requires an interactive foreground controlling terminal.")
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS | {signal.SIGTTOU})
        try:
            read_fd, write_fd = os.pipe()
            try:
                pid = os.fork()
                if pid == 0:
                    try:
                        os.close(write_fd)
                        os.setpgid(0, 0)
                        if os.read(read_fd, 1) != b"+":
                            os._exit(125)
                        os.close(read_fd)
                        for sig in STOP_SIGNALS:
                            signal.signal(sig, signal.SIG_DFL)
                        signal.pthread_sigmask(signal.SIG_SETMASK, mask - STOP_SIGNALS)
                        os.execvp(cmd[0], cmd)
                    except BaseException:
                        os._exit(125)

                foreground = False
                stopped = False
                status = None
                try:
                    os.setpgid(pid, pid)
                    if signal.sigtimedwait(STOP_SIGNALS, 0) is not None:
                        raise KeyboardInterrupt
                    if before_start is not None:
                        before_start()
                    if signal.sigtimedwait(STOP_SIGNALS, 0) is not None:
                        # The child has never been released from the pipe.
                        if cancel_before_start is not None:
                            cancel_before_start()
                        raise KeyboardInterrupt
                    os.tcsetpgrp(fd, pid)
                    foreground = True
                    os.write(write_fd, b"+")
                    while True:
                        done, child_status = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
                        if done:
                            if not os.WIFSTOPPED(child_status):
                                status = child_status
                                break
                            # Do not let terminal job-control stop strand the
                            # conversion or its foreground tty indefinitely.
                            if not stopped:
                                stopped = True
                                os.kill(pid, signal.SIGINT)
                            os.kill(pid, signal.SIGCONT)
                        if (
                            signal.sigtimedwait(STOP_SIGNALS, 0.1) is not None
                            and not stopped
                        ):
                            stopped = True
                            # The tty already delivers Ctrl+C to the child
                            # group. Only parent-directed stops arrive here.
                            try:
                                os.kill(pid, signal.SIGINT)
                            except ProcessLookupError:
                                pass
                finally:
                    os.close(write_fd)
                    write_fd = None
                    try:
                        if status is None:
                            if foreground and not stopped:
                                try:
                                    os.kill(pid, signal.SIGINT)
                                except ProcessLookupError:
                                    pass
                            os.waitpid(pid, 0)
                    finally:
                        if foreground:
                            os.tcsetpgrp(fd, group)
                if stopped or signal.sigtimedwait(STOP_SIGNALS, 0) is not None:
                    raise KeyboardInterrupt
                assert status is not None
                return os.waitstatus_to_exitcode(status)
            finally:
                if write_fd is not None:
                    os.close(write_fd)
                os.close(read_fd)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def die(message: str) -> None:
    print("Error: " + message)
    sys.exit(1)


def atomic_write(
    path: str,
    data: bytes,
    *,
    metadata=None,
    no_replace=False,
    key_provenance: bytes | None = None,
) -> None:
    directory, name = os.path.split(path)
    if os.path.realpath(directory) != directory:
        die(f"refusing to write through a symlink: {path}.")
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    tmp = ".beryllium-fde-" + uuid4().hex
    created = False
    try:
        os.fsync(dir_fd)  # check directory sync before publication
        fd = os.open(
            tmp,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=dir_fd,
        )
        created = True
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            if metadata is not None:
                os.fchown(fd, metadata.st_uid, metadata.st_gid)
                os.fchmod(fd, stat.S_IMODE(metadata.st_mode))
            if key_provenance is not None:
                os.setxattr(fd, KEY_PROVENANCE, key_provenance, os.XATTR_CREATE)
            os.fsync(fd)
        if no_replace:
            # VFAT has no hard links. Require Linux renameat2 NOREPLACE
            # rather than risking a check-then-replace of foreign state.
            rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
            if rename is None:
                die("atomic no-replace publication is unavailable.")
                return
            if rename(dir_fd, os.fsencode(tmp), dir_fd, os.fsencode(name), 1) != 0:
                error = ctypes.get_errno()
                raise OSError(error, os.strerror(error), path)
        else:
            os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        created = False
        os.fsync(dir_fd)
    finally:
        try:
            if created:
                os.unlink(tmp, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)


def read_config(path: str) -> tuple[str, os.stat_result]:
    if os.path.realpath(path) != path:
        die(f"unsupported symlink in configuration path {path}.")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            die(f"configuration is not a single-link regular file: {path}.")
        return handle.read(), info


def human_size(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024:
            return f"{n:.1f}{unit}" if unit != "B" else f"{int(n)}B"
        n /= 1024.0
    return f"{n:.1f}PiB"


def require_root() -> None:
    if os.geteuid() != 0:
        die("this tool must run as root")


def require_bins(where: str) -> None:
    # where: "live environment" or a description of the target
    binaries = (
        set(REQUIRED_BINS)
        - {"dracut", "grub-install", "grub-mkconfig", "grub-script-check"}
        | {"lsinitrd"}
        if where == "live environment"
        else set(REQUIRED_BINS)
    )
    missing = sorted(b for b in binaries if shutil.which(b) is None)
    if missing:
        die(f"missing required commands in the {where}: " + ", ".join(missing))


def lsblk_tree() -> list:
    result = run_required(
        [
            "lsblk",
            "-J",
            "-b",
            "-o",
            "NAME,TYPE,SIZE,SERIAL,MODEL,TRAN,FSTYPE,PTUUID,MOUNTPOINT,RM,UUID",
        ],
        capture_output=True,
    )
    return json.loads(result.stdout)["blockdevices"]


def lsblk_value(device: str, column: str) -> str | None:
    result = run_command(["lsblk", "-dno", column, device], capture_output=True)
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


def device_fstype(device: str) -> str | None:
    return lsblk_value(device, "FSTYPE")


# ------------------------------------------------- layout classification ---


def partition_role(fstype: str | None) -> str | None:
    """Classify a partition for the strict target-layout checks.

    'esp' for a FAT/ESP, 'btrfs' for the data root, 'luks' for a LUKS
    container, 'data' for any other known data holder -- and None for
    everything that must stay out of the decision: partitions without a
    recognizable filesystem (BIOS boot and similar system/non-data roles),
    swap partitions (checked separately by the swap gate)
    and partitions of unknown type. Ignoring those is what keeps an
    unusual-but-harmless partition from blocking a valid disk, while a
    second known data partition always blocks it."""
    if not fstype or "bios" in fstype.lower():
        return None
    if fstype in ESP_FSTYPES:
        return "esp"
    if fstype == "btrfs":
        return "btrfs"
    if fstype == "crypto_LUKS":
        return "luks"
    if fstype in DATA_FSTYPES:
        return "data"
    return None


def partition_children(node: dict) -> list:
    """Direct partitions of an lsblk tree node.

    Only 'part' children count: a disk's tree may also carry
    device-mapper or other nodes, and those are not partitions of this
    disk -- they must never take part in a layout decision."""
    return [
        child
        for child in (node.get("children") or [])
        if child.get("type") in ("part", None)
    ]


def disk_partitions(disk_name: str) -> list | None:
    """The partitions of a disk ('sda' or '/dev/sda'), read-only.

    None when the disk cannot be found in the lsblk tree."""
    wanted = (disk_name or "").split("/")[-1]
    for node in lsblk_tree():
        if node.get("name") == wanted and node.get("type") == "disk":
            return partition_children(node)
    return None


def validate_target_layout(disk: str, esp_part: str, root_part: str) -> None:
    """The endorsed target layout, proven before anything is planned.

    Exactly one FAT/ESP partition and exactly one btrfs partition, and no
    other partition that holds data. Partitions with a system/non-data
    role (UEFI, BL and friends) or an unknown type are ignored here. The
    mounted ESP and root must also be *those* two partitions -- this is
    what stops the live phase from pruning an ESP that is not the one on
    the target disk."""

    partitions = disk_partitions(disk)
    if partitions is None:
        die(f"Cannot enumerate the partitions of disk {disk}.")
    esp_parts = []
    btrfs_parts = []
    extra = []
    for child in partitions:
        if child.get("fstype") == "swap":
            die(f"persistent swap partition on the target disk: /dev/{child['name']}.")
        role = partition_role(child.get("fstype"))
        name = "/dev/" + child["name"]
        if role == "esp":
            esp_parts.append(name)
        elif role == "btrfs":
            btrfs_parts.append(name)
        elif role in ("data", "luks"):
            extra.append(f"{name} ({child.get('fstype')})")

    if len(esp_parts) != 1:
        die(
            f"disk {disk} has {len(esp_parts)} FAT/ESP partition(s) "
            f"({', '.join(esp_parts) or 'none'}); expected exactly one."
        )
    if os.path.realpath(esp_parts[0]) != os.path.realpath(esp_part):
        die(
            f"the mounted ESP {esp_part} is not the only ESP partition "
            f"({esp_parts[0]}) of {disk}; the layout is ambiguous."
        )
    if len(btrfs_parts) != 1:
        die(
            f"disk {disk} has {len(btrfs_parts)} btrfs partition(s) "
            f"({', '.join(btrfs_parts) or 'none'}); expected exactly one."
        )
    if os.path.realpath(btrfs_parts[0]) != os.path.realpath(root_part):
        die(
            f"the root partition {root_part} is not the only btrfs partition "
            f"({btrfs_parts[0]}) of {disk}; the layout is ambiguous."
        )
    if extra:
        die(
            f"disk {disk} has extra data partition(s): "
            + ", ".join(extra)
            + "; the endorsed layout is exactly one ESP and one btrfs root."
        )


def require_single_device_btrfs(device: str, expect: str | None, what: str) -> None:
    """Abort unless the btrfs filesystem on DEVICE is single-device.

    The conversion rewrites one partition in place, so a multi-device
    filesystem would be edited through a device this tool never sees;
    expect, when given, is the partition the one device must resolve to.
    The inspection is a read-only 'btrfs filesystem show' -- nothing is
    mounted, unlocked or changed by it."""
    result = run_command(["btrfs", "filesystem", "show", device], capture_output=True)
    output = (result.stdout or "") + (result.stderr or "")
    totals = [int(total) for total in re.findall(r"Total devices\s+(\d+)", output)]
    if result.returncode != 0 or not totals:
        lines = output.strip().splitlines()
        die(
            f"cannot inspect the {what} on {device}"
            + (": " + lines[-1] if lines else "")
            + "; refusing to continue."
        )
    if len(totals) > 1:
        die(f"more than one btrfs filesystem found on {device}; refusing to guess.")
    if totals[0] != 1:
        paths = re.findall(r"\bpath\s+(\S+)", output)
        die(
            f"the {what} on {device} is a multi-device btrfs "
            f"(btrfs reports {totals[0]} devices"
            + (": " + ", ".join(paths) if paths else "")
            + "); only a single-device filesystem whose only device is the "
            "target root partition can be converted safely."
        )
    if expect:
        expect_real = os.path.realpath(expect)
        paths = re.findall(r"\bpath\s+(\S+)", output)
        if len(paths) != 1:
            die(
                f"cannot parse exactly one device path from 'btrfs filesystem "
                f"show {device}' (found {len(paths)} path(s)"
                + (": " + ", ".join(paths) if paths else "")
                + f"); expected only {expect}; refusing to continue."
            )
        if os.path.realpath(paths[0]) != expect_real:
            die(
                f"the {what} on {device} reports {paths[0]} as its device; "
                f"expected only {expect}."
            )


def require_target_offline(ctx) -> None:
    """Refuse to convert a target disk that is still in use.

    Before this run mounts, unlocks, shrinks or reencrypts anything,
    every device of the target has to be silent: no partition mounted
    anywhere (an automounted ESP included), no active swap, no open
    mapping/holder, and no other mount of the target's filesystem. Every
    conflict is named so it can be undone.

    prepare() deliberately does not run this check: there the installed
    system's own root is mounted by definition. It matters here, where
    the conversion happens."""
    devices = ctx.get("target_devices") or []
    resolved = {}
    by_devno = {}
    for device in devices:
        try:
            info = os.stat(device)
        except FileNotFoundError:
            die(
                f"target device {device} is missing (it was found by lsblk "
                "moments ago); refusing to continue."
            )
        except OSError as error:
            die(
                f"cannot inspect target device {device} ({error}); "
                "cannot prove it is offline; refusing to continue."
            )
        resolved[os.path.realpath(device)] = device
        by_devno[info.st_rdev] = device
    uuids = ctx.get("target_uuids") or {}

    def match(path: str | None) -> str | None:
        """The target device this source names, if it is one of ours."""
        if not path:
            return None
        tag = re.match(r"^(UUID|LABEL|PARTUUID|PARTLABEL)=(.*)$", path)
        if tag:
            return uuids.get((tag.group(2) or "").lower())
        real = os.path.realpath(path)
        if real in resolved:
            return resolved[real]
        try:
            devno = os.stat(path).st_rdev
        except OSError:
            return None
        return by_devno.get(devno) if devno else None

    problems = []

    # every mount whose source is one of the target's own devices
    result = run_command(
        ["findmnt", "-e", "-rn", "-o", "SOURCE,TARGET"], capture_output=True
    )
    if result.returncode != 0:
        # fail closed: an unreadable mount table means the offline state
        # cannot be proven
        die("cannot read the mount table with findmnt; refusing to continue.")
    for line in (result.stdout or "").splitlines():
        fields = line.split(None, 1)
        if len(fields) != 2:
            continue
        source, target = fields
        # a btrfs subvolume mount appends the subvol: /dev/sda2[/@]
        device = match(source.split("[", 1)[0])
        if device:
            target = target.replace("\\x20", " ").replace("\\040", " ")
            problems.append(f"{device} is mounted at {target}")

    # active swap on any of them
    try:
        with open("/proc/swaps", "r", encoding="utf-8") as handle:
            swap_lines = handle.read().splitlines()[1:]
    except OSError as error:
        die(
            f"cannot read /proc/swaps ({error}); cannot prove the target is "
            "not used as swap; refusing to continue."
        )
    for line in swap_lines:
        fields = line.split()
        if not fields:
            continue
        device = match(fields[0])
        if device:
            problems.append(f"{fields[0]} is active swap for {device}")

    # open mappings/holders (LUKS, LVM, mdraid, ...) on any of them
    for device in devices:
        holders_dir = "/sys/class/block/" + os.path.basename(device) + "/holders"
        try:
            holders = sorted(os.listdir(holders_dir))
        except FileNotFoundError:
            die(
                f"cannot read {holders_dir} (no holders entry for "
                f"{device}); cannot prove it has no active mapping; "
                "refusing to continue."
            )
        except OSError as error:
            die(
                f"cannot read {holders_dir} ({error}); cannot prove "
                f"{device} has no active mapping/holder; refusing to continue."
            )
        for holder in holders:
            problems.append(f"{device} has an active mapping/holder: {holder}")

    if problems:
        print("Target is not offline; refusing to touch it:")
        for problem in problems:
            print("  - " + problem)
        die(
            f"{ctx['disk']} is still in use; unmount, swapoff or close the "
            "conflicting device(s) listed above and re-run this tool."
        )


def grub_target_for_machine() -> tuple[str, str]:
    machine = platform.machine()
    if machine == "aarch64":
        return "arm64-efi", "BOOTAA64.EFI"
    if machine == "x86_64":
        return "x86_64-efi", "BOOTX64.EFI"
    die(f"unsupported machine architecture: {machine}")
    raise AssertionError("unreachable: die() exits the process")


def read_handoff(root_mnt: str) -> dict:
    path = root_mnt + HANDOFF_FILE
    if not os.path.isfile(path) or os.path.realpath(path) != path:
        die(
            "handoff file not found at "
            + path
            + "\nRun 'beryllium-fde prepare' on the installed system first."
        )
    try:
        with open(path, "r", encoding="utf-8") as handle:
            handoff = json.load(handle)
    except (OSError, ValueError) as error:
        die(f"cannot read handoff file {path}: {error}")
    validate_handoff(handoff, path)
    return handoff


def validate_handoff(handoff: dict, path: str) -> None:
    """Reject any handoff that does not match the written schema exactly.

    The handoff drives destructive stages; a partial, corrupted or
    hand-edited file must abort the run instead of letting later stages
    trust values that were never validated. Every required key has to be
    present with the exact type and non-empty content it was written
    with; unknown keys are tolerated (forward compatibility), but the
    values that steer the run are checked hard."""
    if not isinstance(handoff, dict):
        die(f"handoff file {path} is not a JSON object; refusing to use it.")
    if handoff.get("tool") != "beryllium-fde":
        die(
            f"handoff file {path} was not written by this tool "
            f"(tool={handoff.get('tool')!r}); refusing to use it."
        )

    def bad(key: str, expected: str) -> None:
        die(
            f"handoff file {path}: key {key!r} is invalid "
            f"(expected {expected}, got {handoff.get(key)!r}); "
            "refusing to use a corrupted handoff."
        )

    for key in (
        "disk",
        "ptuuid",
        "part",
        "esp_part",
        "esp_uuid",
        "btrfs_uuid",
        "grub_target",
        "boot_name",
    ):
        value = handoff.get(key)
        if not isinstance(value, str) or not value.strip():
            bad(key, "a non-empty string")
    if "disk_serial" in handoff and not isinstance(handoff["disk_serial"], str):
        bad("disk_serial", "a string")
    for key in ("luks_uuid",):
        if key in handoff and handoff[key] is not None:
            value = handoff[key]
            if not isinstance(value, str) or not value.strip():
                bad(key, "a non-empty string")
    stage = handoff.get("stage_completed")
    if not isinstance(stage, int) or isinstance(stage, bool):
        bad("stage_completed", "an integer")
    if stage is None or stage < -1 or stage > ST_DONE:
        die(
            f"handoff file {path}: stage_completed={stage} is outside the "
            f"valid range -1..{ST_DONE}; refusing to use a corrupted handoff."
        )
    phase = handoff.get("phase")
    if phase not in ("prepared", "encrypted"):
        die(
            f"handoff file {path}: phase={phase!r} is neither 'prepared' "
            "nor 'encrypted'; refusing to use a corrupted handoff."
        )


def write_handoff(root_mnt: str, handoff: dict) -> None:
    path = root_mnt + HANDOFF_FILE
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    # write to a temporary file in the same directory, flush it to disk and
    # rename it over the real file: an interruption can then never leave a
    # truncated or half-written handoff behind. The handoff carries no
    # secrets but stays root-only (0600).
    tmp_path = os.path.join(directory, ".handoff.json.tmp")
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(handoff, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
        dir_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def set_stage(ctx, stage: int) -> None:
    ctx["handoff"]["stage_completed"] = stage
    # a finished stage must survive a crash or power loss immediately, so
    # the handoff is written right away -- remounting the root first when
    # the stage left it unmounted (the encrypt stage does)
    persist_handoff(ctx)


def persist_handoff(ctx) -> None:
    if not os.path.ismount(ROOT_MNT):
        # mount_root picks the selected partition while the disk is not LUKS
        # yet and the mapper source afterwards, so unlock the mapper first
        # when a previous stage already converted the disk
        if ctx.get("mapper"):
            open_mapper(ctx, None)
        mount_root(ctx)
    require_owned_mount(ctx, ROOT_MNT)
    write_handoff(ROOT_MNT, ctx["handoff"])


def mountinfo_records() -> list[tuple[str, tuple[str, ...]]] | None:
    """Every mountpoint the kernel currently reports, from /proc/self/mountinfo.

    Returns None when the mount table cannot be read at all -- callers
    must treat that as 'unknown', never as 'nothing is mounted', because
    a deletion or an unmount verified against an empty result would then
    act on missing information."""
    targets = []
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8") as handle:
            for line in handle:
                fields = line.split()
                if len(fields) < 10 or "-" not in fields[6:]:
                    return None
                target = fields[4]
                target = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), target)
                targets.append((target, tuple(fields)))
    except OSError:
        return None
    return targets


def mounted_under(prefix: str) -> list[str] | None:
    """Mountpoints at or below prefix, deepest first -- or None when the
    mount table is unreadable and nothing can be established."""
    records = mountinfo_records()
    if records is None:
        return None
    prefix = os.path.abspath(prefix)
    hits = {
        target
        for target, _ in records
        if target == prefix or target.startswith(prefix + os.sep)
    }
    return sorted(hits, key=lambda point: point.count(os.sep), reverse=True)


def exact_mounts(target: str) -> list[tuple[str, ...]]:
    records = mountinfo_records()
    if records is None:
        die("cannot read mount identities; no teardown attempted.")
        return []
    return [record for path, record in records if path == target]


def require_owned_mount(ctx, target: str) -> None:
    record = ctx["owned_mounts"].get(target)
    if record is None or exact_mounts(target) != [record]:
        die(f"mount at {target} is not the one created by this run.")


def mount_owned(
    ctx, target: str, source: str, fstypes: tuple[str, ...], fsroot: str, opts: str
) -> None:
    require_workspace(ctx)
    if mounted_under(target) != [] or os.path.realpath(target) != target:
        die(f"unexpected or unidentifiable pre-existing mount/path at {target}.")
    run_required(["mount", "-t", fstypes[0], "-o", opts, source, target])
    records = exact_mounts(target)
    require_mount(target, source, fstypes, fsroot)
    if len(records) != 1 or exact_mounts(target) != records:
        die(f"cannot record the exact mount created at {target}.")
    ctx["owned_mounts"][target] = records[0]


def umount_retry(ctx, target: str) -> None:
    """Unmount target, retrying until it is really gone.

    A slow SD card or a busy filesystem can fail umount for minutes;
    giving up is never an option here, because an unmount failure would
    let later cleanup skip work -- or delete a tree that is still mounted."""
    attempt = 0
    while True:
        current = exact_mounts(target)
        below = mounted_under(target)
        if not current and below == []:
            ctx["owned_mounts"].pop(target, None)
            return
        if below != [target]:
            die(
                f"unexpected nested mounts or unreadable mount state at {target}; not unmounting."
            )
        require_owned_mount(ctx, target)
        attempt += 1
        result = run_command(["umount", target], capture_output=True)
        if not exact_mounts(target):
            continue
        if attempt == 1 or attempt % 10 == 0:
            output = (result.stderr or "").strip() or (result.stdout or "").strip()
            detail = ": " + output.splitlines()[-1] if output else ""
            print(
                f"umount {target} still mounted (attempt {attempt}){detail}; "
                "waiting and retrying..."
            )
        time.sleep(RETRY_DELAY)


def require_mount(
    target: str,
    source: str,
    fstypes: tuple[str, ...],
    fsroot: str,
    *,
    containing: bool = False,
    mountpoint: str | None = None,
) -> None:
    if os.path.realpath(target) != target:
        die(f"mount path {target} traverses a symlink.")
    result = run_required(
        [
            "findmnt",
            "--json",
            "--nofsroot",
            "-o",
            "TARGET,SOURCE,FSTYPE,FSROOT",
            "--target" if containing else "--mountpoint",
            target,
        ],
        capture_output=True,
    )
    rows = json.loads(result.stdout)["filesystems"]
    if len(rows) == 1:
        row = rows[0]
        actual = row.get("source") or ""
        if (
            row.get("target") == (mountpoint or target)
            and actual.startswith("/dev/")
            and os.path.realpath(actual) == os.path.realpath(source)
            and row.get("fstype") in fstypes
            and row.get("fsroot") == fsroot
        ):
            return
    die(f"cannot prove {target} is backed by {source} at filesystem root {fsroot}.")


def mount_root(ctx, *, readonly: bool = False) -> None:
    source = MAPPER_DEV if ctx["mapper"] else ctx["p2"]
    if ctx["mapper"]:
        require_owned_mapper(ctx)
    mounts = mounted_under(ROOT_MNT)
    if mounts is None or os.path.realpath(ROOT_MNT) != ROOT_MNT:
        die(f"cannot establish a safe mount path at {ROOT_MNT}.")
        return
    if ROOT_MNT not in mounts:
        if mounts:
            die(f"unexpected mounts below {ROOT_MNT}.")
        os.makedirs(ROOT_MNT, exist_ok=True)
        opts = "subvol=@,ro,rescue=nologreplay" if readonly else "subvol=@"
        mount_owned(ctx, ROOT_MNT, source, ("btrfs",), "/@", opts)
    require_owned_mount(ctx, ROOT_MNT)
    for point in mounts:
        require_owned_mount(ctx, point)
    records = exact_mounts(ROOT_MNT)
    if len(records) != 1 or ("ro" if readonly else "rw") not in records[0][5].split(
        ","
    ):
        die("target root mount mode does not match the requested mode.")
    require_mount(ROOT_MNT, source, ("btrfs",), "/@")


def umount_root(ctx) -> None:
    umount_retry(ctx, ROOT_MNT)


def read_passfile() -> str | None:
    """Passphrase an earlier step left in PASSFILE, if any."""
    try:
        with open(PASSFILE, "r", encoding="utf-8") as handle:
            content = handle.read()
    except OSError:
        return None
    if content.endswith("\n"):
        # files written by older versions of this tool had a trailing
        # newline; strip it so they keep unlocking
        content = content[:-1]
    return content or None


def write_passfile(passphrase: str) -> None:
    """Persist the passphrase exactly as typed -- no trailing newline.

    Single source of truth for every passphrase write: cryptsetup's
    --key-file consumes the complete file, so a newline would become part
    of the key. The self-tests would then all pass (they read the same
    file) while GRUB, which sees only what the user typed, could never
    unlock the disk."""
    fd = os.open(PASSFILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
        handle.write(passphrase)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(PASSFILE, 0o600)


def drop_passfile() -> None:
    try:
        os.unlink(PASSFILE)
    except OSError:
        pass


def mapper_backing_device() -> str | None:
    """What the cryptroot mapping is actually backed by, read-only.

    Returns the underlying device path reported by 'cryptsetup status',
    None when there is no mapping at all, and '' when a mapping node
    exists but its backing device cannot be determined -- the last case
    is never collapsed into 'no mapping', so callers fail closed on it
    instead of trusting a device node they cannot prove is theirs."""
    if not os.path.exists(MAPPER_DEV):
        return None
    result = run_command(["cryptsetup", "status", MAPPER_NAME], capture_output=True)
    if result.returncode != 0:
        return ""
    match = re.search(r"^\s*device:\s+(\S+)", result.stdout or "", re.MULTILINE)
    return match.group(1) if match else ""


def mapper_is_ours(ctx, backing: str | None = None) -> bool:
    """True only when the existing mapping provably maps ctx['p2'].

    Pass the already-resolved backing device to avoid re-running
    'cryptsetup status'."""
    if backing is None:
        backing = mapper_backing_device()
    if not backing:
        return False
    return os.path.realpath(backing) == os.path.realpath(ctx["p2"])


def block_devno(path: str) -> int:
    info = os.stat(path)
    if not stat.S_ISBLK(info.st_mode):
        raise ValueError(f"not a block device: {path}")
    return info.st_rdev


def sysfs_block_integer(path: str, field: str) -> int:
    devno = block_devno(path)
    with open(
        f"/sys/dev/block/{os.major(devno)}:{os.minor(devno)}/{field}", encoding="ascii"
    ) as handle:
        return int(handle.read())


def mapper_identity(ctx) -> tuple[int, int, int]:
    devno = block_devno(MAPPER_DEV)
    sequence = sysfs_block_integer(MAPPER_DEV, "diskseq")
    backing = mapper_backing_device()
    if not backing or not mapper_is_ours(ctx, backing) or sequence <= 0:
        raise ValueError("cannot prove mapper backing identity")
    return devno, sequence, block_devno(backing)


def require_owned_mapper(ctx) -> None:
    if ctx.get("owned_mapper") is None or mapper_identity(ctx) != ctx["owned_mapper"]:
        die(f"{MAPPER_DEV} is not the mapping created by this run.")


def open_mapper(ctx, passphrase: str | None) -> None:
    if ctx.get("owned_mapper") is not None or os.path.lexists(MAPPER_DEV):
        require_owned_mapper(ctx)
        return
    if passphrase is not None:
        write_passfile(passphrase)
    ensure_passfile(ctx["p2"])
    run_required(
        [
            "cryptsetup",
            "open",
            "--key-slot",
            "0",
            "--key-file",
            PASSFILE,
            ctx["p2"],
            MAPPER_NAME,
        ]
    )
    ctx["owned_mapper"] = mapper_identity(ctx)
    ctx["mapper"] = MAPPER_NAME


def close_mapper(ctx) -> None:
    require_owned_mapper(ctx)
    result = run_command(["cryptsetup", "close", MAPPER_NAME], capture_output=True)
    if result.returncode != 0:
        output = (result.stderr or "").strip() or (result.stdout or "").strip()
        detail = ": " + output.splitlines()[-1] if output else ""
        die(f"could not close {MAPPER_NAME}{detail}; refusing to continue.")
    if os.path.lexists(MAPPER_DEV):
        die(f"{MAPPER_DEV} still exists after close.")
    ctx["owned_mapper"] = None


# ---------------------------------------------------------------- prepare ---


def check_no_existing_rd_luks() -> None:
    """Refuse to prepare when the GRUB config already carries rd.luks.

    This tool writes its own rd.luks.name=<uuid>=cryptroot parameter in
    the config stage; an rd.luks token left over from an earlier or
    foreign setup would survive the edit and be resurrected by
    grub-mkconfig alongside the new one, breaking the boot handover.
    Read-only scan of the two files grub-mkconfig reads, ignoring blank
    and comment lines; these files are never modified here."""
    token = re.compile(r"\brd\.luks\b")
    offending = []
    for path in ("/etc/default/grub", "/boot/grub/grub.cfg"):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                lines = handle.read().splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if token.search(stripped):
                offending.append(f"{path}:{lineno}")
    if offending:
        die(
            "rd.luks kernel parameter already present in the GRUB "
            "configuration (" + ", ".join(offending) + "); remove it and "
            "regenerate grub.cfg before running prepare again -- this "
            "check does not modify the configuration."
        )


def require_boot_on_root(root_mnt: str, root_device: str) -> None:
    boot = root_mnt.rstrip("/") + "/boot"
    require_mount(
        boot, root_device, ("btrfs",), "/@", containing=True, mountpoint=root_mnt
    )
    mounts = mounted_under(boot)
    if mounts is None or any(point != boot + "/efi" for point in mounts):
        die(
            "/boot and its payloads must be on @, with only /boot/efi mounted separately."
        )
    ids = [
        run_required(
            ["btrfs", "inspect-internal", "rootid", path], capture_output=True
        ).stdout.strip()
        for path in (root_mnt, boot)
    ]
    if not ids[0].isdigit() or ids[0] != ids[1]:
        die("/boot is not in the active @ subvolume.")


def fstab_rows(content: str, path: str) -> list[tuple[int, str, str, str, str]]:
    rows = []
    for lineno, line in enumerate(content.splitlines(), 1):
        fields = line.strip().split()
        if not fields or fields[0].startswith("#"):
            continue
        if len(fields) < 4:
            die(f"{path}:{lineno}: malformed fstab entry.")
        source, target, fstype, opts = (
            re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), x) for x in fields[:4]
        )
        rows.append((lineno, source, os.path.normpath(target), fstype, opts))
    return rows


def validate_fstab_swap(rows, path: str, disk: str, root_uuid: str) -> None:
    def block_source(source: str) -> str:
        tag = re.fullmatch(r"(UUID|LABEL|PARTUUID|PARTLABEL)=(.+)", source)
        if tag and "/" not in tag[2] and tag[2] not in (".", ".."):
            return f"/dev/disk/by-{tag[1].lower()}/{tag[2]}"
        return source

    for lineno, source, _, fstype, _ in rows:
        if fstype != "swap":
            continue
        dev = block_source(source)
        if re.fullmatch(r"/dev/zram[0-9]+", source):
            # A zram device need not exist in the live environment.
            # This does not inspect optional zram writeback configuration.
            continue
        if source.startswith("/") and not source.startswith("/dev/"):
            if os.path.normpath(source) != source:
                die(f"{path}:{lineno}: ambiguous swapfile path.")
            mounts = [
                row
                for row in rows
                if row[3] != "swap"
                and row[2].startswith("/")
                and (
                    row[2] == "/" or source == row[2] or source.startswith(row[2] + "/")
                )
            ]
            nearest = max((len(row[2]) for row in mounts), default=0)
            owners = [row for row in mounts if len(row[2]) == nearest]
            if len(owners) != 1 or {"bind", "rbind"}.intersection(
                owners[0][4].split(",")
            ):
                die(f"{path}:{lineno}: cannot establish swapfile backing filesystem.")
                return
            owner = owners[0]
            target_root = path.removesuffix("/etc/fstab")
            if os.path.realpath(target_root + source) != target_root + source:
                die(f"{path}:{lineno}: symlinked swapfile path is unsupported.")
            if owner[1] == "UUID=" + root_uuid and owner[3] == "btrfs":
                continue  # the normal target fstab subvolume gate also checks this mount
            dev = block_source(owner[1])
        if not dev.startswith("/dev/"):
            die(f"{path}:{lineno}: cannot resolve configured swap backing storage.")
        block_devno(dev)  # unresolved tags and absent disks are not evidence of safety
        parents = run_required(
            [
                "lsblk",
                "--inverse",
                "--noheadings",
                "--raw",
                "--paths",
                "--output",
                "NAME,TYPE",
                dev,
            ],
            capture_output=True,
        ).stdout
        ancestry = [line.split() for line in parents.splitlines()]
        if not ancestry or any(len(row) != 2 for row in ancestry):
            die(f"{path}:{lineno}: cannot establish swap block-device ancestry.")
        disks = {block_devno(name) for name, kind in ancestry if kind == "disk"}
        if not disks or block_devno(disk) in disks:
            die(
                f"{path}:{lineno}: swap is on the target disk outside encrypted root, or its disk is unknown."
            )


def validate_target_fstab(
    root_mnt: str,
    root_device: str,
    root_part: str,
    esp_part: str,
    root_uuid: str,
    esp_uuid: str,
    old_root: str,
    listed: str,
    disk: str,
) -> None:
    expected_subvols = {
        "/": "@",
        "/home": "@home",
        "/var/log": "@log",
        "/var/cache": "@cache",
        "/var/cache/pacman/pkg": "@pkg",
        "/swap": "@swap",
        "/.snapshots": "@.snapshots",
    }
    ids = {
        path: ident
        for ident, path in re.findall(r"^ID (\d+) .*?\bpath (.+)$", listed, re.M)
    }
    fs_source = "UUID=" + root_uuid
    esp_source = "UUID=" + esp_uuid
    root_aliases = {fs_source, root_device, root_part, old_root}
    for dev in {root_device, root_part}:
        for key in ("LABEL", "PARTUUID", "PARTLABEL", "UUID"):
            value = lsblk_value(dev, key)
            if value:
                root_aliases.add(f"{key}={value}")
                root_aliases.add(f"/dev/disk/by-{key.lower()}/{value}")
    esp_aliases = {esp_source, esp_part}
    for key in ("LABEL", "PARTUUID", "PARTLABEL", "UUID"):
        value = lsblk_value(esp_part, key)
        if value:
            esp_aliases.add(f"{key}={value}")
            esp_aliases.add(f"/dev/disk/by-{key.lower()}/{value}")

    seen = set()
    path = root_mnt.rstrip("/") + "/etc/fstab"
    content, _ = read_config(path)
    rows = fstab_rows(content, path)
    for lineno, source, target, fstype, opts in rows:
        if fstype == "swap":
            continue
        real = os.path.realpath(source) if source.startswith("/dev/") else source
        is_root = source in root_aliases or real in {
            os.path.realpath(root_device),
            os.path.realpath(root_part),
        }
        is_esp = source in esp_aliases or real == os.path.realpath(esp_part)
        if target not in {"/", "/boot/efi", "/boot"} and not target.startswith(
            "/boot/"
        ):
            if not is_root and not is_esp:
                continue  # unrelated mounts are not part of the target layout
        options = opts.split(",")
        subvol = [
            item.split("=", 1)[1] for item in options if item.startswith("subvol=")
        ]
        subvol_id = [
            item.split("=", 1)[1] for item in options if item.startswith("subvolid=")
        ]
        wanted = expected_subvols.get(target)
        if target == "/boot/efi":
            valid = (
                source == esp_source
                and fstype in ESP_FSTYPES
                and not (subvol or subvol_id)
            )
        else:
            valid = (
                wanted in ids
                and source == fs_source
                and fstype == "btrfs"
                and subvol in ([wanted], ["/" + str(wanted)])
                and (not subvol_id or subvol_id == [ids[wanted]])
            )
        if not valid or target in seen or {"bind", "rbind"}.intersection(options):
            die(
                f"{path}:{lineno}: unsupported source or subvolume for {target}; "
                "use the target filesystem UUID and endorsed mount layout."
            )
        seen.add(target)
    if not {"/", "/boot/efi"}.issubset(seen):
        die(f"{path}: expected UUID-based entries for / and /boot/efi.")
    validate_fstab_swap(rows, path, disk, root_uuid)


def prepare(args: argparse.Namespace) -> None:
    require_root()

    # The strict offline-target gate is deliberately NOT run here: on the
    # installed system the very root being checked is mounted by
    # definition. live() enforces it where the conversion happens.

    result = run_required(["findmnt", "-no", "SOURCE", "/"], capture_output=True)
    source = result.stdout.strip()
    # btrfs reports /dev/node[/@subvol]
    part = source.split("[", 1)[0]
    if not part.startswith("/dev/"):
        die(
            f"System not on a plain block device (found {source}) "
            "Not an installed system?"
        )

    if part.startswith("/dev/mapper/"):
        die("The system appears to be already encrypted. Cannot continue.")

    fstype = device_fstype(part)
    if fstype == "crypto_LUKS":
        die("System partition is already LUKS encrypted; Nothing to do.")
    if fstype != "btrfs":
        die(
            f"System filesystem is {fstype}, expected btrfs. Cannot operate on other filesystems."
        )

    disk = lsblk_value(part, "PKNAME")
    if not disk:
        die(f"Cannot determine the parent disk of {part}.")
    disk = "/dev/" + disk

    esp_source = run_command(
        ["findmnt", "-no", "SOURCE", "/boot/efi"], capture_output=True
    )
    if esp_source.returncode != 0:
        die("/boot/efi is not mounted; expected a vfat ESP there.")
    esp_part = esp_source.stdout.strip().split("[", 1)[0]
    if device_fstype(esp_part) not in ("vfat", "fat32"):
        die(f"ESP {esp_part} is not a FAT filesystem.")

    # The endorsed target layout, proven before anything is planned:
    # exactly one FAT/ESP and exactly one btrfs on this disk, no other
    # data partition, and the mounted ESP/root really are those two --
    # otherwise the live phase could prune the wrong ESP.
    validate_target_layout(disk, esp_part, part)
    require_boot_on_root("/", part)
    require_mount("/boot/efi", esp_part, ESP_FSTYPES, "/")

    target, boot_name = grub_target_for_machine()
    require_bins("installed system")
    preflight_boot_inputs("", target)

    # A multi-device btrfs would be edited through a device this tool
    # never sees; prove (read-only) that the root filesystem is
    # single-device and that its only device is the root partition.
    require_single_device_btrfs(part, part, "root btrfs")

    # an rd.luks parameter already present in the installed GRUB config
    # would be duplicated by the conversion; refuse before anything is
    # planned (read-only check on the installed system)
    check_no_existing_rd_luks()

    usage = run_required(
        ["btrfs", "filesystem", "usage", "-b", "/"], capture_output=True
    ).stdout
    candidates = []
    match = re.search(r"Free \(estimated\):\s+(\d+)", usage)
    if match:
        candidates.append(int(match.group(1)))
    match = re.search(r"Unallocated:\s+(\d+)", usage)
    if match:
        candidates.append(int(match.group(1)))
    if not candidates:
        die(
            "Could not parse 'btrfs filesystem usage' output; "
            "Cannot verify shrink headroom."
        )
    free = min(candidates)
    if free < MIN_FREE_BYTES:
        die(
            f"Only {human_size(free)} free/unallocated on root; "
            f"Need at least {human_size(MIN_FREE_BYTES)} to vacate the "
            f"{REDUCE_SIZE} tail safely."
        )

    subvol_list = run_required(
        ["btrfs", "subvolume", "list", "/"], capture_output=True
    ).stdout
    subvols = [line.split()[-1] for line in subvol_list.splitlines() if line.strip()]
    if "@" not in subvols:
        die("btrfs subvolume '@' not found; not the endorsed Beryllium layout.")
    missing_subvols = [
        s
        for s in ("@home", "@log", "@cache", "@pkg", "@swap", "@.snapshots")
        if s not in subvols
    ]
    if missing_subvols:
        print("Warning: missing expected subvolumes: " + ", ".join(missing_subvols))

    if not args.i_have_a_backup:
        print("\nWARNING: encryption converts the entire partition in place.")
        print("A full disk backup is mandatory; a failure mid-conversion WILL")
        print("DESTROY the filesystem beyond recovery.")
        print()
        print("A FULL image backup is recommended.")
        if not ask_yes_no(
            "Do you have a verified full backup of this system?", default=False
        ):
            die("No backup acknowledged; prepare aborted.")
    else:
        print("Backup acknowledgement given via --i-have-a-backup.")

    serial = lsblk_value(disk, "SERIAL") or ""
    ptuuid = lsblk_value(disk, "PTUUID")
    if not ptuuid:
        die(f"Disk {disk} has no partition table UUID (PTUUID); aborting.")

    btrfs_uuid = lsblk_value(part, "UUID")
    esp_uuid = lsblk_value(esp_part, "UUID")
    if btrfs_uuid is None or esp_uuid is None:
        die("cannot read the root and ESP filesystem UUIDs.")
        return
    validate_target_fstab(
        "/", part, part, esp_part, btrfs_uuid, esp_uuid, part, subvol_list, disk
    )

    handoff = {
        "tool": "beryllium-fde",
        "phase": "prepared",
        "stage_completed": -1,
        "disk": disk,
        "disk_serial": serial,
        "ptuuid": ptuuid,
        "part": part,
        "esp_part": esp_part,
        "esp_uuid": esp_uuid,
        "btrfs_uuid": btrfs_uuid,
        "grub_target": target,
        "boot_name": boot_name,
        "created": os.popen("date -Is").read().strip(),
    }
    write_handoff("/", handoff)

    print("\nPreparation complete. The system passed every safety check.")
    print(f"Handoff written to {HANDOFF_FILE}")
    print("\nNext steps:")
    print("  1. If you haven't already, BACKUP THIS MACHINE FULLY.")
    print("  2. Boot the latest Beryllium OS ISO on this machine.")
    print("  3. Do not continue with the Bakery install.")
    print("  4. Run 'beryllium-fde live' from the live environment.")
    print("     It will locate this disk via the handoff file and resume this process.")
    print("  5. After it finishes and you reboot, only GRUB will ask for a")
    print("     passphrase; the system decrypts itself afterwards.")


# ------------------------------------------------------------------ live ----


def find_live_disk(tree: list) -> set[str]:
    live_sources = []
    for point in ("/run/miso", "/"):
        result = run_command(["findmnt", "-no", "SOURCE", point], capture_output=True)
        if result.returncode == 0 and result.stdout.strip():
            live_sources.append(result.stdout.strip().split("[", 1)[0])

    def disk_of_node(name: str) -> str | None:
        for disk in tree:
            if disk.get("name") == name and disk.get("type") == "disk":
                return disk["name"]
            for child in disk.get("children", []) or []:
                if child.get("name") == name:
                    return disk["name"]
        return None

    live_disks = set()
    for source in live_sources:
        name = os.path.basename(source)
        disk = disk_of_node(name)
        if disk:
            live_disks.add(disk)
    return live_disks


def select_disk(tree: list, live_disks: set[str]) -> dict:
    disks = [
        d
        for d in tree
        if d.get("type") == "disk"
        and d["name"] not in live_disks
        and not d["name"].startswith("zram")
    ]
    if not disks:
        die("no candidate disks found (only the live medium is present?).")

    print("Disks available for encryption:\n")
    for index, disk in enumerate(disks, start=1):
        serial = disk.get("serial") or "-"
        model = (disk.get("model") or "-").strip()
        size = human_size(disk.get("size") or 0)
        print(f"  {index}) {disk['name']}  {size:>9}  {model}  (serial {serial})")

    while True:
        answer = ask(
            f"\nSelect the system disk for encryption [1-{len(disks)}]: "
        ).strip()
        if answer.isdigit() and 1 <= int(answer) <= len(disks):
            return disks[int(answer) - 1]
        print("Invalid selection.")


def validate_layout(
    disk: dict,
) -> tuple[dict, dict]:
    """Resolve exactly one ESP and exactly one root on the target disk.

    The live phase prunes the ESP down to a single EFI binary, so the ESP
    choice must be unambiguous: exactly one FAT partition, exactly one
    btrfs root -- or the single LUKS container of an interrupted
    conversion -- and no other partition that holds data. Partitions with
    a system/non-data role (BIOS boot, swap and friends) or an unknown
    type stay out of this decision; persistent swap gets a separate check."""
    children = partition_children(disk)
    if len(children) < 2:
        die(
            f"disk {disk['name']} has {len(children)} partition(s); "
            "expected at least 2 (ESP + root)."
        )
    children = sorted(children, key=lambda c: c["name"])

    esp_parts = []
    btrfs_parts = []
    luks_parts = []
    extra = []
    for child in children:
        if child.get("fstype") == "swap":
            die(f"persistent swap partition on the target disk: /dev/{child['name']}.")
        role = partition_role(child.get("fstype"))
        if role == "esp":
            esp_parts.append(child)
        elif role == "btrfs":
            btrfs_parts.append(child)
        elif role == "luks":
            luks_parts.append(child)
        elif role == "data":
            extra.append(f"{child['name']} ({child.get('fstype')})")

    if not esp_parts:
        die(f"no vfat ESP partition found on {disk['name']}.")
    if len(esp_parts) > 1:
        names = ", ".join(child["name"] for child in esp_parts)
        die(
            f"{len(esp_parts)} FAT/ESP partitions on {disk['name']} ({names}); "
            "the ESP would be ambiguous, refusing to choose one to prune."
        )
    if extra:
        die(
            f"disk {disk['name']} has extra data partition(s): "
            + ", ".join(extra)
            + "; the endorsed layout is exactly one ESP and one btrfs root."
        )
    if len(btrfs_parts) > 1:
        names = ", ".join(child["name"] for child in btrfs_parts)
        die(
            f"{len(btrfs_parts)} btrfs partitions on {disk['name']} ({names}); "
            "refusing to choose one as the root."
        )
    if len(luks_parts) > 1:
        names = ", ".join(child["name"] for child in luks_parts)
        die(
            f"{len(luks_parts)} LUKS partitions on {disk['name']} ({names}); "
            "refusing to choose one as the root."
        )
    if btrfs_parts and luks_parts:
        die(
            f"disk {disk['name']} holds both a btrfs partition "
            f"({btrfs_parts[0]['name']}) and a LUKS container "
            f"({luks_parts[0]['name']}); refusing to choose the root."
        )
    if btrfs_parts:
        return esp_parts[0], btrfs_parts[0]
    if luks_parts:
        return esp_parts[0], luks_parts[0]
    die(
        f"no plain btrfs root partition found on {disk['name']} "
        "(and no LUKS container either)."
    )
    raise AssertionError("unreachable: die() exits the process")


def btrfs_device_size(ctx) -> tuple[str, int]:
    output = run_required(
        ["btrfs", "filesystem", "show", "--raw", ROOT_MNT], capture_output=True
    ).stdout
    rows = re.findall(
        r"^\s*devid\s+(\d+)\s+size\s+(\d+)\s+used\s+\d+\s+path\s+(\S+)\s*$",
        output,
        re.M,
    )
    source = MAPPER_DEV if ctx["mapper"] else ctx["p2"]
    if (
        re.findall(r"Total devices\s+(\d+)", output) == ["1"]
        and len(rows) == 1
        and int(rows[0][0]) > 0
        and block_devno(rows[0][2]) == block_devno(source)
    ):
        return rows[0][0], int(rows[0][1])
    die("cannot establish the exact size of the single target Btrfs device.")
    raise AssertionError("unreachable: die() exits the process")


def require_shrink_target(ctx) -> int:
    target = ctx["handoff"].get("tail_target_bytes")
    size = run_required(
        ["lsblk", "-bdno", "SIZE", ctx["p2"]], capture_output=True
    ).stdout.strip()
    if (
        type(target) is not int
        or target < MIN_FREE_BYTES
        or target % 4096
        or not size.isdecimal()
        or target + TAIL_SHRINK_BYTES > int(size)
    ):
        die(
            "missing or invalid absolute Btrfs shrink target. If this is an older "
            "tail checkpoint, verify the filesystem and tail room offline against "
            "the backup before proceeding; no further resize or encryption attempted."
        )
        raise AssertionError("unreachable: die() exits the process")
    return target


def do_tail_room(ctx) -> None:
    mount_root(ctx)
    devid, actual = btrfs_device_size(ctx)
    if "tail_target_bytes" not in ctx["handoff"]:
        ctx["handoff"]["tail_target_bytes"] = actual - TAIL_SHRINK_BYTES
        require_shrink_target(ctx)
        persist_handoff(ctx)  # write the absolute target BEFORE resizing
        # A bootstrap mount deliberately does not replay Btrfs's tree log.
        # Commit the target to a transaction, not just the fsync log.
        run_required(["btrfs", "filesystem", "sync", ROOT_MNT])
    target = require_shrink_target(ctx)
    if actual == target:
        umount_root(ctx)
        return
    if actual != target + TAIL_SHRINK_BYTES:
        die(
            f"Btrfs size {actual} is neither the original size nor the recorded target {target}; refusing to resize."
        )
    print(f"Shrinking btrfs to {target} bytes to vacate the device tail...")
    result = run_command(
        ["btrfs", "filesystem", "resize", f"{devid}:{target}", ROOT_MNT],
        capture_output=True,
    )
    if result.returncode != 0:
        if result.stderr:
            print(result.stderr.strip())
        umount_root(ctx)
        die(
            "could not shrink the filesystem. Try balancing first "
            "(btrfs balance start <mount>) or free up space, then re-run "
            "this tool; nothing else was changed."
        )
    if btrfs_device_size(ctx) != (devid, target):
        die("Btrfs size after resize does not match the recorded target.")
    umount_root(ctx)


# Tri-state result for reencrypt_pending(): only a successful metadata
# read proves the device is clear; anything else is "unknown" and must be
# treated as possibly pending (fail-closed) by every resume loop.
REENCRYPT_CLEAR = "clear"
REENCRYPT_PENDING = "pending"
REENCRYPT_UNKNOWN = "unknown"


def reencrypt_pending(device: str) -> str:
    """One of REENCRYPT_CLEAR, REENCRYPT_PENDING or REENCRYPT_UNKNOWN:
    whether the LUKS2 metadata records an initialized but unfinished
    reencryption, and whether that could be determined at all.

    Only a successful luksDump plus successfully parsed metadata with no
    reencrypt requirement flags and no 'in-reencryption' segment flags
    reports REENCRYPT_CLEAR. Any command failure, missing JSON or parse
    error reports REENCRYPT_UNKNOWN, which keeps every resume loop below
    from treating an unreadable device as 'nothing to resume' and
    declaring a possibly unfinished conversion done.

    cryptsetup records the pending operation as a requirement flag
    (offline-reencrypt / online-reencrypt[-v2|-v3]) in the config section,
    plus an 'in-reencryption' flag on the segments; both are wiped once the
    conversion completes."""
    result = run_command(
        ["cryptsetup", "luksDump", "--dump-json-metadata", device],
        capture_output=True,
    )
    if result.returncode != 0 or result.stderr.strip():
        return REENCRYPT_UNKNOWN
    try:
        metadata = json.loads(result.stdout)
    except ValueError:
        return REENCRYPT_UNKNOWN
    if not isinstance(metadata, dict):
        return REENCRYPT_UNKNOWN
    config = metadata.get("config")
    segments = metadata.get("segments")
    keyslots = metadata.get("keyslots")
    if (
        not isinstance(config, dict)
        or not isinstance(segments, dict)
        or not segments
        or not isinstance(keyslots, dict)
    ):
        return REENCRYPT_UNKNOWN
    requirements = config.get("requirements", {})
    if not isinstance(requirements, dict) or set(requirements) - {"mandatory"}:
        return REENCRYPT_UNKNOWN
    mandatory = requirements.get("mandatory", [])
    known = {
        "offline-reencrypt",
        "online-reencrypt",
        "online-reencrypt-v2",
        "online-reencrypt-v3",
    }
    if not isinstance(mandatory, list) or any(
        not isinstance(x, str) or x not in known for x in mandatory
    ):
        return REENCRYPT_UNKNOWN
    pending = bool(mandatory)
    for segment in segments.values():
        if not isinstance(segment, dict) or segment.get("type") not in (
            "crypt",
            "linear",
        ):
            return REENCRYPT_UNKNOWN
        flags = segment.get("flags", [])
        if not isinstance(flags, list) or any(
            not isinstance(flag, str) for flag in flags
        ):
            return REENCRYPT_UNKNOWN
        if "in-reencryption" in flags:
            pending = True
    if not keyslots or any(
        not isinstance(slot, dict) or slot.get("type") not in ("luks2", "reencrypt")
        for slot in keyslots.values()
    ):
        return REENCRYPT_UNKNOWN
    if pending:
        return REENCRYPT_PENDING
    if (
        len(segments) != 1
        or any(s["type"] != "crypt" or s.get("flags") for s in segments.values())
        or any(slot["type"] != "luks2" for slot in keyslots.values())
    ):
        return REENCRYPT_UNKNOWN
    return REENCRYPT_CLEAR


def ensure_passfile(device: str) -> None:
    """Make sure PASSFILE holds a passphrase that unlocks DEVICE.

    Reuses the file an earlier step already wrote when it still works, so
    nobody is prompted twice, and validates it with --test-passphrase so a
    wrong passphrase is retried instead of feeding a resume loop that can
    never succeed."""
    for _ in range(3):
        if read_passfile() is None:
            write_passfile(ask_passphrase("Existing GRUB/LUKS passphrase: "))
        if test_key_slot(device, PASSFILE, 0):
            return
        print("Passphrase did not unlock slot 0; try again.")
        drop_passfile()
    die("could not unlock the LUKS container after 3 attempts")


INTENT_MNT = WORKDIR + "/conversion-esp"
INTENT_NAME = "beryllium-fde-conversion.json"


def intent_identity(ctx) -> dict:
    fields = {
        "ptuuid": lsblk_value(ctx["disk"], "PTUUID"),
        "disk_serial": lsblk_value(ctx["disk"], "SERIAL") or "",
        "root_partuuid": lsblk_value(ctx["p2"], "PARTUUID"),
        "esp_partuuid": lsblk_value(ctx["esp_part"], "PARTUUID"),
        "esp_uuid": lsblk_value(ctx["esp_part"], "UUID"),
    }
    if any(not value for key, value in fields.items() if key != "disk_serial"):
        die("cannot establish disk and partition identifiers for conversion intent.")
    if any(
        lsblk_value(ctx[key], "PKNAME") != os.path.basename(ctx["disk"])
        for key in ("p2", "esp_part")
    ):
        die("conversion partitions are no longer on the selected disk.")
    return {"version": 1, **fields}


def conversion_intent(
    ctx, *, create: dict | None = None, cancel: dict | None = None
) -> dict | None:
    mounts = mounted_under(INTENT_MNT)
    if mounts is None or mounts or os.path.realpath(INTENT_MNT) != INTENT_MNT:
        die("cannot establish an unused mount path for conversion intent.")
    os.makedirs(INTENT_MNT, exist_ok=True)
    mount_owned(
        ctx,
        INTENT_MNT,
        ctx["esp_part"],
        ESP_FSTYPES,
        "/",
        "rw" if create or cancel else "ro",
    )
    try:
        require_mount(INTENT_MNT, ctx["esp_part"], ESP_FSTYPES, "/")
        if mounted_under(INTENT_MNT) != [INTENT_MNT]:
            die("cannot establish an unshadowed ESP mount for conversion intent.")
        entry = esp_entry(INTENT_MNT, (INTENT_NAME,), optional=True)
        path = os.path.join(INTENT_MNT, entry or INTENT_NAME)
        identity = intent_identity(ctx)
        if create is not None:
            if any(create[k] != identity[k] for k in identity):
                die("target identity changed before writing conversion intent.")
            atomic_write(path, json.dumps(create).encode("utf-8"), no_replace=True)
        record = read_conversion_intent(path, identity)
        if create is not None and record != create:
            die("conversion intent changed or disappeared after publication.")
        if cancel is not None:
            if entry is None or record != cancel:
                die(
                    "conversion intent changed before cancellation; leaving it untouched."
                )
            require_owned_mount(ctx, INTENT_MNT)
            os.unlink(path)  # unmount below flushes the removal
            return None
        return record
    finally:
        umount_retry(ctx, INTENT_MNT)


def read_conversion_intent(path: str, identity: dict) -> dict | None:
    def unique(pairs: list[tuple[str, object]]) -> dict:
        mapping = dict(pairs)
        if len(mapping) != len(pairs):
            raise ValueError("duplicate key in conversion intent")
        return mapping

    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = handle.read(4097)
        if len(data) > 4096:
            raise ValueError("conversion intent exceeds size limit")
        record = json.loads(data, object_pairs_hook=unique)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as error:
        die(f"cannot read conversion intent: {error}; inspect the disk offline.")
        return None
    if (
        not isinstance(record, dict)
        or set(record) != set(identity) | {"luks_uuid", "btrfs_uuid"}
        or any(
            type(record[k]) is not type(identity[k]) or record[k] != identity[k]
            for k in identity
        )
        or any(
            not isinstance(record[k], str)
            or not re.fullmatch(
                r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", record[k]
            )
            for k in ("luks_uuid", "btrfs_uuid")
        )
    ):
        die(
            "conversion intent does not match the selected disk or schema; inspect it offline."
        )
        return None
    return record


def resume_reencrypt(ctx, luks_uuid: str) -> dict | None:
    device = ctx["p2"]
    state = reencrypt_pending(device)
    if state == REENCRYPT_UNKNOWN:
        die(
            f"cannot determine reencryption state on {device}; no recovery attempted. "
            "Keep the disk offline, verify its identity against your backup and inspect "
            "the cryptsetup metadata before attempting expert recovery."
        )
    intent = conversion_intent(ctx)
    if intent is not None and intent["luks_uuid"] != luks_uuid:
        die(
            "conversion intent does not name this LUKS container; no recovery attempted."
        )
    if state == REENCRYPT_CLEAR:
        return intent
    if intent is None:
        die(
            f"pending reencryption on {device} lacks a verified conversion intent; "
            "identify the disk from your backup and seek offline cryptsetup recovery. "
            "Do not create a replacement intent or reinitialize reencryption."
        )
        raise AssertionError("unreachable: die() exits the process")
    require_target_offline(ctx)
    if any(intent[key] != value for key, value in intent_identity(ctx).items()):
        die("disk or partition identity changed before reencryption resume.")
    if reencrypt_pending(device) != REENCRYPT_PENDING:
        die("reencryption state changed before resume; re-run to inspect it again.")
    if (
        run_required(
            ["cryptsetup", "luksUUID", device], capture_output=True
        ).stdout.strip()
        != luks_uuid
    ):
        die("LUKS UUID changed before reencryption resume.")
    print(f"Resuming identified, unfinished reencryption on {device}.")
    result = run_reencrypt(["cryptsetup", "reencrypt", "--resume-only", device])
    if result != 0 or reencrypt_pending(device) != REENCRYPT_CLEAR:
        die(
            "reencryption could not be verified complete. Keep the disk offline; "
            "inspect the cryptsetup error, then retry with the correct passphrase "
            "or seek expert recovery. No automatic repair was attempted."
        )
    return intent


def do_encrypt(ctx) -> None:
    mount_root(ctx)
    handoff_before = read_handoff(ROOT_MNT)
    if handoff_before != ctx["handoff"]:
        die("handoff changed before encryption.")
    fstab_before = check_mounted_target(ctx)
    if btrfs_device_size(ctx)[1] != require_shrink_target(ctx):
        die(
            "Btrfs size does not match the recorded shrink target; refusing to encrypt."
        )
    umount_root(ctx)
    # State can go stale between the initial gate and here (an automount,
    # a stray swap or mapping could have appeared while earlier stages
    # ran): re-verify the target is still completely offline at the start
    # of the stage that rewrites the partition.
    require_target_offline(ctx)
    print(f"\nAbout to encrypt {ctx['p2']} in place (LUKS2, pbkdf2 keyslot for GRUB).")
    print("This rewrites the partition and takes a while.")
    if not ask_yes_no("Start encryption?", default=False):
        die("encryption not started; rerun the live stage when ready.")
    while True:
        passphrase = ask_passphrase("New GRUB passphrase: ")
        if not passphrase:
            print("The passphrase cannot be empty.")
            continue
        if passphrase != ask_passphrase("Confirm new GRUB passphrase: "):
            print("Passphrases do not match; try again.")
            continue
        write_passfile(passphrase)
        del passphrase
        break
    intent = {
        **intent_identity(ctx),
        "luks_uuid": str(uuid4()),
        "btrfs_uuid": ctx["handoff"]["btrfs_uuid"],
    }
    if any(
        intent[key] != ctx["handoff"].get(key, "")
        for key in ("ptuuid", "disk_serial", "esp_uuid")
    ):
        die("disk or ESP identity changed since handoff validation.")

    def prepare_launch() -> None:
        ctx["intent"] = conversion_intent(ctx, create=intent)
        require_target_offline(ctx)
        if (
            any(intent[key] != value for key, value in intent_identity(ctx).items())
            or device_fstype(ctx["p2"]) != "btrfs"
            or lsblk_value(ctx["p2"], "UUID") != intent["btrfs_uuid"]
        ):
            die("target identity or plaintext signature changed before encryption.")

    def cancel_launch() -> None:
        require_target_offline(ctx)
        conversion_intent(ctx, cancel=intent)

    cmd = [
        "cryptsetup",
        "reencrypt",
        "--encrypt",
        "--batch-mode",  # confirmation was obtained before publishing the intent
        "--type",
        "luks2",
        "--pbkdf",
        "pbkdf2",
        "--reduce-device-size",
        REDUCE_SIZE,
        "--uuid",
        intent["luks_uuid"],
        "--key-file",
        PASSFILE,
        ctx["p2"],
    ]
    if (
        run_reencrypt(
            cmd, before_start=prepare_launch, cancel_before_start=cancel_launch
        )
        != 0
    ):
        die(
            "encryption did not finish. Leave the conversion intent in place and "
            "rerun from the live ISO to inspect the state without reinitializing."
        )

    luks_uuid = run_required(
        ["cryptsetup", "luksUUID", ctx["p2"]], capture_output=True
    ).stdout.strip()
    if (
        luks_uuid != intent["luks_uuid"]
        or reencrypt_pending(ctx["p2"]) != REENCRYPT_CLEAR
    ):
        die(
            "cannot verify the expected LUKS UUID and completed reencryption; stopping."
        )
    open_mapper(ctx, None)
    mount_root(ctx)
    if (
        read_handoff(ROOT_MNT) != handoff_before
        or check_mounted_target(ctx) != fstab_before
    ):
        die(
            "handoff or fstab changed after mounting the encrypted root; inspect offline."
        )
    ctx["handoff"]["luks_uuid"] = luks_uuid
    print(f"Encryption complete. LUKS UUID: {luks_uuid}")


def do_reclaim(ctx) -> None:
    open_mapper(ctx, None)
    mount_root(ctx)
    devid, actual = btrfs_device_size(ctx)
    size = sysfs_block_integer(MAPPER_DEV, "size") * 512  # Linux sysfs units
    logical = sysfs_block_integer(MAPPER_DEV, "queue/logical_block_size")
    superblock = run_required(
        ["btrfs", "inspect-internal", "dump-super", MAPPER_DEV], capture_output=True
    ).stdout
    sectors = re.findall(r"^sectorsize\s+([0-9]+)\s*$", superblock, re.M)
    if len(sectors) != 1:
        die("cannot establish Btrfs sector alignment for reclaim.")
        return
    sector = int(sectors[0])
    if (
        logical < 512
        or sector < logical
        or sector % logical
        or sector & (sector - 1)
        or size % logical
    ):
        die("unsupported Btrfs or mapper sector alignment for reclaim.")
    maximum = size - size % sector
    if not 0 < actual <= maximum or actual % sector:
        die("Btrfs size is inconsistent with mapper capacity; refusing reclaim.")
    if actual != maximum:
        print("Growing the filesystem to the aligned mapper capacity...")
        run_required(["btrfs", "filesystem", "resize", f"{devid}:{maximum}", ROOT_MNT])
    if btrfs_device_size(ctx) != (devid, maximum):
        die("Btrfs reclaim did not reach the verified mapper capacity.")


def slot_present(device: str, slot: int) -> bool:
    return str(slot) in luks_keyslots(device)


def luks_keyslots(device: str) -> list[str]:
    """Return the active slots, or stop on indeterminate metadata."""
    if reencrypt_pending(device) != REENCRYPT_CLEAR:
        die(f"metadata on {device} does not describe a completed LUKS2 conversion.")
    result = run_command(
        ["cryptsetup", "luksDump", "--dump-json-metadata", device],
        capture_output=True,
    )
    if result.returncode != 0 or result.stderr.strip():
        output = (result.stderr or "").strip() or (result.stdout or "").strip()
        die(
            "cannot read the LUKS metadata of "
            + device
            + (" (" + output.splitlines()[-1] + ")" if output else "")
            + "; refusing to enroll a keyslot."
        )
    try:
        metadata = json.loads(result.stdout)
    except ValueError:
        die(
            "cannot parse the LUKS metadata of "
            + device
            + "; refusing to enroll a keyslot."
        )
        raise
    slots = metadata.get("keyslots") if isinstance(metadata, dict) else None
    if not isinstance(slots, dict) or any(
        not re.fullmatch(r"0|[1-9][0-9]*", k)
        or not isinstance(v, dict)
        or v.get("type") != "luks2"
        or not isinstance(v.get("kdf"), dict)
        for k, v in slots.items()
    ):
        die(
            f"invalid or unsupported LUKS keyslot metadata on {device}; no mutation attempted."
        )
        raise AssertionError("unreachable: die() exits the process")
    if "0" in slots and slots["0"]["kdf"].get("type") != "pbkdf2":
        die(f"slot 0 on {device} does not use PBKDF2; it will not be modified.")
    return sorted(slots, key=int)


def require_only_slot0(device: str) -> None:
    """Die unless DEVICE's LUKS2 metadata holds exactly one keyslot: slot 0.

    Hard precondition for adding a NEW slot 1: the endorsed container
    carries only the user passphrase in slot 0, so anything else means
    this run cannot add slot 1 safely. A container that already has
    slot 1 is the already-enrolled state and is handled by
    reconcile_keyfile() instead of being rejected here."""
    keyslots = luks_keyslots(device)
    if keyslots != ["0"]:
        die(
            f"{device} holds keyslot(s) "
            + (", ".join(keyslots) if keyslots else "none")
            + "; expected exactly one keyslot, slot 0, before a new "
            "keyfile slot can be enrolled."
        )


def require_no_unexpected_slots(device: str) -> None:
    """Die unless DEVICE's keyslots are exactly {0} or {0, 1}.

    Slot 0 must hold the user passphrase and slot 1 is this tool's
    keyfile slot; any other slot is an unexpected layout this run must
    never touch. A present slot 1 is the already-enrolled state, not an
    error -- it is reconciled against the keyfile copies, not rejected."""
    keyslots = luks_keyslots(device)
    if "0" not in keyslots:
        die(
            f"{device} has no slot 0 (keyslots: "
            + (", ".join(keyslots) if keyslots else "none")
            + "); the user passphrase slot must exist before a keyfile "
            "can be enrolled."
        )
    unexpected = [slot for slot in keyslots if slot not in ("0", "1")]
    if unexpected:
        die(
            f"{device} holds unexpected keyslot(s) "
            + ", ".join(unexpected)
            + "; only slots 0 (passphrase) and 1 (keyfile) are expected. "
            "Refusing to touch this layout."
        )


def test_key_slot(
    device: str, keyfile: str, slot: int, *, pass_fds: tuple[int, ...] = ()
) -> bool:
    """Return False only for a definite rejection of this slot's credential."""
    if not slot_present(device, slot):
        die(f"slot {slot} absent on {device}; cannot probe its credential.")
    result = subprocess.run(
        [
            "cryptsetup",
            "open",
            "--test-passphrase",
            "--key-slot",
            str(slot),
            "--key-file",
            keyfile,
            device,
        ],
        pass_fds=pass_fds,
        text=True,
        capture_output=True,
        check=False,
        env={**os.environ, "LC_ALL": "C"},
    )
    if result.returncode == 0 and not result.stderr.strip():
        return True
    if (
        result.returncode == 2
        and not result.stdout.strip()
        and result.stderr.strip() == "No key available with this passphrase."
    ):
        return False
    die(
        f"indeterminate credential probe for slot {slot} on {device}; refusing to continue."
    )
    raise AssertionError("unreachable: die() exits the process")


def enroll_key_slot(ctx, keyfile: str) -> None:
    """Make slot 1 hold exactly the 64 bytes of KEYFILE.

    Re-enrollment, not key generation: the new keyslot is added from the
    chosen candidate keyfile, authorized with slot 0's passphrase file.
    An existing but unusable slot 1 is killed first -- it cannot be kept,
    because nothing on disk is known to unlock it. Any keyslot other
    than 0 or 1 aborts instead of being overwritten."""
    require_no_unexpected_slots(ctx["p2"])
    ensure_passfile(ctx["p2"])
    if keyfile != ctx["root_mnt"] + KEYFILE_INSTALLED or read_key_copy(keyfile) is None:
        die("slot enrollment requires an existing durable keyfile.")
    if slot_present(ctx["p2"], 1):
        if test_key_slot(ctx["p2"], keyfile, 1):
            return  # preserve a working slot regardless of its KDF
        require_key_provenance(ctx, keyfile)
        print("Slot 1 holds an unusable key; replacing it with the canonical keyfile.")
        run_required(
            [
                "cryptsetup",
                "luksKillSlot",
                ctx["p2"],
                "1",
                "--key-file",
                PASSFILE,
            ]
        )
    require_key_provenance(ctx, keyfile)
    require_only_slot0(ctx["p2"])
    run_required(
        [
            "cryptsetup",
            "luksAddKey",
            "--key-slot",
            "0",
            "--new-key-slot",
            "1",
            "--pbkdf",
            "pbkdf2",
            ctx["p2"],
            keyfile,
            "--key-file",
            PASSFILE,
        ]
    )
    print("Slot 1 now holds the canonical keyfile (PBKDF2).")


def write_key_copy(path: str, blob: bytes) -> None:
    atomic_write(path, blob, no_replace=True)


KEY_PROVENANCE = "trusted.beryllium-fde-key-v1"


def key_provenance(ctx, blob: bytes) -> bytes:
    intent = ctx.get("intent")
    if not intent or (
        intent["luks_uuid"] != ctx["handoff"]["luks_uuid"]
        or intent["btrfs_uuid"] != ctx["handoff"]["btrfs_uuid"]
    ):
        die("no matching conversion intent for key provenance; inspect offline.")
    return json.dumps(
        [intent, hashlib.sha256(blob).hexdigest()], sort_keys=True
    ).encode("ascii")


def read_key_copy(path: str, *, provenance_ctx=None) -> bytes | None:
    """The 64-byte key stored at PATH, or None only when absent."""
    require_key_directory(os.path.dirname(path))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)
        ):
            die(f"keyfile is not private, root-owned and regular: {path}.")
        blob = handle.read(65)
        if len(blob) != 64:
            die(
                f"invalid keyfile length at {path}; refusing to overwrite or enroll it."
            )
        if provenance_ctx is not None:
            try:
                stored = os.getxattr(fd, KEY_PROVENANCE)
            except OSError:
                stored = None
            if stored != key_provenance(provenance_ctx, blob):
                die(
                    "installed key provenance is missing or mismatched; no migration or enrollment attempted."
                )
    return blob


def require_key_directory(directory: str) -> None:
    if os.path.realpath(directory) != directory:
        die(f"key directory traverses a symlink: {directory}.")
    while directory != "/":
        try:
            info = os.lstat(directory)
        except FileNotFoundError:
            pass  # the generated key directory may not exist yet
        else:
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != 0
                or info.st_mode & 0o022
            ):
                die(f"untrusted key directory or ancestor: {directory}.")
        directory = os.path.dirname(directory)


def require_key_provenance(ctx, path: str) -> None:
    if read_key_copy(path, provenance_ctx=ctx) is None:
        die("installed key required for enrollment is absent.")


def reconcile_keyfile(ctx) -> None:
    """Keep a proven working slot; refuse divergence or unproven replacement."""
    mount_root(ctx)
    installed_path = ctx["root_mnt"] + KEYFILE_INSTALLED
    live_blob = read_key_copy(KEYFILE)
    installed_blob = read_key_copy(installed_path)
    if not slot_present(ctx["p2"], 1):
        require_key_provenance(ctx, installed_path)
        if live_blob != installed_blob:
            die("live and installed key copies differ before enrollment.")
        return
    if installed_blob is None:
        if live_blob is not None and test_key_slot(ctx["p2"], KEYFILE, 1):
            write_key_copy(installed_path, live_blob)
        else:
            die("slot 1 exists but no installed or proven live key is available.")
        return
    if live_blob != installed_blob:
        die("live and installed key copies differ; inspect offline.")
    if test_key_slot(ctx["p2"], installed_path, 1):
        return
    enroll_key_slot(ctx, installed_path)


def install_keyfile(ctx) -> str:
    """Check that the already published key can be used for enrollment."""
    mount_root(ctx)
    installed = ctx["root_mnt"] + KEYFILE_INSTALLED
    blob = read_key_copy(installed)
    if blob is None or read_key_copy(KEYFILE) != blob:
        die("installed key missing or different from the live key; inspect offline.")
    if not slot_present(ctx["p2"], 1):
        require_key_provenance(ctx, installed)
    return installed


def ensure_keyfile(ctx) -> str | None:
    """Make the live KEYFILE available for this run; return it or None.

    Prefers the /run copy. When cleanup() already deleted it (a restarted
    run resuming after the keygen stage), it is restored byte-for-byte
    from the copy installed into the encrypted root -- the key is never
    regenerated, because slot 1 must keep holding exactly these 64 bytes.
    Returns None when no keyfile has been generated yet."""
    if read_key_copy(KEYFILE) is not None:
        return KEYFILE
    mount_root(ctx)
    installed = ctx["root_mnt"] + KEYFILE_INSTALLED
    blob = read_key_copy(installed)
    if blob is None:
        return None
    if not slot_present(ctx["p2"], 1):
        require_key_provenance(ctx, installed)
    write_key_copy(KEYFILE, blob)
    print("Recovered keyfile from " + installed + " into " + KEYFILE + ".")
    return KEYFILE


def do_keygen(ctx) -> None:
    if ensure_keyfile(ctx) is None:
        require_only_slot0(ctx["p2"])
        installed = ctx["root_mnt"] + KEYFILE_INSTALLED
        blob = os.urandom(64)
        provenance = key_provenance(ctx, blob)
        directory = os.path.dirname(installed)
        require_key_directory(directory)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        # Publish key and provenance on the SAME inode. Sync the parent
        # as well in case this run just created cryptsetup-keys.d.
        atomic_write(installed, blob, no_replace=True, key_provenance=provenance)

        parent_fd = os.open(
            os.path.dirname(directory), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        write_key_copy(KEYFILE, blob)
        print("Generated 64-byte keyfile at " + KEYFILE)
    else:
        print("Keyfile already present; reusing it (never regenerated).")
    installed = install_keyfile(ctx)
    print(f"Keyfile installed at {installed} (0600).")


def do_keyfile_notice(ctx) -> None:
    """Informational pause -- no scanning, listing, copying or hashing.

    Backing the keyfile up externally is the operator's own call; this
    stage only shows where the key lives and waits, so an interruption
    here resumes cleanly on the persisted installed copy."""
    if ensure_keyfile(ctx) is None:
        die("no keyfile generated yet; the keygen stage must run first.")
    print("Generated keyfile (64 bytes):")
    print("  live copy:  " + KEYFILE)
    print("  installed:  " + ctx["root_mnt"] + KEYFILE_INSTALLED)
    print("              (inside the target system: " + KEYFILE_INSTALLED + ")")
    print("")
    print("Copying the keyfile to external media is your responsibility,")
    print("if you want an external backup. This tool does not copy it")
    print("anywhere; keep the installed copy safe -- it unlocks slot 1.")
    press_enter()


def do_enroll(ctx) -> None:
    # the live keyfile may have been deleted by cleanup() when a previous
    # run was interrupted: recover the persisted installed copy instead of
    # ever regenerating a different key
    if ensure_keyfile(ctx) is None:
        die("no keyfile to enroll; the keygen stage must run first.")
    # any keyslot other than 0 or 1 is an unexpected layout; slot 1 being
    # present is the already-enrolled state, handled by reconciliation
    require_no_unexpected_slots(ctx["p2"])
    # the live copy may be stale relative to the durable copy or to what
    # slot 1 really holds: reconcile both copies against the container
    # before enrolling anything (never trusts a 64-byte copy blindly).
    # With slot 1 already present this either keeps the working key or
    # kills slot 1 and re-enrolls the chosen candidate -- never regenerates.
    reconcile_keyfile(ctx)
    ensure_passfile(ctx["p2"])
    if not slot_present(ctx["p2"], 1):
        # adding a NEW slot 1 requires exactly one keyslot, slot 0
        require_only_slot0(ctx["p2"])
        # the durable installed copy must hold the bytes to be enrolled
        # BEFORE luksAddKey, so a crash between the two leaves a
        # consistent state that the next run can simply resume
        installed = install_keyfile(ctx)
        enroll_key_slot(ctx, installed)
    else:
        # already-enrolled state: the durable installed copy is never
        # rewritten after the slot exists; it is only created when missing
        installed = ctx["root_mnt"] + KEYFILE_INSTALLED
        if read_key_copy(installed) is None:
            installed = install_keyfile(ctx)

    for slot, keyfile in ((0, PASSFILE), (1, installed)):
        result = run_command(
            [
                "cryptsetup",
                "open",
                "--test-passphrase",
                "--key-slot",
                str(slot),
                "--key-file",
                keyfile,
                ctx["p2"],
            ],
            capture_output=True,
        )
        if result.returncode != 0:
            die(f"slot {slot} failed the test-passphrase check; aborting.")
    print("Both keyslots verified (slot 0 passphrase, slot 1 keyfile).")


def render_grub_defaults(path: str, content: str, luks_uuid: str | None) -> str:
    rd_param = f"rd.luks.name={luks_uuid}=cryptroot"
    rd_options = "rd.luks.options=discard"
    new_lines = []
    seen = set()
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            new_lines.append(line)
            continue
        var, sep, value = stripped.partition("=")
        if (
            not sep
            or not re.fullmatch(r"GRUB_[A-Z0-9_]+", var)
            or var in seen
            or not re.fullmatch(
                r"""(?:[a-zA-Z0-9_.,:/=@%+-]*|(["'])[a-zA-Z0-9_.,:/=@%+ \t-]*\1)""",
                value,
            )
        ):
            die(
                f"unsupported or duplicate GRUB assignment in {path}; expected literal GRUB_* settings."
            )
        seen.add(var)
        if var == "GRUB_ENABLE_CRYPTODISK":
            new_lines.append("GRUB_ENABLE_CRYPTODISK=y")
            continue
        if var.startswith("GRUB_CMDLINE_LINUX"):
            match = re.fullmatch(r"""(["'])([a-zA-Z0-9_.,:/=@%+ \t-]*)\1""", value)
            if match is None:
                die(
                    f"unsupported assignment to {var} in {path}; use a literal quoted cmdline."
                )
                raise AssertionError("unreachable")
            tokens = []
            for token in match[2].split():
                if is_luks_arg(token):
                    if luks_uuid is None or token not in (rd_param, rd_options):
                        die(f"conflicting LUKS boot argument in {var} in {path}.")
                    continue
                tokens.append(token)
            if var == "GRUB_CMDLINE_LINUX":
                tokens.extend((rd_param, rd_options))
            new_lines.append(f'{var}="' + " ".join(tokens) + '"')
            continue
        new_lines.append(line)
    if "GRUB_ENABLE_CRYPTODISK" not in seen:
        new_lines.append("GRUB_ENABLE_CRYPTODISK=y")
    if "GRUB_CMDLINE_LINUX" not in seen:
        new_lines.append(f'GRUB_CMDLINE_LINUX="{rd_param} {rd_options}"')
    return "\n".join(new_lines) + "\n"


def is_luks_arg(arg: str) -> bool:
    return bool(re.match(r"(?:rd\.)?luks(?:[.=]|$)|cryptdevice(?:=|$)", arg))


def preflight_boot_inputs(
    root_mnt: str, target: str, luks_uuid: str | None = None
) -> None:
    path = root_mnt + "/etc/default/grub"
    content, _ = read_config(path)
    render_grub_defaults(path, content, luks_uuid)
    for binary in (
        "grub-install",
        "grub-mkconfig",
        "grub-script-check",
        "dracut",
        "dracut-rebuild",
    ):
        target_bin = root_mnt + "/usr/bin/" + binary
        if (
            os.path.realpath(target_bin) != target_bin
            or not os.path.isfile(target_bin)
            or not os.access(target_bin, os.X_OK)
        ):
            die(f"required target executable not found: /usr/bin/{binary}.")
    for module in ("cryptodisk.mod", "luks2.mod", "pbkdf2.mod"):
        if not os.path.isfile(f"{root_mnt}/usr/lib/grub/{target}/{module}"):
            die(f"required target GRUB module not found: {target}/{module}.")


def require_live_lsinitrd() -> None:
    result = run_required(["lsinitrd", "--help"], capture_output=True)
    if not re.search(
        r"(?m)^\s*-f,\s*--file\s+<filename>", result.stdout + result.stderr
    ):
        die("live lsinitrd does not advertise supported raw member extraction.")


def do_config(ctx) -> None:
    path = ctx["root_mnt"] + "/etc/default/grub"
    content, metadata = read_config(path)
    rendered = render_grub_defaults(path, content, ctx["handoff"]["luks_uuid"])

    atomic_write(path, rendered.encode("utf-8"), metadata=metadata)
    print(f"Updated {path}: cryptodisk and cryptroot kernel arguments set.")


def do_dracut_conf(ctx) -> None:
    conf_dir = ctx["root_mnt"] + "/etc/dracut.conf.d"
    os.makedirs(conf_dir, exist_ok=True)

    existing_keyfile_line = False
    existing_crypt_module = False
    for name in sorted(os.listdir(conf_dir)):
        if not name.endswith(".conf"):
            continue
        content, _ = read_config(os.path.join(conf_dir, name))
        if KEYFILE_INSTALLED in content:
            existing_keyfile_line = True
        if re.search(r'add_dracutmodules\+?=\s*"?\s*.*\bcrypt\b', content):
            existing_crypt_module = True

    target_conf = os.path.join(conf_dir, "00-crypto.conf")
    lines = []
    metadata = None
    if os.path.lexists(target_conf):
        content, metadata = read_config(target_conf)
        lines = content.splitlines()

    if not existing_crypt_module:
        lines.append('add_dracutmodules+=" crypt btrfs "')
    if not existing_keyfile_line:
        lines.append(f'install_items+=" {KEYFILE_INSTALLED} "')

    atomic_write(
        target_conf,
        ("\n".join(lines) + "\n").encode("utf-8"),
        metadata=metadata,
        no_replace=metadata is None,
    )
    print(
        f"dracut config ensured in {target_conf} "
        f"(existing confs were scanned for conflicts)."
    )


def do_chroot(ctx) -> None:
    ensure_esp_mounted(ctx)

    # every Beryllium OS system ships the dracut-rebuild wrapper; it picks
    # the right kernel(s) and dracut options for this install, so a bare
    # 'dracut -f' would rebuild less than the system itself expects
    print("Regenerating initramfs (dracut-rebuild)...")
    run_required(["arch-chroot", ctx["root_mnt"], "dracut-rebuild"])
    print("Regenerating grub.cfg...")
    run_required(
        ["arch-chroot", ctx["root_mnt"], "grub-mkconfig", "-o", "/boot/grub/grub.cfg"]
    )
    print("Installing GRUB (removable path, embedded cryptomount config)...")
    run_required(
        [
            "arch-chroot",
            ctx["root_mnt"],
            "grub-install",
            "--target=" + ctx["handoff"]["grub_target"],
            "--removable",
        ]
    )


def ensure_esp_mounted(ctx) -> str:
    mount_root(ctx)
    esp_mnt = ctx["root_mnt"] + "/boot/efi"
    mounts = mounted_under(ctx["root_mnt"] + "/boot")
    if mounts is None or any(point != esp_mnt for point in mounts):
        die("cannot establish /boot has no mounts other than the target ESP.")
        raise AssertionError("unreachable: die() exits the process")
    if os.path.realpath(esp_mnt) != esp_mnt:
        die(f"{esp_mnt} traverses a symlink.")
    if esp_mnt not in mounts:
        os.makedirs(esp_mnt, exist_ok=True)
        mount_owned(ctx, esp_mnt, ctx["esp_part"], ESP_FSTYPES, "/", "rw")
    require_owned_mount(ctx, esp_mnt)
    require_mount(esp_mnt, ctx["esp_part"], ESP_FSTYPES, "/")
    if lsblk_value(ctx["esp_part"], "UUID") != ctx["handoff"]["esp_uuid"]:
        die("mounted ESP filesystem UUID no longer matches the handoff.")
    if mounted_under(esp_mnt) != [esp_mnt]:
        die("cannot prove there are no nested mounts under the target ESP.")
    return esp_mnt


def esp_entry(root: str, parts: tuple[str, ...], *, optional=False) -> str | None:
    """Return the exact spelling from enumeration, not VFAT's lookup alias."""
    path = root
    for index, part in enumerate(parts):
        with os.scandir(path) as entries:
            matches = [entry for entry in entries if entry.name.lower() == part.lower()]
        if not matches and optional:
            return None
        final = index == len(parts) - 1
        if len(matches) != 1 or not (
            matches[0].is_file(follow_symlinks=False)
            if final
            else matches[0].is_dir(follow_symlinks=False)
        ):
            die(f"missing or ambiguous ESP entry: {'/'.join(parts)}.")
            return None
        path = matches[0].path
    return os.path.relpath(path, root)


def verified_intent_entry(ctx, esp_root: str) -> str | None:
    entry = esp_entry(esp_root, (INTENT_NAME,), optional=True)
    expected = ctx.get("intent")
    if (entry is None) != (expected is None) or (
        entry is not None
        and read_conversion_intent(os.path.join(esp_root, entry), intent_identity(ctx))
        != expected
    ):
        die("ESP conversion intent changed; refusing to remove it or prune the ESP.")
    return entry


def require_esp_inventory(esp_root: str, keep_rel: str, intent_rel: str | None) -> None:
    def walk_error(error: OSError) -> None:
        die(f"cannot enumerate the target ESP: {error}")

    parts = keep_rel.split("/")
    expected = {"/".join(parts[:end]) for end in range(1, len(parts) + 1)}
    if intent_rel is not None:
        expected.add(intent_rel)
    remaining = {
        os.path.relpath(os.path.join(directory, name), esp_root)
        for directory, dirs, files in os.walk(esp_root, onerror=walk_error)
        for name in dirs + files
    }
    if remaining != expected:
        die(f"ESP inventory does not match the retained paths: {sorted(remaining)}")


def do_prune(ctx) -> None:
    # Use the boot verification from this run, before removing alternatives.
    keep_rel = ctx["verified_esp_fallback"]
    esp_root = ensure_esp_mounted(ctx)
    if esp_entry(esp_root, ("EFI", "BOOT", ctx["handoff"]["boot_name"])) != keep_rel:
        die("the verified ESP fallback path changed before prune.")
    keep_files = {keep_rel}
    intent_rel = verified_intent_entry(ctx, esp_root)
    if intent_rel is not None:
        keep_files.add(intent_rel)

    def prune_dir(directory: str) -> int:
        require_owned_mount(ctx, esp_root)
        if mounted_under(esp_root) != [esp_root]:
            die("target ESP mount layout changed during prune; stopping.")
        if os.path.realpath(directory) != directory:
            die(f"refusing to descend into {directory}: not a direct ESP path.")
        removed = 0
        with os.scandir(directory) as entries:
            for entry in entries:
                rel = os.path.relpath(entry.path, esp_root)
                if mounted_under(esp_root) != [esp_root]:
                    die("target ESP mount layout changed during prune; stopping.")
                if entry.is_dir(follow_symlinks=False):
                    removed += prune_dir(entry.path)
                    if keep_rel.startswith(rel + "/"):
                        continue
                    os.rmdir(entry.path)
                elif rel not in keep_files:
                    os.unlink(entry.path)
                else:
                    continue
                removed += 1
        return removed

    removed = prune_dir(esp_root)
    ensure_esp_mounted(ctx)
    require_esp_inventory(esp_root, keep_rel, intent_rel)
    print(f"ESP prune retained {keep_rel} ({removed} entries removed).")


def uuid_forms(uuid: str) -> set[str]:
    """Both spellings of a UUID that may legitimately appear on disk.

    cryptsetup prints LUKS UUIDs dashed, while GRUB commonly embeds the
    dashless spelling, so any comparison against generated GRUB content has
    to accept either form instead of one exact raw string."""
    value = (uuid or "").strip().lower()
    return {value, value.replace("-", "")}


def resolve_grub_path(root_mnt: str, path: str) -> str:
    """GRUB starts at Btrfs top level; the live mount already starts at @."""
    parts = path.split("/")
    if (
        parts[:3] != ["", "@", "boot"]
        or len(parts) < 4
        or parts[3] == "efi"
        or any(p in ("", ".", "..") for p in parts[3:])
    ):
        raise ValueError(
            f"unsupported GRUB path {path!r}; expected /@/boot on the encrypted root"
        )
    result = os.path.join(root_mnt, *parts[2:])
    if (
        os.path.realpath(result) != result
        or not os.path.isfile(result)
        or not os.path.getsize(result)
    ):
        raise ValueError(f"missing, empty or symlinked boot artifact {path!r}")
    return result


def grub_cfg_initramfs_paths(
    grub_cfg: str, root_mnt: str, luks_uuid: str, btrfs_uuid: str
) -> list[str]:
    """Check GRUB Linux commands and collect primary Beryllium initramfs images.

    Other initramfs images, including fallbacks, are not verified.
    The Beryllium generator emits a literal Linux command and companion
    initrd in each entry. Do not treat arbitrary GRUB scripts as that layout.
    """
    paths = []
    linux_line = None
    have_initrd = False
    command = r"(?:linux|initrd)(?:[0-9]*|efi)"
    for lineno, line in enumerate(grub_cfg.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "}" or stripped.startswith(("menuentry ", "submenu ")):
            if linux_line is not None and not have_initrd:
                raise ValueError(
                    f"grub.cfg:{linux_line}: Linux entry has no verified initramfs"
                )
            linux_line = None
            have_initrd = False
        name, *args = stripped.split()
        if not re.fullmatch(command, name):
            if re.search(
                r"(?:^|[;{}]|\bthen\s|\belse\s|\bif\s)\s*['\"]?"
                + command
                + r"(?=[\s;#'\"\\]|$)",
                stripped,
            ):
                raise ValueError(
                    f"grub.cfg:{lineno}: unsupported placement of a Linux or initrd command"
                )
            continue
        if not args or any(
            not re.fullmatch(r"[a-zA-Z0-9_.,:/=@%+!-]+", arg) for arg in args
        ):
            raise ValueError(
                f"grub.cfg:{lineno}: missing or nonliteral {name} arguments"
            )
        if name.startswith("linux"):
            if linux_line is not None:
                raise ValueError(
                    f"grub.cfg:{lineno}: multiple Linux commands in one entry"
                )
            linux_line = lineno
            resolve_grub_path(root_mnt, args[0])
            cmdline = args[1 : args.index("--")] if "--" in args else args[1:]
            luks = [arg for arg in cmdline if is_luks_arg(arg)]
            names = {f"rd.luks.name={form}=cryptroot" for form in uuid_forms(luks_uuid)}
            if (
                len(luks) != 2
                or sum(arg in names for arg in luks) != 1
                or "rd.luks.options=discard" not in luks
            ):
                raise ValueError(
                    f"grub.cfg:{lineno}: missing, duplicate or conflicting LUKS parameters"
                )
            roots = [arg for arg in cmdline if arg.startswith("root=")]
            if roots not in ([f"root=UUID={btrfs_uuid}"], ["root=" + MAPPER_DEV]):
                raise ValueError(
                    f"grub.cfg:{lineno}: Linux entry does not identify the target root"
                )
            rootflags = [arg for arg in cmdline if arg.startswith("rootflags=")]
            if rootflags not in (["rootflags=subvol=@"], ["rootflags=subvol=/@"]):
                raise ValueError(
                    f"grub.cfg:{lineno}: Linux entry does not select subvolume @"
                )
        else:
            if linux_line is None or have_initrd:
                raise ValueError(
                    f"grub.cfg:{lineno}: unpaired or duplicate initrd command"
                )
            for path in args:
                name = os.path.basename(path).lower()
                if name in ("amd-ucode.img", "intel-ucode.img", "early_ucode.cpio"):
                    continue
                have_initrd = True
                if not (
                    name.startswith("initramfs-") and name.endswith(".img")
                ) or name.endswith("-fallback.img"):
                    continue
                paths.append(resolve_grub_path(root_mnt, path))
            if not have_initrd:
                raise ValueError(
                    f"grub.cfg:{lineno}: initrd command contains only microcode"
                )
    if linux_line is not None and not have_initrd:
        raise ValueError(
            f"grub.cfg:{linux_line}: Linux entry has no verified initramfs"
        )
    if not paths:
        raise ValueError("grub.cfg has no supported Linux entries with initramfs")
    return list(dict.fromkeys(paths))


def dracut_modules_of(lsinitrd_output: str) -> set[str]:
    """Module names lsinitrd listed under its 'dracut modules:' section."""
    modules = set()
    collecting = False
    for line in lsinitrd_output.splitlines():
        if line.strip() == "dracut modules:":
            collecting = True
            continue
        if collecting:
            if line.startswith("="):
                break
            modules.update(line.split())
    return modules


def probe_embedded_key(image: str, member: str, device: str) -> bool:
    # No pathname, no key output, and no inherited descriptor except the
    # stdout used for extraction and the descriptor passed to the probe.
    fd = os.memfd_create("fde-embedded-key", os.MFD_CLOEXEC)
    try:
        os.fchmod(fd, 0o600)
        result = subprocess.run(
            ["lsinitrd", "-f", member, image],
            stdout=fd,
            stderr=subprocess.DEVNULL,
            check=False,
            env={**os.environ, "TMPDIR": WORKDIR},
        )
        if result.returncode or os.fstat(fd).st_size != 64:
            return False
        os.lseek(fd, 0, os.SEEK_SET)
        return test_key_slot(device, f"/proc/self/fd/{fd}", 1, pass_fds=(fd,))
    finally:
        os.close(fd)


def initramfs_has_systemd_crypto(listing: str, key_member: str) -> bool:
    modules = dracut_modules_of(listing)
    entries = {}
    for line in listing.splitlines():
        match = re.fullmatch(
            r"([-l][rwxstST-]{9})\s+(?:\S+\s+){7}(\S+)(?: -> (\S+))?", line
        )
        if match:
            mode, path, link = match.groups()
            path = path.lstrip("/")
            if path in entries:
                return False
            entries[path] = mode, link

    def resolve(path: str) -> tuple[str, str] | None:
        path = path.lstrip("/")
        seen = set()
        for _ in range(40):
            parts = []
            for part in path.split("/"):
                if part in ("", "."):
                    continue
                if part == "..":
                    if not parts:
                        return None
                    parts.pop()
                else:
                    parts.append(part)
            path = "/".join(parts)
            if not path or path in seen:
                return None
            seen.add(path)
            entry = entries.get(path)
            if entry is None:
                return None
            mode, link = entry
            if not mode.startswith("l"):
                return path, mode
            if not link:
                return None
            path = (
                link
                if link.startswith("/")
                else "/".join(path.split("/")[:-1] + [link])
            )
        return None

    base = "usr/lib/systemd/"
    required = {
        base + binary
        for binary in (
            "systemd",
            "systemd-cryptsetup",
            "system-generators/systemd-cryptsetup-generator",
        )
    }
    init_mode, init_link = entries.get("init", ("", None))
    init_target = (
        resolve(init_link) if init_mode.startswith("l") and init_link else None
    )
    key_mode, _ = entries.get(key_member, ("", None))
    return (
        {"systemd", "crypt"} <= modules
        and init_target is not None
        and init_target[0] == base + "systemd"
        and key_mode in {"-r--------", "-rw-------"}
        and "etc/systemd/system-generators/systemd-cryptsetup-generator" not in entries
        and all(
            (resolved := resolve(path)) is not None
            and resolved[1].startswith("-")
            and "x" in resolved[1]
            for path in required
        )
    )


def do_verify(ctx) -> str:
    esp_root = ensure_esp_mounted(ctx)
    keep_rel = esp_entry(esp_root, ("EFI", "BOOT", ctx["handoff"]["boot_name"]))
    assert keep_rel is not None
    failures = []
    root_mnt = ctx["root_mnt"]
    if read_key_copy(root_mnt + KEYFILE_INSTALLED) is None:
        die("installed keyfile missing during verification.")

    # PASSFILE may be gone (cleanup deleted it) or stale after a resumed
    # run, so make sure it holds a passphrase that unlocks p2 before the
    # slot checks below depend on it.
    ensure_passfile(ctx["p2"])

    result = run_command(
        [
            "cryptsetup",
            "open",
            "--test-passphrase",
            "--key-slot",
            "0",
            "--key-file",
            PASSFILE,
            ctx["p2"],
        ],
        capture_output=True,
    )
    if result.returncode != 0:
        failures.append("slot 0 (passphrase) does not open")

    result = run_command(
        [
            "cryptsetup",
            "open",
            "--test-passphrase",
            "--key-slot",
            "1",
            "--key-file",
            root_mnt + KEYFILE_INSTALLED,
            ctx["p2"],
        ],
        capture_output=True,
    )
    if result.returncode != 0:
        failures.append("slot 1 (keyfile) does not open")

    # Recompute the LUKS UUID here instead of trusting state some earlier
    # stage left in ctx: verification must work on its own when it is
    # resumed as a stage of its own.
    luks_uuid = run_required(
        ["cryptsetup", "luksUUID", ctx["p2"]], capture_output=True
    ).stdout.strip()
    if not luks_uuid or luks_uuid != ctx["handoff"]["luks_uuid"]:
        die("the LUKS UUID could not be verified against the handoff.")

    grub_cfg_path = root_mnt + "/boot/grub/grub.cfg"
    try:
        with open(grub_cfg_path, "r", encoding="utf-8") as handle:
            grub_cfg = handle.read()
    except OSError as error:
        grub_cfg = ""
        failures.append(f"cannot read {grub_cfg_path}: {error}")

    try:
        images = grub_cfg_initramfs_paths(
            grub_cfg, root_mnt, luks_uuid, ctx["handoff"]["btrfs_uuid"]
        )
    except ValueError as error:
        failures.append(str(error))
        images = []

    # Verify each primary initramfs referenced by GRUB. Fallback and other
    # initramfs images are intentionally outside this verification gate.
    print("Verifying primary initramfs images only; fallback images are not checked.")
    key_member = KEYFILE_INSTALLED.lstrip("/")
    require_workspace(ctx)
    for image in images:
        name = os.path.relpath(image, root_mnt)
        result = subprocess.run(
            ["lsinitrd", image],
            text=True,
            capture_output=True,
            check=False,
            env={**os.environ, "LC_ALL": "C", "TMPDIR": WORKDIR},
        )
        if result.returncode != 0:
            detail = result.stderr.strip()
            failure = f"lsinitrd failed on {name} (exit status {result.returncode})"
            failures.append(f"{failure}: {detail}" if detail else failure)
            continue
        if not initramfs_has_systemd_crypto(result.stdout, key_member):
            failures.append(
                f"{name} does not show the supported systemd crypto path with a private key file"
            )
        # lsinitrd prints embedded etc/cmdline.d/*.conf after this header.
        # Reject explicit competing LUKS parameters without trying to fix
        # arbitrary dracut hooks, crypttab content or systemd policy.
        _, _, saved_args = result.stdout.partition("\ndracut cmdline:\n")
        allowed = {f"rd.luks.name={form}=cryptroot" for form in uuid_forms(luks_uuid)}
        allowed.add("rd.luks.options=discard")
        if any(is_luks_arg(arg) and arg not in allowed for arg in saved_args.split()):
            failures.append(
                f"{name} reports conflicting LUKS options in embedded dracut cmdline"
            )
        if not probe_embedded_key(image, key_member, ctx["p2"]):
            failures.append(f"cannot prove the embedded key in {name} opens slot 1")

    # What GRUB actually generated for unlocking the disk: grub-install
    # writes <grubdir>/<target>/load.cfg (plain text) and embeds that file
    # verbatim into the EFI image, which may hold it compressed -- so the
    # load.cfg content is checked first and the raw ESP binary only as a
    # secondary source, with both UUID spellings accepted in either.
    if luks_uuid:
        forms = uuid_forms(luks_uuid)
        target = ctx["handoff"].get("grub_target") or ""
        load_cfg_path = ""
        if target:
            load_cfg_path = os.path.join(root_mnt, "boot/grub", target, "load.cfg")
        load_cfg = ""
        if load_cfg_path and os.path.isfile(load_cfg_path):
            try:
                with open(load_cfg_path, "r", encoding="utf-8") as handle:
                    load_cfg = handle.read()
            except OSError:
                load_cfg = ""

        # The firmware executes the EFI binary, not load.cfg, so a fresh
        # load.cfg next to a stale BOOT*.EFI must never pass: positive
        # evidence has to come from the binary itself. Only a raw token
        # match inside the EFI blob is accepted; a compressed or otherwise
        # unreadable payload fails closed here -- falling back to
        # load.cfg alone would reintroduce the false pass.
        efi_verified = False
        boot_name = ctx["handoff"].get("boot_name") or ""
        if not boot_name:
            failures.append("handoff does not name the boot EFI binary")
        else:
            efi_path = os.path.join(esp_root, keep_rel)
            if not os.path.isfile(efi_path):
                failures.append(f"{boot_name} not found on the ESP")
            else:
                with open(efi_path, "rb") as handle:
                    efi_blob = handle.read()
                pe_offset = int.from_bytes(efi_blob[0x3C:0x40], "little")
                machine = {"arm64-efi": b"\x64\xaa", "x86_64-efi": b"\x64\x86"}.get(
                    target
                )
                efi_verified = (
                    efi_blob.startswith(b"MZ")
                    and pe_offset >= 0x40
                    and machine is not None
                    and efi_blob[pe_offset : pe_offset + 6] == b"PE\0\0" + machine
                    and any(
                        re.search(
                            rb"(?:^|[\x00\n])[ \t]*cryptomount -u "
                            + form.encode("ascii")
                            + rb"(?=[\x00\s;]|$)",
                            efi_blob,
                        )
                        for form in forms
                    )
                )
                if not efi_verified:
                    failures.append(
                        "BOOT EFI binary lacks the embedded cryptomount config "
                        f"for LUKS UUID {luks_uuid}; it may be stale or "
                        "compressed -- it cannot be positively verified, so "
                        "verification fails closed (load.cfg alone is never "
                        "sufficient)."
                    )

        # load.cfg is an additional consistency signal only: when the EFI
        # binary is verified but the freshly readable load.cfg disagrees
        # with it, something is stale and must be resolved before reboot.
        if efi_verified and load_cfg_path:
            if load_cfg and not any(
                f"cryptomount -u {form}" in load_cfg for form in forms
            ):
                failures.append(
                    f"{load_cfg_path} lacks the cryptomount token for LUKS "
                    f"UUID {luks_uuid} although the EFI binary carries it; "
                    "the pair is inconsistent."
                )

    result = run_command(
        ["arch-chroot", root_mnt, "grub-script-check", "/boot/grub/grub.cfg"],
        capture_output=True,
    )
    if result.returncode != 0:
        failures.append("grub-script-check rejected grub.cfg")

    if failures:
        for failure in failures:
            print("FAIL: " + failure)
        die("verification gate failed; the system may not boot until fixed.")
    print("Verification gate: all checks passed.")
    return keep_rel


def cleanup(ctx) -> None:
    """Tear down only positively identified resources created by this run."""
    require_workspace(ctx)
    mounts = mounted_under(WORKDIR)
    if mounts is None or any(target not in ctx["owned_mounts"] for target in mounts):
        die(
            f"unknown mounts under {WORKDIR}; leaving resources for offline inspection."
        )
        return
    for target in sorted(
        ctx["owned_mounts"], key=lambda path: path.count("/"), reverse=True
    ):
        umount_retry(ctx, target)
    if mounted_under(WORKDIR) != []:
        die(f"cannot prove {WORKDIR} is unmounted; leaving resources in place.")
    if ctx.get("owned_mapper") is not None:
        close_mapper(ctx)
    elif os.path.lexists(MAPPER_DEV):
        die(f"unidentified {MAPPER_DEV} left untouched; inspect it offline.")
    require_workspace(ctx)
    if mounted_under(WORKDIR) != []:
        die(f"cannot prove {WORKDIR} is safe to remove.")
    shutil.rmtree(WORKDIR)


def require_workspace(ctx) -> None:
    info = os.lstat(WORKDIR)
    if (
        os.path.realpath(WORKDIR) != WORKDIR
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
        or (info.st_dev, info.st_ino) != ctx.get("workspace_identity")
    ):
        die(f"cannot prove {WORKDIR} is this run's private workspace.")


def create_workspace(ctx) -> None:
    if (
        mounted_under(WORKDIR) != []
        or os.path.lexists(WORKDIR)
        or os.path.lexists(MAPPER_DEV)
        or os.path.realpath(WORKDIR) != WORKDIR
    ):
        die(
            "pre-existing workspace or mapper, or unreadable mount state; inspect offline. "
            "No stale resource will be adopted or torn down automatically."
        )
    os.mkdir(WORKDIR, 0o700)
    info = os.lstat(WORKDIR)
    ctx["workspace_identity"] = (info.st_dev, info.st_ino)
    require_workspace(ctx)


def acquire_live_lock() -> int:
    """Take the global single-instance lock for the destructive live phase.

    An exclusive, non-blocking flock on LOCK_FILE -- a file outside WORKDIR
    so cleanup() cannot delete it -- makes concurrent invocations impossible
    for the whole run: two instances could otherwise both pass the
    target-offline gate and then interfere destructively. The fd is simply
    left open and dropped only when the process exits (every live-phase
    exit path does), which releases the lock; nothing is released manually.

    Returns the held fd (the caller keeps it referenced for the run)."""
    try:
        fd = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    except OSError as error:
        die(f"cannot create the lock file {LOCK_FILE}: {error}")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        die(
            "another beryllium-fde live run is already active (lock held at "
            f"{LOCK_FILE}); refusing to start a second instance."
        )
    return fd


def verify_handoff_identity(
    handoff: dict,
    disk: dict,
    esp: dict,
    root: dict,
    root_uuid: str | None,
    what: str,
) -> None:
    """Prove the handoff describes exactly the disk/partitions selected.

    Cloned disks can share filesystem UUIDs, and a corrupted handoff must
    never steer a destructive run, so every recorded identifier is
    compared against the live selection: partition-table UUID of the
    disk, UUID of the ESP, UUID of the root filesystem (pass the mapper
    UUID in the LUKS branch), and -- when the handoff carries a serial --
    the disk's serial. A missing live serial is not silently accepted
    either: if the handoff recorded one, absence on this machine is
    treated as a mismatch and aborts the run."""
    if (handoff["grub_target"], handoff["boot_name"]) != grub_target_for_machine():
        die("handoff boot target does not match the live machine architecture.")
    live_ptuuid = disk.get("ptuuid")
    if not live_ptuuid or handoff["ptuuid"] != live_ptuuid:
        die(
            f"handoff partition table UUID {handoff['ptuuid']!r} does not "
            f"match the {what} {disk['name']}"
            + (f" (PTUUID {live_ptuuid!r})" if live_ptuuid else " (PTUUID unknown)")
            + "; wrong disk or corrupted handoff."
        )
    live_serial = disk.get("serial")
    if handoff.get("disk_serial"):
        if not live_serial:
            die(
                f"the handoff recorded disk serial {handoff['disk_serial']!r} "
                f"but the serial of {disk['name']} cannot be read; refusing "
                "to continue without proving the identity."
            )
        if handoff["disk_serial"] != live_serial:
            die(
                f"handoff disk serial {handoff['disk_serial']!r} does not "
                f"match the serial of {disk['name']} ({live_serial!r}); "
                "wrong disk."
            )
    live_esp_uuid = esp.get("uuid")
    if not live_esp_uuid or handoff["esp_uuid"] != live_esp_uuid:
        die(
            f"handoff ESP UUID {handoff['esp_uuid']!r} does not match the "
            f"ESP {esp['name']}"
            + (f" (UUID {live_esp_uuid!r})" if live_esp_uuid else " (UUID unknown)")
            + "; wrong disk or corrupted handoff."
        )
    live_root_uuid = root_uuid
    if not live_root_uuid or handoff["btrfs_uuid"] != live_root_uuid:
        die(
            f"handoff root filesystem UUID {handoff['btrfs_uuid']!r} does not "
            f"match the root partition {root['name']}"
            + (f" (UUID {live_root_uuid!r})" if live_root_uuid else " (UUID unknown)")
            + "; wrong disk or corrupted handoff."
        )


def check_mounted_target(ctx) -> str:
    source = MAPPER_DEV if ctx["mapper"] else ctx["p2"]
    handoff = ctx["handoff"]
    require_owned_mount(ctx, ROOT_MNT)
    require_mount(ROOT_MNT, source, ("btrfs",), "/@")
    require_boot_on_root(ROOT_MNT, source)
    identity = intent_identity(ctx)
    if (
        identity["ptuuid"] != handoff["ptuuid"]
        or (
            handoff.get("disk_serial")
            and identity["disk_serial"] != handoff["disk_serial"]
        )
        or identity["esp_uuid"] != handoff["esp_uuid"]
        or lsblk_value(source, "UUID") != handoff["btrfs_uuid"]
    ):
        die("mounted target or disk identity disagrees with the verified handoff.")
    subvols = run_required(
        ["btrfs", "subvolume", "list", ROOT_MNT], capture_output=True
    ).stdout
    fstab, _ = read_config(ROOT_MNT + "/etc/fstab")
    validate_target_fstab(
        ROOT_MNT,
        source,
        ctx["p2"],
        ctx["esp_part"],
        handoff["btrfs_uuid"],
        handoff["esp_uuid"],
        handoff["part"],
        subvols,
        ctx["disk"],
    )
    return fstab


def live(args: argparse.Namespace) -> None:
    require_root()
    # single-instance lock, taken before anything else touches the target:
    # held until process exit, so cleanup and signal paths stay covered
    lock_fd = acquire_live_lock()

    # SIGTERM and SIGHUP must lead to the same teardown as an
    # interruption instead of leaving mounts and the mapper behind in
    # this live boot. The handler only raises, so no filesystem work
    # happens in signal context: the exception unwinds into the existing
    # try/except/finally below (or, before it exists, out of live()),
    # where cleanup() runs exactly as for KeyboardInterrupt.
    def _signal_to_interrupt(signum, frame):
        raise KeyboardInterrupt

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _signal_to_interrupt)

    tree = lsblk_tree()
    live_disks = find_live_disk(tree)
    disk = select_disk(tree, live_disks)

    disk_dev = "/dev/" + disk["name"]
    esp, root = validate_layout(disk)
    if esp is None or root is None:
        die("layout validation did not return both partitions.")

    ctx = {
        "disk": disk_dev,
        "target_devices": [disk_dev]
        + ["/dev/" + p["name"] for p in partition_children(disk)],
        "target_uuids": {
            (p.get("uuid") or "").lower(): "/dev/" + p["name"]
            for p in partition_children(disk)
            if p.get("uuid")
        },
        "esp_part": "/dev/" + esp["name"],
        "p2": "/dev/" + root["name"],
        "mapper": None,
        "owned_mapper": None,
        "owned_mounts": {},
        "handoff": {},
        "root_mnt": ROOT_MNT,
    }

    # Two read-only gates, both run BEFORE the first mount or unlock
    # below: the target must be completely offline (nothing mounted,
    # swapped or mapped from it), and the filesystem to convert must be
    # single-device with its one device being the target root partition.
    # A resumed LUKS conversion cannot be inspected until the container
    # is unlocked, so its single-device check runs in that branch below.
    require_target_offline(ctx)
    require_bins("live environment")
    require_live_lsinitrd()
    if root.get("fstype") != "crypto_LUKS":
        require_single_device_btrfs(ctx["p2"], ctx["p2"], "root btrfs")
    create_workspace(ctx)
    # From here on this run owns mounts, mappers and passphrase files, so
    # every failure path must go through cleanup() -- hence the try block
    # starts before the first mount/unlock instead of after it.
    try:
        if root.get("fstype") == "crypto_LUKS":
            # mid-conversion state: the container exists, unlock it to reach
            # the handoff file and continue where the previous run stopped
            result = run_command(
                ["cryptsetup", "isLuks", ctx["p2"]], capture_output=True
            )
            if result.returncode != 0:
                die(f"{ctx['p2']} reports crypto_LUKS but isLuks failed.")
            ctx["luks_uuid"] = run_required(
                ["cryptsetup", "luksUUID", ctx["p2"]], capture_output=True
            ).stdout.strip()
            print(f"{ctx['p2']} is already a LUKS2 container ({ctx['luks_uuid']}).")
            print("This looks like an interrupted conversion; resuming it.")
            ctx["intent"] = resume_reencrypt(ctx, ctx["luks_uuid"])
            # The filesystem lives inside the container now, so it can
            # only be inspected unlocked: unlock it, prove it is
            # single-device (its one device is this container on
            # ctx['p2'] by construction) -- and keep that verified mapping
            # open, because mount_root() and the handoff reading below
            # need it.
            open_mapper(ctx, None)
            require_single_device_btrfs(MAPPER_DEV, MAPPER_DEV, "root btrfs")
            ctx["mapper"] = MAPPER_NAME
            mount_root(ctx, readonly=True)
            ctx["handoff"] = read_handoff(ROOT_MNT)
            verify_handoff_identity(
                ctx["handoff"],
                disk,
                esp,
                root,
                lsblk_value(MAPPER_DEV, "UUID"),
                "LUKS-resume target disk",
            )
            if (
                ctx["intent"]
                and ctx["intent"]["btrfs_uuid"] != ctx["handoff"]["btrfs_uuid"]
            ):
                die("the unlocked filesystem does not match the conversion intent.")
            # a recorded container UUID must still be this container's:
            # overwriting it here would silently re-target later stages
            recorded_luks = ctx["handoff"].get("luks_uuid")
            if recorded_luks and recorded_luks != ctx["luks_uuid"]:
                die(
                    f"handoff luks_uuid {recorded_luks!r} does not match the "
                    f"actual container UUID {ctx['luks_uuid']!r}; "
                    "corrupted handoff or wrong disk."
                )
            if ctx["handoff"].get("stage_completed", -1) >= ST_DONE:
                die(
                    "handoff records stage_completed="
                    f"{ctx['handoff'].get('stage_completed')}; there is no "
                    "work left to resume; refusing to run any stage again."
                )

            # Rebuild before retrying a failed or interrupted verification,
            # including runs checkpointed past prune by older releases.
            stage = min(
                ST_ENROLL, max(ctx["handoff"]["stage_completed"] + 1, ST_RECLAIM)
            )
            print(f"Resuming at stage {stage + 1}.")
        else:
            if conversion_intent(ctx) is not None:
                die(
                    "conversion intent exists but the root reports plaintext Btrfs. "
                    "Keep it offline and inspect both signatures against your backup; "
                    "do not remove the intent until you have proved encryption never started."
                )
            mount_root(ctx, readonly=True)
            ctx["handoff"] = read_handoff(ROOT_MNT)
            verify_handoff_identity(
                ctx["handoff"],
                disk,
                esp,
                root,
                root.get("uuid"),
                "target disk",
            )
            if ctx["handoff"].get("stage_completed", -1) >= ST_ENCRYPT:
                die(
                    "handoff records stage_completed="
                    f"{ctx['handoff'].get('stage_completed')}, past the "
                    "encrypt stage, but the disk is still plaintext; a "
                    "successful encrypt stage would have made it LUKS. "
                    "Refusing to resume from an inconsistent handoff."
                )
            stage = ctx["handoff"].get("stage_completed", -1) + 1
            if stage > ST_BACKUP:
                print(f"Handoff found; resuming at stage {stage + 1}.")

        fstab_before = check_mounted_target(ctx)
        umount_root(ctx)
        mount_root(ctx)
        if (
            read_handoff(ROOT_MNT) != ctx["handoff"]
            or check_mounted_target(ctx) != fstab_before
        ):
            die(
                "Btrfs replay changed the handoff or fstab; inspect offline before continuing."
            )
        if ctx["mapper"]:
            ctx["handoff"]["luks_uuid"] = ctx["luks_uuid"]
        elif os.path.lexists(ROOT_MNT + KEYFILE_INSTALLED):
            die(
                "an installed cryptroot key already exists on the plaintext target; inspect offline."
            )
        preflight_boot_inputs(
            ROOT_MNT, ctx["handoff"]["grub_target"], ctx.get("luks_uuid")
        )

        stages = [
            (ST_BACKUP, "backup gate", do_backup_gate),
            (ST_TAIL, "tail room", do_tail_room),
            (ST_ENCRYPT, "encrypt", do_encrypt),
            (ST_RECLAIM, "reclaim", do_reclaim),
            (ST_KEYGEN, "keyfile generation", do_keygen),
            (ST_KEYNOTICE, "keyfile backup notice", do_keyfile_notice),
            (ST_ENROLL, "keyfile enrollment", do_enroll),
            (ST_CONFIG, "grub config", do_config),
            (ST_DRACUTCONF, "dracut config", do_dracut_conf),
            (ST_CHROOT, "chroot rebuild", do_chroot),
            (ST_VERIFY, "verification", do_verify),
            (ST_PRUNE, "ESP prune", do_prune),
        ]

        for number, label, function in stages:
            if number < stage:
                continue
            print(f"\n=== Stage {number + 1}/{len(stages)}: {label} ===")
            result = function(ctx)
            if number == ST_VERIFY:
                ctx["verified_esp_fallback"] = result
            if number not in (ST_PRUNE, ST_VERIFY):
                # persisted immediately, before the next stage can start
                set_stage(ctx, number)
        esp_root = ensure_esp_mounted(ctx)
        intent_rel = verified_intent_entry(ctx, esp_root)
        require_esp_inventory(esp_root, ctx["verified_esp_fallback"], intent_rel)
        if intent_rel is not None:
            os.unlink(os.path.join(esp_root, intent_rel))
        require_esp_inventory(esp_root, ctx["verified_esp_fallback"], None)
        # Unmount and flush FAT before recording completion on Btrfs.
        umount_retry(ctx, esp_root)
        ctx["handoff"]["phase"] = "encrypted"
        set_stage(ctx, ST_DONE)

    except KeyboardInterrupt:
        print("\nInterrupted during operations.")
        if ctx["handoff"] and ctx["handoff"].get("stage_completed", -1) >= ST_ENCRYPT:
            print("The disk is encrypted but setup may be incomplete.")
            print("Boot the live ISO again and re-run 'beryllium-fde live' to resume.")
        sys.exit(130)
    finally:
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
        try:
            cleanup(ctx)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    print("\nConversion and static boot artifact verification complete.")
    print(
        "The target ESP contains only the GRUB EFI binary. Remove the live medium and reboot to verify."
    )


def do_backup_gate(ctx) -> None:
    print("The next stages rewrite the entire root partition.")
    if not ask_yes_no(
        "Do you have a verified full backup of this system?", default=False
    ):
        die("no backup confirmed; nothing was changed.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Full disk encryption for Beryllium OS: in-place LUKS2 "
        "conversion driven from a live ISO."
    )
    parser.add_argument(
        "mode",
        choices=["prepare", "live"],
        help="'prepare' runs on the installed system (read-only audit + "
        "handoff); 'live' runs from the live ISO and performs the conversion",
    )
    parser.add_argument(
        "--i-have-a-backup",
        action="store_true",
        help="prepare: skip the interactive backup acknowledgement",
    )
    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)
    args = parser.parse_args()

    if args.mode == "prepare":
        prepare(args)
    else:
        live(args)


if __name__ == "__main__":
    main()
