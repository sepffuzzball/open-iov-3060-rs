#!/usr/bin/env bash
# Operator CLI for open-iov-lab-rs (GA102 RTX 3090, GA106 RTX 3060 & GB202 RTX 5090 VFIO-mdev vGPU).
#
# Subcommands:
#   build [--rust-only|--kmod-only]   Build vgpu_rs_rust.o_shipped and vgpu_rs.ko
#   preflight <bdf>                   Read-only sanity check of GPU, driver, IOMMU, VFIO, firmware
#   load <bdf> [--unbind]             Preflight, reset PCI GPU, load vgpu_rs.ko, verify mdev types
#   create <bdf> <1g|2g|4g|8g> [uuid] Create an mdev instance and show Verus FbHeap slice
#   remove <uuid>                     Remove an mdev cleanly (triggers physical VRAM scrub)
#   status [bdf]                      Show module state, mdev inventory, and dmesg warnings
#   unload <bdf> [--force]            Unload vgpu_rs and verify clean WPR2_HI=0x00000000 teardown

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
KMOD_DIR="${ROOT_DIR}/kmod"
RUST_OBJ="${KMOD_DIR}/vgpu_rs_rust.o_shipped"
KO_FILE="${KMOD_DIR}/vgpu_rs.ko"
MOD_NAME="vgpu_rs"

REQUIRED_FW_GA102=(
    "nvidia/ga102/gsp/gsp-570.144.bin"
    "nvidia/ga102/gsp/bootloader-570.144.bin"
    "nvidia/ga102/gsp/booter_load-570.144.bin"
    "nvidia/ga102/gsp/booter_unload-570.144.bin"
)

REQUIRED_FW_GB202=(
    "nvidia/gb202/gsp/gsp-570.144.bin"
    "nvidia/gb202/gsp/bootloader-570.144.bin"
    "nvidia/gb202/gsp/fmc-570.144.bin"
)

# PCI device allowlist: 0x2204 = GA102, 0x2b85 = GB202, 0x2504 = GA106 (LHR).
readonly -a SUPPORTED_GA_DEVICES=(0x2204 0x2b85 0x2504)

info() {
    printf '[vgpu-rs-ctl] %s\n' "$*"
}

warn() {
    printf '[vgpu-rs-ctl] WARNING: %s\n' "$*" >&2
}

die() {
    printf '[vgpu-rs-ctl] ERROR: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage: vgpu-rs-ctl.sh <command> [args...]

Commands:
  build [--rust-only|--kmod-only]
      Build vgpu_rs_rust.o_shipped and/or vgpu_rs.ko.
      Respects KDIR if set in the environment.

  preflight <bdf>
      Read-only preflight check (no device, driver or sysfs state is
      changed): verifies an NVIDIA GA102/GA106/GB202 GPU at function 0,
      driver binding, SR-IOV state, IOMMU group isolation, VFIO group
      users, reset method / upstream bridge, and GSP firmware files.
      Exits 0 only when every check passes.

  load <bdf> [--unbind] [--profiles <list>]
      Run preflight first and abort on any failure. Then verify GPU driver
      binding (vfio-pci or unbound; pass --unbind to release vfio-pci),
      perform PCI function reset, load vgpu_rs.ko with hazard_ack=1
      boot_gsp=1, and verify mdev_supported_types appear. --profiles <list>
      passes profiles=<list> (e.g. 7g,3g,2g,1g) to the module and waits for at
      least one mdev type (not the fixed four) to appear.

  create <bdf> <size> [uuid]
      Create a pci-<size> mdev instance. <size> is any registered mdev type,
      e.g. 7g, pci-7g, or 7168m (default module types: 1g/2g/4g/8g). Generates
      a UUID via uuidgen if omitted. Prints the created sysfsdev path and Verus
      FbHeap slice.

  remove <uuid>
      Remove an active mdev instance cleanly, triggering real physical WC
      PRAMIN VRAM scrubbing and readback verification.

  status [bdf]
      Show vgpu_rs module status, active mdev UUIDs/types, and the available
      instances of whatever mdev types are registered (by default pci-1g,
      pci-2g, pci-4g, pci-8g), plus recent vgpu_rs dmesg warnings/errors.

  unload <bdf> [--force]
      Refuse if active mdevs remain unless --force is passed (which removes
      them cleanly first), unload vgpu_rs, and verify
      "M3.1 teardown CLEAN (WPR2_HI=0x00000000" in dmesg.

Examples:
  ./scripts/vgpu-rs-ctl.sh build
  sudo ./scripts/vgpu-rs-ctl.sh load 0000:81:00.0
  sudo ./scripts/vgpu-rs-ctl.sh create 0000:81:00.0 8g
  ./scripts/vgpu-rs-ctl.sh status 0000:81:00.0
  sudo ./scripts/vgpu-rs-ctl.sh remove <uuid>
  sudo ./scripts/vgpu-rs-ctl.sh unload 0000:81:00.0
EOF
}

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        die "This command must be run as root (try sudo)."
    fi
}

to_lower() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

normalize_bdf() {
    local raw
    raw="$(to_lower "$1")"
    if [[ "${raw}" =~ ^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$ ]]; then
        printf '%s\n' "${raw}"
    elif [[ "${raw}" =~ ^[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$ ]]; then
        printf '0000:%s\n' "${raw}"
    else
        die "Invalid PCI BDF '${1}' (expected e.g. 0000:81:00.0 or 81:00.0)."
    fi
}

validate_uuid() {
    local u="$1"
    if [[ ! "${u}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
        die "Invalid UUID '${u}'."
    fi
}

is_module_loaded() {
    [[ -d "/sys/module/${MOD_NAME}" ]]
}

detect_loaded_bdf() {
    local param_file="/sys/module/${MOD_NAME}/parameters/bdf"
    if [[ -r "${param_file}" ]]; then
        local val
        val="$(tr -d '\n\r ' < "${param_file}")"
        if [[ -n "${val}" ]]; then
            normalize_bdf "${val}"
            return 0
        fi
    fi
    return 1
}

dmesg_line_count() {
    if dmesg >/dev/null 2>&1; then
        dmesg | wc -l | tr -d ' '
    else
        printf '0\n'
    fi
}

dmesg_since_line() {
    local start_line="$1"
    if dmesg >/dev/null 2>&1; then
        dmesg | tail -n "+$((start_line + 1))"
    fi
}

check_firmware_files() {
    local bdf="$1"
    local pci_dev="/sys/bus/pci/devices/${bdf}"
    local vendor="" device="" chip="GA102"
    local fw_list=("${REQUIRED_FW_GA102[@]}")
    if [[ -r "${pci_dev}/vendor" && -r "${pci_dev}/device" ]]; then
        vendor="$(to_lower "$(tr -d '\n\r ' < "${pci_dev}/vendor")")"
        device="$(to_lower "$(tr -d '\n\r ' < "${pci_dev}/device")")"
    fi
    if [[ "${vendor}" == "0x10de" && "${device}" == "0x2b85" ]]; then
        chip="GB202"
        fw_list=("${REQUIRED_FW_GB202[@]}")
    elif [[ "${vendor}" == "0x10de" && "${device}" == "0x2204" ]]; then
        chip="GA102"
        fw_list=("${REQUIRED_FW_GA102[@]}")
    elif [[ "${vendor}" == "0x10de" && "${device}" == "0x2504" ]]; then
        chip="GA106"
        # GA106 shares the GA102 HAL and the identical 570.144 blobs
        # (linux-firmware ga106/gsp -> ga102/gsp), so the GA102 list applies.
        fw_list=("${REQUIRED_FW_GA102[@]}")
    elif [[ -n "${vendor}" && -n "${device}" ]]; then
        die "Unsupported PCI device ${bdf} (${vendor}:${device}); expected GA102 (0x10de:0x2204), GA106 (0x10de:0x2504) or GB202 (0x10de:0x2b85)."
    fi

    local missing=()
    local fw
    for fw in "${fw_list[@]}"; do
        if [[ ! -f "/lib/firmware/${fw}" && ! -f "/lib/firmware/${fw}.zst" && ! -f "/lib/firmware/${fw}.xz" ]]; then
            missing+=("/lib/firmware/${fw}")
        fi
    done
    if [[ "${#missing[@]}" -gt 0 ]]; then
        die "Missing ${chip} 570.144 GSP firmware file(s): ${missing[*]}"
    fi
}

# Same chip detection as check_firmware_files but reports a PASS/FAIL result
# instead of dying, so preflight can collect every failure.
check_firmware_files_report() {
    local bdf="$1"
    local pci_dev="/sys/bus/pci/devices/${bdf}"
    local vendor="" device="" chip="GA102"
    local fw_list=("${REQUIRED_FW_GA102[@]}")
    if [[ -r "${pci_dev}/vendor" && -r "${pci_dev}/device" ]]; then
        vendor="$(to_lower "$(tr -d '\n\r ' < "${pci_dev}/vendor")")"
        device="$(to_lower "$(tr -d '\n\r ' < "${pci_dev}/device")")"
    fi
    if [[ "${vendor}" == "0x10de" && "${device}" == "0x2b85" ]]; then
        chip="GB202"
        fw_list=("${REQUIRED_FW_GB202[@]}")
    elif [[ "${vendor}" == "0x10de" && "${device}" == "0x2204" ]]; then
        chip="GA102"
        fw_list=("${REQUIRED_FW_GA102[@]}")
    elif [[ "${vendor}" == "0x10de" && "${device}" == "0x2504" ]]; then
        chip="GA106"
        fw_list=("${REQUIRED_FW_GA102[@]}")
    fi

    local missing=()
    local fw
    for fw in "${fw_list[@]}"; do
        if [[ ! -f "/lib/firmware/${fw}" && ! -f "/lib/firmware/${fw}.zst" && ! -f "/lib/firmware/${fw}.xz" ]]; then
            missing+=("${fw}")
        fi
    done
    if [[ "${#missing[@]}" -gt 0 ]]; then
        preflight_result 1 "FW" "missing ${chip} 570.144 firmware file(s): ${missing[*]}"
        return 1
    fi
    preflight_result 0 "FW" "all ${#fw_list[@]} ${chip} 570.144 GSP firmware file(s) present under /lib/firmware"
}

preflight_result() {
    local status="$1"
    local tag="$2"
    local msg="$3"
    if [[ "${status}" -eq 0 ]]; then
        printf '[vgpu-rs-ctl] PASS  [%s] %s\n' "${tag}" "${msg}"
    else
        printf '[vgpu-rs-ctl] FAIL  [%s] %s\n' "${tag}" "${msg}" >&2
    fi
}

preflight_warn() {
    printf '[vgpu-rs-ctl] WARN  [%s] %s\n' "$1" "${2}" >&2
}

preflight_info() {
    printf '[vgpu-rs-ctl] INFO  [%s] %s\n' "$1" "${2}"
}

pf_read_attr() {
    # Read one sysfs attribute, stripped of trailing whitespace; empty on error.
    local path="$1"
    [[ -r "${path}" ]] || return 1
    tr -d '\n\r' < "${path}" 2>/dev/null
}

pf_get_driver() {
    # Echo the driver bound to $1 (a sysfs device path), or nothing if unbound.
    local dev="$1"
    [[ -L "${dev}/driver" ]] || return 1
    basename "$(readlink -f "${dev}/driver")" 2>/dev/null
}

pf_scan_fds() {
    # Echo "0" when a process fd resolves to $1, "1" otherwise; bumps the
    # caller-scoped variable unreadable_fd_dirs (initialised to 0 by the
    # caller) for each unreadable /proc/<pid>/fd directory. PIDs that vanish
    # mid-scan are skipped silently; only a live PID (/proc/<pid> still
    # exists) with an unreadable fd dir counts towards unreadable_fd_dirs.
    local want_target="$1"
    local pid fd_link fd_target
    for pid in /proc/[0-9]*; do
        if [[ ! -d "${pid}" ]]; then
            continue # PID exited during the scan; not a visibility problem
        fi
        if [[ ! -r "${pid}/fd" ]]; then
            unreadable_fd_dirs=$((unreadable_fd_dirs + 1))
            continue
        fi
        for fd_link in "${pid}/fd"/*; do
            [[ -L "${fd_link}" ]] || continue
            fd_target="$(readlink "${fd_link}" 2>/dev/null)" || continue
            if [[ "${fd_target}" == "${want_target}" ]]; then
                printf '0\n'
                return 0
            fi
        done
    done 2>/dev/null
    printf '1\n'
    return 1
}

pf_bdf_in_cmdline() {
    # Return 0 if a running VM process (qemu*/kvm) cmdline references the
    # device of $1 (full BDF, short form without domain, or any sibling
    # function sharing the bus:dev prefix), else 1. The caller's own
    # $$/$BASHPID/$PPID are skipped defensively so the script never
    # matches itself.
    local bdf="$1"
    local bus_dev="${bdf%%.*}"        # e.g. 0000:90:00
    local short_bus_dev="${bus_dev#*:}" # e.g. 90:00
    local short_bdf="${bdf#*:}"       # e.g. 90:00.0
    local pid comm cmd
    local self_pid="${BASHPID}"
    local parent_pid="${PPID}"
    for pid in /proc/[0-9]*; do
        pid="${pid#/proc/}"
        [[ "${pid}" != "${self_pid}" && "${pid}" != "$$" && "${pid}" != "${parent_pid}" ]] || continue
        [[ -r "/proc/${pid}/comm" ]] || continue
        comm="$(cat "/proc/${pid}/comm" 2>/dev/null)" || continue
        case "${comm}" in
            qemu*|kvm) ;;
            *) continue ;;
        esac
        [[ -r "/proc/${pid}/cmdline" ]] || continue
        cmd="$(tr "\0" " " < "/proc/${pid}/cmdline" 2>/dev/null)" || continue
        if [[ "${cmd}" == *"${bdf}"* ||
              "${cmd}" == *"${short_bdf}"* ||
              "${cmd}" == *"${bus_dev}."* ||
              "${cmd}" == *"${short_bus_dev}."* ]]; then
            return 0
        fi
    done 2>/dev/null
    return 1
}

cmd_preflight() {
    [[ "${EUID}" -eq 0 ]] || {
        preflight_result 1 "ROOT" "run as root: needed to inspect /proc/*/fd"
        die "Preflight must run as root (try sudo)."
    }

    [[ $# -eq 1 ]] || die "Usage: vgpu-rs-ctl.sh preflight <bdf>"

    local bdf
    bdf="$(normalize_bdf "$1")"
    local pci_dev="/sys/bus/pci/devices/${bdf}"
    local bus_dev="${bdf%%.*}"   # "0000:81:00" -- used to group sibling functions
    local failures=0

    info "Preflight check for ${bdf} (read-only; no device or driver state is changed)."

    # --- Check 1: device existence and function number -----------------------
    local func
    func="${bdf##*.}"
    if [[ -d "${pci_dev}" && "${func}" == "0" ]]; then
        preflight_result 0 "BDF" "${pci_dev} exists, function 0"
    elif [[ ! -d "${pci_dev}" ]]; then
        preflight_result 1 "BDF" "device ${pci_dev} does not exist"
        failures=$((failures + 1))
        [[ "${failures}" -lt 4 ]] || true # keep going; later checks need the device
        die "Preflight failed: ${pci_dev} does not exist."
    else
        preflight_result 1 "BDF" "function number is ${func}; expected .0 (run against the GPU function, not audio/etc)"
        failures=$((failures + 1))
    fi

    # --- Check 2: vendor / device / class / chip family ----------------------
    local vendor device class subsystem_vendor subsystem_device family
    vendor="$(pf_read_attr "${pci_dev}/vendor" || true)"
    device="$(pf_read_attr "${pci_dev}/device" || true)"
    class="$(pf_read_attr "${pci_dev}/class" || true)"
    subsystem_vendor="$(pf_read_attr "${pci_dev}/subsystem_vendor" || true)"
    subsystem_device="$(pf_read_attr "${pci_dev}/subsystem_device" || true)"
    family="unknown"
    case "${device}" in
        0x2204)            family="GA102" ;;
        0x2504)            family="GA106" ;;
        0x2b85)            family="GB202" ;;
    esac
    if [[ "${vendor}" != "0x10de" ]]; then
        preflight_result 1 "PCI-ID" "vendor=${vendor:-<unreadable>} device=${device:-?} class=${class:-?}; expected NVIDIA vendor 0x10de. Is ${bdf} really the GPU?"
        failures=$((failures + 1))
    else
        local dev_ok=0
        local want
        for want in "${SUPPORTED_GA_DEVICES[@]}"; do
            [[ "${device}" == "${want}" ]] && dev_ok=1
        done
        if [[ "${dev_ok}" -eq 1 ]]; then
            preflight_result 0 "PCI-ID" "NVIDIA ${family} (vendor=${vendor} device=${device} subsystem=${subsystem_vendor}:${subsystem_device}) class=${class}"
        else
            preflight_result 1 "PCI-ID" "NVIDIA device ${device:-?} is not in the supported set (${SUPPORTED_GA_DEVICES[*]}: 0x2204=GA102, 0x2b85=GB202, 0x2504=GA106 LHR); subsystem=${subsystem_vendor}:${subsystem_device}"
            failures=$((failures + 1))
        fi
        if [[ "${class:-}" != 0x0300* ]]; then
            preflight_warn "PCI-ID" "class ${class:-<unreadable>} does not start with 0x0300 (VGA compatible controller)"
        fi
    fi

    # --- Check 3: current driver binding ------------------------------------
    local drv
    drv="$(pf_get_driver "${pci_dev}" || true)"
    case "${drv}" in
        "")
            preflight_result 0 "DRIVER" "no driver bound (ready for vgpu_rs takeover)"
            ;;
        vfio-pci)
            preflight_result 0 "DRIVER" "bound to vfio-pci (safe for vgpu_rs takeover)"
            ;;
        nvidia|nouveau|nova_core)
            preflight_result 1 "DRIVER" "bound to '${drv}'; the NVIDIA/nouveau stack must be stopped (e.g. stop the userspace daemon, rmmod the module) and the device left unbound or bound to vfio-pci before 'load'"
            failures=$((failures + 1))
            ;;
        *)
            preflight_result 1 "DRIVER" "bound to unexpected driver '${drv}'; unbind it before loading vgpu_rs"
            failures=$((failures + 1))
            ;;
    esac

    # --- Check 4: SR-IOV virtual functions -----------------------------------
    local numvfs sriov_path="${pci_dev}/sriov_numvfs"
    if [[ ! -e "${sriov_path}" ]]; then
        preflight_result 0 "SR-IOV" "no SR-IOV capability (sriov_numvfs absent)"
    else
        numvfs="$(pf_read_attr "${sriov_path}" || true)"
        if [[ -z "${numvfs}" || ! "${numvfs}" =~ ^[0-9]+$ ]]; then
            preflight_result 1 "SR-IOV" "sriov_numvfs unreadable or non-numeric ('${numvfs:-<empty>}'); cannot verify SR-IOV state"
            failures=$((failures + 1))
        elif [[ "${numvfs}" -gt 0 ]]; then
            preflight_result 1 "SR-IOV" "${numvfs} VFs active; disable SR-IOV stack first"
            failures=$((failures + 1))
        else
            preflight_result 0 "SR-IOV" "SR-IOV present, 0 VFs enabled"
        fi
    fi

    # --- Check 5: IOMMU group membership -------------------------------------
    local iommu_link iommu_group
    iommu_link="${pci_dev}/iommu_group"
    if [[ ! -e "${iommu_link}" ]]; then
        preflight_result 1 "IOMMU" "no iommu_group for ${bdf} (IOMMU must be on for vfio-mdev; check intel_iommu=on / iommu=pt)"
        failures=$((failures + 1))
    else
        iommu_group="$(basename "$(readlink -f "${iommu_link}")")"
        local members=()
        local entry entry_bdf entry_drv
        for entry in "${iommu_link}/devices"/*; do
            [[ -e "${entry}" ]] || continue
            entry_bdf="$(basename "${entry}")"
            entry_drv="$(pf_get_driver "${entry}" || true)"
            if [[ -n "${entry_drv}" ]]; then
                members+=("${entry_bdf}(${entry_drv})")
            else
                members+=("${entry_bdf}(unbound)")
            fi
        done
        if [[ "${#members[@]}" -eq 0 ]]; then
            preflight_result 1 "IOMMU" "iommu_group ${iommu_group} has no readable member list; cannot verify group isolation"
            failures=$((failures + 1))
        else
            preflight_info "IOMMU" "group ${iommu_group} members: ${members[*]}"
            local lone=1
            local mname
            for mname in "${members[@]}"; do
                [[ "${mname%%(*}" == "${bus_dev}".* ]] || lone=0
            done
            if [[ "${lone}" -eq 1 ]]; then
                preflight_result 0 "IOMMU" "group ${iommu_group} contains only ${bus_dev}.* functions"
            else
                preflight_result 1 "IOMMU" "group ${iommu_group} contains devices other than ${bus_dev}.*; they must move together (passthrough the whole group or adjust the topology)"
                failures=$((failures + 1))
            fi
            local audio="${bus_dev}.1"
            if [[ -e "${pci_dev}/../${audio}" || -e "/sys/bus/pci/devices/${audio}" ]]; then
                local audio_drv
                audio_drv="$(pf_get_driver "/sys/bus/pci/devices/${audio}" || true)"
                if [[ -n "${audio_drv}" && "${audio_drv}" != "vfio-pci" ]]; then
                    preflight_warn "IOMMU" "audio function ${audio} bound to '${audio_drv}' (harmless for the GPU function, but the group listing above shows it)"
                fi
            fi
        fi
    fi

    # --- Check 6: VFIO users (group node and cdev nodes, plus cmdline) -------
    # Independent of whether /dev/vfio exists: any process fd resolving to a
    # VFIO node for this device's group / cdevs means a live VFIO user.
    # pf_scan_fds bumps the caller-scoped unreadable_fd_dirs counter below.
    local vfio_group_link="${pci_dev}/iommu_group"
    local unreadable_fd_dirs=0
    if [[ -e "${vfio_group_link}" ]]; then
        local grp_num
        grp_num="$(basename "$(readlink -f "${vfio_group_link}")")"
        if pf_scan_fds "/dev/vfio/${grp_num}" >/dev/null; then
            preflight_result 1 "VFIO" "/dev/vfio/${grp_num} is held open by a running process; close it (e.g. stop the VM / libvirt hook) before takeover"
            failures=$((failures + 1))
        else
            preflight_result 0 "VFIO" "/dev/vfio/${grp_num} has no process holding it open"
        fi
        # cdev nodes: /dev/vfio/devices/<name> for this function and any
        # sibling function sharing the same bus:dev prefix.
        local vfio_dev_dir vfio_dev_name
        shopt -s nullglob
        local vfio_dev_dirs=("${pci_dev}/vfio-dev/"vfio* "/sys/bus/pci/devices/${bus_dev}."*/vfio-dev/vfio*)
        shopt -u nullglob
        for vfio_dev_dir in "${vfio_dev_dirs[@]}"; do
            [[ -d "${vfio_dev_dir}" ]] || continue
            vfio_dev_name="$(basename "${vfio_dev_dir}")"
            if pf_scan_fds "/dev/vfio/devices/${vfio_dev_name}" >/dev/null; then
                preflight_result 1 "VFIO" "/dev/vfio/devices/${vfio_dev_name} is held open by a running process; close it (e.g. stop the VM / libvirt hook) before takeover"
                failures=$((failures + 1))
            fi
        done
        if [[ "${unreadable_fd_dirs}" -gt 0 ]]; then
            preflight_result 1 "VFIO" "incomplete visibility: ${unreadable_fd_dirs} unreadable /proc/<pid>/fd director$( [[ "${unreadable_fd_dirs}" -eq 1 ]] && printf y || printf ie )s while scanning for VFIO users"
            failures=$((failures + 1))
        fi
    else
        preflight_result 1 "IOMMU" "no iommu_group for ${bdf}; cannot determine VFIO group / cdev users"
        failures=$((failures + 1))
    fi
    if pf_bdf_in_cmdline "${bdf}"; then
        preflight_result 1 "VFIO-CMDLINE" "a running process command line references ${bdf} (e.g. qemu with host=${bdf}); stop it first"
        failures=$((failures + 1))
    else
        preflight_result 0 "VFIO-CMDLINE" "no running process command line references ${bdf}"
    fi

    # --- Check 7: reset_method and upstream bridge (INFO only) ---------------
    local reset_method
    reset_method="$(pf_read_attr "${pci_dev}/reset_method" 2>/dev/null || true)"
    if [[ -n "${reset_method}" ]]; then
        preflight_info "RESET" "reset_method=${reset_method}"
    else
        preflight_info "RESET" "reset_method attribute absent (default PCI hot reset behaviour)"
    fi
    local dev_real upstream
    dev_real="$(readlink -f "${pci_dev}" 2>/dev/null || printf '%s' "${pci_dev}")"
    upstream="$(basename "$(dirname "${dev_real}")")"
    preflight_info "TOPOLOGY" "upstream bridge/port: ${upstream}"

    # --- Check 8: firmware files ---------------------------------------------
    check_firmware_files_report "${bdf}" || failures=$((failures + 1))

    # --- Summary --------------------------------------------------------------
    if [[ "${failures}" -gt 0 ]]; then
        die "Preflight failed: ${failures} check(s) FAILED. Fix the FAIL lines above and re-run."
    fi
    info "Preflight OK: all checks passed."
}

list_mdevs_for_bdf() {
    local bdf="$1"
    local types_dir="/sys/bus/pci/devices/${bdf}/mdev_supported_types"
    local found=()
    if [[ -d "${types_dir}" ]]; then
        local dev
        shopt -s nullglob
        for dev in "${types_dir}"/*/devices/*; do
            if [[ -e "${dev}" ]]; then
                found+=("$(basename "${dev}")")
            fi
        done
        shopt -u nullglob
    fi
    if [[ "${#found[@]}" -gt 0 ]]; then
        printf '%s\n' "${found[@]}" | sort -u
    fi
}

list_vgpu_rs_mdevs() {
    local drv_dir="/sys/bus/mdev/drivers/vgpu_rs_mdev"
    local found=()
    if [[ -d "${drv_dir}" ]]; then
        local entry base
        shopt -s nullglob
        for entry in "${drv_dir}"/*; do
            base="$(basename "${entry}")"
            if [[ "${base}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
                found+=("${base}")
            fi
        done
        shopt -u nullglob
    fi
    if [[ "${#found[@]}" -gt 0 ]]; then
        printf '%s\n' "${found[@]}" | sort -u
    fi
}

cmd_build() {
    local mode="all"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --rust-only)
                [[ "${mode}" == "all" ]] || die "Cannot combine --rust-only and --kmod-only."
                mode="rust"
                ;;
            --kmod-only)
                [[ "${mode}" == "all" ]] || die "Cannot combine --rust-only and --kmod-only."
                mode="kmod"
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "Unknown build option '$1'."
                ;;
        esac
        shift
    done

    local make_args=(-C "${KMOD_DIR}")
    if [[ -n "${KDIR:-}" ]]; then
        make_args+=("KDIR=${KDIR}")
    fi

    if [[ "${mode}" == "all" || "${mode}" == "rust" ]]; then
        info "Building verified Rust kernel static object (${RUST_OBJ})..."
        make "${make_args[@]}" rust-obj
        [[ -f "${RUST_OBJ}" ]] || die "Build succeeded but ${RUST_OBJ} is missing."
        info "Built ${RUST_OBJ}"
    fi

    if [[ "${mode}" == "all" || "${mode}" == "kmod" ]]; then
        [[ -f "${RUST_OBJ}" ]] || die "${RUST_OBJ} not found; run 'build' or 'build --rust-only' first."
        info "Building Linux kernel module (${KO_FILE})..."
        make "${make_args[@]}" modules
        [[ -f "${KO_FILE}" ]] || die "Build succeeded but ${KO_FILE} is missing."
        info "Built ${KO_FILE}"
    fi
}

cmd_load() {
    require_root
    local raw_bdf=""
    local do_unbind=0
    local profiles_arg=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --unbind)
                do_unbind=1
                ;;
            --profiles)
                [[ $# -ge 2 ]] || die "Option --profiles requires a value."
                profiles_arg="$2"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            -*)
                die "Unknown load option '$1'."
                ;;
            *)
                if [[ -z "${raw_bdf}" ]]; then
                    raw_bdf="$1"
                else
                    die "Unexpected extra argument '$1' to load."
                fi
                ;;
        esac
        shift
    done

    [[ -n "${raw_bdf}" ]] || die "Usage: vgpu-rs-ctl.sh load <bdf> [--unbind] [--profiles <list>]"
    local bdf
    bdf="$(normalize_bdf "${raw_bdf}")"
    local pci_dev="/sys/bus/pci/devices/${bdf}"
    [[ -d "${pci_dev}" ]] || die "PCI device ${pci_dev} does not exist."

    if is_module_loaded; then
        die "Module ${MOD_NAME} is already loaded. Run 'unload' first."
    fi

    # Run the read-only preflight before any side effect (unbind, reset, insmod).
    cmd_preflight "${bdf}" || die "Preflight failed; aborting 'load' before touching device state."

    # Re-read the driver binding immediately before touching the device: it can
    # change between preflight and here (e.g. a driver grabbed the device).
    local drv_now=""
    if [[ -L "${pci_dev}/driver" ]]; then
        drv_now="$(basename "$(readlink -f "${pci_dev}/driver")")"
    fi
    case "${drv_now}" in
        "")
            info "PCI device ${bdf} is unbound (ready for vgpu_rs)."
            ;;
        vfio-pci)
            if [[ "${do_unbind}" -eq 1 ]]; then
                warn "Unbinding ${bdf} from driver 'vfio-pci' as requested by --unbind..."
                echo "${bdf}" > "/sys/bus/pci/drivers/vfio-pci/unbind"
            else
                info "PCI device ${bdf} is bound to vfio-pci (safe for vgpu_rs takeover)."
            fi
            ;;
        *)
            die "PCI device ${bdf} is bound to '${drv_now}' (expected unbound or vfio-pci). Unbind it first; --unbind only releases vfio-pci."
            ;;
    esac

    # Validate supported PCI ID and required firmware before detaching any driver.
    check_firmware_files "${bdf}"

    # Ensure VFIO / mdev core modules are available if built as modules.
    modprobe mdev 2>/dev/null || true
    modprobe vfio_iommu_type1 2>/dev/null || true

    # Perform PCI function reset so GPU enters a clean pre-WPR2 state.
    # GB202 FSP secure boot takes ~1.5 s after PCI reset before BAR0 unlocks.
    if [[ -w "${pci_dev}/reset" ]]; then
        info "Performing PCI function reset on ${bdf}..."
        echo 1 > "${pci_dev}/reset"
        sleep 2
    else
        warn "${pci_dev}/reset is not writable; proceeding without explicit sysfs PCI reset."
    fi

    local mark
    mark="$(dmesg_line_count)"

    if [[ -f "${KO_FILE}" ]]; then
        if [[ -n "${profiles_arg}" ]]; then
            info "Loading ${KO_FILE} (bdf=${bdf} hazard_ack=1 boot_gsp=1 profiles=${profiles_arg})..."
            insmod "${KO_FILE}" "bdf=${bdf}" hazard_ack=1 boot_gsp=1 "profiles=${profiles_arg}"
        else
            info "Loading ${KO_FILE} (bdf=${bdf} hazard_ack=1 boot_gsp=1)..."
            insmod "${KO_FILE}" "bdf=${bdf}" hazard_ack=1 boot_gsp=1
        fi
    else
        if [[ -n "${profiles_arg}" ]]; then
            info "Loading installed module ${MOD_NAME} via modprobe (bdf=${bdf} hazard_ack=1 boot_gsp=1 profiles=${profiles_arg})..."
            modprobe "${MOD_NAME}" "bdf=${bdf}" hazard_ack=1 boot_gsp=1 "profiles=${profiles_arg}"
        else
            info "Loading installed module ${MOD_NAME} via modprobe (bdf=${bdf} hazard_ack=1 boot_gsp=1)..."
            modprobe "${MOD_NAME}" "bdf=${bdf}" hazard_ack=1 boot_gsp=1
        fi
    fi

    # Verify mdev_supported_types appear.
    local types_dir="${pci_dev}/mdev_supported_types"
    local waited=0
    while [[ ! -d "${types_dir}" && "${waited}" -lt 20 ]]; do
        sleep 0.25
        waited=$((waited + 1))
    done

    if [[ ! -d "${types_dir}" ]]; then
        dmesg_since_line "${mark}" | grep -E 'vgpu_rs' | tail -n 20 >&2 || true
        die "Module loaded, but ${types_dir} did not appear."
    fi

    if [[ -n "${profiles_arg}" ]]; then
        # A custom profiles= set registers operator-chosen sizes, so we cannot
        # know the exact type names in advance.  Wait for at least one mdev type
        # (rather than the fixed built-in four) to appear.
        local any=0
        local cand
        waited=0
        while [[ "${waited}" -lt 40 ]]; do
            any=0
            for cand in "${types_dir}"/*/; do
                if [[ -d "${cand}" ]]; then
                    any=1
                    break
                fi
            done
            [[ "${any}" -eq 1 ]] && break
            sleep 0.25
            waited=$((waited + 1))
        done
        if [[ "${any}" -eq 0 ]]; then
            dmesg_since_line "${mark}" | grep -E 'vgpu_rs' | tail -n 20 >&2 || true
            die "Module loaded with profiles='${profiles_arg}', but no mdev type appeared under ${types_dir}."
        fi
    else
        local missing_types=()
        local t
        for t in pci-1g pci-2g pci-4g pci-8g; do
            if [[ ! -d "${types_dir}/${t}" ]]; then
                missing_types+=("${t}")
            fi
        done
        if [[ "${#missing_types[@]}" -gt 0 ]]; then
            die "Missing expected mdev type(s) under ${types_dir}: ${missing_types[*]}"
        fi
    fi

    info "Loaded ${MOD_NAME} on ${bdf}; available mdev types:"
    local t cand
    for cand in "${types_dir}"/*/; do
        [[ -d "${cand}" ]] || continue
        t="${cand%/}"
        local avail desc
        avail="$(cat "${t}/available_instances" 2>/dev/null || printf '?')"
        desc="$(tr '\n' ' ' < "${t}/description" 2>/dev/null || true)"
        printf '  %-8s available=%s  %s\n' "${t##*/}" "${avail}" "${desc}"
    done
}

cmd_create() {
    require_root
    [[ $# -ge 2 && $# -le 3 ]] || die "Usage: vgpu-rs-ctl.sh create <bdf> <size> [uuid]   (size e.g. 1g|7g|pci-7g|7168m)"

    local bdf profile mtype uuid
    bdf="$(normalize_bdf "$1")"
    profile="$2"
    # Accept "7g", "pci-7g", or "7168m" and normalize to the sysfs directory
    # name.  The mdev core names the directory "<driver>/<dev>-<sysfs_name>", so
    # a sysfs_name of "7g" is exposed as "pci-7g" (matching the built-in types).
    case "${profile}" in
        pci-*) mtype="${profile}" ;;
        *)     mtype="pci-${profile}" ;;
    esac

    if [[ $# -eq 3 ]]; then
        uuid="$3"
    else
        if command -v uuidgen >/dev/null 2>&1; then
            uuid="$(uuidgen)"
        elif [[ -r /proc/sys/kernel/random/uuid ]]; then
            uuid="$(cat /proc/sys/kernel/random/uuid)"
        else
            die "uuidgen not found and /proc/sys/kernel/random/uuid unreadable; supply [uuid] explicitly."
        fi
    fi
    uuid="$(to_lower "${uuid}")"
    validate_uuid "${uuid}"

    local type_dir="/sys/bus/pci/devices/${bdf}/mdev_supported_types/${mtype}"
    [[ -w "${type_dir}/create" ]] || die "mdev type ${type_dir} is not available (is vgpu_rs loaded on ${bdf}?)."

    local avail
    avail="$(cat "${type_dir}/available_instances")"
    if [[ "${avail}" -le 0 ]]; then
        die "No available instances left for ${mtype} on ${bdf} (available_instances=${avail})."
    fi

    local mdev_path="/sys/bus/mdev/devices/${uuid}"
    [[ ! -e "${mdev_path}" ]] || die "mdev ${uuid} already exists at ${mdev_path}."

    local mark
    mark="$(dmesg_line_count)"

    info "Creating ${mtype} mdev ${uuid} on ${bdf}..."
    echo "${uuid}" > "${type_dir}/create"

    [[ -e "${mdev_path}" ]] || die "mdev creation did not produce ${mdev_path}."

    printf 'sysfsdev=%s\n' "${mdev_path}"
    printf 'uuid=%s\n' "${uuid}"
    printf 'type=%s\n' "${mtype}"

    local slice_line
    slice_line="$(dmesg_since_line "${mark}" | grep -E "created mdev ${uuid}|real VRAM slice=" | tail -n 1 || true)"
    if [[ -n "${slice_line}" ]]; then
        printf 'fbheap=%s\n' "${slice_line}"
    else
        warn "Created ${mdev_path}, but could not read Verus FbHeap slice line from dmesg."
    fi
}

cmd_remove() {
    require_root
    [[ $# -eq 1 ]] || die "Usage: vgpu-rs-ctl.sh remove <uuid>"

    local uuid
    uuid="$(to_lower "$1")"
    validate_uuid "${uuid}"

    local mdev_path="/sys/bus/mdev/devices/${uuid}"
    [[ -w "${mdev_path}/remove" ]] || die "mdev ${uuid} not found at ${mdev_path}."

    local mark
    mark="$(dmesg_line_count)"

    info "Removing mdev ${uuid} (triggers physical WC VRAM scrub + readback verify)..."
    echo 1 > "${mdev_path}/remove"

    if [[ -e "${mdev_path}" ]]; then
        die "mdev ${uuid} still exists after remove."
    fi

    local scrub_lines
    scrub_lines="$(dmesg_since_line "${mark}" | grep -E "physically scrubbed|physical VRAM scrub|removed mdev ${uuid}" || true)"
    if [[ -n "${scrub_lines}" ]]; then
        printf '%s\n' "${scrub_lines}"
    fi
    info "Removed mdev ${uuid}."
}

cmd_status() {
    local bdf=""
    if [[ $# -ge 1 ]]; then
        bdf="$(normalize_bdf "$1")"
    elif is_module_loaded; then
        bdf="$(detect_loaded_bdf || true)"
    fi

    printf '=== vgpu_rs Module ===\n'
    if is_module_loaded; then
        local refcnt p_bdf p_gsp p_ack
        refcnt="$(cat "/sys/module/${MOD_NAME}/refcnt" 2>/dev/null || printf '?')"
        p_bdf="$(cat "/sys/module/${MOD_NAME}/parameters/bdf" 2>/dev/null || printf '?')"
        p_gsp="$(cat "/sys/module/${MOD_NAME}/parameters/boot_gsp" 2>/dev/null || printf '?')"
        p_ack="$(cat "/sys/module/${MOD_NAME}/parameters/hazard_ack" 2>/dev/null || printf '?')"
        printf 'state=loaded refcnt=%s bdf=%s boot_gsp=%s hazard_ack=%s\n' \
            "${refcnt}" "${p_bdf}" "${p_gsp}" "${p_ack}"
    else
        printf 'state=not_loaded\n'
    fi

    printf '\n=== Supported mdev Types ===\n'
    if [[ -n "${bdf}" && -d "/sys/bus/pci/devices/${bdf}/mdev_supported_types" ]]; then
        local types_dir="/sys/bus/pci/devices/${bdf}/mdev_supported_types"
        local t cand
        for cand in "${types_dir}"/*/; do
            [[ -d "${cand}" ]] || continue
            t="${cand%/}"
            local avail desc
            avail="$(cat "${t}/available_instances" 2>/dev/null || printf '?')"
            desc="$(tr '\n' ' ' < "${t}/description" 2>/dev/null || true)"
            printf '%-8s parent=%s available=%s  %s\n' "${t##*/}" "${bdf}" "${avail}" "${desc}"
        done
    else
        printf '(none - vgpu_rs not loaded or BDF not specified)\n'
    fi

    printf '\n=== Active mdevs ===\n'
    local mdevs=()
    local u
    if [[ -n "${bdf}" ]]; then
        while IFS= read -r u; do
            [[ -n "${u}" ]] && mdevs+=("${u}")
        done < <(list_mdevs_for_bdf "${bdf}")
    else
        while IFS= read -r u; do
            [[ -n "${u}" ]] && mdevs+=("${u}")
        done < <(list_vgpu_rs_mdevs)
    fi

    if [[ "${#mdevs[@]}" -eq 0 ]]; then
        printf '(none)\n'
    else
        for u in "${mdevs[@]}"; do
            local mpath="/sys/bus/mdev/devices/${u}"
            local mtype="unknown"
            local parent="unknown"
            if [[ -L "${mpath}/mdev_type" ]]; then
                mtype="$(basename "$(readlink -f "${mpath}/mdev_type")")"
            fi
            if [[ -e "${mpath}" ]]; then
                parent="$(basename "$(dirname "$(readlink -f "${mpath}")")")"
            fi
            printf '%s  type=%-8s  parent=%s  sysfsdev=%s\n' "${u}" "${mtype}" "${parent}" "${mpath}"
        done
    fi

    printf '\n=== Recent vgpu_rs dmesg Warnings / Errors ===\n'
    if dmesg >/dev/null 2>&1; then
        local errs
        errs="$(dmesg | grep -iE 'vgpu_rs.*(fail|err|warn|quarantine|fault|xid|reject|denied|leaking)' | tail -n 20 || true)"
        if [[ -n "${errs}" ]]; then
            printf '%s\n' "${errs}"
        else
            printf '(none)\n'
        fi
    else
        printf '(dmesg unreadable without root privileges)\n'
    fi
}

cmd_unload() {
    require_root
    local raw_bdf=""
    local force=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --force)
                force=1
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            -*)
                die "Unknown unload option '$1'."
                ;;
            *)
                if [[ -z "${raw_bdf}" ]]; then
                    raw_bdf="$1"
                else
                    die "Unexpected extra argument '$1' to unload."
                fi
                ;;
        esac
        shift
    done

    local bdf=""
    if [[ -n "${raw_bdf}" ]]; then
        bdf="$(normalize_bdf "${raw_bdf}")"
    else
        bdf="$(detect_loaded_bdf || true)"
    fi
    [[ -n "${bdf}" ]] || die "Usage: vgpu-rs-ctl.sh unload <bdf> [--force]"

    if ! is_module_loaded; then
        die "Module ${MOD_NAME} is not loaded."
    fi

    # Collect active mdevs on this BDF and any registered under vgpu_rs_mdev.
    local active=()
    local u
    while IFS= read -r u; do
        [[ -n "${u}" ]] && active+=("${u}")
    done < <({ list_mdevs_for_bdf "${bdf}"; list_vgpu_rs_mdevs; } | sort -u)

    if [[ "${#active[@]}" -gt 0 ]]; then
        if [[ "${force}" -ne 1 ]]; then
            printf '[vgpu-rs-ctl] Active mdev(s) still present:\n' >&2
            printf '  %s\n' "${active[@]}" >&2
            die "Refusing to unload ${MOD_NAME} while mdevs are active. Remove them first or pass --force."
        fi
        warn "--force specified: removing ${#active[@]} active mdev(s) before unload..."
        for u in "${active[@]}"; do
            cmd_remove "${u}"
        done
    fi

    local mark
    mark="$(dmesg_line_count)"

    info "Unloading ${MOD_NAME}..."
    rmmod "${MOD_NAME}"

    local teardown_ok teardown_fail
    teardown_ok="$(dmesg_since_line "${mark}" | grep -E 'M3\.1 (GB202 )?teardown CLEAN \(WPR2_HI=0x00000000' | tail -n 1 || true)"
    teardown_fail="$(dmesg_since_line "${mark}" | grep -E 'M3\.1 (GB202 )?teardown FAILED' | tail -n 1 || true)"

    if [[ -n "${teardown_ok}" ]]; then
        info "Verified clean GSP-RM teardown:"
        printf '  %s\n' "${teardown_ok}"
    elif [[ -n "${teardown_fail}" ]]; then
        printf '  %s\n' "${teardown_fail}" >&2
        die "GSP-RM teardown FAILED; check dmesg and reset/reboot host before reloading."
    else
        die "Module unloaded, but expected 'M3.1 teardown CLEAN (WPR2_HI=0x00000000)' was NOT found in dmesg."
    fi
}

main() {
    if [[ $# -lt 1 ]]; then
        usage
        exit 1
    fi

    local cmd="$1"
    shift

    case "${cmd}" in
        build)     cmd_build "$@" ;;
        preflight) cmd_preflight "$@" ;;
        load)      cmd_load "$@" ;;
        create) cmd_create "$@" ;;
        remove) cmd_remove "$@" ;;
        status) cmd_status "$@" ;;
        unload) cmd_unload "$@" ;;
        -h|--help|help) usage ;;
        *) die "Unknown command '${cmd}'. Run '$0 --help' for usage." ;;
    esac
}

main "$@"
