#!/usr/bin/env bash
#
# install-dkms.sh - Install (or remove) the vgpu_rs DKMS bundle on the target
# host.  Must be run as root.  Assumes the host has kernel headers + gcc + dkms
# but NO Rust toolchain; DKMS compiles the C shim and links the shipped
# vgpu_rs_rust.o_shipped.
#
# Install mode does NOT load the module (the vgpu-rs systemd unit does that) -
# it only extracts the bundle into the DKMS source tree and then
# registers/builds/installs the module for the running kernel.
#
# Usage:
#   install-dkms.sh [tarball]                 Install (tarball defaults to the
#                                             newest dist/vgpu_rs-*-dkms.tar.gz)
#   install-dkms.sh --remove <ver>            dkms-remove vgpu_rs-<ver> and
#                                             delete /usr/src/vgpu_rs-<ver>
#
# Idempotent: re-running install for the same version first removes any existing
# DKMS registration and source tree before re-adding, so it is safe to run twice.
# Re-running --remove when nothing is installed is also a no-op.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
MOD_NAME="vgpu_rs"

info() { printf '[install-dkms] %s\n' "$*"; }
warn() { printf '[install-dkms] WARNING: %s\n' "$*" >&2; }
die()  { printf '[install-dkms] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Usage:
  install-dkms.sh [tarball]            Extract, then dkms add/build/install for the running kernel
  install-dkms.sh --remove <ver>       dkms-remove vgpu_rs-<ver> and delete its /usr/src tree

If [tarball] is omitted, the newest dist/vgpu_rs-*-dkms.tar.gz is used.
EOF
}

require_root() {
    [[ "${EUID}" -eq 0 ]] || die "Must run as root (sudo)."
}

# Extract the version from a vgpu_rs-<ver>-dkms.tar.gz file name.
version_from_tarball() {
    local tarball="$1" base
    base="$(basename "${tarball}")"
    [[ "${base}" =~ ^vgpu_rs-(.+)-dkms\.tar\.gz$ ]] \
        || die "Tarball '${tarball}' does not match vgpu_rs-<ver>-dkms.tar.gz"
    printf '%s\n' "${BASH_REMATCH[1]}"
}

# verify_and_extract <tarball> <dest-dir>
# Extracts <tarball> into <dest-dir>, verifies SHA256SUMS if present, and prints
# the path of the vgpu_rs-<ver> directory it created.
verify_and_extract() {
    local tarball="$1" dest="$2" src
    tar -xzf "${tarball}" -C "${dest}"
    src="$(find "${dest}" -maxdepth 1 -type d -name 'vgpu_rs-*' -print -quit)"
    [[ -n "${src}" ]] || die "Tarball contains no vgpu_rs-<ver> directory"
    if [[ -f "${src}/SHA256SUMS" ]]; then
        (
            cd "${src}"
            sha256sum -c SHA256SUMS >/dev/null 2>&1 \
                || die "SHA256SUMS verification failed for ${tarball}"
        )
        info "SHA256SUMS verified for ${tarball}" >&2
    else
        warn "No SHA256SUMS in ${tarball}; skipping checksum verification" >&2
    fi
    printf '%s\n' "${src}"
}

cmd_install() {
    require_root
    command -v dkms >/dev/null 2>&1 || die "dkms is not installed (install the dkms package)"

    local tarball="$1"
    [[ -f "${tarball}" ]] || die "Tarball '${tarball}' not found (pass a path or place it in dist/)"

    local ver
    ver="$(version_from_tarball "${tarball}")"
    info "Version from tarball name: ${ver}"

    # Idempotency: if this exact version is already registered, remove it first.
    if dkms status -m "${MOD_NAME}" -v "${ver}" 2>/dev/null | grep -F "${MOD_NAME}/${ver}" >/dev/null; then
        info "${MOD_NAME}/${ver} already registered; removing it first (idempotent re-run)..."
        dkms remove -m "${MOD_NAME}" -v "${ver}" --all 2>/dev/null || true
    fi
    rm -rf "/usr/src/${MOD_NAME}-${ver}"

    local tmp
    tmp="$(mktemp -d -t vgpu_rs_dkms.XXXXXX)"
    # tmp is local to cmd_install, so by the time the EXIT trap runs it is out
    # of scope; guard against unterminated-variable failure under `set -u`.
    trap 'rm -rf "${tmp:-}"' EXIT

    local src
    src="$(verify_and_extract "${tarball}" "${tmp}")"

    cp -a "${src}" "/usr/src/${MOD_NAME}-${ver}"
    info "Installed source to /usr/src/${MOD_NAME}-${ver}"

    local kver
    kver="$(uname -r)"
    info "Running dkms add/build/install for kernel ${kver}..."
    dkms add -m "${MOD_NAME}" -v "${ver}"
    dkms build -m "${MOD_NAME}" -v "${ver}" -k "${kver}"
    dkms install -m "${MOD_NAME}" -v "${ver}" -k "${kver}"

    # Verify the installed module's vermagic matches the running kernel.
    local vermagic=""
    if command -v modinfo >/dev/null 2>&1; then
        vermagic="$(modinfo -F vermagic "${MOD_NAME}" 2>/dev/null || true)"
    fi
    if [[ -z "${vermagic}" ]]; then
        local ko="/lib/modules/${kver}/updates/dkms/${MOD_NAME}.ko"
        [[ -f "${ko}" ]] || ko="/lib/modules/${kver}/extra/${MOD_NAME}.ko"
        if [[ -f "${ko}" ]]; then
            if command -v readelf >/dev/null 2>&1; then
                vermagic="$(readelf -p .modinfo "${ko}" 2>/dev/null | grep 'vermagic=' | sed 's/.*vermagic=//' || true)"
            else
                vermagic="$(strings "${ko}" 2>/dev/null | grep '^vermagic=' | sed 's/^vermagic=//' || true)"
            fi
        fi
    fi
    if [[ -z "${vermagic}" ]]; then
        die "Could not read the installed module's vermagic for ${MOD_NAME}"
    fi
    if [[ "${vermagic}" == "${kver}"* ]]; then
        info "vermagic OK: ${vermagic} (matches kernel ${kver})"
    else
        die "vermagic mismatch: expected kernel ${kver}, installed module vermagic is '${vermagic}'"
    fi

    info "Install complete for ${MOD_NAME}/${ver} on kernel ${kver}."
    info "Module is NOT loaded. Start it with the vgpu-rs systemd unit, or run:"
    info "  systemctl start vgpu-rs"
}

cmd_remove() {
    require_root
    local ver="$1"
    info "Removing ${MOD_NAME}-${ver} (dkms remove + delete source tree)..."
    if command -v dkms >/dev/null 2>&1; then
        dkms remove -m "${MOD_NAME}" -v "${ver}" --all 2>/dev/null || true
    fi
    rm -rf "/usr/src/${MOD_NAME}-${ver}"
    info "Removed ${MOD_NAME}-${ver}."
}

main() {
    case "${1:-}" in
        --remove)
            [[ $# -ge 2 ]] || { usage; die "--remove requires a version"; }
            cmd_remove "$2"
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        "")
            local tarball
            tarball="$(ls -1t "${DIST_DIR}"/vgpu_rs-*-dkms.tar.gz 2>/dev/null | head -n1 || true)"
            [[ -n "${tarball}" ]] || die "No dist/vgpu_rs-*-dkms.tar.gz found and no tarball given"
            cmd_install "${tarball}"
            ;;
        *)
            cmd_install "$1"
            ;;
    esac
}

main "$@"
