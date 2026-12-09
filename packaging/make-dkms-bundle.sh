#!/usr/bin/env bash
#
# make-dkms-bundle.sh - Build the DKMS tarball for vgpu_rs on the dev machine.
#
# This script is intended to run on a developer machine that HAS the Rust
# toolchain.  It:
#   1. builds the verified Rust static object (kmod/Makefile 'rust-obj');
#   2. builds the full vgpu_rs.ko from the shipped object alone (no cargo)
#      and sanity-checks it, so a bad bundle is rejected before shipping;
#   3. assembles dist/vgpu_rs-<ver>-dkms.tar.gz containing everything the
#      target host needs to rebuild the module with DKMS (kernel headers +
#      gcc + dkms, but NO Rust toolchain).
#
# The tarball layout is:
#   vgpu_rs-<ver>/
#     dkms.conf                  (PACKAGE_VERSION filled in)
#     Kbuild
#     Makefile
#     *.c / *.h                 (all kmod sources Kbuild needs)
#     vgpu_rs_rust.o_shipped
#     include/vgpu_rs.h
#     SHA256SUMS
#
# Usage:
#   [KDIR=<kernel-build-tree>] ./packaging/make-dkms-bundle.sh
#   ./packaging/make-dkms-bundle.sh <kernel-build-tree>
#
#   KDIR may be passed as an argument or via the KDIR environment variable.  If
#   neither is given, it defaults (in order) to the Proxmox VE 7.0.14-32-pve
#   headers unpacked in the scratchpad used by this repo, then to
#   /lib/modules/$(uname -r)/build.  KDIR is used ONLY to build the verification
#   .ko; the shipped Rust object itself is arch/toolchain independent of KDIR.
#
# Version: derived from `git describe --always --dirty` (the single source of
# truth), sanitized to DKMS-safe characters.  No other file holds a version.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
KMOD_DIR="${ROOT_DIR}/kmod"
INCLUDE_DIR="${ROOT_DIR}/include"
DIST_DIR="${ROOT_DIR}/dist"
DKMS_TMPL="${SCRIPT_DIR}/dkms/dkms.conf"

# Fallback KDIR for the dev-machine verification build (Proxmox VE 7.0.14-32-pve
# headers unpacked in the scratchpad).
DEFAULT_KDIR="/tmp/claude-1000/-home-sepfy-git-open-iov-3060-rs/9b061697-a3c0-476e-9830-de56c7d1165b/scratchpad/pve-headers/extracted/usr/src/linux-headers-7.0.14-32-pve"

info()  { printf '[make-dkms-bundle] %s\n' "$*"; }
die()   { printf '[make-dkms-bundle] ERROR: %s\n' "$*" >&2; exit 1; }

command -v strings >/dev/null 2>&1 || die "'strings' is required (binutils) but not found"
command -v sha256sum >/dev/null 2>&1 || die "'sha256sum' is required (coreutils) but not found"
command -v tar >/dev/null 2>&1 || die "'tar' is required but not found"

# ---- KDIR ---------------------------------------------------------------
KDIR="${1:-${KDIR:-}}"
if [[ -z "${KDIR}" ]]; then
    if [[ -d "${DEFAULT_KDIR}" ]]; then
        KDIR="${DEFAULT_KDIR}"
    elif [[ -d "/lib/modules/$(uname -r)/build" ]]; then
        KDIR="/lib/modules/$(uname -r)/build"
    else
        die "No kernel build tree available; pass KDIR=<path> or run with KDIR=<path> set"
    fi
fi
[[ -d "${KDIR}" ]] || die "KDIR '${KDIR}' is not a directory"
# NOTE: the shipped Rust object is target-arch specific.  If the verification
# kernel (KDIR) were a different arch, the modules-shipped build would fail at
# link time below, so no explicit arch check is needed here.

# ---- Single source of truth: the version -------------------------------
VERSION="$(git -C "${ROOT_DIR}" describe --always --dirty 2>/dev/null \
    || git -C "${ROOT_DIR}" rev-parse --short HEAD)"
# Strip a leading 'v' from a tag-derived version, then replace every character
# that is not DKMS-safe ([A-Za-z0-9._]) with '.', and collapse/trim stray dots.
VERSION="${VERSION#v}"
VERSION="$(printf '%s' "${VERSION}" | tr -c 'A-Za-z0-9._' '.')"
VERSION="$(printf '%s' "${VERSION}" | sed -e 's/^\.*//' -e 's/\.*$//' -e 's/\.\.\+/./g')"
[[ -n "${VERSION}" ]] || die "Could not derive a DKMS-safe PACKAGE_VERSION from 'git describe'"
info "Package version: ${VERSION} (from git describe --always --dirty)"

# ---- Build the verified Rust object ------------------------------------
info "Building Rust static object (kmod 'rust-obj')..."
make -C "${KMOD_DIR}" rust-obj
RUST_OBJ="${KMOD_DIR}/vgpu_rs_rust.o_shipped"
[[ -f "${RUST_OBJ}" ]] || die "'make -C kmod rust-obj' did not produce ${RUST_OBJ}"

# ---- Build a verification vgpu_rs.ko from the shipped object alone -----
# This proves the bundle's C shim + shipped Rust object actually link and that
# the marker string is present, without requiring cargo (mirrors what the DKMS
# build on the host will do).
info "Building verification vgpu_rs.ko from the shipped object (modules-shipped, KDIR=${KDIR})..."
make -C "${KMOD_DIR}" KDIR="${KDIR}" modules-shipped
KO="${KMOD_DIR}/vgpu_rs.ko"
[[ -f "${KO}" ]] || die "Verification build did not produce ${KO}"
if ! strings "${KO}" | grep -F "sysmem flush buffer" >/dev/null; then
    die "Verification vgpu_rs.ko does not contain 'sysmem flush buffer' - the shipped Rust object is not linked in"
fi
info "Verification vgpu_rs.ko OK: contains 'sysmem flush buffer' and links vgpu_rs_rust.o_shipped"

# ---- Assemble the bundle ----------------------------------------------
STAGE="$(mktemp -d -t vgpu_rs_bundle.XXXXXX)"
trap 'rm -rf "${STAGE}"' EXIT
BUNDLE_DIR="${STAGE}/vgpu_rs-${VERSION}"
mkdir -p "${BUNDLE_DIR}/include"

# kmod sources that Kbuild needs.  Skip *.mod.c, which Kbuild/MODPOST
# regenerates during the build (a stale copy would be noise in the bundle).
for f in "${KMOD_DIR}"/*.c "${KMOD_DIR}"/*.h; do
    case "$(basename "${f}")" in
        *.mod.c) continue ;;
    esac
    cp "${f}" "${BUNDLE_DIR}/"
done
cp "${KMOD_DIR}/Kbuild" "${KMOD_DIR}/Makefile" "${BUNDLE_DIR}/"
cp "${RUST_OBJ}" "${BUNDLE_DIR}/vgpu_rs_rust.o_shipped"
# The single header the C shim pulls from include/ (the rest are kmod-local).
cp "${INCLUDE_DIR}/vgpu_rs.h" "${BUNDLE_DIR}/include/"

# dkms.conf with the version filled in from the single source of truth.
sed "s/@VERSION@/${VERSION}/g" "${DKMS_TMPL}" > "${BUNDLE_DIR}/dkms.conf"
grep -q "PACKAGE_VERSION=\"${VERSION}\"" "${BUNDLE_DIR}/dkms.conf" \
    || die "Failed to substitute PACKAGE_VERSION into dkms.conf"

# SHA256SUMS of every shipped file (excludes the manifest itself).
(
    cd "${BUNDLE_DIR}"
    find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)

mkdir -p "${DIST_DIR}"
TARBALL="${DIST_DIR}/vgpu_rs-${VERSION}-dkms.tar.gz"
tar -C "${STAGE}" -czf "${TARBALL}" "vgpu_rs-${VERSION}"
sha256sum "${TARBALL}" | tee "${TARBALL}.sha256"

info "Bundle written: ${TARBALL}"
sha256sum "${TARBALL}" | awk '{print "sha256: "$1}'
info "Contents:"
tar -tzf "${TARBALL}" | sort | sed 's/^/  /'
