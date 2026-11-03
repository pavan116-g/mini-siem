#!/usr/bin/env bash
# Delete the lab VM and its overlay disk. Keeps the downloaded base image, so
# ./create-vm.sh rebuilds a fresh VM in a few minutes.
set -euo pipefail
export LIBVIRT_DEFAULT_URI=qemu:///system
here="$(cd "$(dirname "$0")" && pwd)"
virsh destroy lab-vm 2>/dev/null || true
virsh undefine lab-vm --remove-all-storage 2>/dev/null || virsh undefine lab-vm 2>/dev/null || true
virsh vol-delete --pool default lab-vm.qcow2 2>/dev/null || true
rm -f "$here/.cache/known_hosts"
echo "lab-vm removed."
