#!/usr/bin/env bash
# Create the Mini SIEM lab VM (Ubuntu Server 24.04 cloud image) on KVM/libvirt.
# Run as your normal user (must be in the "libvirt" group). Safe to re-run:
# steps already done are skipped. To start over: ./destroy-vm.sh && ./create-vm.sh
set -euo pipefail

VM=lab-vm
RAM_MB=2048
VCPUS=2
DISK=12G                         # virtual size; the file only grows as it fills
MAC=52:54:00:51:e0:15            # fixed MAC -> fixed IP via a DHCP reservation
IP=192.168.122.15
POOL=default                     # libvirt's default pool: /var/lib/libvirt/images
BASE_VOL=noble-server-cloudimg-amd64.qcow2
KEY="$HOME/.ssh/mini-siem-lab"
IMG_URL=https://cloud-images.ubuntu.com/noble/current

export LIBVIRT_DEFAULT_URI=qemu:///system
here="$(cd "$(dirname "$0")" && pwd)"
cache="$here/.cache"
mkdir -p "$cache"
say() { printf '\n==> %s\n' "$*"; }

say "Checking tools and libvirt access"
for t in virsh virt-install ssh; do command -v "$t" >/dev/null || { echo "missing: $t (see lab/vm-setup.md step 1)"; exit 1; }; done
virsh list >/dev/null || { echo "cannot talk to libvirt: are you in the 'libvirt' group (log out/in after usermod)?"; exit 1; }

if virsh dominfo "$VM" >/dev/null 2>&1; then
  echo "VM '$VM' already exists. Start it with: virsh start $VM   (or ./destroy-vm.sh to rebuild)"; exit 0
fi

say "SSH key ($KEY)"
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C 'mini-siem lab VM' -f "$KEY"

say "Ubuntu 24.04 cloud image"
if [ ! -f "$cache/noble-server-cloudimg-amd64.img" ]; then
  curl -fSL -o "$cache/noble-server-cloudimg-amd64.img" "$IMG_URL/noble-server-cloudimg-amd64.img"
fi
curl -fsS -o "$cache/SHA256SUMS" "$IMG_URL/SHA256SUMS" || true
if [ -s "$cache/SHA256SUMS" ]; then
  (cd "$cache" && grep ' \*noble-server-cloudimg-amd64.img$' SHA256SUMS | sha256sum -c --quiet -) \
    || { echo "checksum mismatch (image updated upstream?) - delete $cache/*.img and re-run"; exit 1; }
fi

say "libvirt 'default' network + fixed IP $IP for $VM"
virsh net-info default >/dev/null
virsh net-autostart default >/dev/null
# (output captured in variables: "cmd | grep -q" + pipefail can report a false failure)
active=$(virsh net-info default | awk '/^Active:/ {print $2}')
[ "$active" = yes ] || virsh net-start default
netxml=$(virsh net-dumpxml default)
if [[ "$netxml" != *"$MAC"* ]]; then
  virsh net-update default add ip-dhcp-host "<host mac='$MAC' name='$VM' ip='$IP'/>" --live --config
fi
# (pool/vol checks below use exit codes only, no pipes)

say "Disk: base image in pool '$POOL' + a 12G copy-on-write overlay for the VM"
virsh pool-info "$POOL" >/dev/null 2>&1 || { virsh pool-define-as "$POOL" dir --target /var/lib/libvirt/images && virsh pool-build "$POOL" && virsh pool-start "$POOL" && virsh pool-autostart "$POOL"; }
if ! virsh vol-info --pool "$POOL" "$BASE_VOL" >/dev/null 2>&1; then
  size=$(stat -c %s "$cache/noble-server-cloudimg-amd64.img")
  virsh vol-create-as "$POOL" "$BASE_VOL" "$size" --format raw
  virsh vol-upload --pool "$POOL" "$BASE_VOL" "$cache/noble-server-cloudimg-amd64.img"
  virsh pool-refresh "$POOL" >/dev/null
fi
virsh vol-create-as "$POOL" "$VM.qcow2" "$DISK" --format qcow2 \
  --backing-vol "$BASE_VOL" --backing-vol-format qcow2

say "cloud-init config"
pub=$(cat "$KEY.pub")
fb=$(base64 -w0 "$here/vm/fluent-bit.conf")
sed -e "s|__SSH_PUBKEY__|$pub|" -e "s|__FLUENTBIT_CONF_B64__|$fb|" \
    "$here/vm/user-data.yaml" > "$cache/user-data"
printf 'instance-id: %s-%s\nlocal-hostname: %s\n' "$VM" "$(date +%s)" "$VM" > "$cache/meta-data"

os=ubuntu24.04
osl=$(virt-install --osinfo list 2>/dev/null)
grep -qE "(^|, )$os(,|$)" <<<"$osl" || os=linux2022

say "Creating and booting $VM ($RAM_MB MB RAM, $VCPUS vCPU, os=$os)"
virt-install \
  --name "$VM" \
  --memory "$RAM_MB" --vcpus "$VCPUS" \
  --osinfo "$os" \
  --import --disk "vol=$POOL/$VM.qcow2,bus=virtio" \
  --network "network=default,model=virtio,mac=$MAC" \
  --cloud-init "user-data=$cache/user-data,meta-data=$cache/meta-data" \
  --graphics spice --noautoconsole

say "Waiting for SSH on $IP (first boot installs packages: ~2-5 min)"
ssh_opts=(-i "$KEY" -o UserKnownHostsFile="$cache/known_hosts" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 -o BatchMode=yes)
for _ in $(seq 1 60); do
  ssh "${ssh_opts[@]}" "labadmin@$IP" true 2>/dev/null && break
  sleep 5
done
ssh "${ssh_opts[@]}" "labadmin@$IP" 'cloud-init status --wait >/dev/null; cloud-init status --long | head -3'

say "Done. Log in with:  ./lab/ssh.sh      (labadmin@$IP)"
