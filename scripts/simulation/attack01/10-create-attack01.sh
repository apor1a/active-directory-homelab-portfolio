#!/bin/bash
# Creates ATTACK01 (VM 150) on node A from Ubuntu 24.04's cloud image: 2 vCPU,
# 4 GB, 20 GB thin disk, vmbr1 tag 50 (RANGE), 10.10.50.10/24, tools from
# user-data.yml on first boot. Converges; never starts the VM. Run from the
# workstation:  scripts/simulation/attack01/10-create-attack01.sh
# First boot needs RANGE egress (DNS to FW01, 80/443) and 'snippets' content on
# node A's local storage; the script reports either one missing.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
NODE="${NODE:-REDACTED_FOR_PRIVACY}"
KEY="${LAB_KEY:-$HOME/.ssh/id_ed25519_ad_lab.pub}"
[ -f "$KEY" ] || { echo "ERROR: $KEY not found." >&2; exit 1; }
USERDATA="$(sed "s|__PUBKEY__|$(cat "$KEY")|" "$HERE/user-data.yml" | base64 -w0)"

ssh -o BatchMode=yes "root@$NODE" "USERDATA='$USERDATA' bash -s" <<'REMOTE'
set -euo pipefail
VMID=150 STORE=local-lvm
IMG_URL=https://cloud-images.ubuntu.com/noble/current
IMG=noble-server-cloudimg-amd64.img
DIR=/var/lib/vz/import
SNIP=/var/lib/vz/snippets/attack01-user.yml

settings() {
    qm set $VMID --name attack01 --cores 2 --cpu host --memory 4096 --agent enabled=1 \
        --onboot 0 --ostype l26 --ipconfig0 ip=10.10.50.10/24,gw=10.10.50.1 --nameserver 10.10.50.1 >/dev/null
}

if qm status $VMID >/dev/null 2>&1; then
    echo "VM $VMID exists - re-asserting settings only."
    settings
else
    mkdir -p "$DIR"
    want="$(curl -fsS "$IMG_URL/SHA256SUMS" | awk -v f="*$IMG" '$2==f{print $1}')"
    [ -n "$want" ] || { echo "ERROR: no checksum for $IMG in SHA256SUMS." >&2; exit 1; }
    if [ -f "$DIR/$IMG" ] && [ "$(sha256sum "$DIR/$IMG" | cut -d' ' -f1)" = "$want" ]; then
        echo "Image present and matches SHA256SUMS - no download."
    else
        echo "Downloading $IMG ..."
        curl -fsSL -o "$DIR/$IMG.part" "$IMG_URL/$IMG"
        got="$(sha256sum "$DIR/$IMG.part" | cut -d' ' -f1)"
        [ "$got" = "$want" ] || { echo "ERROR: checksum mismatch ($got)." >&2; rm -f "$DIR/$IMG.part"; exit 1; }
        mv "$DIR/$IMG.part" "$DIR/$IMG"
        echo "Downloaded and verified."
    fi
    qm create $VMID --net0 virtio,bridge=vmbr1,tag=50 --scsihw virtio-scsi-single \
        --serial0 socket --vga serial0
    qm set $VMID --scsi0 "$STORE:0,import-from=$DIR/$IMG,discard=on,iothread=1,ssd=1" >/dev/null
    qm resize $VMID scsi0 20G
    qm set $VMID --ide2 "$STORE:cloudinit" --boot order=scsi0 >/dev/null
    settings
    echo "Created VM $VMID."
fi

# The user-data snippet carries the packages; Proxmox only reads snippets from
# a storage whose content list includes them.
if pvesm status --content snippets 2>/dev/null | awk 'NR>1{print $1}' | grep -qx local; then
    mkdir -p "$(dirname "$SNIP")"
    new="$(echo "$USERDATA" | base64 -d)"
    if [ ! -f "$SNIP" ] || [ "$(cat "$SNIP")" != "$new" ]; then printf '%s\n' "$new" > "$SNIP"; echo "Wrote $SNIP."; fi
    qm set $VMID --cicustom "user=local:snippets/$(basename "$SNIP")" >/dev/null
    echo "cicustom user snippet set."
else
    echo "NOT READY: storage 'local' has no 'snippets' content, so the tools cannot install on first boot."
    have="$(awk '/^dir: local$/{f=1;next} f&&/^[^ \t]/{f=0} f&&$1=="content"{print $2}' /etc/pve/storage.cfg)"
    echo "  Owner, on node A:  pvesm set local --content $have,snippets   then re-run this script."
fi

echo "VM $VMID status: $(qm status $VMID | awk '{print $2}') (this script never starts it)."
echo "Before first boot: FW01 RANGE needs DNS to 10.10.50.1 and 80/443 out, below the household-LAN deny."
qm config $VMID | grep -E '^(name|cores|memory|onboot|net0|scsi0|ipconfig0|cicustom|agent):'
REMOTE
