#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="${1:-$HOME/Downloads}"
IMAGE_NAME="cerise-2404.qcow2"
IMAGE_PATH="${TARGET_DIR}/${IMAGE_NAME}"
BASE_URL="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
MIN_FREE_KB=$((30 * 1024 * 1024))
DISK_SIZE="40G"
DRY_RUN="${CERISE_PROVISION_DRY_RUN:-1}"

check_free_space() {
    local avail_kb
    avail_kb="$(df -Pk "$TARGET_DIR" | awk 'NR==2 {print $4}')"
    if [ "$avail_kb" -lt "$MIN_FREE_KB" ]; then
        printf 'ERROR: insufficient disk space in %s (%s KiB available, need >= %s KiB for 2x safety margin)\n' \
            "$TARGET_DIR" "$avail_kb" "$MIN_FREE_KB" >&2
        exit 1
    fi
    printf 'Disk check OK: %s KiB available in %s\n' "$avail_kb" "$TARGET_DIR"
}

check_existing_image() {
    if [ -e "$IMAGE_PATH" ]; then
        printf 'ERROR: target image already exists: %s\n' "$IMAGE_PATH" >&2
        exit 1
    fi
}

print_guest_bootstrap_commands() {
    cat <<'EOF'
sudo dpkg --add-architecture i386
sudo apt-get update
sudo apt-get install -y bpftrace clang llvm gcc libssl-dev dmidecode python3-psutil python3-scapy libc6:i386
grep -q "bpf" /sys/kernel/security/lsm || echo "Add lsm=lockdown,capability,yama,apparmor,bpf to GRUB_CMDLINE_LINUX and run update-grub"
test -f /sys/kernel/btf/vmlinux && echo "BTF OK"
sudo mkdir -p /opt/cerise /etc/cerise
EOF
}

main() {
    check_free_space
    check_existing_image
    if [ "$DRY_RUN" = "1" ]; then
        printf 'Dry run mode (set CERISE_PROVISION_DRY_RUN=0 to download and initialize %s)\n' "$IMAGE_PATH"
        printf 'Source cloud image: %s\n' "$BASE_URL"
        printf 'Planned virtual disk size: %s (estimated on-disk footprint after setup: 12-15 GiB)\n' "$DISK_SIZE"
        printf 'Guest bootstrap commands after first boot:\n'
        print_guest_bootstrap_commands
        exit 0
    fi
    curl -fL --output "${IMAGE_PATH}.base" "$BASE_URL"
    qemu-img create -f qcow2 -F qcow2 -b "${IMAGE_PATH}.base" "$IMAGE_PATH" "$DISK_SIZE"
    qemu-img check "$IMAGE_PATH"
    printf 'Initialized %s. Boot with cloud-init seed, run bootstrap commands, then snapshot cerise-2404-clean-v1.\n' "$IMAGE_PATH"
}

main "$@"
