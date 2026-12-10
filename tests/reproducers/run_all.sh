#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${1:-/tmp/cerise_repro_bin}"
REPRO64="$BIN_DIR/reproduce_64"
REPRO32="$BIN_DIR/reproduce_32"

TMP_DIR="$(mktemp -d /tmp/cerise_repro.XXXXXX)"
CREATED_FILES=()

cleanup() {
    for f in "${CREATED_FILES[@]}"; do
        sudo rm -f "$f" 2>/dev/null || rm -f "$f" 2>/dev/null || true
    done
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

ensure_file() {
    local target="$1"
    if [ ! -e "$target" ]; then
        mkdir -p "$(dirname "$target")"
        printf 'repro\n' > "$target"
        CREATED_FILES+=("$target")
    fi
}

ensure_root_file() {
    local target="$1"
    local body="$2"
    if ! sudo test -e "$target"; then
        sudo mkdir -p "$(dirname "$target")"
        printf '%s\n' "$body" | sudo tee "$target" >/dev/null
        sudo chmod 0440 "$target"
        CREATED_FILES+=("$target")
    fi
}

ensure_file "$HOME/.ssh/id_rsa"
ensure_file "$HOME/.ssh/id_ed25519"
ensure_file "$HOME/.ssh/id_ecdsa"
ensure_file "$HOME/.netrc"
ensure_file "$HOME/.git-credentials"
ensure_file "$HOME/.pypirc"
ensure_file "$HOME/.npmrc"
ensure_file "$HOME/.aws/credentials"
ensure_file "$HOME/.kube/config"
ensure_file "$HOME/.docker/config.json"
ensure_root_file "/etc/sudoers.d/cerise_repro" "# cerise_repro"
CREATED_FILES+=("/etc/modules-load.d/cerise_repro.conf")
printf 'dummy\n' > "$TMP_DIR/dummy.ko"
printf 'chmod_target\n' > "$TMP_DIR/chmod_target"

for bin_name in 64 32; do
    if [ "$bin_name" = "64" ]; then
        "$REPRO64" open "$HOME/.ssh/id_rsa"
        (cd "$HOME/.ssh" && "$REPRO64" open "id_rsa")
        sudo "$REPRO64" open /etc/shadow
        sudo "$REPRO64" open /etc/gshadow
        sudo "$REPRO64" open /etc/sudoers.d/cerise_repro
        sudo "$REPRO64" open_wr /etc/modules-load.d/cerise_repro.conf
        "$REPRO64" open /proc/self/environ
        "$REPRO64" open "$HOME/.ssh/id_ed25519"
        "$REPRO64" open "$HOME/.ssh/id_ecdsa"
        "$REPRO64" open "$HOME/.netrc"
        "$REPRO64" open "$HOME/.git-credentials"
        "$REPRO64" open "$HOME/.pypirc"
        "$REPRO64" open "$HOME/.npmrc"
        "$REPRO64" open "$HOME/.aws/credentials"
        "$REPRO64" open "$HOME/.kube/config"
        "$REPRO64" open "$HOME/.docker/config.json"
        "$REPRO64" open "$TMP_DIR/../../etc/passwd"
        "$REPRO64" connect4 127.0.0.1 4444
        "$REPRO64" connect4 127.0.0.1 15000
        "$REPRO64" connect4 1.1.1.1 443
        "$REPRO64" connect6 ::1 4444
        "$REPRO64" connect6 2606:4700:4700::1111 443
        "$REPRO64" connect_unix /var/run/docker.sock
        "$REPRO64" memfd cerise_repro64
        sudo "$REPRO64" init_module
        sudo "$REPRO64" finit_module "$TMP_DIR/dummy.ko"
        "$REPRO64" listen4 0
        "$REPRO64" mprotect_exec
        "$REPRO64" mmap_rwx
        "$REPRO64" mass_chmod "$TMP_DIR/chmod_target" 1500
    else
        "$REPRO32" o "$HOME/.ssh/id_rsa"
        (cd "$HOME/.ssh" && "$REPRO32" o "id_rsa")
        sudo "$REPRO32" o /etc/shadow
        sudo "$REPRO32" o /etc/gshadow
        sudo "$REPRO32" o /etc/sudoers.d/cerise_repro
        sudo "$REPRO32" w /etc/modules-load.d/cerise_repro.conf
        "$REPRO32" o /proc/self/environ
        "$REPRO32" o "$HOME/.ssh/id_ed25519"
        "$REPRO32" o "$HOME/.ssh/id_ecdsa"
        "$REPRO32" o "$HOME/.netrc"
        "$REPRO32" o "$HOME/.git-credentials"
        "$REPRO32" o "$HOME/.pypirc"
        "$REPRO32" o "$HOME/.npmrc"
        "$REPRO32" o "$HOME/.aws/credentials"
        "$REPRO32" o "$HOME/.kube/config"
        "$REPRO32" o "$HOME/.docker/config.json"
        "$REPRO32" o "$TMP_DIR/../../etc/passwd"
        "$REPRO32" 4
        "$REPRO32" h
        "$REPRO32" g
        "$REPRO32" 6
        "$REPRO32" v
        "$REPRO32" u
        "$REPRO32" m
        sudo "$REPRO32" i
        sudo "$REPRO32" f "$TMP_DIR/dummy.ko"
        "$REPRO32" l
        "$REPRO32" p
        "$REPRO32" r
        "$REPRO32" c "$TMP_DIR/chmod_target"
    fi
done

nslookup -timeout=1 -retry=1 cerise-dns-repro.invalid 127.0.0.53 >/dev/null 2>&1 || true
