#!/bin/sh
# Run on the Linux Docker host once, outside the service's writable mounts.
# An existing destination is deliberately never reused or overwritten.
set -eu
if [ "$#" != 3 ] || [ "$(id -u)" != 0 ]; then
    echo "Usage (as root): $0 /absolute/new/directory service-uid service-gid" >&2
    exit 2
fi
base=$1
uid=$2
gid=$3
case "$base" in /*) ;; *) echo "Expected an absolute path" >&2; exit 2 ;; esac
for number in "$uid" "$gid"; do
    case "$number" in ''|*[!0-9]*) echo "Expected numeric UID and GID" >&2; exit 2 ;; esac
done
command -v openssl >/dev/null
umask 077
mkdir -m 0700 "$base"
operator=$base/operator/preset-approvals
runtime=$base/runtime/preset-approvals
mkdir -m 0755 "$base/operator" "$base/runtime" "$operator" "$runtime"
mkdir -m 0700 "$runtime/stamps" "$operator/stamps"
openssl genpkey -algorithm ED25519 -outform DER -out "$operator/private.der"
openssl pkey -inform DER -in "$operator/private.der" -pubout -outform DER -out "$operator/public.der"
cp "$operator/public.der" "$runtime/public.der"
printf '[approval]\nallow_tui_confirmation = true\n' > "$base/operator/approval.toml"
chmod 0644 "$operator/public.der" "$runtime/public.der" "$base/operator/approval.toml"
chmod 0400 "$operator/private.der"
chown "$uid:$gid" "$operator/private.der" "$runtime/stamps"
echo "Mount $base/runtime read-only at /etc/mcp-warden in the service."
echo "Keep $base/operator out of the service. See docs/container-approvals.md."
