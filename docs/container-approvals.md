# Persistent preset approvals for Linux containers

A running MCP server checks preset confirmations again on each lookup. After
`preset confirm`, the next call to the **same configured preset** can use
`auto`. Configuration edits, including a changed command or expiry, still
need a newly started MCP process. Telegram settings and wrapped server
confirmations keep their existing lifecycle.

For containers that lose their Linux keyring, opt into a separate store for
preset confirmations. A trusted operator signs a record after reviewing the
normal approval prompt. The service verifies it with a public key. This
survives container replacement without copying the signing key into the
service, trusting an editable config, or restoring approvals from audit logs.

## Provision once

Use the same updated Linux binary for the operator and the MCP service.
On the Docker host, choose a fresh directory under a trusted root-owned
parent, outside the agent's mounts. This example assumes UID and GID 10000,
ordinary Linux bind mounts without UID remapping, and a service config
directory at `/opt/data/.config/mcp-warden` in the container.

```sh
sudo sh packaging/init-preset-approvals.sh /var/lib/warden-approvals 10000 10000
```

The script needs OpenSSL with Ed25519 support. It refuses to replace an
existing directory. Back up the operator key privately. Never mount the
parent or the operator tree into the agent.

## Confirm from an operator terminal

Run this from the host in a trusted terminal. Set the binary and host
config paths to the files already used by the service. Use a trusted local
image. The example uses the same static Linux binary as the service and
overrides the image entrypoint. The operator needs the config and writable
audit database, without the service's upstream credentials. Do not expose
the Docker socket to the agent.

```sh
base=/var/lib/warden-approvals
binary=/opt/warden/releases/current/mcp-warden
config=/opt/hermes/data/.config/mcp-warden
docker run --rm -it --network none --cap-drop ALL --security-opt no-new-privileges \
  --user 10000:10000 --read-only --entrypoint /warden \
  -e HOME=/opt/data -e MCP_WARDEN_APPROVAL_TRANSPORT=tui \
  -e MCP_WARDEN_CONFIG_DIR=/opt/data/.config/mcp-warden \
  -v "$binary:/warden:ro" -v "$config:/opt/data/.config/mcp-warden:rw" \
  -v "$base/operator:/etc/mcp-warden:ro" \
  -v "$base/runtime/preset-approvals/stamps:/etc/mcp-warden/preset-approvals/stamps:rw" \
  alpine:3.22 preset confirm
```

For just one preset append its name. Review each destination and scope.
The first migration requires fresh approval. Existing keychain approvals
are ignored in persistent mode. This example uses terminal confirmations
on an isolated Linux operator with no Telegram configuration. A terminal
controlled by an agent could approve its own requests.

## Mount in the service

Replace any previous mount at `/etc/mcp-warden` with the runtime tree,
preserving other required root-managed policies in that tree. The example
enables terminal confirmations only for the operator. Keep the service's
existing secret provisioning and keyring access for SSH, HTTP and audit
anchors. The persistent store covers only preset approvals.

```yaml
services:
  hermes:
    volumes:
      - /var/lib/warden-approvals/runtime:/etc/mcp-warden:ro
```

Recreate the service once to apply the new mount and binary. Confirm the
service UID, canonical config path and binary match the operator's.
`mcp-warden doctor` should report `preset approvals: persistent (Ed25519)`.
Use `list_presets` from the live client to check the effective policies.
After subsequent container replacements no new approval is needed for
unchanged presets. A new or changed preset still requires review.

## Failure and recovery

- The trusted directory `/etc/mcp-warden/preset-approvals` selects this
  backend. If it is absent the system keychain is used. Keep the mount in
  the service definition. An incomplete directory, unsafe permissions,
  or a missing or invalid signature cannot grant automatic approval.
- The signed record covers the service UID, canonical config path, entry
  name and entire preset fingerprint. The public key is Ed25519 SPKI DER,
  root-owned, like the policy directories, with no group or other writes.
  Only the operator gets the PKCS#8 DER private key. Each 64-byte signature
  replaces the previous record atomically in the private `stamps` directory.
- Protect the host volume against writes and rollback. A restored old
  signature can authorize the same old configuration again. Rotate the
  operator key and re-confirm if the signing key or volume is compromised.
- For an emergency stop use `mcp-warden lock`. Removing a stamp makes
  future lookups use `prompt`, subject to independently granted approval
  windows. It does not cancel in-flight calls. A headless runtime still
  needs a reachable approval transport for interactive calls.
