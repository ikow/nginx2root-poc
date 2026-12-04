# Reproducible nginx Comparison Environment

The public environment compares a real, unmodified **nginx 1.31.8** image with the first-fixed **1.31.9** control. Both use the same ordinary TLS/HTTP/2 configuration and the image's existing 896-byte page. The stock configuration is mounted read-only; no custom nginx binary or intentionally vulnerable replacement service is used.

## Start and Inspect

```bash
docker compose -f env/compose.yaml config --quiet
docker compose -f env/compose.yaml build probe
docker compose -f env/compose.yaml up -d vulnerable patched
docker compose -f env/compose.yaml exec -T vulnerable nginx -v
docker compose -f env/compose.yaml exec -T patched nginx -v
docker compose -f env/compose.yaml exec -T vulnerable \
  wc -c /usr/share/nginx/html/index.html
```

| Service | Host endpoint | Purpose |
| --- | --- | --- |
| `vulnerable` | `https://127.0.0.1:19443` | nginx 1.31.8 accounting test |
| `patched` | `https://127.0.0.1:19444` | nginx 1.31.9 negative control |
| `probe` | No published port | One-shot bounded client on the lab network |

The Compose project is named `nginx2root-public-lab`. Its network is internal, its host listeners bind only to loopback, and neither target is privileged. Certificates are generated inside the new containers and are not copied into the repository. Exact image digests, binary hashes, and the separate full-chain reference are in [`manifest.json`](manifest.json).

```bash
docker compose -f env/compose.yaml run --rm --no-deps probe --insecure https://vulnerable
docker compose -f env/compose.yaml run --rm --no-deps probe --insecure https://patched
python3 tools/test_lab.py
docker compose -f env/compose.yaml logs --no-color vulnerable patched
docker compose -f env/compose.yaml down
```

Use a native Linux/amd64 target host when evaluating RCE compatibility. Choosing `linux/amd64` on an ARM Docker host emulates instructions; it does not reproduce a physical x86 CPU's features, libc dispatch, or timing. The bounded accounting comparison and the full RCE have different platform requirements.

The probe image builds for the Docker host's native 64-bit architecture. The recorded public comparison used a native Linux/arm64 client against the pinned amd64 nginx images. Forcing the client itself through x86 emulation can make TLS preparation exceed the target's ordinary timeout.

## Read-Only Host Inventory

Run this **on the Linux host you intend to inventory**, not inside the nginx container if you need host namespace/configuration information:

```bash
python3 env/check_host.py
python3 env/check_host.py --require-reference-kernel
```

The second command exits nonzero unless the running kernel exactly matches the recorded full-chain kernel, `6.12.95+deb13-amd64`. It is a compatibility check, not proof of exploitability. The script reads kernel/configuration, SCTP module presence, user-namespace settings, process status, and namespace links. It does not load SCTP, open SCTP sockets, create namespaces, change sysctls, or change boot selection.

The public Compose lab does **not** provision a vulnerable host kernel or reproduce the kernel escape. The complete chain's independently verified environment and limitations are described in [VERIFICATION.md](../details/VERIFICATION.md).
