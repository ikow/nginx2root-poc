# Public nginx HTTP/2 Accounting PoC

`accounting_probe.py` proves the queued-DATA accounting failure behind **CVE-2026-123007**. It is not the full nginx RCE exploit or the SCTP host-root stage.

## Run the Pinned Client

From the repository root, start the [comparison lab](../env/README.md), then select one endpoint explicitly:

```bash
docker compose -f env/compose.yaml run --rm --no-deps probe \
  --insecure https://vulnerable
docker compose -f env/compose.yaml run --rm --no-deps probe \
  --insecure https://patched
```

`--insecure` accepts the disposable lab's self-signed certificate. Without it, normal certificate and hostname verification applies. The client does not accept a target list, CIDR, URL credentials, alternate path, or implicit default target.

| Exit | JSON `result` | Meaning |
| --- | --- | --- |
| `0` | `accounting-overcredit-confirmed` | Both server reset codes, the exact ten-byte response, and a fresh PING ACK were observed |
| `1` | `not-confirmed` | The complete accounting oracle was not observed |
| `2` | `inconclusive` | Runtime, certificate, transport, or calibration error |

A disconnect is not a positive result. A negative/inconclusive result is not a universal statement that the endpoint is patched.

## Calibration

- The target serves the stock **896-byte** `/index.html`, including ordinary byte-range responses.
- The client uses a 7,340,032-byte HTTP/2 accounting flight and 262,144 TLS 1.3 KeyUpdates.
- A Linux, 64-bit CPython 3.10 / OpenSSL 3 runtime is required. The Dockerfile pins its multi-architecture image by digest.
- The probe image builds for the Docker host's native architecture. Emulating the client can delay TLS preparation beyond the target's normal timeout; keep the target images pinned rather than increasing nginx's timeout to hide that problem.
- The CPython SSL bridge uses a private runtime layout. Do not substitute a different Python/OpenSSL ABI without revalidating it.
- TLS-terminating proxies, altered content, response transformations, slow emulation, and server scheduling can invalidate the calibration.

The client never runs the later signed-window amplifier, performs heap disclosure/reclaim, dispatches a command, or loads a kernel payload. See [analysis](../details/ANALYSIS.md) for the invariant and [verification](../details/VERIFICATION.md) for measured outcomes.

Use `--verbose` to send phase/transport diagnostics to stderr while keeping the JSON verdict on stdout. After the lab is up, `python3 tools/test_lab.py` checks both real controls and fails on an inconclusive result.
