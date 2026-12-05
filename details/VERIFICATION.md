# Verification Record

This page is a curated result summary. It is not a copy of private heap disclosures, callback tokens, cloud metadata, shell recordings, or raw run logs.

## Public Accounting PoC

The public client was tested on **December 4, 2026** against the real digest-pinned images in [`env/manifest.json`](../env/manifest.json). The client ran as native Linux/arm64 CPython 3.10.22 with OpenSSL 3.0.22; the nginx targets remained Linux/amd64 images under local Docker emulation. Neither target's configuration or binary was changed to obtain the result.

| Control | Observed result | Exit |
| --- | --- | --- |
| nginx 1.31.8 | `accounting-overcredit-confirmed`; reset streams 149 and 151, ten released bytes, fresh PING ACK | `0` |
| nginx 1.31.9 | `not-confirmed`; the complete reset/response/PING oracle was absent | `1` |

The earlier emulated-amd64 client spent too long preparing TLS state and hit the target's ordinary timeout. A native client removed that delay. The final transport also drains ciphertext after the accounting flight reaches the socket, without interleaving later TLS output, so its deliberate receive-side backpressure cannot deadlock transmission. No nginx timeout was increased and no target prerequisite was relaxed.

To repeat the complete comparison after starting the lab, run `python3 tools/test_lab.py`. It fails unless the vulnerable control returns the complete positive oracle and the patched control returns a negative result.

The scanner's version classifications and ALPN check are inventory only. Neither is counted as a successful PoC.

## Full-Chain Reference

| Item | Recorded result |
| --- | --- |
| Authoritative run | `20261203-001537-232d804a`, untraced |
| Host-root time | **2026-12-03 00:29 UTC** / **2026-12-02 16:29 PST** |
| nginx execution receipt | UID/GID **101**, worker-context execution |
| Kernel | `6.12.95+deb13-amd64` |
| CPU placement | Intel Broadwell |
| Host proof | UID/EUID 0, PID 1 `systemd`, matching initial user/mount/PID namespaces |
| Live-shell check | A fresh PTY challenge returned UID 0; verification recorded `Interactive host shell verified: uid=0 init=systemd` |
| Successful Stage 1 attempt | Attempt 2 of the recorded run |
| Successful Stage 1 duration | 361.70 seconds to payload dispatch, approximately six minutes |
| Full Stage 1 traffic | Approximately 119.02 GiB (127.8 GB) of application plaintext per complete attempt; TLS wire overhead is additional |

The download stage enforced the SHA-256 of the binary it delivered. The host callback was authenticated to the run, and the runner required the live PTY challenge after receiving the host proof. The authoritative run did not use debugger-injected state, a target-side administrative bootstrap, a privileged watcher, or a preinstalled root shell.

### Reference Fingerprints

| Artifact | SHA-256 |
| --- | --- |
| nginx binary | `f617a134aed388efdfdc3bbe76f90c8c82f95f5a6c86d303b786e40245c13662` |
| libc | `9792e3cbb541c8f44c7acf5f14f4022ea62998ecc787d326bed4d8b6547dfd92` |
| Actual full-chain nginx configuration | `c8db8356b7dcc3424cae685dffb2d22d901465b446948a55696f19622f2e34da` |
| Tested Stage 2 source | `ef84f6f490ad4af3e83a390ec5d4526b4fe7572d2e8e64e5b09cb4c6ce4938dc` |
| Tested Stage 2 binary | `51b343d7529c0ddba3127908eeecce43c8adff2bb40b9cd930264adea6dc153c` |

These fingerprints identify the recorded artifacts; a different compiler or userspace can legitimately produce a different binary hash. The source manifest reproduced in the [published article](https://qideng.substack.com/p/nginx2root-from-nginx-http2-rce-to) is the delivery-integrity authority.

## Compatibility and Limits

- The reference container was already privileged and allowed the required namespace operations. More restrictive deployments need their own validation.
- Matching an image digest does not select the host CPU's glibc copy implementation or reproduce allocator state.
- Both recorded attempts completed the high-volume flow-control phase; the first failed at a later heap-reclaim synchronization point after 351.91 seconds. The two-attempt reference run therefore sent over 200 GB of application plaintext. This is a measurement of the tested implementation, not a universal minimum for the vulnerability or a claim about the target's RAM usage. The public accounting-only probe does not perform that transfer.
- Earlier attempts failed at different disclosure/reclaim stages. Success on the reference placement is not a universal reliability claim.
- A patched installed kernel package is not evidence that the machine is running that kernel.
- This repository's non-privileged Docker comparison lab does not reproduce the host-kernel stage.

The original private evidence and the full source manifest are retained by the author. Public documentation deliberately exposes only the facts needed to evaluate the claim.
