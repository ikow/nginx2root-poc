# nginx2root Technical Analysis

## Two Bugs, Two Trust Boundaries

`nginx2root` is the integration of an nginx HTTP/2 memory-corruption path with a separate Linux SCTP lifetime bug. An HTTP/2 client first reaches code execution in an nginx worker. A kernel-specific second stage then attempts to move from that worker's container context into the host's initial namespaces. The public PoC covers only the first bug's accounting invariant; the operational integration remains outside this repository.

| Boundary | Required condition | What a result does not establish |
| --- | --- | --- |
| HTTPS client → nginx HTTP/2 parser | A reachable, affected HTTP/2 implementation | ALPN `h2` alone does not establish the bug |
| Accounting error → nginx worker RCE | Suitable build, libc implementation, CPU features, memory layout, and successful disclosures/reclaim | An accounting oracle or disconnected worker is not RCE |
| Container process → host kernel | An affected, reachable SCTP implementation and the tested process privileges/namespace prerequisites | Container UID 0 is not necessarily host UID 0 |
| Host callback → interactive shell | Authentic run identity, host namespace evidence, and a fresh command-response challenge | A stale marker file or listener connection is not a live shell |

## CVE-2026-123007: Lost Queued-DATA Accounting

HTTP/2 bounds a flow-control window at `2^31 - 1`. nginx reserves connection credit when DATA is queued, then can return that credit when a stream is canceled before its queued output is sent. In affected builds, the connection-window check does not account for all queued-but-unsent DATA.

That gap matters when a client interleaves connection-level `WINDOW_UPDATE`, stream-level credit changes, and a `SETTINGS_INITIAL_WINDOW_SIZE` change. Stream cleanup can refund bytes after the connection was already raised to the protocol maximum. A later unsigned subtraction of the current window from the maximum then wraps instead of rejecting another increment.

The first fix tracks pending DATA separately and includes it in the connection-level bound. nginx identifies **1.30.7 and 1.31.9** as the first fixed releases. The HTTP/2 module must actually be present and enabled; a version string alone cannot resolve build configuration or vendor backports. See the [nginx advisory](https://nginx.org/en/security_advisories.html), [release notice](https://mailman.nginx.org/pipermail/nginx-announce/2026/V2NWEZVF2DU6WFXP67JW4QVK2TJAIFIP.html), and [module documentation](https://nginx.org/en/docs/http/ngx_http_v2_module.html).

### The Public Oracle

The public client measures the image's existing 896-byte `/index.html`, consumes the initial connection window, and creates two pending response streams. A prepared HTTP/2/TLS flight exercises the queued-DATA refund. The client accepts a positive result only if it observes all of:

1. Server-generated `FLOW_CONTROL_ERROR` resets for both selected streams.
2. The exact first ten bytes of the measured public resource on the release stream, ending normally.
3. A matching, fresh PING acknowledgment on that same connection.

The large HEAD carrier contains HPACK table-size updates, not an application payload. TLS 1.3 KeyUpdates provide input/output scheduling; they are not a separate TLS vulnerability. This client stops at the accounting oracle. It neither inflates the window through the later signed-length boundary nor uses the resulting memory-copy behavior.

The oracle is calibrated, not universal. Different files, response filters, proxies, timeouts, platform emulation, or scheduling can produce a negative or inconclusive result even when an nginx version falls in the affected range. [PoC details](../poc/README.md) explain how the result is classified.

### Why the Full nginx Exploit Needs More Work

The published RCE research continues from the accounting error into signed-length and buffer-copy behavior. Turning that into controlled execution depends on much more than the CVE number: the image's actual nginx and libc binaries, the CPU-selected copy implementation, allocator state, disclosures, and later object reclamation all matter. The full-chain reference used an Intel Broadwell placement with matching binary fingerprints and a live AVX/YMM-RTM copy implementation. Its successful run does not validate arbitrary rebuilds or CPU placements.

The full runner retains separate execution receipts and private per-attempt evidence. It does not count a worker crash, an open listener, or a pre-existing proof file as command execution. That distinction is central to the [verification record](VERIFICATION.md).

## CVE-2026-64564: SCTPhantom

The kernel CNA describes an SCTP use-after-free involving inconsistent `new_transport` state around a multi-homed peer's ASCONF address changes. A peer-address removal can free the transport while a later path still reaches a pointer to it. The upstream fix is commit `9b2854f86f0b56e9027d68e7a3fc909d1a9b566f`.

The relevant first-fixed stable baselines are **5.10.265, 5.15.216, 6.1.183, 6.6.148, 6.12.101, 6.18.42, 7.1.6, and 7.2**. The [CNA record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/64xxx/CVE-2026-64564.json) and a distribution's own advisory take precedence over a simple version comparison. The [Tencent Matrix write-up](https://matrix.tencent.com/en/2026/08/06/sctphantom-CVE-2026-64564) provides the original research context.

The verified integration is specific to Debian's `6.12.95+deb13-amd64` kernel and its measured layout. The reference container already had the privileges needed for the relevant user/network-namespace operations. The runner did not grant capabilities, relax seccomp, replace nginx, change boot selection, or install a target-side helper to make the chain work.

## Defending Both Boundaries

Patch nginx and the host kernel independently. Confirm the running kernel after a reboot instead of checking only installed packages. Inventory SCTP configuration and namespace controls in the context of the workload; removing an unused attack surface is separate from applying the kernel fix. Collect nginx process lineage, worker-exit events, kernel fault records, and network telemetry from a point that can actually decode HTTP/2.

A generic HTTP request-body rule cannot reliably inspect encrypted HTTP/2 flow-control frames or TLS KeyUpdate messages. The provided [detection rules](../detection/README.md) explicitly describe their required visibility, false positives, and blind spots.
