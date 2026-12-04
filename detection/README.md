# nginx2root Detection and Mitigation

These rules are investigation heuristics, not proof of either CVE and not substitutes for patching. Deploy them with the corresponding telemetry and tune them to your environment.

## Coverage

| Rule | Required telemetry | Signal | Important limit |
| --- | --- | --- | --- |
| [`suricata.rules`](suricata.rules) | Plaintext/decrypted HTTP/2 visible to Suricata | Repeated maximum-value connection/stream `WINDOW_UPDATE` increments | Cannot inspect opaque TLS; a low-volume accounting-only probe may not cross the threshold |
| [`lnx_nginx_suspicious_child.yml`](sigma/lnx_nginx_suspicious_child.yml) | Linux process-creation events with `ParentImage` and `Image` | nginx directly starts a shell, interpreter, or transfer tool | Legitimate modules/helpers can match; indirect descendants may not |
| [`lnx_nginx_worker_segfault.yml`](sigma/lnx_nginx_worker_segfault.yml) | nginx error logs mapped to `Message` | Worker termination on signal 11 | Many unrelated memory defects also crash workers |
| [`lnx_sctp_kernel_memory_fault.yml`](sigma/lnx_sctp_kernel_memory_fault.yml) | Grouped multiline kernel fault reports mapped to `Message` | SCTP symbols/paths together with a kernel memory-fault indicator | Successful exploitation can be silent; production kernels may not have KASAN |

## Suricata

The network rule uses Suricata's real [`http2.frametype` and `http2.window` keywords](https://docs.suricata.io/en/latest/rules/http2-keywords.html). It alerts after more than 32 matching frames from a source within ten seconds. Its SID is `991230007`; review for local collisions before installation.

```bash
suricata -T -c /etc/suricata/suricata.yaml -S detection/suricata.rules
```

The rule also passes an actual Suricata **8.0.8** engine configuration test. Pinned validation-image digests are recorded in [`env/manifest.json`](../env/manifest.json), and the CI workflow repeats the engine check. The Sigma tests validate YAML structure and selection names; validate backend conversion separately with your SIEM's field mapping.

HTTP/2 inspection must be enabled and the sensor must receive plaintext or already-decrypted traffic. A passive sensor between an ordinary TLS client and nginx generally cannot see the encrypted frame contents. If TLS terminates upstream, validate where HTTP/2 still exists after termination. Do not label this rule as a universal WAF block for the encrypted exploit.

HTTP/2 stress tests and unusual but valid clients can trigger high-window alerts. Correlate with nginx worker crashes, unexpected worker children, unusual egress, and kernel events. Rate thresholds should be measured against the service's normal workload.

## Sigma

The YAML rules follow the [Sigma rule structure](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html). Convert them with your SIEM's field mapping and test the resulting query against your own process and log events. In particular, nginx error lines and multiline kernel reports must be normalized as described by each rule's `logsource.definition`.

## Response Priorities

1. Update nginx to a supported vendor release containing the HTTP/2 fix. If you use an emergency HTTP/2 configuration mitigation, verify the effective configuration and test the service before rollout.
2. Apply the host-kernel fix and verify the **running** kernel after the required reboot. Consult the vendor's backport status rather than comparing package strings alone.
3. Review SCTP availability, user/network namespace creation, container privilege, capabilities, and seccomp policy against workload requirements.
4. Retain nginx error logs, process ancestry, relevant network records, and grouped kernel faults. A worker crash is a lead, not a complete incident verdict.

First-fixed versions and authoritative references are maintained in the [project overview](../README.md#cves-and-first-fixes) and [sources](../details/SOURCES.md).
