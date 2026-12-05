# Primary Sources and Attribution

Source review date: **December 4, 2026**. Version tables should be rechecked before a new release or article update.

## nginx / CVE-2026-123007

- [nginx security advisories](https://nginx.org/en/security_advisories.html) — affected and first-fixed nginx versions.
- [nginx release announcement](https://mailman.nginx.org/pipermail/nginx-announce/2026/V2NWEZVF2DU6WFXP67JW4QVK2TJAIFIP.html) — vendor fix notice.
- [Rapid7's original research](https://www.rapid7.com/blog/post/etr-nginx-remote-code-execution-vulnerability-cve-2026-123007/) — Stephen Fewer's vulnerability and exploitation research.
- [Researcher's original repository](https://github.com/sfewer-r7/CVE-2026-123007) — upstream technical material and original PoC provenance.
- [nginx HTTP/2 module documentation](https://nginx.org/en/docs/http/ngx_http_v2_module.html) — configuration and build prerequisites.
- [HTTP/2 specification, RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html) — frame and flow-control semantics.

## Linux SCTP / CVE-2026-64564

- [Linux CNA CVE record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/64xxx/CVE-2026-64564.json) — affected ranges and stable-branch fix versions.
- [Linux security repository record](https://kernel.googlesource.com/pub/scm/linux/security/vulns/+/refs/heads/master/cve/published/2026/CVE-2026-64564.json) — kernel-maintained source record.
- [Upstream kernel fix](https://git.kernel.org/stable/c/9b2854f86f0b56e9027d68e7a3fc909d1a9b566f) — patch provenance.
- [Tencent Matrix SCTPhantom research](https://matrix.tencent.com/en/2026/08/06/sctphantom-CVE-2026-64564) — original research and exploit context.
- [Debian security tracker](https://security-tracker.debian.org/tracker/CVE-2026-64564) — Debian-specific package/backport status.

## Detection and Publication

- [Published nginx2root write-up](https://qideng.substack.com/p/nginx2root-from-nginx-http2-rce-to) — end-to-end integration, verified host-root scope, and inline source delivery.
- [Suricata HTTP/2 rule keywords](https://docs.suricata.io/en/latest/rules/http2-keywords.html) — what an HTTP/2-aware sensor can match.
- [Sigma rule specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) — portable detection-rule structure.
- [GitHub repository topics](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/classifying-your-repository-with-topics) — discoverability metadata.

## Project Contribution

This project contributes the bounded public verifier, pinned comparison environment, inventory, detection material, and the separately delivered end-to-end integration/verification work. It does not claim discovery of either upstream vulnerability. The public code is independently structured; the original upstream exploit repositories are linked, not vendored into this public tree. See [NOTICE.md](../NOTICE.md) for licensing boundaries.
