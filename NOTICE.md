# Attribution and Distribution Boundary

The nginx vulnerability and original exploitation research are credited to **Stephen Fewer / Rapid7**. The SCTP vulnerability and SCTPhantom research are credited to **Tencent Matrix** and the upstream Linux contributors. See [`details/SOURCES.md`](details/SOURCES.md).

The MIT license in this repository applies to this project's original public files. It does not relicense upstream repositories, nginx, Linux, container images, third-party documents, or separately distributed research material. The public probe is independently structured around the published accounting invariant and credits the original research; the upstream full exploit source is not vendored here.

The operational nginx-to-shell/full-chain source, paid article tail, generated payloads, and private run evidence belong outside this public checkout. A `.gitignore` entry or a Markdown paywall marker is not an access-control mechanism. The allowlist check in `tools/check_public_release.py` is a release guard, while actual paid access must be enforced by the publication/download service.
