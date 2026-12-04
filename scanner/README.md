# nginx2root Read-Only Inventory

`scan.py` inventories versions and, optionally, negotiates TLS ALPN with one explicitly selected HTTPS origin. It sends no malformed HTTP/2 frame and performs no exploitation.

```bash
python3 scanner/scan.py --local
python3 scanner/scan.py --nginx-version 'nginx/1.31.8' \
  --kernel-release '6.12.95+deb13-amd64'
python3 scanner/scan.py --target https://127.0.0.1:19443 --insecure
```

Use `--insecure` only when you intentionally want to accept the selected endpoint's certificate without verification. JSON output distinguishes upstream-affected, upstream-fixed, unknown, prerelease, and non-Linux cases. An ALPN result only establishes which protocol was negotiated at that endpoint.

The classifier uses the [nginx advisory](https://nginx.org/en/security_advisories.html) and [kernel CNA record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/64xxx/CVE-2026-64564.json), reviewed December 4, 2026. It does not evaluate distribution backports, runtime SCTP reachability, build options, nginx configuration, container privileges, or memory-layout compatibility. Check your vendor's advisory before treating a version classification as an exposure decision.

For local kernel configuration and namespace inventory, use [`env/check_host.py`](../env/check_host.py). For an actual accounting test, use the separately documented [bounded PoC](../poc/README.md).
