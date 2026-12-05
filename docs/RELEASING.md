# Public Release Checklist

The public repository and the paid delivery source are separate trees. Do not import the private working repository and then try to remove sensitive files after committing them.

1. Review all proposed public files. Update `tools/public-files.txt` deliberately when adding a legitimate public file; keep the list sorted.
2. Run the unit tests and `python3 tools/check_public_release.py`. The checker includes tracked files even when `.gitignore` would normally hide them, and inspects staged blobs as well as working files.
3. Review `git diff --cached`, `git status --short`, and the repository's existing history. The checker does not remove secrets or paid source from earlier commits.
4. Validate the Compose configuration and, for a PoC change, run the real vulnerable/patched comparison. Do not turn a timeout, disconnect, or version match into a successful oracle.
5. Keep generated payloads, raw evidence, run tokens, private archives, and full-chain source out of public releases, issue attachments, and CI artifacts.
6. Recheck upstream version tables and attribution before a release. Keep article links and the GitHub homepage pointed at the [published nginx2root write-up](https://qideng.substack.com/p/nginx2root-from-nginx-http2-rce-to).

The original cover is provided as both `cover.svg` and the rendered 1280×640 `cover.png`. The latter is suitable for the repository's social-preview upload. The full article source, inline reconstruction script, and paid-boundary checklist live outside this public repository. The published article is self-contained; readers do not need a separate source-package download.
