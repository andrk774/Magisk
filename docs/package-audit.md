# Audit a locally built full APK

Use `python scripts/audit_package.py out/app-debug.apk > package.json` after
building with the documented `build.py` workflow. The check reads the ZIP in
bounded chunks without extracting or modifying it. It rejects duplicate/unsafe
entries, missing or empty Manifest/resources/DEX, corrupt CRC and packages beyond
the 512 MiB audit limit. `--require-abi arm64-v8a` makes an expected native ABI
mandatory; it can be repeated for the release's supported architectures.

`--baseline previous-package.json` lists added, removed and changed entries.
Review differences against the **source commit that produced the APK**. A changed
resource is a review item, not automatically a defect. This report does not prove
that source and binaries match; it does not parse manifest semantics or verify
Android signatures. Keep the standard SDK signature/install checks and actual
UI/device validation separate. It does not run root tools or modify boot images.

`python -B scripts/test_audit_package.py` checks generated packaging fixtures,
CRC corruption, duplicate/path/symlink entries and resource comparison. The
fixture is deliberately not an installable Android application.

On 2026-12-28 the checker was also exercised against the existing, locally stored
Magisk-Ul APK in the user's own fork. That is an archived artifact, not a new
build of this branch, and no release was produced by this audit.
