# Package distribution

DataRelay Link packages are being moved from GitHub file delivery to a verified HTTPS object store. GitHub remains the source and provenance system. The current R2 automation is TEST-only; it does not publish a stable channel or alter the default URL used by installed systems.

## Native runtime candidate assets (NRA)

The Linux Server candidate adds the architecture-specific Egress Worker and
its SHA-256 to the existing native runtime provenance record. Server core,
online and offline bootstrap, upgrade and rollback use the canonical managed
file manifest; the Worker is not part of the Agent payload. A build-only
native matrix produces target-bound artifacts before bundle regeneration.
Verify exact source ancestry, unchanged Rust inputs, Cargo.lock and build
script hashes, file inventory and executable modes before incorporating the
artifacts. Then regenerate and verify the complete bundle/manifest/SHA256/SBOM
closure. The native asset preparation run alone is not product qualification,
R2 publication or release authorization. The existing HTTPS and pinned digest
requirements remain unchanged.

The first-batch `c1414072` native asset set was generated from `b4ddff2d` in run 49180188173 and verified for Linux x86_64/ARM64 and macOS ARM64. This is prior development evidence. The [expanded NRA roadmap](DATA_RELAY_ROADMAP.md) requires additional Egress setup, Management/Agent transport, File/Process Worker and FRP Access transport. Reconcile platform-specific binaries/libraries, Server versus Agent payload ownership, complete source hashes, ABI/toolchain, signatures/checksums, SBOM and managed-file install/upgrade/rollback inventory for all new native components. Do not publish a stable channel or rebuild the full bundle after each source slice. Freeze and regenerate once after the expanded implementation and integrated audit, then qualify actual installed artifacts.

## Test namespace

The `Package distribution R2 test namespace` workflow runs on pushes to the structural-hardening branch in the `datarelay-labs/datarelay-link` repository. It builds and verifies the checked-in bundles, creates a manifest bound to the pushed source SHA, and uploads objects under:

```text
test/pr-339/<full-source-sha>/<workflow-run-id>/
```

Each manifest entry binds a safe relative path, exact byte length and SHA-256. Current TEST manifests include first-party Server/Agent installers, `SHA256SUMS`, release provenance and SBOM, pinned FRP v0.71.0 archives, source archive, license and qualification metadata, and the pinned macOS Zero-Touch Python runtime. CI verifies third-party source hashes before mirroring. The workflow fetches the manifest and every object from `https://download.datarelay.run`, pins the manifest digest from the workflow output, rejects non-HTTPS or cross-origin redirects, and verifies package size and SHA-256 before accepting downloaded bytes. A failed download does not fall back to GitHub.

Each push to this branch creates a namespace of the form `test/pr-339/<40-character lowercase source SHA>/<positive GitHub run ID>/`. Current uploads are approximately 120–200 MB per new run, so repeated pushes accumulate that amount under `test/`; this workflow has no object deletion or lifecycle cleanup. A retry of the same Actions run keeps its run ID and may reuse objects only after verifying the complete bytes and size. Objects remain until the bucket owner applies a retention policy. Do not add client-side cleanup or modify objects from another run. Changing triggers, retention or bucket lifecycle is an owner infrastructure decision and is outside this TEST workflow.

The workflow checks whether an object key already exists and verifies its full bytes against the local package before reusing it. This makes a retry of a partially completed run idempotent. A missing key is uploaded with R2's atomic `If-None-Match: *` conditional write to close the check/write race. A concurrent writer therefore cannot replace an object even if it appears after the preflight check; if a concurrent writer wins, its object is reused only after full byte-for-byte hash and size verification. It writes no key outside `test/`; it does not delete objects, update `stable` or `latest`, or write a channel used by real installs. Stable promotion and official public release require separate owner approval.

After public download verification, each successful run retains a seven-day machine-readable artifact containing only its source SHA, run ID, `test/` keys, manifest digest and observed object sizes/SHA-256 values. The workflow scans this receipt for secret values and signed URL query material before upload. It contains no credentials or signed URLs and serves as the run-specific R2 evidence.

The Server online bootstrap accepts `FRP_SERVER_PACKAGE_BASE_URL` as an explicit HTTPS prefix. When set, it fetches all pinned core and runtime objects only from that prefix; it does not fall back to GitHub. The Linux R2 workflow executes the downloaded bootstrap with a private `FRP_SERVER_TEST_ROOT`, installs the Server package there, and verifies the installed `frps`, `drlink`, configuration, source revision, and FRP version. This is an isolated runner install; it does not touch a shared or installed host. When the package URL is unset, existing source-ref GitHub behavior remains in place until a stable R2 manifest and consumer rollout are separately qualified.

After package downloads, the workflow makes a read-only request to `stable/channel.json` and requires HTTP 404 as a sentinel that this TEST path did not populate the stable channel.

Dependent Windows and macOS jobs download their OS-specific bootstrap/runtime packages from the same run namespace and verify them against the pinned manifest. Windows runs the downloaded bootstrap and installer help under both Windows PowerShell 5.1 and PowerShell 7; macOS runs the downloaded client bootstrap help with a temporary test root. Those client checks do not install an Agent. Full Agent install, upgrade, rollback and native client lifecycle acceptance remain tracked requirements.

The FRP engine updater also consumes qualified packages: a Server uses its installed release artifact; an enrolled WSS Agent resolves the paired Server artifact at the configured public FRP port, while Direct/TCP keeps the explicit allocator HTTPS origin. Both paths verify SHA256SUMS and fail closed when the qualified package is unavailable. Direct GitHub fallback requires the operator to set `FRP_UPDATE_ALLOW_GITHUB_FALLBACK=1` for that invocation. This route-level regression coverage is not a substitute for the separate live install/upgrade/rollback acceptance above.

## R2 test configuration

The existing owner-managed bucket is `datarelay-link`; the public download origin is `https://download.datarelay.run`. The workflow reads these repository Actions Variables:

- `R2_ENDPOINT`
- `R2_BUCKET`
- `R2_PUBLIC_URL`

It reads `R2_ACCESS_KEY_ID` and `R2_SECRET_ACCESS_KEY` from repository Actions Secrets only in the upload step. Do not copy those values to a runner, developer machine, source file, workflow artifact or log. The workflow uses the same-repository `push` trigger and does not expose credentials to fork pull requests or `pull_request_target` workflows.

The upload needs no browser CORS policy: GitHub Actions uploads through the S3-compatible HTTPS API, and clients fetch package bytes through ordinary HTTPS. Immutable objects receive `public, max-age=31536000, immutable` cache metadata. A mutable channel pointer must use a separate no-cache policy and is not part of this TEST workflow.

Keep `test/` objects long enough to inspect their manifest, action receipt and download logs. Any bucket lifecycle policy or key rotation is an owner-operated infrastructure change; this repository workflow does not change either. Rotating keys means updating the two named Actions Secrets without changing package manifests or URLs. Never grant this test key access to stable objects or bucket configuration.

## Package manifest and download rules

`lib/drlink_package_distribution.py` validates the manifest schema, source SHA, test namespace, paths, size and SHA-256. Downloads require HTTPS and an externally pinned manifest digest. Resumed requests use an explicit byte range and still require the complete object to match both expected size and SHA-256. The temporary file is atomically placed only after verification. Missing objects, malformed manifests, mismatched content and unreachable origins fail closed.

Release manifests and source provenance continue to identify the source revision that built each bundle. Do not use an unpinned mutable `latest` URL for package bytes. A future stable channel must pin a verified immutable manifest and preserve the existing installation, upgrade and rollback checks on Linux, Windows PowerShell 5.1/7 and macOS.

## Rollback

Before an approved promotion, retain the prior immutable versioned objects and manifest. Rollback selects a previously verified manifest and exact object paths; it does not overwrite package bytes. This repository's TEST workflow does not promote, roll back, or delete any object.

## UEI packaging and recovery (target)

Package only the integrated existing execution core and native workers; verify exact artifact lineage and manifest/installer/repair consistency across platforms. No separate worker engine or new advertised tool in old artifacts. UEI candidate must prove rollback and backup restore cannot re-enable implicit root/SYSTEM, including a mixed-version Server/Agent pair; preserve connectivity. Regenerate derived outputs only from frozen implemented source and verify hashes and schema parity before qualification.
