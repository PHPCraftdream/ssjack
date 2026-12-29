# Release assets and installation contract

The intended publisher is `PHPCraftdream/ssjack`. This document defines the contract for future GitHub Releases. It does not assert that the repository, a version tag, or downloadable binary releases already exist.

## Asset names

Each release contains these raw executables, the two installers and one checksum manifest:

```text
install.sh
install.ps1
ssjack_linux_amd64
ssjack_linux_arm64
ssjack_darwin_amd64
ssjack_darwin_arm64
ssjack_windows_amd64.exe
ssjack_windows_arm64.exe
SHA256SUMS
```

There are no archives to extract. The checksum manifest uses standard SHA-256 lines: 64 hexadecimal digits, whitespace, and the exact asset basename. Installers must find exactly one matching entry, verify it before executing any downloaded binary, and refuse missing, ambiguous, or mismatched checksums. A checksum downloaded from the same release verifies integrity relative to that publisher; it is not an independent signature or a defense against a compromised publisher account.

Version tags use `vMAJOR.MINOR.PATCH`, optionally followed by a hyphenated prerelease identifier. No installer creates tags or releases. Explicit versions resolve to `https://github.com/PHPCraftdream/ssjack/releases/download/<tag>/<asset>`. Without an explicit version, installers resolve GitHub's latest stable release first and use its concrete tag for both binary and manifest downloads.

Only HTTPS is accepted. Downloaded files go into a fresh temporary staging directory. Scripts are never launched from that directory, and no downloaded script is interpreted. CPU/OS detection rejects unsupported platforms instead of guessing or installing another architecture.

## Running the installers

Save and review the installer source before running it. Do not pipe a downloaded script directly into an interpreter. The commands are in [INSTALL.md](INSTALL.md#install-a-release).

Select an explicit existing release with `--version <tag>` on Unix or `-Version <tag>` on Windows. `-InstallDir <directory>` selects the Windows destination; `-NoPathUpdate` suppresses persistent user PATH changes. Missing releases fail without replacing an installed executable. These examples do not imply that a release has been published yet.

## Release workflow

`.github/workflows/release.yml` runs only through an explicit `workflow_dispatch` action. It accepts a version tag and a `publish` boolean that defaults to `false`. The tag must exist only for publication.

1. Validate the tag name and resolve the dispatched ref once to a commit SHA. Every later job, including the reusable CI call, checks out that SHA.
2. Run the reusable CI workflow against that commit: formatting, native CLI build/help, platform tests, Linux race detection, and the vulnerability scan.
3. Cross-build all six executables in GitHub runners with `CGO_ENABLED=0` and without a restored Go cache.
4. Verify the exact asset set, add the installers and generate `SHA256SUMS`. Write the tag into the commands of [RELEASE-NOTES.md](../RELEASE-NOTES.md), so that they install this release and not the latest stable one.
5. Retain the build as GitHub Actions artifacts for seven days.
6. Install these files with the real installers on Linux, macOS and Windows, on amd64 and arm64, and compare the version, the commit, the system and processor, and the complete licence text. Only the download is replaced by a local folder.
7. Only when explicitly selected, create a GitHub artifact attestation for all release files.
8. Confirm the tag (annotated or lightweight) still points to the resolved commit, then publish a new GitHub Release with these notes using `--verify-tag`. Existing releases are not overwritten. Hyphenated versions are marked prerelease.

Publication must be dispatched on the tag itself, so that the attestation records the released tag and commit:

```sh
gh workflow run release.yml --ref v1.2.3 -f tag=v1.2.3 -f publish=true
```

In the Actions UI, select the same tag under "Use workflow from". A publishing run dispatched from a branch fails in the first job. A dry run needs no tag and publishes nothing; it builds the dispatched commit and leaves the files in the artifact `release-assets`:

```sh
gh workflow run release.yml --ref main -f tag=v1.2.3 -f publish=false
```

The tag must contain this version of the workflow. The final tag check cannot be atomic with release creation; a repository ruleset that forbids moving `v*` tags closes that gap.

To verify an attestation, see [INSTALL.md](INSTALL.md#verifying-a-downloaded-release).

Writing the workflow does not authorize the assistant to execute publication. Tags, release creation, source commits/pushes, and a global install still require the applicable user authorization and tool permissions. Never bypass a rejected public upload with another API or a private-then-public conversion.

## Installer behavior

`install.sh` handles Linux and macOS. Its default destination is `/usr/local/bin`, or `$HOME/.local/bin` when the user may not write there and it holds no `ssjack`. It never elevates itself. A custom absolute installation directory can be selected without modifying shell profiles. A custom directory may need to be added to PATH manually.

`install.ps1` handles Windows. Its default destination is the current user's local application programs directory under `ssjack/bin`. It adds that directory to the user's PATH unless disabled explicitly. It does not change the machine-wide PATH, request elevation, bypass PowerShell execution policy, or stop processes. A different destination can be selected if the user has permission to write there.

Both installers validate SHA-256, recognize the candidate's `--help`, and install the executable under the normal `ssjack` name. Replacing an existing executable first renames it to a uniquely named backup and attempts rollback if installation verification fails. Only after successful verification may unused installer-owned previous copies be removed; an inactive old version is not guaranteed to remain available for later rollback. See [INSTALL.md](INSTALL.md) for verified-local candidates and running-image cleanup. They never kill the old process; an already running keeper keeps using its original code until restarted. New installations and updates do not create, read, migrate, or delete SSH keys, vaults, target configuration, or runtime sessions.

Installer smoke and failure-path tests belong in GitHub CI with controlled fixture responses, not live downloads or a global local-machine install. Full-profile Argon2id calibration is not an installer test.
