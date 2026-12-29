# Verified installation and live-process updates

The root `build.sh` (Linux/macOS) and `build.ps1` (Windows) build this source checkout and install the result. They delegate verified publication to the existing `install.sh` / `install.ps1`; there is one replacement/rollback implementation. The installers can also consume published releases or reviewed local artifacts directly. No script stops processes, elevates itself, changes a database or creates a release.

## Install a release

Linux and macOS:

```sh
curl -fsSLO https://github.com/PHPCraftdream/ssjack/releases/latest/download/install.sh
less install.sh    # read it before you run it
sh install.sh
```

The binary goes to `/usr/local/bin`. If you may not write there and it holds no `ssjack`, the installer uses `$HOME/.local/bin` instead and tells you when that directory is missing from PATH. An `ssjack` that is already in `/usr/local/bin` is only updated there, so that no second copy hides it: without the right to write there the installer stops and says so. Then run it as a user who may, or remove the old copy. `--install-dir DIRECTORY` selects another one, `--version TAG` another release.

Windows, in PowerShell:

```powershell
Invoke-WebRequest -UseBasicParsing https://github.com/PHPCraftdream/ssjack/releases/latest/download/install.ps1 -OutFile install.ps1
Get-Content .\install.ps1    # read it before you run it
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The binary goes to `%LOCALAPPDATA%\Programs\ssjack\bin`, which is added to your PATH; other entries of the PATH stay as they are. Open a new terminal afterwards: the one you installed from does not see the change. `-ExecutionPolicy Bypass` applies to this one process only: Windows refuses script files by default. `-InstallDir`, `-Version` and `-NoPathUpdate` change the defaults.

Check the result in the new terminal:

```sh
ssjack --version
```

If an older version answers, another copy comes first in PATH: `command -v ssjack` on Linux and macOS, or `Get-Command ssjack` in PowerShell, shows which one.

Running the same commands again updates ssjack; give the same directory if you chose one. Do not repeat `vault init` after an update.

### Remove ssjack

1. End every running ssjack session.
2. Delete `ssjack` (`ssjack.exe` on Windows) from the installation directory.
3. Delete what installers may have left beside it: `ssjack.previous-*`, `ssjack.failed-*`, and on Windows the empty file `.ssjack-install.lock`. The directory may hold other programs, so do not delete all of it.
4. On Windows, remove the directory from the user variable `Path` (Settings, "Edit environment variables for your account"), unless other programs use it.

Your databases stay. They are the `*.ssjack.ktav` files in your project folders; delete them only if you no longer need the keys in them.

The binaries are not signed with an Apple or Microsoft certificate. A binary downloaded with a browser may therefore be blocked by Gatekeeper or SmartScreen; the installers are not affected. To check who built a file, see [below](#verifying-a-downloaded-release).

## Build this checkout and install globally

Requirements: a complete Git checkout, Git on PATH, the local Go toolchain required by `go.mod`, and permission to write the chosen installation directory. Linux/macOS also need `sha256sum` or `shasum`; Windows uses PowerShell. Supported native OS/CPU targets are Windows/Linux/macOS on amd64/arm64. The scripts deliberately ignore cross-compilation environment settings and use pure Go (`CGO_ENABLED=0`). They do not install or upgrade Go; module dependencies may be downloaded using Go's normal checksum verification.

Windows, from a reviewed checkout:

```powershell
.\build.ps1
```

The default is `%LOCALAPPDATA%\Programs\ssjack\bin`, added to the **current user's** persistent PATH and current session. This makes `ssjack` available from other application directories, without Administrator rights. For a different directory:

```powershell
.\build.ps1 -InstallDir (Join-Path $env:LOCALAPPDATA 'Tools\ssjack\bin')
.\build.ps1 -Help
```

Keep the executable in a directory only you (and administrators) can write. A new folder at a drive root, a shared data folder or `C:\Users\Public` is often writable by other local users, who could then replace `ssjack.exe` and capture your vault password. `install.ps1` (and therefore `build.ps1`) warns, without failing, when the installation directory grants write access to `Everyone`, `Users` or `Authenticated Users`. The warning checks only that directory and these three groups; it is not a complete permission audit.

`-NoPathUpdate` suppresses PATH changes (used by CI). An all-users protected destination requires an already authorized elevated terminal and separately provisioned machine PATH; the script never self-elevates or changes machine PATH.

Linux/macOS:

```sh
sh ./build.sh
sh ./build.sh --help
```

Default destination: `/usr/local/bin`, normally already on PATH. The caller needs write permission there; the script will not silently invoke sudo. Use an already authorized administrative context for a system-wide install, or choose a writable per-user bin directory:

```sh
sh ./build.sh --install-dir "$HOME/.local/bin"
```

Add that directory to PATH if necessary; the Unix installer prints guidance rather than rewriting shell startup files. The scripts locate the checkout from their own path, so invocation does not depend on your application working directory. Installation never selects or migrates that application's credential database.

Both scripts build `./cmd/ssjack` with `-mod=readonly`, trim build paths, embed the checkout commit (with `-dirty` for modified sources), compute SHA-256 and pass the local candidate plus digest to the verified installer. They do not bump the project version or fetch a release; development identity can still say `dev`. A self-computed checksum checks transfer/publication consistency, not independent publisher trust: review the source and dependencies first.

Only temporary compiled candidates are created; the scripts remove their own build staging on exit. A failed build never starts installation. Installer failure retains its normal rollback/failed-candidate evidence. Running processes keep their existing code; restart explicitly after updating. `build.sh --help` / `build.ps1 -Help` build and install nothing.

CI invokes these real entry points on Linux/macOS and both Windows PowerShell and PowerShell Core, always with isolated temporary installation directories and no PATH update. Failure-path tests use a failing synthetic Go command to assert the previous installation is untouched. No real global installation is a CI fixture.

## Local CI artifact

After independently checking the GitHub artifact digest and intended source commit, supply the verified executable's SHA-256:

```sh
sh ./install.sh --candidate /absolute/path/to/ssjack --sha256 VERIFIED_SHA256 --install-dir /usr/local/bin
```

```powershell
.\install.ps1 -CandidatePath C:\verified-artifact\ssjack.exe -SHA256 VERIFIED_SHA256
```

Local mode requires a 64-hex checksum and cannot be combined with a release version. It makes no network requests. The checksum must be anchored in a trusted artifact verification step; merely hashing an arbitrary untrusted download does not establish publisher identity. Save/review installer code separately from downloaded payloads, and do not run an interpreter from inside an untrusted extraction directory.

Release mode retains the existing HTTPS-only binary/manifest download and strict asset/checksum rules described in [RELEASES.md](RELEASES.md). Supported platforms remain Windows, Linux and macOS on amd64/arm64.

## Verifying a downloaded release

Releases carry a GitHub artifact attestation for every file: the binaries, both installers and `SHA256SUMS`. The installers check only the SHA-256 of the binary they download, against `SHA256SUMS` of the same release. With an authenticated [GitHub CLI](https://cli.github.com/), verify a downloaded asset before running or installing it:

```sh
gh attestation verify ./ssjack_linux_amd64 \
  --repo PHPCraftdream/ssjack \
  --signer-workflow PHPCraftdream/ssjack/.github/workflows/release.yml \
  --source-ref refs/tags/v1.2.3 \
  --deny-self-hosted-runners
```

Replace the asset name and tag. A non-zero exit means: do not use the file. To pin the exact reviewed commit, add `--source-digest <40-hex-commit>`. The installers do not run this check; download the asset and `SHA256SUMS`, verify them, then install with `--candidate`/`-CandidatePath`. The attestation shows which repository workflow and commit produced the bytes. It does not show that the source is safe, and it does not protect against someone who controls the repository itself.

## Publication and recovery

1. Acquire the installation lock.
2. Copy/download to a new staging directory on the destination filesystem.
3. Verify SHA-256 before any candidate execution, then probe help.
4. Rename the previous executable; never overwrite a running image in place.
5. Rename the verified candidate into the normal executable path.
6. Verify the installed hash and help, then commit the update.
7. Only after success, attempt cleanup of unused previous files.

Windows keeps running processes attached to their original image. Unix rename changes directory entries while an existing process retains its original inode. New invocations use the new executable. This is replacement, not hot-patching: a running keeper/bridge continues its old protocol and behavior until restarted. Matching-version restarts are required after incompatible bootstrap changes.

A failure before successful verification attempts restoration of the previous path and retains failed candidates for diagnosis. This does not guarantee a spare inactive rollback executable after success: successful cleanup can remove it. Keep an independently verified artifact if later rollback must remain possible. Filesystem/power-loss and uncooperative concurrent-actor limits still apply.

## Removing unused renamed copies

Only strict installer-generated `ssjack.previous-*` names are eligible. Symlinks, foreign backup-like names, the current executable, and failed candidates are not removed.

- **Windows:** exclusive file access plus ordinary kernel-checked deletion retains running/mapped, locked or inaccessible images. No process-name guessing or termination is used.
- **Linux/macOS:** cleanup requires root-level process visibility and `lsof`. It checks actual file use, not a process name. Busy files, nonempty diagnostic output, inspection errors, missing `lsof`, or unprivileged inspection retain the old copy rather than guess. Incomplete process visibility can therefore leave extra backups.

Cleanup also runs on a verified no-op install, allowing a later invocation to remove a copy whose process has exited. There is no background watcher, polling loop, scheduled task, or automatic privilege escalation.

CI covers local checksum rejection/no network, inactive and inaccessible/locked copies, foreign names, Unix busy/unknown/unprivileged inspection, rollback, and a real running Windows fixture that survives rename and is removed only after exit. Unix inspector states are deterministic fixture responses; no production process or installation is a test fixture. Writing tests is not evidence that CI has passed.
