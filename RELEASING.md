# The release procedure of socket0-tunnel

A release is a `v*` tag on `main`. The tag starts the workflow
`.github/workflows/release.yml`. This workflow does these steps:

1. It makes sure that the tag is `vX.Y.Z` or `vX.Y.Z-pre`. It makes sure
   that the tag agrees with the workspace version in `Cargo.toml`, and that
   the tagged commit is on `main`.
2. It builds `socket0-tunnel` for four targets:

   | Target                       | Runner             | Signature            |
   | ---------------------------- | ------------------ | -------------------- |
   | `aarch64-apple-darwin`       | `macos-15`         | Developer ID         |
   | `x86_64-apple-darwin`        | `macos-15`         | Developer ID         |
   | `x86_64-unknown-linux-musl`  | `ubuntu-24.04`     | none                 |
   | `aarch64-unknown-linux-musl` | `ubuntu-24.04-arm` | none                 |

   The macOS binaries get a Developer ID signature and a notarization only
   when the Apple secrets are set. The `x86_64` macOS binary is a
   cross-build on an arm64 runner. The Linux binaries use musl and contain
   all their libraries. Thus they operate on each Linux system, also on
   Alpine and on systems with all glibc versions.
3. It makes one archive for each target,
   `socket0-tunnel-<version>-<target>.tar.gz`. Each archive contains the
   binary, `LICENSE`, `README.md` and `NOTICE` (if the project has it).
4. It makes a CycloneDX SBOM and an SPDX SBOM for each archive.
   `cargo-auditable` writes the list of dependencies into the binary, and
   `syft` reads this list from the binary. Thus each SBOM gives the
   dependencies of the binary that is in the archive.
5. It makes three GitHub artifact attestations for each archive: the SLSA
   build provenance, the CycloneDX SBOM and the SPDX SBOM.
6. It makes the GitHub release. First it makes a draft, then it adds the
   assets, and then it makes the release public. The assets are the archives,
   the SBOMs, `SHA256SUMS` and the Sigstore bundles of the attestations.
7. It opens a PR in
   [socketzero/homebrew-tap](https://github.com/socketzero/homebrew-tap).
   This PR changes `Formula/socket0-tunnel.rb` to the new version. A
   pre-release (`-pre`) does not go to the tap.

Then `.github/workflows/verify-release.yml` examines the release
from the position of a user. If a check fails, this workflow opens an issue
`Release verification failed for <version>`.

## How to make a release

1. Open a PR that sets `version` in `[workspace.package]` of `Cargo.toml` to
   the new version. Run `cargo update --workspace` to change `Cargo.lock`.
   Merge the PR when all the CI checks pass.
2. Put a tag on the merge commit on `main`, and push the tag:

   ```sh
   git switch main && git pull --ff-only
   git tag -a v0.2.0 -m "socket0-tunnel 0.2.0"
   git push origin v0.2.0
   ```

3. Monitor the `Release` run in the `Actions` tab. Then monitor the
   `Verify release` run.
4. Merge the formula PR in `socketzero/homebrew-tap`.

If the `Release` run fails before `publish`, the release does not become
public. Correct the cause on `main`, remove the tag, and put the tag again.
If the run fails after `publish`, do not move the tag. Make a new patch
release.

To examine a release again, start `Verify release` manually with the
version, for example `0.2.0`.

## Secrets and variables

A release is possible without these values:

- Without the Apple values, the macOS binaries have no signature, and the
  run shows a warning.
- Without a credential for the tap, the formula does not change, and the
  run shows a warning.
- If you set only some of the Apple values, the release stops with an
  error.

Keep these values in the environment `release` of
`socketzero/socket0-tunnel` (`Settings > Environments > release`). Set its
deployment branches and tags to the tag pattern `v*` only. Then a workflow
on a different branch cannot read the values.

| Name                                 | Type     | Who sets it         |
| ------------------------------------ | -------- | ------------------- |
| `APPLE_DEVELOPER_ID_CERT_P12_BASE64` | secret   | Apple team admin    |
| `APPLE_DEVELOPER_ID_CERT_PASSWORD`   | secret   | Apple team admin    |
| `APPLE_TEAM_ID`                      | secret   | Apple team admin    |
| `APPLE_NOTARY_KEY_P8_BASE64`         | secret   | App Store admin     |
| `APPLE_NOTARY_KEY_ID`                | secret   | App Store admin     |
| `APPLE_NOTARY_ISSUER_ID`             | secret   | App Store admin     |
| `TAP_APP_CLIENT_ID`                  | variable | GitHub organization |
| `TAP_APP_PRIVATE_KEY`                | secret   | GitHub organization |
| `HOMEBREW_TAP_TOKEN`                 | secret   | GitHub organization |

The values:

- `APPLE_DEVELOPER_ID_CERT_P12_BASE64`: the "Developer ID Application"
  certificate and its private key, as a `.p12` file, in `base64`.
  The Account Holder or an Admin of the Apple Developer team makes the
  certificate.
- `APPLE_DEVELOPER_ID_CERT_PASSWORD`: the password of the `.p12` file.
- `APPLE_TEAM_ID`: the `Team ID` of 10 characters, from the Membership page
  of the Apple Developer account.
- `APPLE_NOTARY_KEY_P8_BASE64`: an API key of `App Store Connect` with the
  access `Developer`, as the `.p8` file, in `base64`.
- `APPLE_NOTARY_KEY_ID`: the `Key ID` of this API key.
- `APPLE_NOTARY_ISSUER_ID`: the `Issuer ID` (a UUID) from the page of the
  API keys.
- `TAP_APP_CLIENT_ID`: the `Client ID` of a GitHub App that is installed only
  on `socketzero/homebrew-tap`. Give it access to read and write `Contents`
  and `Pull requests`.
- `TAP_APP_PRIVATE_KEY`: the private key (`.pem`) of this GitHub App.
- `HOMEBREW_TAP_TOKEN`: use this value only if there is no GitHub App. It is
  a token with limits (a "fine-grained" token) for `socketzero/homebrew-tap`
  only, with access to read and write `Contents` and `Pull requests`.

To get the `base64` text of a file, use `base64 -i cert.p12 | pbcopy`.
Then remove the local `.p12` and `.p8` files.

If `TAP_APP_CLIENT_ID` has a value, the workflow uses the GitHub App and
ignores `HOMEBREW_TAP_TOKEN`.

We recommend a tag ruleset on `v*`. Then only maintainers can make, move or
remove release tags.

## Notarization

Apple does the notarization of the two macOS binaries from one zip file
(`xcrun notarytool submit --wait`). You can attach a notarization ticket
only to an app bundle, a disk image or an installer package. You cannot
attach it to a bare binary. Thus, when a binary from the release runs for
the first time, Gatekeeper gets the ticket from the servers of Apple.

## How a user examines a release

You must have a new version of the [GitHub CLI](https://cli.github.com/), with
`gh attestation verify --source-ref`.

```sh
VERSION=0.2.0
# Or x86_64-apple-darwin, x86_64-unknown-linux-musl,
# or aarch64-unknown-linux-musl.
TARGET=aarch64-apple-darwin
ARCHIVE="socket0-tunnel-$VERSION-$TARGET.tar.gz"
SIGNER=socketzero/socket0-tunnel/.github/workflows/release.yml
gh release download "v$VERSION" -R socketzero/socket0-tunnel \
  -p "$ARCHIVE" -p SHA256SUMS

# 1. The checksum.
grep "  $ARCHIVE\$" SHA256SUMS | shasum -a 256 -c

# 2. The build provenance: release.yml built the archive from the tag.
gh attestation verify "$ARCHIVE" -R socketzero/socket0-tunnel \
  --signer-workflow "$SIGNER" --source-ref "refs/tags/v$VERSION"

# 3. The two SBOMs of the archive.
for p in https://cyclonedx.org/bom https://spdx.dev/Document/v2.3; do
  gh attestation verify "$ARCHIVE" -R socketzero/socket0-tunnel \
    --signer-workflow "$SIGNER" --source-ref "refs/tags/v$VERSION" \
    --predicate-type "$p"
done
```

On macOS, also examine the code signature:

```sh
tar -xzf "$ARCHIVE"
BIN="socket0-tunnel-$VERSION-$TARGET/socket0-tunnel"
codesign --verify --strict --verbose=2 "$BIN"
codesign -dvv "$BIN" 2>&1 | grep Authority
```

The first `Authority` line must be `Developer ID Application: ...`.

## Limits

- GitHub artifact attestations are available only for a public repository,
  or with GitHub Enterprise Cloud. While `socketzero/socket0-tunnel` is
  private, the attestation steps fail.
- The release files, and thus the Homebrew formula, are available only
  when the repository is public.
