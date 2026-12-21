#!/usr/bin/env python3
"""Write the Homebrew formula of socket0-tunnel for one released version.

The release workflow (.github/workflows/release.yml) runs this script and
writes its output to Formula/socket0-tunnel.rb in socketzero/homebrew-tap.

Input: the version, and the `sha256sum` output for the four release archives.
Output: the formula on stdout. If an archive is missing or a value is not
correct, the script stops with an error and writes no formula.
"""

import argparse
import re
import sys

NAME = "socket0-tunnel"
TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-musl",
    "x86_64-unknown-linux-musl",
)
SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
REPOSITORY = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$")
SUM_LINE = re.compile(r"^([0-9a-f]{64}) [ *](\S+)$")

TEMPLATE = """\
# This file is written by the release workflow of {repository}
# (scripts/homebrew-formula.py). Edits by hand are replaced at the next release.
class Socket0Tunnel < Formula
  desc "Route a Socket0 connection's calls through this machine"
  homepage "https://github.com/{repository}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{base}/{name}-{version}-aarch64-apple-darwin.tar.gz"
      sha256 "{aarch64-apple-darwin}"
    end
    on_intel do
      url "{base}/{name}-{version}-x86_64-apple-darwin.tar.gz"
      sha256 "{x86_64-apple-darwin}"
    end
  end

  on_linux do
    on_arm do
      url "{base}/{name}-{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "{aarch64-unknown-linux-musl}"
    end
    on_intel do
      url "{base}/{name}-{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "{x86_64-unknown-linux-musl}"
    end
  end

  def install
    bin.install "socket0-tunnel"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/socket0-tunnel --version")
  end
end
"""


def read_sums(path: str, version: str) -> dict:
    """Return {target: checksum} for the four archives in the file `path`."""
    found = {}
    with open(path, encoding="utf-8") as listing:
        for line in listing:
            match = SUM_LINE.match(line.rstrip("\n"))
            if not match:
                continue
            digest, filename = match.groups()
            for target in TARGETS:
                if filename == f"{NAME}-{version}-{target}.tar.gz":
                    found[target] = digest
    missing = [target for target in TARGETS if target not in found]
    if missing:
        sys.exit(f"error: no checksum for {', '.join(missing)} in {path}")
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True, help="released version, e.g. 0.1.0")
    parser.add_argument("--sums", required=True, help="sha256sum listing of the release archives")
    parser.add_argument("--repository", required=True, help="owner/name of the source repository")
    args = parser.parse_args()

    if not SEMVER.match(args.version):
        sys.exit(f"error: version {args.version!r} is not X.Y.Z; the tap carries stable versions only")
    if not REPOSITORY.match(args.repository):
        sys.exit(f"error: repository {args.repository!r} is not owner/name")

    values = read_sums(args.sums, args.version)
    values.update(
        name=NAME,
        version=args.version,
        repository=args.repository,
        base=f"https://github.com/{args.repository}/releases/download/v{args.version}",
    )
    sys.stdout.write(TEMPLATE.format_map(values))


if __name__ == "__main__":
    main()
