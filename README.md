# socket0-tunnel

The Socket0 tunnel agent. It runs on a machine you control, keeps one outbound connection
to Socket0 open, and makes the HTTPS call to the provider for every connection you route
through it, so the provider sees your network's address.

It opens no listening port and needs only outbound TCP 443.

| Crate | What it is |
|---|---|
| `crates/core` | The agent's behaviour on every platform: the connection, the provider call, the host checks |
| `crates/cli` | The `socket0-tunnel` command |

Design: the Socket0 solution catalog, `product/tunnel` and ADRs 0049 to 0051.

## Use

```bash
socket0-tunnel login --name home     # prints a code and this machine's key fingerprint
socket0-tunnel run                   # connect and serve calls until stopped
socket0-tunnel status                # which tunnel this is, and whether Socket0 still accepts it
socket0-tunnel logout                # forget this machine's key
```

`login` makes a key on this machine and waits while a person approves the code in the Socket0
console, after checking the fingerprint there matches. The approval names a tenant; `login` shows
it and asks before joining, or pass `--tenant <id>` to accept only that one. The key is kept in
`~/.config/socket0-tunnel/identity.json`, readable by you only, or handed in whole through
`SOCKET0_TUNNEL_IDENTITY` so a container keeps nothing on disk.

`run --allow-host api.example.com` limits the agent to the hosts you name. Without it, it calls
any public HTTPS host on port 443 and never a private address.

Revoking a tunnel is done in the console. A revoked agent is disconnected and exits.

## Status

In development, not released. Works against a control plane and a relay running on one machine
(socket0-api `docs/tunnels.md`, "Try it on one machine"); nothing is deployed yet. Not built:
the menu bar app, keychain storage, enrolment on a machine with no browser nearby.

## Develop

```bash
cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked
RUST_LOG=socket0_tunnel_core=debug cargo run -p socket0-tunnel -- run   # logs one line per call served
cargo deny check                                                         # advisories, licences, sources (deny.toml)
```

## Security

Report a vulnerability privately, never in a public issue. See
[SECURITY.md](SECURITY.md), which also says what the agent does not protect
against.

Each pull request and each push to `main` runs CodeQL (Rust and the workflows)
and cargo-deny (RustSec advisories, licences, sources). OpenSSF Scorecard runs
on `main`. Dependabot keeps the crates and the pinned actions current.
`scripts/repo-settings.sh` holds the protection settings of the repository
([docs/repo-settings.md](docs/repo-settings.md)).

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
