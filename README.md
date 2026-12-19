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

## Status

In development. `run` connects to a gateway and serves calls. Sign-in (`login`), `status`
and `logout` are not built yet.

## Develop

```bash
cargo test
cargo run -p socket0-tunnel -- run --gateway wss://…/connect/{tunnel}
```
