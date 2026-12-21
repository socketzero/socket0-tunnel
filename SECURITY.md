# Security policy

`socket0-tunnel` runs on a machine you control and makes HTTPS calls on behalf
of Socket0. A defect here can let a call reach a host it must not reach, or let
someone else act as your tunnel. Please report anything that looks wrong, even
if you are not sure it is exploitable.

## Reporting a vulnerability

Report privately through GitHub:
**<https://github.com/socketzero/socket0-tunnel/security/advisories/new>**

Do not open a public issue or pull request for a suspected vulnerability.

A useful report says:

- the commit or release, and the operating system and its version.
- what you expected and what happened.
- the smallest command, configuration or request that shows it.

Use synthetic keys and values only. Never put a real identity file, API key,
connect token or other credential in a report.

## Supported versions

Nothing is released yet. Fixes go to `main`. After the first release, only the
latest release gets security fixes. The agent is pre-1.0, so fixes are not
backported.

## Scope

In scope: everything this repository builds, which is the `socket0-tunnel`
command (`crates/cli`) and the library under it (`crates/core`).

The agent does not protect against the things below. They are therefore not
vulnerabilities in it.

- **The identity is the tunnel.** Anyone who holds the identity file
  (`~/.config/socket0-tunnel/identity.json`) or the value of
  `SOCKET0_TUNNEL_IDENTITY` can act as this tunnel until it is revoked in the
  Socket0 console. Only the owner of the file can read it. The agent does not
  defend against the root user, or against other programs that run as the same
  user. It does not use the keychain of the operating system yet.
- **The host policy is the only limit on which hosts it calls.** Socket0
  chooses the origin of each call. The agent refuses an origin that is not
  HTTPS on port 443. It also refuses an address that is not public, and it
  checks the addresses that the name resolves to. Without `--allow-host`, it
  calls any public HTTPS host. To limit it to the providers you use, name them
  with `--allow-host` (or `SOCKET0_TUNNEL_ALLOW_HOSTS`).
- **The machine sees the calls.** The agent makes each call itself. While a
  call runs, the request and the response are in its memory as plain text,
  with the credentials in them. Anyone who controls the machine can read them.
  The agent writes none of it to disk or to its logs. The logs carry host,
  method, status, byte counts and duration only.
- **Debug builds are not for production.** In a debug build,
  `--development-origin` turns off the host checks for one origin. Also,
  `--gateway` connects to a gateway that takes no connect token. Both are for
  local development. Release builds do not have these options.

A report is in scope and welcome when it shows that one of these limits leads
to something that the README says cannot happen. So is any way past the host
checks in a release build.
