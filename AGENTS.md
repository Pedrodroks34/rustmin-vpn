# AGENTS.md

Guidance for AI agents and contributors who change this repository.

## Purpose

Rustmin VPN is an unofficial, native Linux client compatible with Radmin VPN, written in Rust. It is not affiliated with Famatech. The public name is exactly "Rustmin VPN". Technical names:

| Item | Name |
|---|---|
| Package and root crate | `rustmin-vpn` |
| Daemon and CLI | `rustmin` |
| GUI and its crate | `rustmin-gui` |
| Service, system user and group | `rustmin-vpn` |
| Socket | `/run/rustmin-vpn/daemon.sock` |
| State | `/var/lib/rustmin-vpn` |
| Interface | `rustmin0` |

These names are part of existing installations and of the access check. Do not rename them without a migration and an upgrade test.

## Where things are

- `src/`, `tests/`: daemon, CLI, library and integration tests.
- `gui/`: separate workspace with its own lockfile. It must not depend on the root crate.
- `fuzz/`: fuzz targets, separate workspace.
- `packaging/`: Arch, DEB and RPM packages, portable archive, systemd unit, desktop entry. All formats share `compile.sh` and `install-files.sh`.
- `docs/`: current documentation. Read the relevant file before a change: [architecture](docs/ARCHITECTURE.md), [protocol](docs/PROTOCOL.md), [security](docs/SECURITY.md), [development](docs/DEVELOPMENT.md).

The source is the reference for behaviour. Correct a document that disagrees with it.

## Hard rules

- Do not invent packet fields, ports, algorithms, key sizes, server addresses or address ranges. If a detail is unknown, say so and stop. Do not guess.
- Do not implement cryptography from scratch. Use maintained libraries. The small parts that the protocol forces on us are already in `src/crypto/`; do not extend them without evidence and review.
- Do not copy code from reference projects. Use them for ideas only and write original code.
- Do not use Wine, Windows drivers or another VPN product as a base or a dependency.
- Do not commit proprietary binaries, captures, memory dumps or code extracted from them.
- Do not write real credentials, tokens, identities, network names or addresses of people's devices in source, logs, fixtures, documents or packages.
- Do not claim compatibility that was not shown with the official client. Say how it was shown.
- Do not say that the cryptography or the login to the official service is secure or was audited by a specialist. It had a source review with AI assistance only.

## Security invariants

- An open transport is not authentication.
- Authentication alone does not allow forwarding. A peer also needs a current shared membership.
- The daemon enforces a revocation. Links close, queued frames are discarded, and old offers stay useless.
- A frame must carry the MAC and address of the peer that sent it. Frames of one peer never go to another peer.
- The GUI shows the state of the daemon. It never decides or invents authorization.
- Only root, the service account and the group `rustmin-vpn` may control the daemon. The clients check the server too.
- The service keeps one capability, `CAP_NET_ADMIN`, and its systemd protections. Do not weaken them.
- A power off by the user wins over every reconnect.
- Data from the network, the socket and files is untrusted. Check lengths before allocation and limit every queue, list and wait.

Keep the regression tests for these rules. Do not delete or weaken a test to make a change pass. If two tests cover the same thing, show it before you remove one.

## Code

- Names, comments, logs for developers and documents are in English. Exceptions: names that are part of the socket protocol or of existing files, and translations.
- Avoid comments that repeat the code. Keep short English comments for safety, cryptography, protocol facts and non-obvious reasons.
- `unwrap` and `expect` are for tests and for constants that cannot fail. Elsewhere, return an error.
- Do not hide missing work behind `Ok(())`. Return a clear error.
- Keep `unsafe` small, with a comment that says why it is sound, behind a safe function.
- Every task, thread, socket and interface needs an owner that ends it. Test start, stop and repeated cycles.
- Do not print secrets. Do not add `Debug` output of types that hold them.
- Follow `rustfmt`. Do not add clippy warnings.

## Compatibility

- Existing configuration, identity and GUI settings must keep working. Do not replace an unreadable file silently.
- Some socket names are Portuguese. They are a contract between daemon, CLI and GUI. Change all sides and the contract test together, or none.

## Build and test

```sh
scripts/check.sh
scripts/test-network.sh
```

- With plain `cargo test`, tests that need an interface return early and count as passed. Only `scripts/test-network.sh` runs them. Report what did not run.
- This repository has only tests that run from a clean clone. Tests with the official service, their tools, credentials and results per device stay in a private directory outside it. Do not add them here. `scripts/check_tree.py` refuses private files.
- Official tests use only an authorized test network and devices that you control.
- Never send malformed input, load tests or attacks to the official service or to other people's devices. Use local programs for that.
- Changes in packaging or in the unit need a package build and a test in a clean container.

## Dependencies

Add one only when it is needed. Check licence (compatible with GPL-3.0-only), maintenance, advisories and what it brings in. Keep all three lockfiles current. GitHub Actions stay pinned to a commit.

## Documentation

- Keep the eight files in `docs/` current. Do not add phase reports to the public tree.
- Separate confirmed, probable and unknown, and name the kind of evidence.
- Use short sentences and plain English. No marketing.
- Do not describe an open vulnerability in public. Follow [SECURITY.md](SECURITY.md).

## Working rules

- Prefer small changes that can be checked. Do not mix a rename, a move and a change of behaviour.
- Do not commit, push, publish, rewrite history or delete work of other people without an explicit request.
- Do not install packages, change system settings or stop services without permission.
- Build output, logs, archives and packages do not belong in the repository. Remove what you created.
- Report what you ran, what failed and what you did not test. A review by the author is not an independent review.
