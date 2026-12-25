# Development

Read [ARCHITECTURE.md](ARCHITECTURE.md) first. The rules for changes are in [CONTRIBUTING.md](../CONTRIBUTING.md) and `AGENTS.md`.

## Repository

| Path | Content |
|---|---|
| `src/` | root crate `rustmin-vpn`: library, daemon and CLI |
| `tests/` | integration tests of the root crate |
| `gui/` | separate workspace, crate `rustmin-gui`: Slint interface, its tests and translations |
| `fuzz/` | fuzz targets, a separate workspace |
| `packaging/` | Arch, DEB and RPM packages, portable archive, systemd unit, desktop entry |
| `scripts/` | tools for tests and for the list of dependencies |
| `assets/` | approved logos and icons: program, tray and `README`. The copies that the GUI builds in, still and animated, are in `gui/ui/brand/` |
| `docs/` | current documentation |

There are three `Cargo.lock` files: in the root, in `gui/` and in `fuzz/`.

## Requirements

- Linux and a stable Rust toolchain with `rustfmt` and `clippy`.
- A C compiler, `pkg-config` and the OpenSSL 3 headers for the root crate.
- The headers of fontconfig for the GUI. To open the window: libxkbcommon, EGL, and Wayland or X11.
- Python 3 for the packages and some scripts.

The names of the packages are in [INSTALLATION.md](INSTALLATION.md#build-a-package).

## Build

```sh
cargo build --locked
(cd gui && cargo build --locked)
```

The programs are `target/debug/rustmin` and `gui/target/debug/rustmin-gui`.

## Run without the package

Use a test configuration without a real interface:

```sh
cargo run -- config --generate /tmp/rustmin-test.toml
```

Set `mock_mode = true` in the section `[interface]`. Then start the daemon with its own socket:

```sh
mkdir -m 700 -p "$XDG_RUNTIME_DIR/radmin-dev"
export RUSTMIN_SOCKET="$XDG_RUNTIME_DIR/radmin-dev/daemon.sock"
cargo run -- --config /tmp/rustmin-test.toml start
```

In another terminal with the same `RUSTMIN_SOCKET`:

```sh
cargo run -- status
(cd gui && cargo run)
```

Mock mode replaces the interface only. If you turn the VPN on, the daemon still contacts the configured server. A real interface needs `CAP_NET_ADMIN`; the installed package is the easiest way to get it. Do not run the daemon as root on your desktop.

The commands `register`, `attach` and `join-session`, and `start --data-dir`, are for development only. They work without the service and use one official session inside the process. They read a network password from the environment (`RADMIN_TEST_PASSWORD`), where other programs of the same user can read it. They end a connection when the official service announces a removal, but not when a member is only left out of a later list. The installed service checks both. Use them only with a test network.

## Checks before a pull request

```sh
scripts/check.sh
scripts/test-network.sh
```

`check.sh` runs format, lint and tests for the daemon and the GUI, and checks the links in the documents. `test-network.sh` runs the TAP and NAT tests in temporary namespaces. It needs no root and does not change the network of the computer. It needs `ip`, `iptables`, `nft` and `/dev/net/tun`, and a system that allows unprivileged user namespaces.

A clippy warning is an error. `scripts/lint.sh` names the few exceptions, which are about the number of arguments and the size of types.

## Test groups

Every test in this repository runs from a clean clone, without an account, a password or another computer. The peers, the control service and the relay are local programs. No test contacts the official service.

| Command | Runs |
|---|---|
| `scripts/test.sh backend` | all tests of the root crate: `unit` and `integration` together |
| `scripts/test.sh unit` | the tests inside `src/` |
| `scripts/test.sh integration` | the programs in `tests/` |
| `scripts/test.sh security` | access, offers, revocation, message formats, handshake |
| `scripts/test.sh gui` | the GUI, with its real window but without a screen |
| `scripts/test.sh network` | real interfaces, NAT and several addresses, in namespaces. The same as `scripts/test-network.sh` |
| `scripts/test.sh packaging` | the versions of the package files and the migration script |
| `scripts/test.sh all` | everything above |

The file names in `tests/` say what they cover.

| Prefix | Covers | Needs |
|---|---|---|
| `protocol_`, `session_`, `broker_`, `relay_` | messages, control session, relay | nothing special |
| `ipc_`, `membership_`, `authorization_`, `security_` | socket access, networks, offers, revocation, security regressions | nothing special |
| `peer_`, `transport_`, `data_plane_`, `daemon_` | links between peers, frames, recovery | some need namespaces |
| `tap_`, `nat_` | real interfaces and address translation | namespaces: use `test-network.sh` |
| `performance_` | local measurements | an idle computer for useful numbers |

Important points:

- With plain `cargo test`, tests that need an interface return early and count as passed. Only `test-network.sh` shows that they ran.
- Three tests are `ignored` in a plain run. `open_tap_device_with_privileges` needs the right to open an interface, and `test-network.sh` runs it. `role_two_nats` and `acceptor_cli_fixture_two_nats` are one side of the test `nat_two_production`, which starts them itself.
- Tests with the official service need an authorized network, credentials and a second computer. They are not in this repository, and a change must not add them. [VALIDATION.md](VALIDATION.md) has their results.
- `scripts/check_tree.py` refuses tracked files that are private: credentials, identities, keys, captures, logs, build output, and addresses of a home network.
- Test malformed or hostile input only against local programs. Never against the official service or other people's devices.

## Continuous integration

| Workflow | Does |
|---|---|
| `ci.yml` | format, lint and tests of both workspaces, security tests, fuzz targets compiled, TAP and NAT tests, links, scripts and private files |
| `advisories.yml` | checks the three lockfiles against the RustSec database, weekly and when they change |
| `package.yml` | builds and checks the four packages, for inspection. Started by hand, by `release.yml`, and by a pull request that changes the packaging, the icons or a lockfile |
| `release.yml` | started by hand on a tag. Runs the tests, builds the packages and prepares a draft with the text of `.github/release-notes.md`. It needs the approval of the environment `release` |

No workflow publishes a release: a person reads the draft, adds the signature and publishes it. No workflow uses a password or a signing key, and none contacts the official service.

## Fuzzing

The targets are in `fuzz/fuzz_targets`. They need `cargo-fuzz` and a nightly toolchain:

```sh
cargo +nightly fuzz run control_message -- -max_total_time=60
```

Turn every crash into a normal regression test.

## Conventions

- Names, comments and documents are in English. The exceptions are the compatibility names of the socket protocol and of existing files, and the Portuguese translation.
- Use comments only for safety, cryptography and protocol details that the code cannot show.
- `unwrap` and `expect` are for tests and for constants that cannot fail. Handle other errors.
- Every `unsafe` block needs a short reason and a small safe wrapper.
- Data from the network, the socket or a file is untrusted. Check lengths before you allocate memory. Give queues and lists a limit.
- Do not add a dependency without a need. Look at its licence, its maintenance and what it brings in. Do not implement cryptography from scratch.

## GUI

- The files in `gui/ui/` describe the interface. The Rust code in `gui/src/` gives it data.
- The GUI must not invent a state. It shows what the daemon reports. A number that is not known is a dash, not a zero.
- Colours, sizes and distances come from `gui/ui/theme.slint`. A theme is a palette and a `Shape` in `gui/src/themes.rs`. All themes use the same components. Tests check the contrast and the size of the targets.
- `scripts/gui_smoke.sh` shows the real window with the real daemon in a virtual display, with the VPN off. `scripts/gui_enet_smoke.sh` does the same with a broker and a peer inside a test, up to an authenticated connection. They read the text of the window, so they need Xvfb, xdotool, ImageMagick and tesseract. They are not part of `check.sh`.
- `gui/src/window_tests.rs` opens the real window without a screen, clicks and types in it, and checks which commands it would send. These tests need the names of the Slint elements, which only a build without `--release` has. With `--release` they are not compiled.
- Texts use `@tr` in English. The Portuguese translation is in `gui/lang/pt_BR`.
- The service answers in English. When you add or change an answer or an error of the service, change its line in `gui/src/service_text_pt.tsv` too: the English text, a tab, the Portuguese text, with `{}` for each variable part, in the same order. The test `service_texts` finds a missing or an old line. Errors of the decoders of messages and packets have no line and stay in English. The window shows a part without a line as it is.

## Packages

The commands for each distribution are in [INSTALLATION.md](INSTALLATION.md#build-a-package). All formats use the same three scripts, so they cannot differ in content:

| Script in `packaging/` | Does |
|---|---|
| `make-source.sh` | packs a fixed list of paths. Extend the list if the build needs a new directory |
| `compile.sh` | builds both programs without paths of your computer inside, and writes the notices of the third-party code |
| `install-files.sh` | the list of installed files, with names and modes |
| `build.sh` | runs the steps for one format. Everything goes to `target/dist` |
| `verify.py` | checks a finished package |

`build.sh` always builds from the packed source, in a temporary directory. It includes local changes that are not committed.

A program needs the C library of the system that built it, or a newer one. Build the DEB and the portable archive on Debian 12, and the RPM on the oldest Fedora that you support. A virtual machine or a container of that distribution is enough for the build, but not for the test of the service.

### Version

The version is in both `Cargo.toml` files. The revision of the packages is `pkgrel` in `packaging/arch/PKGBUILD`. `packaging/debian/changelog` and `packaging/rpm/rustmin-vpn.spec` repeat both. Increase the revision when a package changes and the version does not. This command fails if they differ:

```sh
packaging/build.sh version
```

### Release candidate

1. Run `scripts/check.sh` and `scripts/test-network.sh`.
2. Build each format on its distribution, and collect the results in one `target/dist`.
3. Check the packages. The command fails on a missing or unexpected file, a wrong owner or mode, a private path or key, or a C library that is too new:

   ```sh
   packaging/build.sh verify
   ```

4. Write the list of dependencies and the checksums:

   ```sh
   python3 scripts/generate_sbom.py Cargo.toml target/dist/rustmin.cdx.json
   python3 scripts/generate_sbom.py gui/Cargo.toml target/dist/rustmin-gui.cdx.json
   packaging/build.sh checksums
   ```

5. Install, update and remove each package in a clean virtual machine. Record the results in [VALIDATION.md](VALIDATION.md).

### Signature

The project has no signing key yet, so no package is signed. Never call a package signed without a signature that you checked. When a maintainer has a key, its private part stays outside the repository and outside the workflows. This signs the list of checksums and checks the result:

```sh
packaging/build.sh sign <key id>
```

A user then checks both, with a public key from a source that they trust:

```sh
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

### Rules

- After a change to `packaging/arch/rustmin-vpn.install`, run `scripts/test-package-migration.sh`.
- No package starts or enables the service. An update restarts a running service. A removal stops it and keeps the data of the user.
- Build a published Arch package in a clean chroot. Its `.BUILDINFO` lists every package of the computer that built it.
- Do not commit an archive or a package.

The technical names of the package, service, group, socket and state files are part of the compatibility of existing installations. The access check depends on the account name. Do not rename them without a migration plan.
