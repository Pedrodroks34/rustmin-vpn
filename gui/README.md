# rustmin-gui

The desktop application of Rustmin VPN, written in Rust with [Slint](https://slint.dev).

It is a separate Cargo workspace with its own lockfile. It must not depend on the root crate. It talks to the daemon through a Unix socket and needs no privileges.

## Build and run

```sh
cd gui
cargo build --locked
cargo run --locked
```

The application looks for the socket in this order:

1. the path saved in Settings;
2. `RUSTMIN_SOCKET`;
3. `/run/rustmin-vpn/daemon.sock`;
4. `$XDG_RUNTIME_DIR/rustmin-vpn/daemon.sock`, only when the program is not installed under `/usr`.

Before it sends anything, it checks that the process behind the socket belongs to root, to your user or to the account `rustmin-vpn`.

## Layout

| Path | Contents |
|---|---|
| `src/backend/` | socket connection, messages, server check |
| `src/session.rs` | one state of the VPN, made from an answer of the daemon |
| `src/rows.rs`, `src/graph.rs`, `src/presenter.rs` | the list, the map, the numbers and the activity |
| `src/outcome.rs`, `src/labels.rs`, `src/service_text.rs` | the result of a command and the texts in two languages |
| `src/themes.rs`, `src/fonts.rs`, `src/motion.rs` | colours, sizes, fonts and animated images |
| `src/main.rs`, `src/window_tests.rs` | the controller of the window, and tests of the real window without a screen |
| `src/desktop.rs`, `src/tray.rs`, `src/notifications.rs`, `src/children.rs` | desktop integration and the programs that it starts |
| `src/preferences.rs` | the settings file |
| `ui/theme.slint`, `ui/widgets.slint` | design system: values and basic controls |
| `ui/full.slint`, `ui/compact.slint` and the other files in `ui/` | windows, pages and dialogs |
| `lang/` | translations |
| `tests/` | tests, including the message contract with the daemon |

The message contract is described in [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md). Build requirements and checks are in [docs/DEVELOPMENT.md](../docs/DEVELOPMENT.md).
