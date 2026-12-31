<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logos/logo-light.svg">
    <img src="assets/logos/logo.svg" alt="Rustmin VPN" width="360">
  </picture>
</p>

[![Release](https://img.shields.io/github/v/release/Pedrodroks34/rustmin-vpn?label=release)](https://github.com/Pedrodroks34/rustmin-vpn/releases/latest)
[![CI](https://github.com/Pedrodroks34/rustmin-vpn/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Pedrodroks34/rustmin-vpn/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/github/license/Pedrodroks34/rustmin-vpn?label=license)](LICENSE)

**English** | [Português](README.pt-BR.md)

# Rustmin VPN

An unofficial, native Linux client compatible with Radmin VPN, written in Rust.

Rustmin VPN is an independent project. It is not made, endorsed or supported by Famatech. Radmin VPN is a product of Famatech. Its name is used here only to describe compatibility.

## Status

1.2.0 is the current version. The [changelog](CHANGELOG.md) says what changed. The packages are on the [release page](https://github.com/Pedrodroks34/rustmin-vpn/releases), or you can build them from source.

The version number is not a promise of security or of long-term stability. **No independent person has audited the program.** The cryptography had a source review with AI assistance only, and no run of several hours was made with these programs.

It works with the official service and the official Windows client in the tests described in [Validation](docs/VALIDATION.md). Read the [known limitations](#known-limitations) before you use it.

## What works

These functions were confirmed with the official service and the official Windows client:

- log in, join and leave networks, also more than one at the same time;
- direct connections over TCP and over UDP with ENET;
- connections through the relay of the official service;
- IPv4 and IPv6 traffic through a virtual network interface;
- the chat of each network and private chats, with replies, changes and deletions;
- administration of a network: accept requests to join, remove, mute and promote members, change the settings and the password.

The program also has:

- a search of public networks. It works with the official service;
- a [firewall for the VPN](docs/USER_GUIDE.md#network-firewall), for IPv4 and IPv6. In a new installation the members of your networks cannot open connections to your computer until you allow it;
- a background service that runs without root and with a single system capability;
- a graphical interface with a Full and a Compact mode, a tray icon and seven themes;
- a command line for basic control;
- automatic recovery after a lost connection. It was tested with simulated failures and with restarts of the service and of the official Windows client.

## Screenshots

![Full mode with the list of networks and the details of a peer](docs/images/full-mode.png)

![Compact mode with the list of networks](docs/images/compact-mode.png)

## Supported environment

| Item | Tested |
|---|---|
| Processor | x86_64. There are packages for arm64 (aarch64) too, not yet used on a real desktop |
| System | Arch Linux, CachyOS, Debian 12 and 13, Ubuntu 24.04 and 26.04, Fedora 44 and 45, all with systemd |
| Desktop | KDE Plasma and GNOME on Wayland, and Xfce on X11. Other desktops, Wayland compositors and window managers were not tested |
| Interface language | English (default) and Brazilian Portuguese |

[Validation](docs/VALIDATION.md#distributions) says what was tested on each system.

## Installation

The [release page](https://github.com/Pedrodroks34/rustmin-vpn/releases) has packages for Arch Linux, Debian, Ubuntu and Fedora, and a portable archive for other systems with systemd. For example, on Debian or Ubuntu, in the directory of the download:

```sh
sha256sum --ignore-missing -c SHA256SUMS
sudo apt install ./rustmin-vpn_*_amd64.deb
```

You can also [build a package](docs/INSTALLATION.md#build-a-package) yourself.

The commands are `rustmin` and `rustmin-gui`. See [Installation](docs/INSTALLATION.md) for the other systems, requirements, updates, removal, and the change from the older package `radmin-vpn-linux`.

## Quick start

1. Give your user access: `sudo usermod -aG rustmin-vpn "$USER"`. Then log out and in again.
2. Start the service: `sudo systemctl start rustmin-vpn.service`
3. Open Rustmin VPN from the application menu.
4. Turn the VPN on, choose **Join**, and type the name and password.
5. The members that are online connect by themselves.
6. If you host a game or share something, open its ports in **Settings**, **Network firewall**.

The interface starts in English. To change it, open **Settings** and then **Interface language**.

If the service fails five times in a minute, systemd stops trying. See [Troubleshooting](docs/TROUBLESHOOTING.md#the-service-does-not-start).

## Known limitations

- **The cryptography and the login to the official service had a source review with AI assistance only. No human cryptographer has reviewed them.** The protocol also has [known weaknesses](docs/SECURITY.md#known-limits) that this client cannot remove.
- There is no kill switch. When the VPN goes down, programs may use another network path.
- Network passwords are kept in memory only. You need them only to join a network.
- UFW and firewalld also filter the VPN, and this program never changes them. When one of them is active, the settings show the command that lets the VPN through. This was tested with UFW, not with firewalld.
- The report of a chat message was tested with a simulated server only, because a test report would go to the people who check real ones.
- One IPv6 ping got no answer right after a member was accepted. It did not happen again, and the cause is not known.
- A public network was found and listed, but not used with traffic.
- These functions of the official client are missing: remote control with Radmin Viewer and Server, proxy, automatic updates, and the sign that somebody is typing.
- Games and other programs are mostly untested.
- No run of several hours was made with these programs. The longest recorded run, with an older package, took about three hours over direct TCP only.
- The packages are not signed. `SHA256SUMS` finds a damaged download, but does not prove who made it.

## Documentation

| Document | Content |
|---|---|
| [User guide](docs/USER_GUIDE.md) | daily use |
| [Installation](docs/INSTALLATION.md) | build, install, update, remove |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | common problems |
| [Architecture](docs/ARCHITECTURE.md) | how the parts work together |
| [Protocol](docs/PROTOCOL.md) | what is known about the network protocol |
| [Security model](docs/SECURITY.md) | threat model, rules and limits |
| [Validation](docs/VALIDATION.md) | what was tested and what was not |
| [Development](docs/DEVELOPMENT.md) | build, tests and conventions |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). For questions, see [SUPPORT.md](SUPPORT.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

Do not report a vulnerability in a public issue. Follow the [security policy](SECURITY.md).

## Licence

GPL-3.0-only. The file `LICENSE` has the text. The programs contain Rust crates of other authors, for example [Slint](https://slint.dev), which is used under the GPL. Each package has the list with their licences in `THIRD_PARTY_LICENSES.txt`.

Parts of the source come from an earlier version of this project under the MIT License. The file `NOTICE` has that text and must stay with every copy.

## Disclaimer

The program comes without any warranty. The official service can change at any time, and the client may then stop working. You are responsible for respecting the terms of the services you use and the law where you live.
