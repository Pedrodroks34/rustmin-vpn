# Validation

This document says what was tested, where, and what was not. The results were recorded in December 2026. They are results of the project itself, not of an independent laboratory.

Several packages were used, and every result names its version. The first official results come from `radmin-vpn-linux` 0.1.0-7, before the change of names. Each version has its own section at the end. A package cannot contain the results of its own last test.

A result in one environment proves nothing about another:

- **Local:** this program on both sides, or a simulated service, in isolated network namespaces.
- **Container:** the real package under systemd, without a network.
- **Official:** the installed package, the official service, and the official Windows client in a virtual machine.

## Status of the features

| Feature | Status |
|---|---|
| Login, join and leave with the official service | implemented, confirmed officially |
| Direct TCP, UDP with ENET, and relay to the official Windows client | implemented, confirmed officially |
| Use of two networks at the same time | implemented, confirmed officially |
| Create and delete a network, last administrator rule | implemented, confirmed officially with an earlier version |
| First registration of a new device | implemented. Not repeated officially with the current daemon |
| Links across the internet, through NAT | UDP with ENET confirmed officially with earlier versions. The current version was tested locally across two NATs |
| Full and Compact mode, seven themes in light and dark, Portuguese and English | implemented. The window of 0.1.0-23 was checked in private Wayland and X11 sessions with a simulated service. 0.1.0-23 to 0.1.0-25 were used with the official service and one Windows client: see below |
| Chat of a network and private chat, with replies, changes, deletions, mute and block | implemented, confirmed officially with the source of 1.2.0 |
| Report of a chat message | implemented. Tested with a simulated service only |
| LAN discovery through broadcast and multicast | one official test with one game |
| Recovery after a lost connection to the service, and after the interface was deleted | implemented, confirmed officially |
| Networks and connections restored after a restart of the service, without a password | implemented, confirmed officially |
| Automatic connections, choice of the transport, change from the relay to a direct path | implemented, confirmed officially with one peer |
| Connection between two copies of this client through the official relay | implemented, confirmed officially with 0.1.0-31: 12 of 12 pings, and 2 MB in each direction with the same SHA-256 |
| Suspend and resume | one official test. The Windows computer was a virtual machine on the same computer and slept too |
| VPN after a reboot of the computer, before the login of the user and without the GUI | one official test |
| Change of the physical network | not tested |
| IPv6 inside the VPN | implemented, confirmed officially with the source of 1.2.0 |
| Firewall of the virtual interface | implemented, confirmed officially with the source of 1.2.0. Tested together with an active UFW, not with firewalld: see [1.2.0](#120) |
| Join without a password, administration of members and networks | implemented, confirmed officially with the source of 1.2.0 |
| Search of public networks | implemented, confirmed with the official service |
| Kill switch | not supported |

## Official interoperability

The Linux computer and the virtual machine with the official Windows client (service 2.1.4952.2) were on the same local network. The traffic was an echo test with two TCP and two UDP flows. Every reply was compared with its request.

| Transport | TCP replies | UDP replies | Median delay |
|---|---|---|---|
| Direct UDP with ENET | 3600 of 3600 | 3600 of 3600 | 1.4 ms (TCP), 2.0 ms (UDP) |
| Direct TCP | 2400 of 2400 | 2400 of 2400 | 0.8 ms |
| Relay | 1964 of 1964 | 2400 of 2400 | 58 ms |

In another test, the client left one of two shared networks while traffic was running. The service confirmed it, the traffic continued over the other network, and no reply was lost.

For the relay test, the direct path was blocked on purpose.

A longer run over direct TCP took about three hours. It was first planned for six hours and was shortened. 439,994 of 439,996 TCP replies arrived. For UDP, 439,921 of 440,000 replies arrived in time, 78 arrived late and one was not seen. The median delay was about 1 ms and the longest was 905 ms, once, for a reason that was not found. The link was not lost, the service did not restart and its memory did not grow.

The connection to the official service was also blocked for 200 seconds. The traffic with the peer continued without a lost reply, and the session was back 25 seconds after the block ended. After the client left the last shared network, no frame passed in either direction.

With `rustmin-vpn` 0.1.0-10, started from the menu of KDE Plasma, one network was joined and traffic ran for three minutes over direct TCP. All 7200 TCP and 7200 UDP replies arrived, with a median delay of 0.9 ms. The window was closed and opened again, and changed between the Full and Compact modes. The link stayed up. After the client left the network, the interface was removed and no more traffic passed. For this test the sockets were bound to `rustmin0`, because another program on the computer uses the same address range.

### Automatic connections and recovery

With `rustmin-vpn` 0.1.0-14, the same local network, the same version of the Windows service, and traffic with one peer. Each run had two TCP and two UDP flows. The table gives the replies of each flow.

| Check | Time until the link was ready | TCP replies | UDP replies | Median delay |
|---|---|---|---|---|
| Automatic mode, direct TCP was used | already up | 900 of 900 | 900 of 900 | 1.0 ms |
| Direct TCP chosen | already up | 900 of 900 | 900 of 900 | 1.0 ms |
| ENET chosen | 1.4 s | 900 of 900 | 900 of 900 | 1.6 ms (TCP), 2.3 ms (UDP) |
| Relay chosen | 2.2 s | 212 of 212 | 900 of 900 | 211 ms |
| Restart of the service, no password | 2.8 s | 600 of 600 | 600 of 600 | 1.1 ms |
| Official servers blocked for 60 s | the link stayed up | 600 of 600 | 600 of 600 | 1.1 ms |
| Interface deleted by another program | 3.6 s | 600 of 600 | 600 of 600 | 1.1 ms |

In the last three rows, the traffic ran after the event. The delay over the relay depends on the server that the service chooses. It was 58 ms in the runs with 0.1.0-7 and 0.1.0-12.

**From the relay to a direct path.** The direct paths were blocked for this service only, so the automatic mode ended on the relay. Then they were free again. The client changed to direct TCP by itself after 38.7 s with 0.1.0-13 and after 33.3 s with 0.1.0-14, while traffic was running. In each of the two runs, all 1200 TCP replies and 1198 of 1200 UDP replies of each flow arrived. The longest delay was about 270 ms.

These tests showed three defects, which are corrected. Up to 0.1.0-12, a link over the relay never went back to a direct path. With 0.1.0-13, a change of the transport by the user could stop the direct attempts for 10 minutes. Up to 0.1.0-14, `rustmin leave` could not leave a network by its name.

**Suspend.** With 0.1.0-15, the computer slept for 127 seconds with one peer connected. After it woke up, the login was back after 7.5 seconds and the connection to the peer after 16 seconds, over ENET, without a password. Then all 600 TCP and 600 UDP replies of each flow arrived. The Windows computer was a virtual machine on the same computer, so it slept at the same time. A suspend of only one side was not tested.

**Reboot.** With 0.1.0-15 and the service enabled at boot, the computer was started again one time. The service started, turned the VPN on, and was logged in after 1.6 seconds, 45 seconds before the desktop of the user appeared. The network came back without a password. The virtual machine with Windows was started later. It was connected 19 seconds after its start, before the GUI was opened. Then all 600 TCP and 600 UDP replies of each flow arrived. The device then left the network with `rustmin leave`: there were replies before it and none after.

**Leaving.** The corrected command left the only shared network while traffic was running. The service confirmed it. 264 replies of each flow arrived before it, and none after it.

## Games and applications

One game was tested, with an earlier version of this client: Minecraft Java Edition 1.16.5. A Linux guest found the world of a Windows host in the list of local games and played for about 12 minutes. The link used UDP with ENET over the internet. The delay had peaks, and some frames were dropped when the queue was full, but the game went on. A direct connection by address was refused by the login check of the game. This is not a claim about other games.

## Automated tests

| Group | Result |
|---|---|
| Library | 608 passed, 2 ignored |
| Library and 58 test programs | 817 passed, 3 ignored |
| The same tests that need an interface, in isolated namespaces | 28 programs, none skipped |
| GUI, in a build for debugging | 228 passed. 39 of them drive the real window without a screen |
| Fuzzing, 12 targets | no crash in the recorded campaigns. The targets were compiled again for 0.1.0-35, not run again |
| Known vulnerabilities in dependencies | none reported on 30 December 2026. Seven packages below the GUI toolkit are marked as no longer maintained, and two versions were withdrawn by their authors. The toolkit needs them |

Every test in this repository runs from a clean copy. Nothing needs the official service, a password or a private file. With plain `cargo test`, the tests that need an interface stop early and count as passed. `scripts/test-network.sh` runs them and fails if one is skipped. Three tests are ignored by default:

- 1 opens a real interface and needs the right to do so. `scripts/test-network.sh` runs it in an isolated namespace.
- 2 are one side of a test with two routers. The test itself starts them, so they do run.

The tests with the official client and the official service are not in this repository, because they need private devices and an authorized network. Their results are in this document.

The workflows `ci.yml` and `package.yml` and the check of the lockfiles ran on GitHub for the first time on 25 December 2026 (UTC), in a private copy of this tree. Three tests failed in the first runs, and each time the fault was in the test, not in the program: one needs a user namespace, which Ubuntu blocks by default, one read a file before it was filled, and one measured a queue while another thread emptied it. After the corrections, every job passed. Of `release.yml`, only the steps that collect and check the files ran. It has not made a draft yet.

## Package

In a clean container of an Arch-based distribution: installation, start, access of a group member, refusal of another user, 300 power cycles, 20,000 malformed local clients, 25 restarts, removal, the change from `radmin-vpn-linux` 0.1.0-7 to `rustmin-vpn` 0.1.0-10, and the way back. The device identity and the access of the group members were kept. The service had only `CAP_NET_ADMIN`.

With 0.1.0-11 in the same container: the update from 0.1.0-10, the VPN restored after a restart and after a crash of the service, a power off that stays off, a damaged state file, the old interface name in the configuration, refusal of another user, and 25 power cycles. 21 of 22 checks passed. The daemon did not notice that another program had deleted the interface. 0.1.0-12 corrects this: the same checks and the deletion of the interface, three times, gave 29 of 29 passed.

With 0.1.0-18: the same checks, the change of the socket from `gui.sock` to `daemon.sock` in an update from 0.1.0-13, and the answer of `rustmin leave` while there is no session, the English help of every command and the refusal of the old command names. A first run with other sources failed once: the daemon did not notice a deleted interface. The kernel can wake the reader just before it detaches the interface, and no other event follows. A test program on two processors showed it in 66 of 1920 deletions before the correction and in none of 1920 after it. An idle reader now also looks once per second. 35 of 35 passed. The same checks passed with 0.1.0-19 and 0.1.0-23 to 0.1.0-26, also in an update from 0.1.0-13.

## Window

Checked with the window of 0.1.0-23 or the version just before it, a simulated service and invented members, in private sessions (KWin on Wayland, and a virtual X11 display). These results say nothing about the official service.

- Pictures of every main screen in the seven themes, light and dark, in both languages, and at a real scale of 1.5 on Wayland. The contrast of texts and controls is computed by the tests.
- Keyboard and the properties for screen readers. No real screen reader was used.
- Parts of the desktop that do not answer: the tray, the notifications and the search for fonts. The window opens and ends anyway. A panel that starts after the window gets the icon within about 30 seconds.
- Use of the processor, in percent of one core, with the interval of measurements that the program starts with: 0.02 with the VPN off, 2.9 while it connects, 0.2 to 0.3 with 10 members, about 0.5 with 250 members and 0.13 when hidden. About 39 MB of private memory. The window opens in about 0.17 seconds.

### The window with the official service

On 24 December 2026, with the installed 0.1.0-23 and the official Windows client in a virtual machine on the same computer. The operations were done with mouse and keyboard in the window.

- Turning on, the login after 1.5 seconds, joining a network, the list of members, and turning off. The VPN stayed off after a restart of the service.
- Disconnecting and connecting the Windows computer. A connection that Windows started after a restart of its service came up after about 5 seconds, over ENET.
- TCP, ENET, the relay and the automatic choice. The window showed each change. The latency in the window was the same as the delay of the traffic: 2.3 and 2.4 ms over ENET, 58 ms over the relay.
- Traffic with two TCP and two UDP flows on each type: every reply arrived, 300 to 900 for each flow. Windows also opened connections to this computer, 100 of 100 answers over TCP and over UDP.
- The window was closed and killed during traffic, and nothing was lost.
- The official servers were blocked for 38 seconds. The direct connection went on, and the window said that it was reconnecting to the server.
- After a restart of the service, and after turning the VPN off and on, the Windows computer was connected again within 2.2 seconds, without a password.

This run showed two errors of the window. The failure of a measurement stayed on the screen for the next connection, and a frequent failure had a text that only developers understand. 0.1.0-24 corrects both.

A shorter run with the installed 0.1.0-24 showed the corrections. It also showed a limit: while the connection was one that Windows had started, the change to another type did not work, five times out of five. The old connection stayed. After disconnecting and connecting again, each change took less than one second. The window of 0.1.0-25 says this. This was checked with the official client in a run of two minutes.

Leaving, creating and deleting a network were **not** tested with this window and the official service.

## Distributions

In December 2026, with virtual machines made from the official cloud images, all on x86_64. Each one had its own kernel, systemd and virtual interface, and used the official service. The device was already a member of the test network, so no run covered the first registration or the first join.

| System | Package | Kernel | systemd | C library |
|---|---|---|---|---|
| Debian 12 | DEB | 6.1 | 252 | 2.36 |
| Debian 13 | DEB | 6.12 | 257 | 2.41 |
| Debian 13 | portable archive | 6.12 | 257 | 2.41 |
| Ubuntu 24.04 | DEB | 6.8 | 255 | 2.39 |
| Ubuntu 26.04 | DEB | 7.0 | 259 | 2.43 |
| Fedora 44, SELinux on | RPM | 6.19 | 259 | 2.43 |
| Fedora 45, SELinux on | RPM | 7.2 | 262 | 2.44 |
| Arch Linux | Arch package | 7.3 | 262 | 2.44 |

Each run installed 0.1.0-31, updated it to 0.1.0-32 and did this, in this order:

- Installation, with the dependencies from the distribution. The service did not start by itself.
- The service as its own account with `CAP_NET_ADMIN` only, the socket with mode 0660, access for a member of the group, and refusal for another user.
- Login, the virtual interface, a connection to the official Windows client over direct TCP, 20 pings, and 20 MB in each direction with the same SHA-256 on both computers.
- An update from the revision before it while the VPN was on. Identity, configuration, settings of the window and start at boot were kept, and the connection came back. The new window opened on a virtual X11 screen.
- The same traffic with the new version, over direct TCP and over ENET. The type of the connection was read before and after each transfer.
- Failures: a killed service, a dead socket and an ordinary file at the path of the socket, an invalid configuration, a blocked network at the start, and an update that was killed after it replaced the first program. The repair in [Installation](INSTALLATION.md#update) worked each time.
- A reboot of the machine. The VPN and the connection came back by themselves.
- Removal, a new installation with the same device identity, and complete removal.

Earlier runs had failures on most of these systems. All but one were errors of the test, for example a test server that was not ready. The other one was real: after a killed update, `pacman` did not accept the package again. [Installation](INSTALLATION.md#update) now has a repair that works. Each run had about 70 checks. In the last complete run of each system all of them passed.

These runs found errors that are corrected: the system call filter stopped a version of the service, an interrupted installation of the archive left a copy, the window told a new member of the group that the service was busy, two copies of this client could not connect through the relay, and the packages for Arch Linux and Fedora did not ask for a font, so on a system without one the window had no text. A killed `rpm` leaves temporary files. That is how `rpm` works, and [Installation](INSTALLATION.md#update) says how to delete them.

Desktops, with 0.1.0-31 and the window started from its menu entry:

| Desktop | System | Result |
|---|---|---|
| KDE Plasma 6.8, Wayland | Arch Linux | window, tray icon, taskbar entry with the right icon |
| GNOME 50, Wayland | Ubuntu 26.04 | window, dock entry with the right icon. No tray icon |
| Xfce 4.20, X11 | Debian 13 | window, tray icon, taskbar entry with the right icon |

On each one: the window before the service runs, for a user without access, and connected to the official Windows client. A second start showed the first window again. The window came back by itself after a restart of the service.

## Later packages

The programs in 0.1.0-31, 0.1.0-32 and 0.1.0-34 are the same files. The build of each format gave the same SHA-256, except the RPM: Fedora writes the revision into each program, so one byte is different. Between these packages the scripts of the portable archive, the font dependency, documents, the CI and the signing step changed.

- With 0.1.0-31, two copies of this client connected through the official relay. The one with 0.1.0-31 accepted the connection, and the other one, with 0.1.0-26, started it.
- 0.1.0-26 ran for 31 minutes with the official Windows client over TCP, ENET and the relay, with a restart of the service on each side. 84 of 84 transfers had the right SHA-256, 1.2 GB in all. The connection was back after 2.8 and 3.0 seconds.
- 0.1.0-34 ran for 64 minutes in the same way. 176 of 176 transfers had the right SHA-256, 3.1 GB in all. The connection was back after 2.6 and 2.9 seconds. 105 MB over ENET took 5.4 seconds to Linux and 3.5 seconds to Windows. 13 of 804 pings over ENET had no answer, all of them while a transfer to Windows ran at full speed. A reboot of the Linux computer was also tested, and the VPN came back by itself.
- 0.1.0-35 changes the programs: fragments of an overtaken ENet message are freed at once, debug output hides secrets, and code that nothing used is gone.
- 0.1.0-36 changes documents only. 0.1.0-37 adds the file `NOTICE` with a licence notice. 1.0.0-1 changes the version number, the address of the project, licence notices and documents. Packages of 1.0.0-1 with the same programs, but older texts, were tested with the official service on 24 December 2026: installation, update from 0.1.0-37, a transfer in each direction with the Windows client over TCP and ENET, reboot, removal and deletion of all data. The DEB and the portable archive ran on Debian 13, the RPM on Fedora 44 and the Arch package on Arch Linux. 292 checks, none failed.

These results are from the installed 0.1.0-35 with the official service and the official Windows client 2.1.4952.2, on 24 December 2026. The Windows computer was a virtual machine on the same computer.

- **Connections:** direct ENET, direct TCP, relay, the automatic mode, and an ENET connection that the Windows client started. Captured packets showed the kind of every connection. For each one, all TCP and UDP messages of a test program were answered, and one file in each direction had the right SHA-256. In an earlier run of the same check, one of 600 UDP messages over the relay got no answer. The window showed the same kind as the service.
- **Speed:** three transfers of 105 MB in each direction over ENET, two over TCP, and one of 2 MB over the relay. All 12 had the right SHA-256. Middle values:

  | Connection | To Linux | To Windows | Processor of the service |
  |---|---|---|---|
  | ENET | 174 Mbit/s | 153 Mbit/s | 36 to 54 % of one core |
  | TCP | 381 Mbit/s | 941 Mbit/s | 31 to 38 % of one core |
  | Relay | 10 Mbit/s | 23 Mbit/s | 2 to 4 % of one core |

  The service used 20 MB of memory and the window 188 MB. Both ends were on one computer, so the direct values say nothing about a real distance.
- **Recovery:** 13 situations, each with a transfer in both directions after it: no control server for 40 seconds, no network for the service and no cable at the Windows computer for 80 seconds each, the interface set down, restart and crash of the service and of the window, the window opened before the service, a disconnect by the user, a restart of the Windows service, blocked direct paths, and power off and on. The connection came back every time without a password. After a restart of one side it took 2 to 3 seconds, and after 80 seconds without a network up to 22 seconds. A connection without any traffic counts as lost after about 65 seconds.
- **From the relay to a direct path:** after 42 seconds. In one run the client stayed on the relay for the 4 minutes of the check, because two direct connections had just broken within their first minute. The client then waits 10 minutes, as [Architecture](ARCHITECTURE.md) says.
- **Packages:** installation, update from 0.1.0-34, a transfer in each direction with the Windows client over TCP and ENET, reboot, removal and deletion of all data on Debian 12 and 13, Ubuntu 24.04 and 26.04, Fedora 44 and 45 and Arch Linux, and the portable archive on Debian 13. 582 checks, none failed.

No run of several hours was made with these programs. A run of five hours was planned and not made.

## 1.0.1

1.0.1 has the change of the device name, a better message for a session without the group, and newer versions of many libraries. It was not tested with the official Windows client. The programs below were built from its source before the version number changed.

**Name of the device.** One program changed the name of one test device on the official service, with another test device in the same network. Both ran this client, with a simulated network interface. The name was changed in the window and set back with `rustmin rename`. Each time the other device showed the new name within seconds, without a new login. A name with an accent and a symbol was also accepted, in a test program. Before that, two logins with another name did not change the name for the other device. The official Windows client was not used in this check.

## 1.1.0

1.1.0 has the chat and the packages for arm64. It was not tested with the official Windows client. The programs below were built from its source before the version number changed.

**Chat.** Two test devices with this client, a simulated network interface and the official service. One used the window, the other `rustmin chat`. Checked: a text in both directions in the chat of a network and in a private chat, the mark for new messages, earlier messages, a quote, a change and a deletion made with a test program, and a text with accents. The test messages were deleted afterwards. Not checked: the official Windows client, a chat with more than 100 messages from the official service, and the answers for a muted member or during maintenance. The last ones and the loading in parts were tested with a local server.

**arm64.** The programs were compiled on x86_64 for Debian 12 on arm64, and ran there in the emulator of QEMU for single programs, on the kernel of the x86_64 computer. The workflows on GitHub then ran the same tests and built the packages on virtual machines with an arm64 processor.

- All tests of the library, the 58 test programs and the GUI passed, with the ones that need an interface or NAT. In the first run, 14 tests in 6 programs failed and one more program did not end. The causes were the emulator, which does not translate the rules of the firewall, a run as root, and a test that depends on speed. With the network tools of the computer, an ordinary user and a run alone, all of them passed.
- The DEB and the portable archive passed `verify.py`. The DEB was installed, and no library was missing. systemd did not run there, so the service was not started by its unit.
- With the official service and a simulated interface, the arm64 service connected to 1.0.1 on x86_64 over ENET, sent a chat message and showed the list in the window.
- The RPM for arm64 and the installation of the archive were not tested.

## 1.2.0

1.2.0 has the administration of networks, the search of public networks, IPv6, the firewall of the virtual interface and more functions in the chat. The results below are from 31 December 2026. They are from development builds of its source, except the ones under **Packages**.

**Official Windows client.** Version 2.1.4952.2 in a virtual machine on the same computer. The Linux device ran in its own network namespace, with a real virtual interface and the official service. The Windows firewall was off. Two networks were made for the test, one from each side, and deleted afterwards.

- **IPv4 and IPv6:** ping in both directions, and TCP connections to a service of the Windows computer. IPv6 pings of 3000 and 4000 bytes lost nothing. Both sides found each other by neighbor discovery. One IPv6 ping, sent right after a member was accepted, got no answer. It did not happen again in 12 repetitions, and the cause is not known.
- **False addresses:** the Windows computer got a second IPv6 address that is not its own. Pings from its own address were answered, and pings from the second one and from its link-local address were not. The same from Linux got no answer either.
- **Transfers:** 63 MB in each direction over IPv4 and IPv6, over direct TCP and ENET. The size was checked in both directions, and the content in the direction to Windows. Nothing was wrong.
- **Firewall:** a test program on Windows tried two TCP and two UDP ports over IPv4 and IPv6. With Protected, no port answered, ping worked, and connections from Linux to Windows worked. With 8080/tcp and 5000/udp in the list, only these two answered. With Unrestricted, all answered. A broadcast question from Linux got its answer in the mode Protected, and a packet to the same port after the time limit was dropped.
- **Join without a password:** the Windows client asked to join, and had no access until Linux accepted it. The connection was there after 4 seconds. The other way worked too, after 2 seconds. A network that does not allow requests refused.
- **Administration:** promote, demote, mute and remove a member, and change the password. The Windows client was refused with the old password and got in with the new one. After the removal the traffic stopped at once in both directions. Turning the network off stopped the traffic at once, and turning it on again brought the connection back in 3 seconds. Both were done on each side. The Windows client could not join a network that was closed to new members, and said so. When the Windows side deleted a network, Linux lost it and the traffic stopped.
- **Password while waiting:** a device that waits for an administrator got in with the right password. A wrong one was refused, and the device went on waiting.
- **Chat:** text, reply, change and deletion in both directions in the chat of a network, deletion of messages of others by an administrator on each side, mute, block, and private messages in both directions. One of them was sent from the window of this client.

**UFW and the unit.** The service ran from its systemd unit in a container with Arch Linux, with an active UFW 0.36.2, the official service and the same Windows client.

- The service had one capability, `CAP_NET_ADMIN`, and set its rules without a program such as `nft`.
- With Protected no port answered, with and without UFW. Ping worked over IPv4 and IPv6.
- With 25565/tcp in the list, UFW blocked the port until it had the rule from `sudo ufw allow in on rustmin0`. Then only this port answered, over IPv4 and IPv6. A second port stayed closed.
- With Protected, the ports also stayed closed without UFW, after `nft flush ruleset`, and while UFW let everything in from the VPN. Before that, a port in the list was open, so the check could see the difference.
- When the service could not reach the firewall of the kernel, it did not make the interface. `rustmin status` showed the reason. The VPN came back after the repair.
- The warning about the missing rule came and went with the rule. The rules of UFW were the same before and after the changes of the mode.

**Packages.** The four packages for x86_64 were built in clean systems and passed `verify.py`. In throwaway copies of Arch Linux, Debian 12 and Fedora 44, each one replaced 1.1.0 and kept the identity, and the service answered. The Arch package also ran from its unit in the container, with the official service and the Windows client:

- After the update from 1.1.0 the VPN came back by itself, and the firewall waited for a choice.
- The Windows client joined a new network. Ping worked over IPv4 and IPv6, stopped at once when Linux turned the network off, and came back. Mute and its end reached the list of the members.
- The firewall and the warning about UFW gave the same results as above.

**Public tests.** 845 tests of the service and 238 of the window passed, and all 29 programs that need interfaces or NAT.

Not checked with the official Windows client: a public network with traffic, and a report. No report was sent to the official service, because real people would have to check it. firewalld was not tested at all.

## Limits

- Every desktop and every run with the official Windows client was x86_64. The Windows computer was a virtual machine on the same computer or the same local network in most runs. On arm64 there were only the tests, and one DEB in an emulator. On systems other than Arch Linux (CachyOS) the program ran in virtual machines, for some minutes each.
- GNOME ran without an extension for tray icons, so no icon was seen there.
- Only one version of the official Windows service was used in the official runs above.
- The cryptography and the login to the official service had a source review with AI assistance only. No human cryptographer has reviewed them.
- The longest run in this document took about three hours, over direct TCP only.
- The other official runs were short, 2 to 64 minutes each, with traffic to one peer on the same local network. 0.1.0-11 and 0.1.0-18 to 0.1.0-21 were not used with the official service.
- The use of processor and memory was measured with 0.1.0-12 and without peers only: 0.03 % of one processor core and 13 MB of memory when idle, 2 MB more than 0.1.0-10. No test covers a router that changes the source port for each destination.

## Add a result

Say the version, the environment, the exact check, the number of attempts and the result. Write failed and skipped checks too. Leave out network names, passwords, addresses and device numbers.
