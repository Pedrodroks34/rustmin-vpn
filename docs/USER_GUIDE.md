# User guide

This guide assumes that the service is installed and running. See [INSTALLATION.md](INSTALLATION.md).

## First connection

1. Open Rustmin VPN.
2. Turn the VPN on. The first time, the device registers with the official service and gets a virtual address that starts with 26. Registration needs an internet connection.
3. Choose **Join network** and type the name and the password. You can also use **Create network** to make a new one.
4. The members appear below the network. The daemon connects to the members that are online. This can take up to a minute.

The interface starts in Brazilian Portuguese. You can change it to English in Settings (**Ajustes**, then **Idioma da interface**). This guide uses the English names.

A connected peer has a channel to your device. Its programs can then reach yours through the virtual address, as on a local network. This happens without a question for every member of your networks. Use a firewall on your computer if some services must not be reachable.

## Passwords

You need a password only to join a network. It is kept in memory only. The official service remembers your networks, so they come back after you turn the VPN on, after a restart of the service and after an update. If the service does not list a network any more, join it again.

The daemon also remembers whether the VPN was on, and turns it on again when the service starts. A VPN that you turned off stays off.

## Full mode and Compact mode

| Mode | Use |
|---|---|
| Full | pages for Networks, Activity and Settings, with details of the selected peer and traffic numbers |
| Compact | a small window with the networks, the peers and a menu bar |

Changing the mode does not interrupt the VPN. Each mode remembers its own window size.

| Shortcut | Action |
|---|---|
| Ctrl+Shift+M | change mode |
| Ctrl+Shift+P | turn the VPN on or off |
| Ctrl+1, 2, 3 | open Networks, Activity, Settings (Full mode) |
| Ctrl+F | find a peer |
| Ctrl+N | create a network (VPN on) |
| Ctrl+J | join a network (VPN on) |
| Ctrl+C | copy the address of the selected peer |
| Up, Down, Left, Right | move in the list, open and close a network |
| Shift+F10 | open the menu of the selected row |
| Esc | close a dialog or clear the search |
| F1 | show the shortcuts |

## Networks

- You can be in more than one network at the same time.
- **Leave network** is in the menu of the network. The other networks stay connected.
- The last administrator cannot leave a network. The service refuses it, and the GUI then offers to delete the network. That removes the network for every member and cannot be undone. The red button works only after you turn on **Delete this network for all members**.
- A password for a new network needs at least six characters.
- Removing members and changing administrators are not available in the GUI.
- The search for public networks is not available.

## Peers

The menu of a peer has these actions: connect, disconnect, measure the latency, choose the connection type, copy the address or the name, and show the peer in the activity page.

A peer that is only in the list of a network is not connected. The state next to its name says so. "Not connected" means that the peer is online and has no channel to your device. "Unknown" means that the service did not say whether it is online.

The transport of a connected peer is shown next to it:

- **Direct TCP** and **Direct ENET** mean that both devices exchange data without a relay. ENET runs over UDP.
- **Relay** means that the data passes through a server of the official service. The delay is usually higher. In the automatic mode, the client tries a direct connection again a few times in the first minutes.

The client chooses the transport and connects again after a link drops. You can choose a transport yourself in the details or in the menu of the peer, under **Connection type**. **Automatic** is the normal choice. A fixed transport can make a peer unreachable, and the relay is usually slower. The choice is forgotten when the service restarts.

If you disconnect a channel yourself, it stays closed until you connect it or turn the VPN off and on. Disconnecting a channel does not remove the peer from the network.

## Tray and notifications

The tray menu shows or hides the window, changes the mode, turns the VPN on or off, opens the settings and quits. "Minimize to tray" and "Close to tray" are options in Settings. They are off by default and need a desktop with a tray.

**Quitting the window does not turn the VPN off.** Turn it off first if you want to leave the VPN.

The tray menu can copy your address. On Wayland this needs the clipboard service of KDE Plasma. On another desktop the window opens and shows the copy button.

Desktop notifications are off by default. They need the program `notify-send`.

## Settings

| Group | Options |
|---|---|
| This device | the name that the members of your networks see. **Change name** needs the VPN on, because the official service keeps the name |
| Appearance | seven themes. System, light or dark mode. Less transparency for the theme Glass. Less motion |
| Language | Brazilian Portuguese or English |
| Window | startup mode, remember window size, tray options |
| Notifications | messages of the desktop when a connection changes |
| Peers | show offline peers, measure latency automatically. This sends one ping every 30 seconds to each connected peer |
| Advanced | refresh interval, extra diagnostics, path of the daemon socket |

## Command line

The CLI controls the same daemon. Its commands, messages and errors are in English. `rustmin --help` lists all commands. Those marked "Development" are for tests.

| Command | Action |
|---|---|
| `rustmin status` | show the state |
| `rustmin connect` | turn the VPN on |
| `rustmin join --network NAME` | join a network. The password is asked without showing it |
| `rustmin rename NAME` | change the name that the members of your networks see for this device. The VPN must be on. Use quotation marks for a name with spaces |
| `rustmin leave --network NAME` | leave a network. The VPN must be on, and the name must be exact |
| `rustmin list` | list your networks |
| `rustmin peer list` | list the peers with their transport |
| `rustmin peer connect NUMBER`, `rustmin peer disconnect NUMBER` | open or close the channel to a peer |
| `rustmin peer transport NUMBER MODE` | choose the transport: see `rustmin peer transport --help` |
| `rustmin disconnect` | turn the VPN off |

Scripts can send the password through standard input with `--password-stdin`. Do not use `--password`: other users of the computer can see it. Do not rely on the exit code of a command: it can be zero after an error.

## Limits

- There is no kill switch. When the VPN goes down, programs may use another network path.
- Only IPv4 works inside the VPN.
- Not every game or program was tested. See [VALIDATION.md](VALIDATION.md).
- The cryptography and the login to the official service had a source review with AI assistance only. No human cryptographer has reviewed them. See [SECURITY.md](SECURITY.md).
