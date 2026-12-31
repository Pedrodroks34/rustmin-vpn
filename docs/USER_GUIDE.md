# User guide

This guide assumes that the service is installed and running. See [INSTALLATION.md](INSTALLATION.md).

## First connection

1. Open Rustmin VPN.
2. Turn the VPN on. The first time, the device registers with the official service and gets a virtual address that starts with 26. Registration needs an internet connection.
3. Choose **Join** and type the name and the password. You can also use **Create** to make a new network. Without the password you can [ask to join, or use a public network](#networks).
4. The members appear below the network. The daemon connects to the members that are online. This can take up to a minute.

The interface starts in English. You can change it to Brazilian Portuguese in **Settings**, **Interface language**. An installation that already had a language keeps it.

A connected peer has a channel to your device. This happens without a question for every member of your networks. What its programs can reach on your computer is the choice of the [network firewall](#network-firewall).

## Network firewall

The VPN has its own firewall. It is in **Settings**, **Network firewall**. It applies to IPv4 and IPv6, and only to the interface of the VPN. It does not change the rest of your computer.

| Mode | What the members of your networks can do |
|---|---|
| **Protected (recommended)** | They cannot open a connection to your computer. They can ping it, and they can answer what you start: you can join their games and open their shared folders |
| **Gaming / custom rules** | The same as Protected, and the ports in your list are open. Use it when you host a game or a server |
| **Unrestricted** | They can try to reach every program on your computer. The window asks before it changes to this mode |

A new installation starts with **Protected**. An installation from before 1.2.0 keeps its old behaviour, which is the same as Unrestricted, until you choose. The window reminds you.

**Ports.** Write them with commas or spaces between them, for example `25565/tcp, 27015-27030/udp`. In the window, a port without a protocol opens both TCP and UDP. `rustmin firewall` needs the protocol for each port. The documentation of the game says which ports it needs.

- A connection that is already open usually stays open after a change of the mode. New ones follow the new rules.
- Some games look for others with a message to the whole network. For 3 seconds after such a message, the members can answer to the port that sent it, also in Protected. An active UFW stops these answers until it has the rule below. The search for devices of the system itself (mDNS, NetBIOS, UPnP and similar) opens nothing.
- If the rules cannot be set, the VPN does not open its interface, and the window shows the reason.
- The rules belong to the running service. They end with it, together with the interface.

**UFW and firewalld.** The firewall of your system decides too, and Rustmin VPN never changes it. A connection has to pass both. If one of them is active and members cannot reach a port that you opened, let the VPN through in it. When you opened something and UFW has no rule for the VPN, the window and `rustmin status` warn you and show the command. The warning ends a few seconds after the rule is there. It does not look at rules for single ports, so you can ignore it if UFW already opens the same ports.

| Firewall | Let the VPN through | Undo |
|---|---|---|
| UFW | `sudo ufw allow in on rustmin0` | `sudo ufw delete allow in on rustmin0` |
| firewalld | `sudo firewall-cmd --permanent --zone=trusted --change-interface=rustmin0`, then the same without `--permanent` | `sudo firewall-cmd --permanent --zone=trusted --remove-interface=rustmin0`, then the same without `--permanent` |

If you changed the name of the interface in the configuration, use your name in place of `rustmin0`.

After that, only the mode that you chose here protects the VPN. While the mode is Unrestricted, nothing protects it then.

## Passwords

You need a password only to join a network. It is kept in memory only. The official service remembers your networks, so they come back after you turn the VPN on, after a restart of the service and after an update. If the service does not list a network any more, join it again.

The daemon also remembers whether the VPN was on, and turns it on again when the service starts. A VPN that you turned off stays off.

## Full mode and Compact mode

| Mode | Use |
|---|---|
| Full | pages for Networks, Chat, Activity and Settings, with details of the selected peer and traffic numbers |
| Compact | a small window with the networks, the peers and a menu bar |

Changing the mode does not interrupt the VPN. Each mode remembers its own window size.

| Shortcut | Action |
|---|---|
| Ctrl+Shift+M | change mode |
| Ctrl+Shift+P | turn the VPN on or off |
| Ctrl+1, 2, 3, 4 | open Networks, Chat, Activity, Settings (Full mode) |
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
- **Turn this network off** in the menu of the network pauses it for this device only. You stay a member. Its members lose the connection, unless you share another network with them.

### Join without a password

- **Private networks.** In the dialog **Join a network**, turn on **I don't have the password: ask the administrators**. An administrator accepts or refuses the request. Until then you have no access, and the network shows that you wait. **Leave network** takes the request back. The network must allow such requests. If it does not, the service refuses.
- **Public networks.** **Search public networks** in the same dialog looks for the public gaming networks of the official service. Everybody can join them, so you do not know the other members. Keep the firewall on **Protected**, or open only the ports that you need.

### Administrators

An administrator of a network has more entries in the menus:

- **Network settings…** in the menu of the network: accept requests without the password, close the network to new members, and change the password. The members stay when the password changes.
- **Accept** and **Refuse** for a device that asked to join. It appears in the list of the network.
- **Administration** in the menu of a member: make the member an administrator or take the role back, mute the member in the chat, and remove the member. A removed member loses the connection at once, and can join again with the password.

A muted member stays muted after a removal and a new request.

## Peers

The menu of a peer has these actions: send a message, connect, disconnect, measure the latency, choose the connection type, block the chat messages, open the shared folders, copy the IPv4 address, the IPv6 address or the name, and show the peer in the activity page. Administrators also have the entries of the section above.

**IPv6.** Every device also has an IPv6 address in the VPN. It is `fdfd::` followed by the four numbers of the IPv4 address in hexadecimal. For example, 26.1.2.3 has `fdfd::1a01:203`. You need it only for a program that uses IPv6.

A peer that is only in the list of a network is not connected. The state next to its name says so. "Not connected" means that the peer is online and has no channel to your device. "Unknown" means that the service did not say whether it is online.

The transport of a connected peer is shown next to it:

- **Direct TCP** and **Direct ENET** mean that both devices exchange data without a relay. ENET runs over UDP.
- **Relay** means that the data passes through a server of the official service. The delay is usually higher. In the automatic mode, the client tries a direct connection again a few times in the first minutes.

The client chooses the transport and connects again after a link drops. You can choose a transport yourself in the details or in the menu of the peer, under **Connection type**. **Automatic** is the normal choice. A fixed transport can make a peer unreachable, and the relay is usually slower. The choice is forgotten when the service restarts.

If you disconnect a channel yourself, it stays closed until you connect it or turn the VPN off and on. Disconnecting a channel does not remove the peer from the network.

## Chat

Each network has a chat for all its members. A private chat is between you and one member. Open them on the **Chat** page, with **Open chat** in the menu of a network, or with **Send a message** in the menu of a member. In Compact mode the page is in the menu **Network** and opens the Full mode.

- Enter sends the message. A message has up to 4000 characters.
- A mark shows a chat with new messages. It counts only messages that arrive while the VPN is on. The page also shows older ones.
- **Load earlier messages** goes back in the history. The window keeps about the last 1000 messages of a chat.
- The menu of a message opens with the right button of the mouse. With the keyboard, go to the messages with Tab, choose one with Up and Down, and press Enter.
- **Reply** quotes the message. **Edit message** and **Delete message…** work for your own messages. An administrator of the network can also delete the messages of others.
- **Block the chat messages** in the menu of a member hides what this member writes, in every chat. The connection to the member stays.
- An administrator can mute a member. The chat shows when that happens, and the member cannot write until it is undone.
- **Report message** sends the message, the reason and your comment to the people who run the official service. This project does not get it and cannot take it back. Use it only for a real case.
- The official service keeps the messages and can read them. Do not send passwords.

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
| Language | English or Brazilian Portuguese |
| Network firewall | what the members of your networks can reach on this computer. See [Network firewall](#network-firewall) |
| Window | startup mode, remember window size, tray options |
| Notifications | messages of the desktop when a connection changes or a chat has a new message. The text of the message is not shown |
| Peers | show offline peers, measure latency automatically. This sends one ping every 30 seconds to each connected peer |
| Advanced | refresh interval, extra diagnostics, path of the daemon socket |

## Command line

The CLI controls the same daemon. Its commands, messages and errors are in English. `rustmin --help` lists all commands. Those marked "Development" are for tests.

| Command | Action |
|---|---|
| `rustmin status` | show the state |
| `rustmin connect` | turn the VPN on |
| `rustmin join --network NAME` | join a network. The password is asked without showing it. `--ask` asks to join without the password, and `--public` joins a public network |
| `rustmin network search TEXT` | search the public networks |
| `rustmin network show NAME` | show the settings of a network, its administrators and who asks to join |
| `rustmin network approve NAME MEMBER`, `rustmin network remove NAME MEMBER` | let a device in, or remove it. `remove` also refuses a request |
| `rustmin network promote`, `demote`, `mute`, `unmute` | the same with NAME and MEMBER: change the role or the right to write in the chat |
| `rustmin network set NAME` | `--requests true` or `false`, `--closed true` or `false`, `--new-password` |
| `rustmin network off NAME`, `rustmin network on NAME` | pause a network for this device, and use it again |
| `rustmin firewall show` | show what the members can reach on this computer |
| `rustmin firewall protected` | choose Protected |
| `rustmin firewall ports 25565/tcp 27015-27030/udp` | open these ports only. The list replaces the older one |
| `rustmin firewall unrestricted --yes` | filter nothing |
| `rustmin rename NAME` | change the name that the members of your networks see for this device. The VPN must be on. Use quotation marks for a name with spaces |
| `rustmin chat list` | list your chats and mark the ones with new messages |
| `rustmin chat read NAME` | show the last messages. NAME is a network, or the name, number or address of a member. `--older` loads up to 100 more |
| `rustmin chat send NAME TEXT` | send a message. Use quotation marks for a text with spaces |
| `rustmin chat block MEMBER`, `rustmin chat unblock MEMBER` | hide the messages of a member, and show them again |
| `rustmin leave --network NAME` | leave a network. The VPN must be on, and the name must be exact |
| `rustmin list` | list your networks |
| `rustmin peer list` | list the peers with their transport |
| `rustmin peer connect NUMBER`, `rustmin peer disconnect NUMBER` | open or close the channel to a peer |
| `rustmin peer transport NUMBER MODE` | choose the transport: see `rustmin peer transport --help` |
| `rustmin disconnect` | turn the VPN off |

Scripts can send the password through standard input with `--password-stdin`. Do not use `--password`: other users of the computer can see it. Do not rely on the exit code of a command: it can be zero after an error.

## Limits

- There is no kill switch. When the VPN goes down, programs may use another network path.
- Remote control with Radmin Viewer and Server, a proxy and automatic updates of the official client are not available.
- Replies, changes, deletions and reports of messages are in the window only, not in `rustmin chat`.
- Not every game or program was tested. See [VALIDATION.md](VALIDATION.md).
- The cryptography and the login to the official service had a source review with AI assistance only. No human cryptographer has reviewed them. See [SECURITY.md](SECURITY.md).
