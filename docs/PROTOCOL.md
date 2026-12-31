# Protocol

This document describes the network protocol as this client implements it. It is the result of independent analysis. It is not an official specification.

## How to read it

- **Confirmed:** shown in an exchange with the official service or the official Windows client, or in a capture of official traffic.
- **Probable:** supported by indirect evidence, such as the analysis of a program or the behaviour of an independent client, but not shown in an official exchange.
- **Unknown:** no sufficient evidence. The code must not assume an answer.

Evidence labels:

| Label | Meaning |
|---|---|
| O | exchange with the official service or client by this program |
| C | capture of official traffic |
| B | static analysis of the official programs |
| R | behaviour of an independent reference project. No code was copied |
| S | behaviour of this source and its tests. Alone, it proves nothing about the official client |

The status of a section applies to the way the client uses the protocol. A successful exchange shows that the encoding is accepted. It does not show that every field is understood.

## Confirmed

### Control connection (O, C)

- The client opens a TCP connection to port 17301.
- A frame is a 4-byte big-endian length followed by that number of bytes.
- The content of a message is a list of records. Each record is: length (4 bytes, big-endian), tag (4 bytes, big-endian), value. The high byte of the tag gives the type of the value.
- Network and device names are UTF-16 big-endian and end with `00 01`.

### Session setup (O, B, R)

1. Both sides exchange the marker `03 00 00 00`.
2. The client sends a 76-byte message encrypted with the RSA public key of the server. It holds a purpose number and 64 random bytes. The key has 1536 bits and the padding is PKCS#1 v1.5.
3. Client and server run an SRP-6a exchange with a 1536-bit group and SHA-1.
4. After that, records are encrypted with AES-256-CBC. The padding and the trailer are specific to this protocol.

The purposes in use are 3 (registration), 4 (login) and 5 (connection to a peer through the service).

These algorithms are given by the official service. This client cannot change them alone. No human cryptographer has reviewed their use in this project. See [SECURITY.md](SECURITY.md).

### Control operations

The first record of a message holds the operation number. The first group was used with the official service (O). In the second group the numbers are implemented (S, R), and the note says what is missing.

| Operation | Direction | Meaning |
|---|---|---|
| 20, 21 | client, server | login, login complete |
| 4, 17 | client, server | heartbeat |
| 39, 40, 42 | both | join a network: request, password proof steps, approval |
| 52, 37 | client, server | management request and its answer. See [Administration](#administration-of-networks-o-b) |
| 43, 45 | client, server | search for public networks |
| 38, 41 | server | list of networks and members, changes to it |
| 48, 47 | client, server | chat command and its answer |
| 48 | server | chat events |
| 11 | server | offer to connect to a peer, with a secret for that connection |
| 2, 6 | client, server | TCP addresses to try |
| 28, 29 | client, server | UDP addresses to try |
| 3 | client | public UDP address found by the client |
| 22, 23 | client, server | relay request, relay offer |
| 16 | server | session closed, with a reason |

| Operation | Direction | Meaning | Note |
|---|---|---|---|
| 7 | server | public UDP address of the peer | proven in local tests across two NATs |
| 8, 12 | server | device registered, use another server | the registration used in official tests was made by an earlier version of this client |
| 44 | server | request refused | implemented and tested locally |

### Name of a device (O, B)

- The service keeps the name of each device. A login carries a name too, but the service ignores it when it is different: two logins with another name changed nothing for another member.
- Action 10 of operation 52 changes the name. The request holds the action, the request number, the context number and the name, and no network. The answer repeats the action and both numbers.
- The official program accepts 1 to 64 UTF-16 units (B). This client has the same limit.
- The other members get operation 41 with a record `0x132D` that holds the device number and the new name. A later login shows the new name too.

### Search and joining without a password (O)

- A search is operation 43 with a record `0x1332`: a request number, a cursor and the text. The answer is operation 45 with `0x1334`: the number, the cursor, the text and up to 300 records `0x1333` with the number of members and the name of a network. An empty text gives a list too. This client asks for one page only.
- The answers to a join, operations 37 and 40, return only the lower 32 bits of the request number of operation 39.
- A request to join without a password is operation 39 with the name, the flag `0x0B00033F` and no proof of a password. The flag is true for a public network and false for a request to the administrators.
- The answer to a request is a success with the role "applicant". The administrators get it in operation 41. A refusal comes in operation 40.

### Administration of networks (O, B)

Operation 52 carries an action, a request number and the network. The names come from the official program (B). The actions were used with the official service (O).

| Action | Meaning |
|---|---|
| 4 | remove a member, or refuse an applicant |
| 5 | accept an applicant |
| 6 | change the network: accept requests, closed, new password. The password is sent as an SRP verifier |
| 7 | delete the network |
| 8, 9 | give the administrator role, take it back |
| 11 | turn the network on or off for the own device |

- Roles in the field `0x0100030A`: 0 applicant, 1 member, 2 administrator.
- Flags of a network in `0x010003A3`: 1 accepts requests, 2 closed, 4 public, 8 the own device is muted, 0x10 off for the own device.
- Flags of a member in `0x010003A4`: 1 muted, 2 turned the network off. The service leaves the field out when no flag is set. That is how it tells that a network is on again or that a member is no longer muted.
- Errors seen: 7 no join without a password or no such network, 9 no such public network, 15 closed, 16 name in use, 19 last administrator, 20 access denied, 25 no such member.
- Operation 41 begins with `0x010003A6`, a number that grows with every message of changes. This client does not need it.
- After an administrator accepts a device, the service sends the new role only. The field `0x0B00037E` in the record of a member says whether it is online when the newer field `0x010003A0` is not there.

### Chat (O, B)

The exchange was made with the official service, between two devices with this client and with the official Windows client. The names of the types come from the official window (B).

- Each network in the list of operation 38 has a chat number `0x02000381`. A private chat is a record `0x1347` with the chat number and the record of the other device. The first `0x02000383` in both is the newest message. The meaning of further ones is not known.
- The client sends operation 48 with a record `0x1348`: request number, context number and a record `0x1352` with the type `0x01000380` and its fields.
- This client uses type 0 to open a private chat with a device number, type 2 to send a text with a local number that is not zero, 3 to change a message, 4 to delete one, 5 and 6 to mute a member and allow the member again, 7 and 8 to block a member and undo it, and 9 to get messages. The service lets an administrator delete the messages of others. Type 9 has the chat, a message number, a direction (0 for older) and a flag that includes that message. An answer has at most 100 messages, in ascending order.
- The answer is operation 47 with a record `0x1349`: both numbers, an error (0 means success) and a record `0x1351` with the result. The errors 1033 (muted) and 1037 (maintenance) are known from the program only (B).
- Events come in operation 48 with a record `0x134C`: messages `0x1346`, a new private chat `0x1347`, a chat that ended `0x1357`. The sender gets an event for its own message too.
- A message has the chat, a kind, its number, the author, flags and the text in UTF-8 with a zero at the end. A second message number is the one that it answers. Kind 0 is a text, 1 is the beginning of a chat, 3 and 4 say that a member was muted or may write again, 138 and 139 that somebody joined or left the network. Kinds 3 and 4 name two devices: first who did it, then the member. The lowest flag means deleted. A field `0x04000389` is there after a change or deletion.
- The time of a message is in its number: the number divided by 2²² gives milliseconds since 1 January 2022 (UTC).
- The status "read" (type 10) and the sign that somebody is typing (type 11) worked in a test program. This client does not send them.
- The limit of 4000 UTF-16 units for a text is the one of the official window (B).

### Peer connection (O)

- The service gives both sides the same connection secret. Both sides use it in an SRP exchange over the chosen transport. Encrypted records follow.
- The peers then exchange a marker, an identifier and three service messages. They contain the service version, the device number and the MAC address. This client announces version 8 and accepts 5 or higher.
- The MAC address of this client is `02:1A` followed by the four bytes of the virtual IPv4 address. The official Windows client 2.1.4952.2 announced another one, which begins with `02:50`. A client must use the address that the peer announces.
- The IPv6 address of a device is `fdfd::` followed by the four bytes of its virtual IPv4 address, with a prefix of 64 bits.
- Data records carry whole Ethernet frames. Each frame has flags and a length in front.
- A keepalive is sent every 15 seconds. This client closes a link after 65 seconds without traffic.

### Transports (O)

| Transport | Details |
|---|---|
| Direct TCP | a 24-byte preamble names the connection. The other side answers with 4 bytes |
| UDP with ENET | short probe datagrams open the path. An ENET-compatible reliable channel follows, with an MTU of 1400 |
| Relay | a TCP connection to the relay that the service names, with a 256-byte ticket. After both sides are paired, the stream is passed through without changes. The side that starts the connection also starts the handshake, as on the direct paths |

All three carried test traffic between this client and the official Windows client. See [VALIDATION.md](VALIDATION.md). Two copies of this client also connected through the official relay. Up to 0.1.0-30 that never worked, because both sides started the handshake.

### Public address discovery (O, B)

The official service calls it UES. The client sends a 20-byte request, in the style of the original STUN (RFC 3489), to two hosts from the login answer. The 32-byte answer contains the public address and port. The ports are in the range 17301 to 17399.

## Probable

- Presence value 0 means offline, 1 and 5 mean online (R). In the official program it is a set of flags (B): 1 is online and 2 is blocked. The flags 4, 8 and 0x10 are not understood.
- The report of a message is chat type 13: the chat, the number of the message, a reason in `0x010003C2` and a text in `0x0E000386` (B). The reasons are 0 other, 1 spam, 2 violence, 3 child abuse, 4 pornography, 5 personal details, 6 illegal drugs, 7 copyright. It was tested with a simulated server only. A test report would go to the people who check real ones, so do not send one.
- The network list sent after a login is complete and replaces the older one (R).
- The answer to a join contains the network, its members and their relations (R). Part of it was seen in an official run.
- The official Windows client forwards IPv4 broadcast in the virtual network (R). Discovery of a game server on the local network worked in one direction, from the Windows host to the Linux guest.
- The official client can use Teredo when other paths fail (B, C). This client does not use Teredo.
- The network identifier in a join is a 64-bit checksum of the network name (R). The official service accepts it (O). Collisions were not studied with the official service.

## Unknown

- The meaning of some kinds of change records in the member list. The client counts and skips them.
- The difference between presence values 1 and 5, beyond the flags above.
- Whether every member, also an offline one, is always in the network list.
- Whether the service sends a new full list in the middle of a session.
- How to get more than the first page of the search for public networks, and the field `0x01000341` in its answer.
- The network flag 0x20.
- Chat error 30. It came once, for the second of two messages sent quickly, and not again in six quick messages.
- How the service remembers which chat messages were read. The status "read" in the chat of a network changed nothing in the list of the next login.
- One field of operation 49, which asks for the names of devices. Without it the service ended the session. This client does not use the operation, so the author of an old message who left the networks has no name.
- The behaviour of versions of the Windows client that were not tested.
- Whether the official Windows client can start a connection to this client through the relay. In the official runs over the relay, this client started it.

## Rules for changes

- Do not add a field, port, algorithm or limit without evidence. Write the kind of evidence next to the claim.
- Move an entry from probable to confirmed only after an official exchange, and say what was observed.
- Remove addresses, device numbers and names before you use an excerpt of a capture. Do not publish captures.
- Never send malformed or hostile input to the official service or to other people's devices.
