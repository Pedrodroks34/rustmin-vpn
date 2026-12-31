//! The firewall of the virtual interface: a table of nftables that belongs to this process.
//!
//! The rules look at the virtual interface only, for IPv4 and IPv6 alike. The table has an owner,
//! so the kernel removes it when the process ends, and another program cannot change it or flush
//! it. The firewall of the system (UFW, firewalld or own rules) is never touched. Both decide: a
//! connection needs the permission of each of them.

use serde::{Deserialize, Serialize};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use thiserror::Error;

pub const MAX_PORT_RULES: usize = 64;
/// How long the members may answer a question that this computer sent to everyone.
const ANSWER_TIME_MS: u64 = 3000;
const MAX_QUESTIONS: u32 = 1024;
const REPLY_TIMEOUT_SECONDS: libc::time_t = 5;
/// NetBIOS, SSDP, WS-Discovery, mDNS and LLMNR. Services of the system send from these ports by
/// themselves, and each answer to a member would open the port again.
const SERVICE_PORTS: [u16; 6] = [137, 138, 1900, 3702, 5353, 5355];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallMode {
    /// Members get answers and may ping. They cannot open a connection to this computer.
    Protected,
    /// Like `Protected`, and the listed ports are open.
    Custom,
    /// This program filters nothing.
    Unrestricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortProtocol {
    Tcp,
    Udp,
}

/// The ports from `first` to `last`, both included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRule {
    pub protocol: PortProtocol,
    pub first: u16,
    pub last: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRules {
    pub mode: FirewallMode,
    /// Used only by `Custom`, and kept in the other modes.
    #[serde(default)]
    pub ports: Vec<PortRule>,
}

impl FirewallRules {
    pub fn only(mode: FirewallMode) -> Self {
        Self {
            mode,
            ports: Vec::new(),
        }
    }

    pub fn check(&self) -> Result<(), FirewallError> {
        if self.ports.len() > MAX_PORT_RULES {
            return Err(FirewallError::TooManyPorts);
        }
        match self
            .ports
            .iter()
            .find(|rule| rule.first == 0 || rule.first > rule.last)
        {
            Some(rule) => Err(FirewallError::BadPorts(rule.first, rule.last)),
            None => Ok(()),
        }
    }
}

impl std::fmt::Display for PortRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let protocol = match self.protocol {
            PortProtocol::Tcp => "tcp",
            PortProtocol::Udp => "udp",
        };
        if self.first == self.last {
            write!(f, "{}/{protocol}", self.first)
        } else {
            write!(f, "{}-{}/{protocol}", self.first, self.last)
        }
    }
}

#[derive(Debug, Error)]
pub enum FirewallError {
    #[error("more than {MAX_PORT_RULES} port rules")]
    TooManyPorts,
    #[error("invalid ports: {0} to {1}")]
    BadPorts(u16, u16),
    #[error("another program has a firewall table with the name of the interface")]
    NameTaken,
    #[error("the kernel refused the firewall rules: {0}")]
    Kernel(io::Error),
}

impl From<io::Error> for FirewallError {
    fn from(error: io::Error) -> Self {
        match error.raw_os_error() {
            Some(libc::EEXIST) => Self::NameTaken,
            _ => Self::Kernel(error),
        }
    }
}

/// The rules in force. The kernel removes them when this is dropped.
#[derive(Debug)]
pub struct Firewall {
    socket: OwnedFd,
    interface: String,
}

impl Firewall {
    /// Puts the rules in force before the interface needs to exist. `Unrestricted` has none.
    pub fn new(interface: &str, rules: &FirewallRules) -> Result<Option<Self>, FirewallError> {
        rules.check()?;
        if rules.mode == FirewallMode::Unrestricted {
            return Ok(None);
        }
        let socket = open_socket()?;
        transact(&socket, &ruleset(interface, rules, false))?;
        Ok(Some(Self {
            socket,
            interface: interface.to_string(),
        }))
    }

    /// Changes the rules in one step, without a moment between the old and the new ones. After an
    /// error the old ones are still in force.
    pub fn replace(&mut self, rules: &FirewallRules) -> Result<(), FirewallError> {
        rules.check()?;
        Ok(transact(
            &self.socket,
            &ruleset(&self.interface, rules, true),
        )?)
    }
}

/// A firewall of the system that this program knows. It decides too, whatever is chosen here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemFirewall {
    Ufw,
    Firewalld,
}

/// The firewall of the system, and whether it lets everything of the interface in. `None` in the
/// second place: not known.
pub fn system_firewall(interface: &str) -> Option<(SystemFirewall, Option<bool>)> {
    let setting = |file, name| {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        ufw_setting(&text, name).map(str::to_ascii_lowercase)
    };
    if setting("/etc/ufw/ufw.conf", "ENABLED").as_deref() == Some("yes") {
        let policy = setting("/etc/default/ufw", "DEFAULT_INPUT_POLICY");
        let allows = match policy.as_deref() {
            Some("accept") => Some(true),
            _ => ufw_lets_in(interface),
        };
        return Some((SystemFirewall::Ufw, allows));
    }
    let table = Message::new(MSG_GET_TABLE, libc::NLM_F_ACK as u16)
        .text(TABLE_NAME, "firewalld")
        .finish();
    let found = open_socket().and_then(|socket| request(&socket, &table, 1));
    found.is_ok().then_some((SystemFirewall::Firewalld, None))
}

fn ufw_setting<'a>(config: &'a str, name: &str) -> Option<&'a str> {
    let mut values = config
        .lines()
        .filter_map(|line| line.trim().strip_prefix(name)?.strip_prefix('='));
    values
        .next_back()
        .map(|value| value.trim_matches(['"', '\'', ' ']))
}

/// Whether UFW has the rule of `ufw allow in on <interface>`. `None` when its rules cannot be read,
/// for example because an old `iptables` keeps them outside of nftables.
///
/// shortcut: rules for single ports or addresses do not count, compare them with the open ports if
/// the warning about the missing rule bothers people who have such rules.
pub fn ufw_lets_in(interface: &str) -> Option<bool> {
    let ask = |kind, flags: libc::c_int| Message {
        family: libc::AF_INET as u8,
        ..Message::new(kind, flags as u16)
    };
    let socket = open_socket().ok()?;
    // A list of the rules is also empty when there is no such chain.
    let chain = ask(MSG_GET_CHAIN, libc::NLM_F_ACK)
        .text(1, "filter")
        .text(3, UFW_RULES)
        .finish();
    request(&socket, &chain, 1).ok()?;
    let rules = ask(MSG_GET_RULE, libc::NLM_F_DUMP)
        .text(1, "filter")
        .text(2, UFW_RULES)
        .finish();
    let mut buffer = [0; 8192];
    send(&socket, &rules, &mut buffer).ok()?;
    for _ in 0..MAX_LIST_PARTS {
        let read = receive(&socket, &mut buffer, 0).ok()?;
        let mut left = &buffer[..read];
        while !left.is_empty() {
            let (kind, body) = next_message(&mut left).ok()?;
            match i32::from(kind) {
                libc::NLMSG_DONE => return Some(false),
                libc::NLMSG_ERROR => return None,
                // The family and the resource come first.
                _ if lets_all_in(body.get(4..)?, interface) => return Some(true),
                _ => {}
            }
        }
    }
    None
}

/// Whether the rule accepts whatever comes from the interface, without another condition.
fn lets_all_in(rule: &[u8], interface: &str) -> bool {
    let find = |bytes, number| {
        let found = attributes(bytes).find(|(kind, _)| *kind == number);
        found.map_or(&[][..], |(_, value)| value)
    };
    let (mut named, mut accepted) = (false, false);
    for (_, expression) in attributes(find(rule, 4)) {
        let data = find(expression, 2);
        match find(expression, 1) {
            b"counter\0" => {}
            b"meta\0" if find(data, 2) == META_INPUT_NAME.to_be_bytes() => {}
            b"cmp\0" if find(data, 2) == EQUAL.to_be_bytes() => {
                let name = find(find(data, 3), 1);
                let end = name.iter().position(|byte| *byte == 0);
                named = end.is_some_and(|end| &name[..end] == interface.as_bytes());
            }
            b"immediate\0" => {
                accepted = find(find(find(data, 2), 2), 1) == ACCEPT.to_be_bytes();
            }
            _ => return false,
        }
    }
    named && accepted
}

// The numbers below are from `linux/netfilter/nf_tables.h` and `linux/netfilter/nfnetlink.h`.
const SUBSYSTEM: u16 = 10;
const BATCH_BEGIN: u16 = 0x10;
const BATCH_END: u16 = 0x11;
const MSG_NEW_TABLE: u16 = SUBSYSTEM << 8;
const MSG_GET_TABLE: u16 = SUBSYSTEM << 8 | 1;
const MSG_DEL_TABLE: u16 = SUBSYSTEM << 8 | 2;
const MSG_NEW_CHAIN: u16 = SUBSYSTEM << 8 | 3;
const MSG_GET_CHAIN: u16 = SUBSYSTEM << 8 | 4;
const MSG_NEW_RULE: u16 = SUBSYSTEM << 8 | 6;
const MSG_GET_RULE: u16 = SUBSYSTEM << 8 | 7;
const MSG_NEW_SET: u16 = SUBSYSTEM << 8 | 9;
/// IPv4 and IPv6 in one table.
const FAMILY_INET: u8 = 1;
const TABLE_NAME: u16 = 1;
const TABLE_FLAGS: u16 = 2;
const TABLE_OWNED: u32 = 2;
const HOOK_INPUT: u32 = 1;
const HOOK_FORWARD: u32 = 2;
const HOOK_OUTPUT: u32 = 3;
const ACCEPT: u32 = 1;
const DROP: u32 = 0;
const JUMP: u32 = -3i32 as u32;
const REGISTER: u32 = 1;
const EQUAL: u32 = 0;
const NOT_EQUAL: u32 = 1;
const AT_MOST: u32 = 3;
const AT_LEAST: u32 = 5;
const META_INPUT_NAME: u32 = 6;
const META_OUTPUT_NAME: u32 = 7;
const META_PROTOCOL: u32 = 16;
const TRANSPORT_HEADER: u32 = 2;
/// `ct state established,related`
const KNOWN_CONNECTION: u32 = 2 | 4;
const MEMBERS: &str = "members";
const QUESTIONS: &str = "questions";
/// The chain with the rules that the user gave to UFW.
const UFW_RULES: &str = "ufw-user-input";
/// Enough for thousands of rules.
const MAX_LIST_PARTS: usize = 256;

fn ruleset(table: &str, rules: &FirewallRules, replace: bool) -> Batch {
    let mut batch = Batch::default();
    if replace {
        batch.add(Message::new(MSG_DEL_TABLE, 0).text(TABLE_NAME, table));
    }
    if rules.mode == FirewallMode::Unrestricted {
        return batch;
    }
    batch.add(
        Message::new(MSG_NEW_TABLE, CREATE)
            .text(TABLE_NAME, table)
            .number(TABLE_FLAGS, TABLE_OWNED),
    );
    batch.add(chain(table, MEMBERS, None));
    batch.add(chain(table, "input", Some(HOOK_INPUT)));
    // A published port of a container is forwarded and never reaches the input of the host.
    batch.add(chain(table, "forward", Some(HOOK_FORWARD)));
    batch.add(chain(table, "output", Some(HOOK_OUTPUT)));
    batch.add(
        Message::new(MSG_NEW_SET, CREATE)
            .text(1, table)
            .text(2, QUESTIONS)
            // With a time limit, and filled by a rule.
            .number(3, 0x10 | 0x20)
            // The type that `nft` prints as a port.
            .number(4, 13)
            .number(5, 2)
            .nested(9, |a| a.number(1, MAX_QUESTIONS))
            .number(10, 1)
            .bytes(11, &ANSWER_TIME_MS.to_be_bytes()),
    );

    for hook in ["input", "forward"] {
        batch.add(rule(table, hook, |e| {
            e.meta(META_INPUT_NAME).compare(EQUAL, &padded(table));
            e.verdict(JUMP, Some(MEMBERS));
        }));
    }
    batch.add(rule(table, MEMBERS, |e| {
        e.connection_state(KNOWN_CONNECTION).verdict(ACCEPT, None);
    }));
    // Echo requests, and the messages of IPv6 that replace ARP.
    for (protocol, kinds) in [
        (libc::IPPROTO_ICMP, &[8u8][..]),
        (libc::IPPROTO_ICMPV6, &[128, 135, 136][..]),
    ] {
        for kind in kinds {
            batch.add(rule(table, MEMBERS, |e| {
                e.protocol(protocol)
                    .transport(0, 1)
                    .compare(EQUAL, &[*kind]);
                e.verdict(ACCEPT, None);
            }));
        }
    }
    if rules.mode == FirewallMode::Custom {
        for ports in &rules.ports {
            let protocol = match ports.protocol {
                PortProtocol::Tcp => libc::IPPROTO_TCP,
                PortProtocol::Udp => libc::IPPROTO_UDP,
            };
            batch.add(rule(table, MEMBERS, |e| {
                e.protocol(protocol).asked_port();
                e.compare(AT_LEAST, &ports.first.to_be_bytes());
                e.compare(AT_MOST, &ports.last.to_be_bytes());
                e.verdict(ACCEPT, None);
            }));
        }
    }
    // Games look for servers with a broadcast. The answers come from other addresses, so they
    // belong to no known connection.
    batch.add(rule(table, MEMBERS, |e| {
        e.protocol(libc::IPPROTO_UDP).transport(2, 2);
        e.push("lookup", |a| a.text(1, QUESTIONS).number(2, REGISTER));
        e.verdict(ACCEPT, None);
    }));
    batch.add(rule(table, MEMBERS, |e| {
        e.verdict(DROP, None);
    }));
    for port in SERVICE_PORTS {
        batch.add(rule(table, "output", |e| {
            e.meta(META_OUTPUT_NAME).compare(EQUAL, &padded(table));
            e.protocol(libc::IPPROTO_UDP).transport(0, 2);
            e.compare(EQUAL, &port.to_be_bytes()).verdict(ACCEPT, None);
        }));
    }
    for kind in [libc::RTN_BROADCAST, libc::RTN_MULTICAST] {
        batch.add(rule(table, "output", |e| {
            e.meta(META_OUTPUT_NAME).compare(EQUAL, &padded(table));
            e.protocol(libc::IPPROTO_UDP);
            // The kind of the destination address.
            e.push("fib", |a| a.number(1, REGISTER).number(2, 3).number(3, 2));
            e.compare(EQUAL, &u32::from(kind).to_ne_bytes());
            e.transport(0, 2);
            e.push("dynset", |a| {
                a.text(1, QUESTIONS)
                    .number(2, 1)
                    .number(3, 1)
                    .number(4, REGISTER)
                    .bytes(6, &ANSWER_TIME_MS.to_be_bytes())
            });
        }));
    }
    batch
}

const CREATE: u16 = (libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;

fn padded(name: &str) -> [u8; libc::IFNAMSIZ] {
    let mut field = [0; libc::IFNAMSIZ];
    let used = name.len().min(libc::IFNAMSIZ - 1);
    field[..used].copy_from_slice(&name.as_bytes()[..used]);
    field
}

fn chain(table: &str, name: &str, hook: Option<u32>) -> Message {
    let chain = Message::new(MSG_NEW_CHAIN, CREATE)
        .text(1, table)
        .text(3, name);
    match hook {
        Some(hook) => chain
            .nested(4, |a| a.number(1, hook).number(2, 0))
            .number(5, ACCEPT)
            .text(7, "filter"),
        None => chain,
    }
}

fn rule(table: &str, chain: &str, build: impl FnOnce(&mut Expressions)) -> Message {
    let mut expressions = Expressions(Attributes::default());
    build(&mut expressions);
    Message::new(
        MSG_NEW_RULE,
        (libc::NLM_F_CREATE | libc::NLM_F_APPEND) as u16,
    )
    .text(1, table)
    .text(2, chain)
    .nested(4, |_| expressions.0)
}

/// Attributes of netlink: a length, a number and a value, filled up to four bytes.
#[derive(Default)]
struct Attributes(Vec<u8>);

impl Attributes {
    fn bytes(mut self, number: u16, value: &[u8]) -> Self {
        // Every value here is short: names, numbers and the rule with the most expressions.
        self.0
            .extend_from_slice(&(value.len() as u16 + 4).to_ne_bytes());
        self.0.extend_from_slice(&number.to_ne_bytes());
        self.0.extend_from_slice(value);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    fn number(self, number: u16, value: u32) -> Self {
        self.bytes(number, &value.to_be_bytes())
    }

    fn text(self, number: u16, value: &str) -> Self {
        let mut ended = value.as_bytes().to_vec();
        ended.push(0);
        self.bytes(number, &ended)
    }

    fn nested(self, number: u16, build: impl FnOnce(Attributes) -> Attributes) -> Self {
        let inner = build(Attributes::default());
        self.bytes(number | libc::NLA_F_NESTED as u16, &inner.0)
    }
}

struct Expressions(Attributes);

impl Expressions {
    fn push(&mut self, name: &str, data: impl FnOnce(Attributes) -> Attributes) -> &mut Self {
        let list = std::mem::take(&mut self.0);
        self.0 = list.nested(1, |a| a.text(1, name).nested(2, data));
        self
    }

    fn meta(&mut self, key: u32) -> &mut Self {
        self.push("meta", |a| a.number(1, REGISTER).number(2, key))
    }

    fn compare(&mut self, operation: u32, value: &[u8]) -> &mut Self {
        self.push("cmp", |a| {
            a.number(1, REGISTER)
                .number(2, operation)
                .nested(3, |a| a.bytes(1, value))
        })
    }

    fn protocol(&mut self, number: libc::c_int) -> &mut Self {
        self.meta(META_PROTOCOL).compare(EQUAL, &[number as u8])
    }

    fn transport(&mut self, offset: u32, length: u32) -> &mut Self {
        self.push("payload", |a| {
            a.number(1, REGISTER)
                .number(2, TRANSPORT_HEADER)
                .number(3, offset)
                .number(4, length)
        })
    }

    /// The port that the member asked for, before a redirection of this computer changed it.
    fn asked_port(&mut self) -> &mut Self {
        self.push("ct", |a| a.number(1, REGISTER).number(2, 12).bytes(3, &[0]))
    }

    fn connection_state(&mut self, mask: u32) -> &mut Self {
        self.push("ct", |a| a.number(1, REGISTER).number(2, 0));
        self.push("bitwise", |a| {
            a.number(1, REGISTER)
                .number(2, REGISTER)
                .number(3, 4)
                .nested(4, |a| a.bytes(1, &mask.to_ne_bytes()))
                .nested(5, |a| a.bytes(1, &[0; 4]))
        });
        self.compare(NOT_EQUAL, &[0; 4])
    }

    fn verdict(&mut self, code: u32, chain: Option<&str>) -> &mut Self {
        self.push("immediate", |a| {
            a.number(1, 0).nested(2, |a| {
                a.nested(2, |a| {
                    let a = a.number(1, code);
                    match chain {
                        Some(chain) => a.text(2, chain),
                        None => a,
                    }
                })
            })
        })
    }
}

struct Message {
    kind: u16,
    flags: u16,
    family: u8,
    resource: u16,
    attributes: Attributes,
}

impl Message {
    fn new(kind: u16, flags: u16) -> Self {
        Self {
            kind,
            flags,
            family: FAMILY_INET,
            resource: 0,
            attributes: Attributes::default(),
        }
    }

    /// The marks around the messages that the kernel takes as one change.
    fn mark(kind: u16) -> Self {
        Self {
            family: libc::AF_UNSPEC as u8,
            resource: SUBSYSTEM,
            ..Self::new(kind, 0)
        }
    }

    fn with(mut self, change: impl FnOnce(Attributes) -> Attributes) -> Self {
        self.attributes = change(self.attributes);
        self
    }

    fn text(self, number: u16, value: &str) -> Self {
        self.with(|a| a.text(number, value))
    }

    fn number(self, number: u16, value: u32) -> Self {
        self.with(|a| a.number(number, value))
    }

    fn bytes(self, number: u16, value: &[u8]) -> Self {
        self.with(|a| a.bytes(number, value))
    }

    fn nested(self, number: u16, build: impl FnOnce(Attributes) -> Attributes) -> Self {
        self.with(|a| a.nested(number, build))
    }

    fn finish(self) -> Vec<u8> {
        let body = self.attributes.0;
        let mut bytes = Vec::with_capacity(20 + body.len());
        bytes.extend_from_slice(&(20 + body.len() as u32).to_ne_bytes());
        bytes.extend_from_slice(&self.kind.to_ne_bytes());
        bytes.extend_from_slice(&(self.flags | libc::NLM_F_REQUEST as u16).to_ne_bytes());
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(&[self.family, 0]);
        bytes.extend_from_slice(&self.resource.to_be_bytes());
        bytes.extend_from_slice(&body);
        bytes
    }
}

#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    messages: usize,
}

impl Batch {
    fn add(&mut self, mut message: Message) {
        message.flags |= libc::NLM_F_ACK as u16;
        self.bytes.extend_from_slice(&message.finish());
        self.messages += 1;
    }
}

fn open_socket() -> io::Result<OwnedFd> {
    // SAFETY: a plain call; the result is checked before it is used.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is new and has no other owner.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let limit = libc::timeval {
        tv_sec: REPLY_TIMEOUT_SECONDS,
        tv_usec: 0,
    };
    // SAFETY: the kernel reads `limit` for its own size during the call.
    let limited = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const limit).cast(),
            size_of_val(&limit) as libc::socklen_t,
        )
    };
    if limited < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

/// All messages of the batch take effect together, or none does.
fn transact(socket: &OwnedFd, batch: &Batch) -> io::Result<()> {
    let mut bytes = Message::mark(BATCH_BEGIN).finish();
    bytes.extend_from_slice(&batch.bytes);
    bytes.extend_from_slice(&Message::mark(BATCH_END).finish());
    request(socket, &bytes, batch.messages)
}

fn send(socket: &OwnedFd, bytes: &[u8], buffer: &mut [u8]) -> io::Result<()> {
    // The kernel answers during `send`. What waits here is the rest of a refused request, and must
    // not confirm this one.
    while receive(socket, buffer, libc::MSG_DONTWAIT).is_ok() {}
    // SAFETY: the kernel reads `bytes.len()` bytes from the slice during the call.
    let sent = unsafe { libc::send(socket.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sends the messages and waits for the `expected` confirmations.
fn request(socket: &OwnedFd, bytes: &[u8], expected: usize) -> io::Result<()> {
    let mut buffer = [0u8; 8192];
    send(socket, bytes, &mut buffer)?;
    let mut confirmed = 0;
    while confirmed < expected {
        match receive(socket, &mut buffer, 0) {
            Ok(read) => confirmed += confirmations(&buffer[..read])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn receive(socket: &OwnedFd, buffer: &mut [u8], flags: libc::c_int) -> io::Result<usize> {
    // SAFETY: the kernel writes at most `buffer.len()` bytes into the buffer.
    let read = unsafe {
        libc::recv(
            socket.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            flags,
        )
    };
    usize::try_from(read).map_err(|_| io::Error::last_os_error())
}

/// Counts the confirmations. The first refusal is the error.
fn confirmations(mut bytes: &[u8]) -> io::Result<usize> {
    let mut count = 0;
    while !bytes.is_empty() {
        let (kind, body) = next_message(&mut bytes)?;
        if i32::from(kind) == libc::NLMSG_ERROR {
            match i32::from_ne_bytes(*body.first_chunk().ok_or_else(malformed)?) {
                0 => count += 1,
                error => return Err(io::Error::from_raw_os_error(-error)),
            }
        }
    }
    Ok(count)
}

fn malformed() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// Cuts off the first message: its kind, and what follows its header.
fn next_message<'a>(bytes: &mut &'a [u8]) -> io::Result<(u16, &'a [u8])> {
    let length = u32::from_ne_bytes(*bytes.first_chunk().ok_or_else(malformed)?) as usize;
    let message = bytes.get(..length).ok_or_else(malformed)?;
    let body = message.get(16..).ok_or_else(malformed)?;
    *bytes = &bytes[length.next_multiple_of(4).min(bytes.len())..];
    Ok((u16::from_ne_bytes([message[4], message[5]]), body))
}

/// The attributes with their numbers, up to the first one that is not whole.
fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let length = usize::from(u16::from_ne_bytes(*bytes.first_chunk()?));
        let attribute = bytes.get(..length)?;
        let number = u16::from_ne_bytes(*attribute.get(2..)?.first_chunk()?);
        let value = attribute.get(4..)?;
        bytes = &bytes[length.next_multiple_of(4).min(bytes.len())..];
        Some((number & libc::NLA_TYPE_MASK as u16, value))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_possible_ports_are_accepted() {
        let rules = |first, last| FirewallRules {
            mode: FirewallMode::Custom,
            ports: vec![PortRule {
                protocol: PortProtocol::Udp,
                first,
                last,
            }],
        };
        assert!(rules(1, 65535).check().is_ok());
        assert!(rules(27015, 27015).check().is_ok());
        assert!(rules(0, 10).check().is_err());
        assert!(rules(20, 10).check().is_err());
        let mut many = rules(1, 1);
        many.ports = vec![many.ports[0]; MAX_PORT_RULES];
        assert!(many.check().is_ok());
        many.ports.push(many.ports[0]);
        assert!(many.check().is_err());
    }

    fn answer(code: i32) -> Vec<u8> {
        let mut bytes = 36u32.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&(libc::NLMSG_ERROR as u16).to_ne_bytes());
        bytes.resize(16, 0);
        bytes.extend_from_slice(&code.to_ne_bytes());
        bytes.resize(36, 0);
        bytes
    }

    #[test]
    fn the_rest_of_a_refused_request_confirms_nothing() {
        let (socket, kernel) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let limit = std::time::Duration::from_millis(50);
        socket.set_read_timeout(Some(limit)).unwrap();
        kernel.send(&answer(0)).unwrap();
        kernel.send(&answer(0)).unwrap();
        assert!(request(&socket.into(), &[1], 1).is_err());
    }

    #[test]
    fn the_answers_of_the_kernel_are_read_with_care() {
        assert_eq!(confirmations(&[answer(0), answer(0)].concat()).unwrap(), 2);
        let refused = confirmations(&[answer(0), answer(-libc::EPERM)].concat()).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::EPERM));
        for length in 1..36 {
            assert!(confirmations(&answer(0)[..length]).is_err(), "{length}");
        }
        assert!(confirmations(&[0; 16]).is_err());
    }

    #[test]
    fn the_state_of_ufw_is_the_last_line_that_says_it() {
        let enabled = |text| ufw_setting(text, "ENABLED");
        assert_eq!(
            enabled("# ENABLED=no\nENABLED=yes\nLOGLEVEL=low\n"),
            Some("yes")
        );
        assert_eq!(enabled("ENABLED=no\nENABLED=\"YES\"\n"), Some("YES"));
        assert_eq!(enabled("#ENABLED=yes\nENABLED_X=yes\n"), None);
    }

    #[test]
    fn only_a_rule_for_the_whole_interface_lets_the_members_in() {
        let written = |build: &dyn Fn(&mut Expressions)| {
            rule("filter", UFW_RULES, |e| build(e)).finish()[20..].to_vec()
        };
        // `iptables` writes the name with one zero, and `nft` fills the field.
        let short = written(&|e| {
            e.meta(META_INPUT_NAME).compare(EQUAL, b"rustmin0\0");
            e.push("counter", |a| a.bytes(1, &[0; 8]));
            e.verdict(ACCEPT, None);
        });
        let full = written(&|e| {
            e.meta(META_INPUT_NAME).compare(EQUAL, &padded("rustmin0"));
            e.verdict(ACCEPT, None);
        });
        for rule in [&short, &full] {
            assert!(lets_all_in(rule, "rustmin0"));
            assert!(!lets_all_in(rule, "rustmin") && !lets_all_in(rule, "rustmin01"));
            for length in 0..rule.len() {
                assert!(!lets_all_in(&rule[..length], "rustmin0"), "{length}");
            }
        }
        let others: [&dyn Fn(&mut Expressions); 4] = [
            &|e| {
                e.meta(META_INPUT_NAME).compare(EQUAL, &padded("rustmin0"));
                e.verdict(DROP, None);
            },
            &|e| {
                e.meta(META_INPUT_NAME)
                    .compare(NOT_EQUAL, &padded("rustmin0"));
                e.verdict(ACCEPT, None);
            },
            &|e| {
                e.meta(META_INPUT_NAME).compare(EQUAL, &padded("rustmin0"));
                e.protocol(libc::IPPROTO_TCP).transport(2, 2);
                e.compare(EQUAL, &25565u16.to_be_bytes())
                    .verdict(ACCEPT, None);
            },
            &|e| {
                e.verdict(ACCEPT, None);
            },
        ];
        for (index, build) in others.iter().enumerate() {
            assert!(!lets_all_in(&written(build), "rustmin0"), "{index}");
        }
    }
}
