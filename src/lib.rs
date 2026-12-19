#![no_std]
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

#[cfg(not(target_pointer_width = "64"))]
compile_error!("RustNet requires a 64-bit target with 64-bit pointers.");

/// An Ethernet controller or a pair of queues provided by the embedding OS.
/// A packet is an Ethernet frame without its preamble or frame check sequence.
pub trait Device {
    /// Return whether a whole packet could be queued. Never block.
    fn transmit(&mut self, frame: &[u8]) -> bool;
    /// Return the length of one received packet, or None if the queue is empty.
    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize>;
}

mod fragment;
mod inet;
mod link;
pub mod local;
mod queue;
mod tcp;
mod wire;

pub use core::net::Ipv4Addr as Ip;
use fragment::Reassembly;
use link::Link;
use queue::Queue;
use tcp::Tcp;
pub use wire::checksum;
use wire::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receive {
    Consume,
    Peek,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shutdown {
    Read,
    Write,
    Both,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    Off,
    On,
}
pub type Mac = [u8; 6];
pub const MTU: usize = 1500;
pub const MAX_UDP: usize = MTU - IP - 8;
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    WouldBlock,
    NoBuffers,
    BadHandle,
    NotConnected,
    Connected,
    InProgress,
    Already,
    Refused,
    Reset,
    TimedOut,
    BrokenPipe,
    MissingDestination,
    AddressInUse,
    AddressUnavailable,
    Unreachable,
    NetworkDown,
    TooLarge,
    Unsupported,
    Permission,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    pub mac: Mac,
    pub address: Ip,
    pub prefix: u8,
    pub gateway: Ip,
}
impl Config {
    pub const OFFLINE: Self = Self {
        mac: [0; 6],
        address: Ip::UNSPECIFIED,
        prefix: 0,
        gateway: Ip::UNSPECIFIED,
    };
    pub fn mask(self) -> Ip {
        Ip::from_bits(
            u32::MAX
                .checked_shl(32 - u32::from(self.prefix.min(32)))
                .unwrap_or(0),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub ip: Ip,
    pub port: u16,
}
impl Endpoint {
    pub const ANY: Self = Self::new(Ip::UNSPECIFIED, 0);
    pub const fn new(ip: Ip, port: u16) -> Self {
        Self { ip, port }
    }
    fn matches(self, dst: Self) -> bool {
        self.port == dst.port && (self.ip.is_unspecified() || self.ip == dst.ip)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    index: usize,
    generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Udp,
    Tcp,
    Icmp,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Closed,
    Bound,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    CloseWait,
    LastAck,
    TimeWait,
}
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ready {
    pub read: bool,
    pub write: bool,
    pub error: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub protocol: Protocol,
    pub local: Endpoint,
    pub peer: Option<Endpoint>,
    pub state: State,
    pub available: usize,
    pub unacked: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    pub rx: u64,
    pub tx: u64,
    pub loopback: u64,
    pub dropped: u64,
    pub icmp: u64,
    pub udp: u64,
    pub tcp: u64,
    pub retransmits: u64,
}
impl Stats {
    const ZERO: Self = Self {
        rx: 0,
        tx: 0,
        loopback: 0,
        dropped: 0,
        icmp: 0,
        udp: 0,
        tcp: 0,
        retransmits: 0,
    };
}

#[derive(Clone, Copy)]
struct Socket {
    generation: u64,
    proto: Protocol,
    local: Endpoint,
    peer: Option<Endpoint>,
    state: State,
    error: Option<Error>,
    rx: Queue,
    tcp: Tcp,
    ttl: u8,
    broadcast: bool,
    reuse: bool,
    shut_read: bool,
    shut_write: bool,
    detached: bool,
}
impl Socket {
    const EMPTY: Self = Self {
        generation: 0,
        proto: Protocol::Udp,
        local: Endpoint::ANY,
        peer: None,
        state: State::Closed,
        error: None,
        rx: Queue::EMPTY,
        tcp: Tcp::EMPTY,
        ttl: 64,
        broadcast: false,
        reuse: false,
        shut_read: false,
        shut_write: false,
        detached: false,
    };
    fn info(&self) -> Info {
        Info {
            protocol: self.proto,
            local: self.local,
            peer: self.peer,
            state: self.state,
            available: self.rx.available(),
            unacked: self.tcp.len,
        }
    }
    fn remote_eof(&self) -> bool {
        matches!(
            self.state,
            State::CloseWait | State::Closing | State::LastAck | State::TimeWait
        ) || self.state == State::Closed && self.peer.is_some()
    }
    fn active(&self) -> bool {
        self.generation != 0
    }
}

/// Fixed socket table. All progress is driven by [Stack::poll]. There are no
/// global variables or hidden worker threads. Each accepted TCP child uses a slot.
pub struct Stack<const N: usize> {
    link: Link,
    sockets: [Socket; N],
    fragments: [Reassembly; 2],
    next_port: u16,
    serial: u64,
    isn: u32,
}
impl<const N: usize> Stack<N> {
    /// Supply a per-boot seed for initial sequence numbers and ephemeral ports.
    pub const fn new(config: Config, seed: u32) -> Self {
        Self {
            link: Link::new(config),
            sockets: [Socket::EMPTY; N],
            fragments: [Reassembly::EMPTY; 2],
            next_port: 49152 | seed as u16 & 0x3fff,
            serial: 0,
            isn: seed,
        }
    }
    pub fn config(&self) -> Config {
        self.link.config
    }
    pub fn stats(&self) -> Stats {
        self.link.stats
    }
    pub fn neighbors(&self) -> impl Iterator<Item = (Ip, Mac)> + '_ {
        self.link.neighbors()
    }
    pub fn connections(&self) -> impl Iterator<Item = Info> + '_ {
        self.sockets.iter().filter(|s| s.active()).map(Socket::info)
    }
    fn get(&self, h: Handle) -> Result<&Socket> {
        self.sockets
            .get(h.index)
            .filter(|s| s.generation == h.generation && !s.detached)
            .ok_or(Error::BadHandle)
    }
    fn get_mut(&mut self, h: Handle) -> Result<&mut Socket> {
        self.get(h)?;
        Ok(&mut self.sockets[h.index])
    }
    pub fn info(&self, h: Handle) -> Result<Info> {
        Ok(self.get(h)?.info())
    }
    pub fn take_error(&mut self, h: Handle) -> Result<Option<Error>> {
        Ok(self.get_mut(h)?.error.take())
    }
    pub fn set_ttl(&mut self, h: Handle, ttl: u8) -> Result<()> {
        if ttl == 0 {
            return Err(Error::Invalid);
        }
        self.get_mut(h)?.ttl = ttl;
        Ok(())
    }
    pub fn ttl(&self, h: Handle) -> Result<u8> {
        Ok(self.get(h)?.ttl)
    }
    pub fn set_broadcast(&mut self, h: Handle, allow: Setting) -> Result<()> {
        self.get_mut(h)?.broadcast = allow == Setting::On;
        Ok(())
    }
    pub fn broadcast(&self, h: Handle) -> Result<bool> {
        Ok(self.get(h)?.broadcast)
    }
    pub fn set_reuse(&mut self, h: Handle, allow: Setting) -> Result<()> {
        self.get_mut(h)?.reuse = allow == Setting::On;
        Ok(())
    }
    pub fn reuse(&self, h: Handle) -> Result<bool> {
        Ok(self.get(h)?.reuse)
    }
    pub fn socket(&mut self, proto: Protocol) -> Result<Handle> {
        let index = self
            .sockets
            .iter()
            .position(|s| !s.active())
            .ok_or(Error::NoBuffers)?;
        self.serial = self.serial.wrapping_add(1).max(1);
        self.sockets[index] = Socket {
            generation: self.serial,
            proto,
            ..Socket::EMPTY
        };
        Ok(Handle {
            index,
            generation: self.serial,
        })
    }
    fn occupied(&self, h: Handle, local: Endpoint, proto: Protocol) -> bool {
        self.sockets.iter().any(|s| {
            s.active()
                && s.generation != h.generation
                && s.proto == proto
                && (s.local.matches(local) || local.matches(s.local))
                && !(s.reuse
                    && self.sockets[h.index].reuse
                    && s.state != State::Listen
                    && s.peer.is_some())
        })
    }
    pub fn bind(&mut self, h: Handle, mut local: Endpoint) -> Result<Endpoint> {
        let s = self.get(h)?;
        if s.state != State::Closed || s.peer.is_some() {
            return Err(Error::Invalid);
        }
        let proto = s.proto;
        if !local.ip.is_unspecified() && !self.link.local(local.ip) {
            return Err(Error::AddressUnavailable);
        }
        if proto == Protocol::Icmp {
            local.port = 0;
        } else if local.port == 0 {
            for _ in 0..=N {
                local.port = self.next_port;
                self.next_port = self.next_port.wrapping_add(1).max(49152);
                if !self.occupied(h, local, proto) {
                    break;
                }
            }
            if self.occupied(h, local, proto) {
                return Err(Error::AddressInUse);
            }
        } else if self.occupied(h, local, proto) {
            return Err(Error::AddressInUse);
        }
        let s = self.get_mut(h)?;
        s.local = local;
        s.state = State::Bound;
        Ok(local)
    }
    fn autobind(&mut self, h: Handle, remote: Ip) -> Result<Endpoint> {
        if self.get(h)?.state == State::Closed {
            self.bind(h, Endpoint::ANY)?;
        }
        let mut src = self.get(h)?.local;
        if src.ip.is_unspecified() {
            src.ip = self.link.source(remote)?;
        }
        Ok(src)
    }
    /// Start an active open. TCP returns InProgress until poll() has received
    /// SYN+ACK. A retry consumes the completion result once.
    pub fn connect(&mut self, h: Handle, to: Endpoint) -> Result<()> {
        let s = self.get_mut(h)?;
        if s.proto == Protocol::Tcp && s.tcp.connecting {
            if let Some(err) = s.error.take() {
                s.tcp.connecting = false;
                return Err(err);
            }
            if s.peer != Some(to) {
                return Err(Error::Already);
            }
            if s.state == State::SynSent {
                return Err(Error::Already);
            }
            s.tcp.connecting = false;
            return if s.state == State::Closed {
                Err(Error::Refused)
            } else {
                Ok(())
            };
        }
        if s.proto == Protocol::Tcp && !matches!(s.state, State::Closed | State::Bound) {
            return Err(Error::Connected);
        }
        if (s.proto != Protocol::Icmp && to.port == 0) || to.ip.is_unspecified() {
            return Err(Error::Invalid);
        }
        if s.proto == Protocol::Tcp && self.link.broadcast(to.ip) {
            return Err(Error::Unreachable);
        }
        let src = self.autobind(h, to.ip)?;
        let s = &mut self.sockets[h.index];
        if s.proto != Protocol::Tcp {
            s.peer = Some(to);
            s.local = src;
            s.state = State::Established;
            return Ok(());
        }
        self.active_open(h, src, to)
    }
    pub fn listen(&mut self, h: Handle, backlog: usize) -> Result<()> {
        let s = self.get(h)?;
        if s.proto != Protocol::Tcp {
            return Err(Error::Unsupported);
        }
        if s.state == State::Closed {
            self.bind(h, Endpoint::ANY)?;
        }
        let s = self.get_mut(h)?;
        if !matches!(s.state, State::Bound | State::Listen) {
            return Err(Error::Invalid);
        }
        s.state = State::Listen;
        s.tcp.backlog = backlog.clamp(1, N.max(1));
        Ok(())
    }
    fn waiting(&self, h: Handle) -> Option<usize> {
        self.sockets
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.active()
                    && s.tcp.parent == Some(h)
                    && matches!(s.state, State::Established | State::CloseWait)
            })
            .min_by_key(|(_, s)| s.generation)
            .map(|(i, _)| i)
    }
    pub fn accept(&mut self, h: Handle) -> Result<(Handle, Endpoint)> {
        if self.get(h)?.state != State::Listen {
            return Err(Error::Invalid);
        }
        let i = self.waiting(h).ok_or(Error::WouldBlock)?;
        let s = &mut self.sockets[i];
        s.tcp.parent = None;
        Ok((
            Handle {
                index: i,
                generation: s.generation,
            },
            s.peer.ok_or(Error::NotConnected)?,
        ))
    }
    pub fn ready(&self, h: Handle) -> Result<Ready> {
        let s = self.get(h)?;
        if s.state == State::Listen {
            return Ok(Ready {
                read: self.waiting(h).is_some(),
                ..Ready::default()
            });
        }
        let error = s.error.is_some();
        let read = s.rx.readable() || s.shut_read || s.remote_eof() || error;
        let write = error
            || s.shut_write
            || self.link.room()
                && (s.proto != Protocol::Tcp
                    || matches!(s.state, State::Established | State::CloseWait)
                        && s.tcp.can_send());
        Ok(Ready { read, write, error })
    }
    pub fn send(&mut self, h: Handle, target: Option<Endpoint>, data: &[u8]) -> Result<usize> {
        let s = self.get_mut(h)?;
        if let Some(err) = s.error.take() {
            return Err(err);
        }
        if s.shut_write {
            return Err(Error::BrokenPipe);
        }
        if s.proto == Protocol::Tcp {
            if target.is_some() {
                return Err(Error::Connected);
            }
            return self.send_tcp(h, data);
        }
        let to = target.or(s.peer).ok_or(Error::MissingDestination)?;
        if !s.broadcast && self.link.broadcast(to.ip) {
            return Err(Error::Permission);
        }
        let from = self.autobind(h, to.ip)?;
        let s = &self.sockets[h.index];
        if s.proto == Protocol::Icmp {
            if data.len() < 8 || checksum(data) != 0 {
                return Err(Error::Invalid);
            }
            self.link
                .packet(from.ip, to.ip, ICMP, data.len(), s.ttl)?
                .copy_from_slice(data);
        } else {
            if to.port == 0 {
                return Err(Error::Invalid);
            }
            if data.len() > MAX_UDP {
                return Err(Error::TooLarge);
            }
            let buf = self
                .link
                .packet(from.ip, to.ip, UDP, data.len() + 8, s.ttl)?;
            udp(buf, from, to, data);
        }
        Ok(data.len())
    }
    pub fn recv(&mut self, h: Handle, buf: &mut [u8], mode: Receive) -> Result<(usize, Endpoint)> {
        let s = self.get_mut(h)?;
        if s.proto == Protocol::Tcp && matches!(s.state, State::Listen | State::Bound)
            || s.state == State::Closed && s.proto == Protocol::Tcp && s.peer.is_none()
        {
            return Err(Error::NotConnected);
        }
        if s.rx.readable() && !s.shut_read {
            let (n, src) = s.rx.read(buf, mode);
            let from = src.or(s.peer).unwrap_or(Endpoint::ANY);
            if s.proto == Protocol::Tcp && mode == Receive::Consume && n > 0 {
                s.tcp.ack_pending = true;
            }
            return Ok((n, from));
        }
        if let Some(e) = s.error.take() {
            return Err(e);
        }
        if s.remote_eof() || s.shut_read || s.proto == Protocol::Tcp && buf.is_empty() {
            return Ok((0, s.peer.unwrap_or(Endpoint::ANY)));
        }
        Err(Error::WouldBlock)
    }
    pub fn shutdown(&mut self, h: Handle, how: Shutdown) -> Result<()> {
        let (read, write) = (how != Shutdown::Write, how != Shutdown::Read);
        let s = self.get_mut(h)?;
        if s.peer.is_none() || matches!(s.state, State::Closed | State::SynSent) {
            return Err(Error::NotConnected);
        }
        s.shut_read |= read;
        s.shut_write |= write;
        if read {
            s.rx = Queue::EMPTY;
        }
        Ok(())
    }
    pub fn close(&mut self, h: Handle) -> Result<()> {
        let now = self.link.now;
        let s = self.get_mut(h)?;
        if s.proto == Protocol::Tcp
            && !matches!(
                s.state,
                State::Closed | State::Bound | State::SynSent | State::Listen
            )
        {
            s.shut_write = true;
            s.detached = true;
            if s.state != State::TimeWait {
                s.tcp.deadline = now.saturating_add(30_000);
            }
        } else {
            s.generation = 0;
            for c in self.sockets.iter_mut().filter(|x| x.tcp.parent == Some(h)) {
                c.generation = 0;
            }
        }
        Ok(())
    }
}
