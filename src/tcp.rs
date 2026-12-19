//! Reliable byte streams for a small, single-interface machine. Keep one
//! flight per socket, advance it only for an in-window ACK, and retransmit
//! from a private copy. No host TCP implementation is used.
use crate::{Endpoint, Error, Handle, Protocol, Result, Socket, Stack, State, link::Link, wire::*};
use State::*;

const SYN: u8 = 2;
const ACK: u8 = 16;
const FIN: u8 = 1;
const RST: u8 = 4;
const PSH: u8 = 8;
const MSS: usize = crate::MTU - IP - 20;
const TIME_WAIT: u64 = 2_000;

#[derive(Clone, Copy)]
pub(super) struct Tcp {
    pub parent: Option<Handle>,
    pub backlog: usize,
    pub connecting: bool,
    pub ack_pending: bool,
    pub deadline: u64,
    pub len: usize,
    data: [u8; MSS],
    /// First unacknowledged sequence, next sequence expected from the peer.
    snd: u32,
    rcv: u32,
    flight: u8,
    window: usize,
    mss: usize,
    due: u64,
    retries: u8,
}
impl Tcp {
    pub const EMPTY: Self = Self {
        parent: None,
        backlog: 0,
        connecting: false,
        ack_pending: false,
        deadline: 0,
        len: 0,
        data: [0; MSS],
        snd: 0,
        rcv: 0,
        flight: 0,
        window: 0,
        mss: 536,
        due: 0,
        retries: 0,
    };
    fn span(&self) -> u32 {
        self.len as u32 + u32::from(self.flight & (SYN | FIN) != 0)
    }
    pub fn can_send(&self) -> bool {
        self.flight == 0 && self.window != 0
    }
    fn start(&mut self, flags: u8, now: u64) {
        self.flight = flags;
        self.retries = 0;
        self.due = now.saturating_add(500);
    }
    fn advance(&mut self, ack: u32) -> bool {
        let delta = ack.wrapping_sub(self.snd);
        if delta == 0 || delta > self.span() {
            return false;
        }
        self.snd = ack;
        if delta as usize >= self.len {
            self.flight = 0;
            self.len = 0;
        } else {
            self.data.copy_within(delta as usize..self.len, 0);
            self.len -= delta as usize;
        }
        true
    }
}

struct Segment<'a> {
    from: Endpoint,
    to: Endpoint,
    seq: u32,
    ack: u32,
    flags: u8,
    window: usize,
    mss: usize,
    data: &'a [u8],
}
impl<'a> Segment<'a> {
    fn parse(p: &Packet<'a>) -> Option<Self> {
        let b = p.data;
        if b.len() < 20
            || transport(p.src, p.dst, TCP, b) != 0
            || u16be(b, 0) == 0
            || u16be(b, 2) == 0
        {
            return None;
        }
        let header = usize::from(b[12] >> 4) * 4;
        if header < 20 || header > b.len() || b[13] & (SYN | FIN) == SYN | FIN {
            return None;
        }
        let mut options = &b[20..header];
        let mut mss = 536;
        while let Some(&kind) = options.first() {
            if kind == 0 {
                break;
            }
            if kind == 1 {
                options = &options[1..];
                continue;
            }
            let len = usize::from(*options.get(1)?);
            if len < 2 || len > options.len() {
                return None;
            }
            if kind == 2 && len == 4 {
                mss = usize::from(u16be(options, 2)).clamp(1, MSS);
            }
            options = &options[len..];
        }
        Some(Self {
            from: Endpoint::new(p.src, u16be(b, 0)),
            to: Endpoint::new(p.dst, u16be(b, 2)),
            seq: u32be(b, 4),
            ack: u32be(b, 8),
            flags: b[13],
            window: usize::from(u16be(b, 14)),
            mss,
            data: &b[header..],
        })
    }
    fn emit(&self, link: &mut Link, ttl: u8) -> Result<()> {
        let header = if self.flags & SYN != 0 { 24 } else { 20 };
        let b = link.packet(self.from.ip, self.to.ip, TCP, header + self.data.len(), ttl)?;
        b[..header].fill(0);
        put16(b, 0, self.from.port);
        put16(b, 2, self.to.port);
        put32(b, 4, self.seq);
        put32(b, 8, self.ack);
        b[12] = (header as u8 / 4) << 4;
        b[13] = self.flags;
        put16(b, 14, self.window as u16);
        if header == 24 {
            b[20..22].copy_from_slice(&[2, 4]);
            put16(b, 22, MSS as u16);
        }
        b[header..].copy_from_slice(self.data);
        let c = transport(self.from.ip, self.to.ip, TCP, b);
        put16(b, 16, c);
        Ok(())
    }
    fn reject(&self, link: &mut Link) {
        if self.flags & RST != 0 {
            return;
        }
        let has_ack = self.flags & ACK != 0;
        let size = self.data.len() as u32 + u32::from(self.flags & (SYN | FIN) != 0);
        let reset = Segment {
            from: self.to,
            to: self.from,
            seq: if has_ack { self.ack } else { 0 },
            ack: if has_ack {
                0
            } else {
                self.seq.wrapping_add(size)
            },
            flags: if has_ack { RST } else { RST | ACK },
            window: 0,
            mss: 0,
            data: &[],
        };
        if reset.emit(link, 64).is_err() {
            link.stats.dropped += 1;
        }
    }
}
enum Output {
    Ack,
    Flight,
}
impl Socket {
    fn emit(&self, link: &mut Link, output: Output) -> Result<()> {
        let pure_ack = matches!(output, Output::Ack);
        let t = &self.tcp;
        let flags = if pure_ack { ACK } else { t.flight };
        Segment {
            from: self.local,
            to: self.peer.ok_or(Error::NotConnected)?,
            seq: t.snd.wrapping_add(if pure_ack { t.span() } else { 0 }),
            ack: if flags & ACK != 0 { t.rcv } else { 0 },
            flags,
            window: self.rx.room(),
            mss: MSS,
            data: if pure_ack { &[] } else { &t.data[..t.len] },
        }
        .emit(link, self.ttl)
    }
    fn acknowledge(&mut self, link: &mut Link) {
        self.tcp.ack_pending = self.emit(link, Output::Ack).is_err();
    }
    fn abort(&mut self, err: Error) {
        self.state = Closed;
        self.error = Some(err);
        self.tcp.flight = 0;
        self.tcp.len = 0;
        self.tcp.ack_pending = false;
        if self.detached || self.tcp.parent.is_some() {
            self.generation = 0;
        }
    }
    fn time_wait(&mut self, now: u64) {
        self.state = TimeWait;
        self.tcp.deadline = now.saturating_add(TIME_WAIT);
    }
    fn incoming(&mut self, m: &Segment<'_>, link: &mut Link) {
        let flags = m.flags;
        if self.state == SynSent {
            if flags & ACK == 0 || m.ack != self.tcp.snd.wrapping_add(1) {
                return;
            }
            if flags & RST != 0 {
                self.abort(Error::Refused);
                return;
            }
            if flags & SYN == 0 {
                return;
            }
            self.tcp.advance(m.ack);
            self.tcp.mss = m.mss;
            self.tcp.window = m.window;
            self.tcp.rcv = m.seq.wrapping_add(1);
            self.state = Established;
            self.acknowledge(link);
            return;
        }
        if flags & RST != 0 {
            if m.seq == self.tcp.rcv {
                self.abort(Error::Reset);
            }
            return;
        }
        if self.state == SynReceived && flags & SYN != 0 && m.seq.wrapping_add(1) == self.tcp.rcv {
            self.tcp.due = link.now;
            return;
        }
        if m.seq != self.tcp.rcv || flags & SYN != 0 {
            self.acknowledge(link);
            return;
        }
        if flags & ACK == 0 {
            return;
        }
        let progress = m.ack.wrapping_sub(self.tcp.snd);
        if progress > self.tcp.span() && progress < (1 << 31) {
            self.acknowledge(link);
            return;
        }
        if progress <= self.tcp.span() {
            self.tcp.window = m.window;
        }
        if self.tcp.advance(m.ack) && self.tcp.flight == 0 {
            match self.state {
                SynReceived => self.state = Established,
                FinWait1 => self.state = FinWait2,
                Closing => self.time_wait(link.now),
                LastAck => {
                    self.state = Closed;
                    if self.detached {
                        self.generation = 0;
                    }
                    return;
                }
                _ => {}
            }
        }
        if self.state == SynReceived {
            return;
        }
        let fin = flags & FIN != 0;
        if m.data.is_empty() && !fin {
            return;
        }
        if !self.remote_eof() {
            let n = if self.shut_read || self.detached {
                m.data.len()
            } else {
                self.rx.push(m.data)
            };
            self.tcp.rcv = self.tcp.rcv.wrapping_add(n as u32);
            if n == m.data.len() && fin {
                self.tcp.rcv = self.tcp.rcv.wrapping_add(1);
                match self.state {
                    Established => self.state = CloseWait,
                    FinWait1 => self.state = Closing,
                    FinWait2 => self.time_wait(link.now),
                    _ => {}
                }
            }
        }
        self.acknowledge(link);
    }
}

impl<const N: usize> Stack<N> {
    fn initial_sequence(&mut self) -> u32 {
        self.isn = self.isn.wrapping_add(64001);
        self.isn
            .wrapping_add((self.link.now as u32).wrapping_mul(250))
    }
    pub(super) fn active_open(&mut self, h: Handle, src: Endpoint, to: Endpoint) -> Result<()> {
        let seq = self.initial_sequence();
        let s = &mut self.sockets[h.index];
        let saved = s.local;
        s.local = src;
        s.peer = Some(to);
        s.tcp = Tcp {
            snd: seq,
            connecting: true,
            ..Tcp::EMPTY
        };
        s.tcp.start(SYN, self.link.now);
        if let Err(e) = s.emit(&mut self.link, Output::Flight) {
            s.peer = None;
            s.local = saved;
            s.tcp = Tcp::EMPTY;
            return Err(e);
        }
        s.state = SynSent;
        Err(Error::InProgress)
    }
    fn passive_open(&mut self, parent: Handle, m: &Segment<'_>) {
        let listener = &self.sockets[parent.index];
        if self
            .sockets
            .iter()
            .filter(|s| s.active() && s.tcp.parent == Some(parent))
            .count()
            >= listener.tcp.backlog
        {
            self.link.stats.dropped += 1;
            return;
        }
        let (ttl, reuse) = (listener.ttl, listener.reuse);
        let Ok(h) = self.socket(Protocol::Tcp) else {
            self.link.stats.dropped += 1;
            return;
        };
        let seq = self.initial_sequence();
        let s = &mut self.sockets[h.index];
        s.local = m.to;
        s.peer = Some(m.from);
        s.state = SynReceived;
        s.ttl = ttl;
        s.reuse = reuse;
        s.tcp = Tcp {
            snd: seq,
            rcv: m.seq.wrapping_add(1),
            window: m.window,
            mss: m.mss,
            parent: Some(parent),
            ..Tcp::EMPTY
        };
        s.tcp.start(SYN | ACK, self.link.now);
        if s.emit(&mut self.link, Output::Flight).is_err() {
            s.generation = 0;
            self.link.stats.dropped += 1;
        }
    }
    pub(super) fn receive_tcp(&mut self, p: &Packet<'_>) {
        let Some(m) = Segment::parse(p) else {
            self.link.stats.dropped += 1;
            return;
        };
        self.link.stats.tcp += 1;
        let mut listener = None;
        for (index, s) in self.sockets.iter_mut().enumerate() {
            if !s.active() || s.proto != Protocol::Tcp || !s.local.matches(m.to) {
                continue;
            }
            if s.state != Closed && s.peer == Some(m.from) {
                s.incoming(&m, &mut self.link);
                return;
            }
            if s.state == Listen && m.flags & (RST | SYN | ACK) == SYN {
                listener = Some(Handle {
                    index,
                    generation: s.generation,
                });
            }
        }
        if let Some(h) = listener {
            self.passive_open(h, &m);
        } else {
            m.reject(&mut self.link);
        }
    }
    pub(super) fn send_tcp(&mut self, h: Handle, data: &[u8]) -> Result<usize> {
        let s = &mut self.sockets[h.index];
        if !matches!(s.state, Established | CloseWait) {
            return Err(Error::NotConnected);
        }
        if data.is_empty() {
            return Ok(0);
        }
        if !s.tcp.can_send() {
            return Err(Error::WouldBlock);
        }
        let n = data.len().min(s.tcp.window).min(s.tcp.mss);
        s.tcp.data[..n].copy_from_slice(&data[..n]);
        s.tcp.len = n;
        s.tcp.start(PSH | ACK, self.link.now);
        if let Err(e) = s.emit(&mut self.link, Output::Flight) {
            s.tcp.len = 0;
            s.tcp.flight = 0;
            return Err(e);
        }
        Ok(n)
    }
    pub(super) fn timers(&mut self) {
        let link = &mut self.link;
        for s in &mut self.sockets {
            if !s.active() || s.proto != Protocol::Tcp {
                continue;
            }
            if (s.detached || s.state == TimeWait) && link.now >= s.tcp.deadline {
                if s.detached {
                    s.generation = 0;
                } else {
                    s.state = Closed;
                }
                continue;
            }
            if s.tcp.ack_pending {
                s.acknowledge(link);
            }
            if s.tcp.flight != 0 && link.now >= s.tcp.due {
                if s.tcp.retries >= 5 {
                    s.abort(Error::TimedOut);
                } else if s.emit(link, Output::Flight).is_ok() {
                    link.stats.retransmits += 1;
                    s.tcp.retries += 1;
                    s.tcp.due = link.now.saturating_add(500 << s.tcp.retries.min(3));
                }
            } else if s.shut_write
                && s.tcp.flight == 0
                && matches!(s.state, Established | CloseWait)
            {
                s.tcp.start(FIN | ACK, link.now);
                if s.emit(link, Output::Flight).is_ok() {
                    s.state = if s.state == Established {
                        FinWait1
                    } else {
                        LastAck
                    };
                } else {
                    s.tcp.flight = 0;
                }
            }
        }
    }
}
