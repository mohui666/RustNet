//! Ethernet, next-hop resolution and local delivery. A pending ARP request
//! never stalls unrelated destinations. The caller supplies monotonic ms.
use crate::{Config, Device, Error, Ip, MTU, Mac, Result, Stats, wire::*};

const CACHE: usize = 8;
const PENDING: usize = 12;
pub const FRAME: usize = ETH + MTU;
#[derive(Clone, Copy)]
struct Neighbor {
    ip: Ip,
    mac: Mac,
    until: u64,
}
impl Neighbor {
    const EMPTY: Self = Self {
        ip: Ip::UNSPECIFIED,
        mac: [0; 6],
        until: 0,
    };
}
#[derive(Clone, Copy)]
struct Out {
    next: Ip,
    len: usize,
    since: u64,
    frame: [u8; FRAME],
}
impl Out {
    const EMPTY: Self = Self {
        next: Ip::UNSPECIFIED,
        len: 0,
        since: 0,
        frame: [0; FRAME],
    };
}
pub struct Link {
    pub config: Config,
    pub now: u64,
    pub stats: Stats,
    cache: [Neighbor; CACHE],
    pending: [Out; PENDING],
    next_id: u16,
    cursor: usize,
}
impl Link {
    pub const fn new(config: Config) -> Self {
        Self {
            config,
            now: 0,
            stats: Stats::ZERO,
            cache: [Neighbor::EMPTY; CACHE],
            pending: [Out::EMPTY; PENDING],
            next_id: 0,
            cursor: 0,
        }
    }
    pub fn neighbors(&self) -> impl Iterator<Item = (Ip, Mac)> + '_ {
        self.cache
            .iter()
            .filter(|e| e.until > self.now && e.mac != [0; 6])
            .map(|e| (e.ip, e.mac))
    }
    pub fn local(&self, ip: Ip) -> bool {
        ip.is_loopback() || self.config.address == ip && !ip.is_unspecified()
    }
    pub fn broadcast(&self, ip: Ip) -> bool {
        ip.is_broadcast()
            || self.config.prefix < 31
                && !self.config.address.is_unspecified()
                && ip.to_bits() == self.config.address.to_bits() | !self.config.mask().to_bits()
    }
    pub fn source(&self, dst: Ip) -> Result<Ip> {
        if dst.is_loopback() {
            Ok(Ip::LOCALHOST)
        } else if self.config.address.is_unspecified() {
            Err(Error::NetworkDown)
        } else {
            Ok(self.config.address)
        }
    }
    fn route(&self, dst: Ip) -> Result<Ip> {
        if dst.is_unspecified() || dst.is_multicast() {
            return Err(Error::Unreachable);
        }
        if self.local(dst) {
            return Ok(Ip::LOCALHOST);
        }
        let local = self.source(dst)?;
        if self.broadcast(dst) {
            Ok(Ip::BROADCAST)
        } else if (dst.to_bits() ^ local.to_bits()) & self.config.mask().to_bits() == 0 {
            Ok(dst)
        } else if !self.config.gateway.is_unspecified() {
            Ok(self.config.gateway)
        } else {
            Err(Error::Unreachable)
        }
    }
    pub fn room(&self) -> bool {
        self.pending.iter().any(|x| x.len == 0)
    }
    pub fn packet(
        &mut self,
        src: Ip,
        dst: Ip,
        proto: u8,
        len: usize,
        ttl: u8,
    ) -> Result<&mut [u8]> {
        if len > MTU - IP {
            return Err(Error::TooLarge);
        }
        let next = self.route(dst)?;
        if !self.local(src) || src.is_loopback() != dst.is_loopback() {
            return Err(Error::AddressUnavailable);
        }
        let index = (0..PENDING)
            .map(|n| (self.cursor + n) % PENDING)
            .find(|&n| self.pending[n].len == 0)
            .ok_or(Error::WouldBlock)?;
        self.cursor = (index + 1) % PENDING;
        let p = &mut self.pending[index];
        p.next = next;
        p.len = ETH + IP + len;
        p.since = self.now;
        self.next_id = self.next_id.wrapping_add(1);
        ipv4(&mut p.frame[ETH..p.len], src, dst, proto, self.next_id, ttl);
        Ok(&mut p.frame[ETH + IP..p.len])
    }
    fn cache_index(&self, addr: Ip) -> usize {
        self.cache
            .iter()
            .position(|e| e.ip == addr)
            .unwrap_or_else(|| {
                self.cache
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, e)| e.until)
                    .map_or(0, |(i, _)| i)
            })
    }
    pub fn arp<D: Device>(&mut self, dev: &mut D, frame: &[u8]) {
        let from = &frame[6..12];
        let a = &frame[ETH..];
        let cfg = self.config;
        if a.len() < 28
            || a[..6] != [0, 1, 8, 0, 6, 4]
            || a[8..14] != *from
            || ip(a, 24) != cfg.address
            || cfg.address.is_unspecified()
            || from[0] & 1 != 0
            || from == [0; 6]
        {
            self.stats.dropped += 1;
            return;
        }
        let op = u16be(a, 6);
        if op != 1 && (op != 2 || a[18..24] != cfg.mac) {
            self.stats.dropped += 1;
            return;
        }
        let addr = ip(a, 14);
        if self.local(addr) || self.broadcast(addr) || addr.is_multicast() {
            return;
        }
        let mut mac = [0; 6];
        mac.copy_from_slice(from);
        if !addr.is_unspecified() {
            let i = self.cache_index(addr);
            if op == 1 || self.cache[i].ip == addr {
                self.cache[i] = Neighbor {
                    ip: addr,
                    mac,
                    until: self.now.saturating_add(60_000),
                };
            }
        }
        if op == 1 {
            let mut reply = [0; 60];
            arp(&mut reply, (cfg.mac, cfg.address), (mac, addr), true);
            if dev.transmit(&reply) {
                self.stats.tx += 1;
            }
        }
    }
    /// Return the next looped-back IP packet or submit outbound frames to the NIC.
    pub fn flush<D: Device>(&mut self, dev: &mut D, local: &mut [u8; FRAME]) -> Option<usize> {
        for offset in 0..PENDING {
            let i = (self.cursor + offset) % PENDING;
            let p = &self.pending[i];
            if p.len == 0 {
                continue;
            }
            let addr = p.next;
            if addr.is_loopback() {
                let n = p.len - ETH;
                local[..n].copy_from_slice(&p.frame[ETH..p.len]);
                self.pending[i].len = 0;
                self.stats.loopback += 1;
                return Some(n);
            }
            if self.now.saturating_sub(p.since) >= 3_000 {
                self.pending[i].len = 0;
                self.stats.dropped += 1;
                continue;
            }
            let mac = if addr.is_broadcast() {
                [255; 6]
            } else {
                let k = self.cache_index(addr);
                let n = self.cache[k];
                if n.ip != addr || n.until <= self.now {
                    let mut req = [0; 60];
                    arp(
                        &mut req,
                        (self.config.mac, self.config.address),
                        ([0; 6], addr),
                        false,
                    );
                    if dev.transmit(&req) {
                        self.stats.tx += 1;
                        self.cache[k] = Neighbor {
                            ip: addr,
                            mac: [0; 6],
                            until: self.now.saturating_add(500),
                        };
                    }
                    continue;
                }
                if n.mac == [0; 6] {
                    continue;
                }
                n.mac
            };
            let p = &mut self.pending[i];
            ethernet(&mut p.frame, mac, self.config.mac, IPV4);
            let len = p.len.max(60);
            p.frame[p.len..len].fill(0);
            if !dev.transmit(&p.frame[..len]) {
                break;
            }
            self.stats.tx += 1;
            p.len = 0;
        }
        None
    }
}
