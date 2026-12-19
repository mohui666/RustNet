use crate::{Device, Endpoint, MTU, Protocol, Stack, fragment::Reassembly, link::FRAME, wire::*};

enum Source {
    Wire,
    Local,
}
impl<const N: usize> Stack<N> {
    /// Poll a bounded number of packets. Periodic calls also drive ARP
    /// resolution and TCP retries when the receive queue is empty.
    pub fn poll<D: Device>(&mut self, dev: &mut D, now_ms: u64) {
        self.link.now = self.link.now.max(now_ms);
        let mut data = [0; FRAME];
        for _ in 0..32 {
            let Some(n) = dev.receive(&mut data) else {
                break;
            };
            self.link.stats.rx += 1;
            if !(ETH..=FRAME).contains(&n)
                || self.link.config.address.is_unspecified()
                || data[..6] != self.link.config.mac && data[..6] != [255; 6]
            {
                self.link.stats.dropped += 1;
                continue;
            }
            match u16be(&data, 12) {
                ARP => self.link.arp(dev, &data[..n]),
                IPV4 => self.receive_ip(&data[ETH..n], Source::Wire),
                _ => self.link.stats.dropped += 1,
            }
        }
        self.timers();
        for _ in 0..48 {
            let Some(n) = self.link.flush(dev, &mut data) else {
                break;
            };
            self.receive_ip(&data[..n], Source::Local);
        }
    }
    fn receive_ip(&mut self, data: &[u8], source: Source) {
        let Some(p) = Packet::parse(data) else {
            self.link.stats.dropped += 1;
            return;
        };
        if !self.link.local(p.dst) && !self.link.broadcast(p.dst)
            || matches!(source, Source::Wire) && (p.dst.is_loopback() || p.src.is_loopback())
            || p.src.is_multicast()
            || self.link.broadcast(p.src)
            || p.src.is_unspecified()
        {
            self.link.stats.dropped += 1;
            return;
        }
        let mut bytes = [0; MTU];
        let packet = if p.fragment != 0 {
            match Reassembly::collect(&mut self.fragments, self.link.now, &p, &mut bytes) {
                Ok(0) => return,
                Ok(n) => Packet::parse(&bytes[..n]),
                Err(()) => None,
            }
        } else {
            Some(p)
        };
        let Some(p) = packet else {
            self.link.stats.dropped += 1;
            return;
        };
        let broadcast = self.link.broadcast(p.dst);
        match p.kind {
            UDP => {
                let Some((from, to, body)) = p.udp() else {
                    self.link.stats.dropped += 1;
                    return;
                };
                self.link.stats.udp += 1;
                let best = self
                    .sockets
                    .iter_mut()
                    .filter(|s| {
                        s.active()
                            && s.proto == Protocol::Udp
                            && s.local.matches(to)
                            && s.peer.is_none_or(|peer| peer == from)
                    })
                    .max_by_key(|s| (s.peer.is_some(), s.local.ip == to.ip));
                if let Some(s) = best {
                    if s.shut_read || s.rx.datagram(from, body).is_err() {
                        self.link.stats.dropped += 1;
                    }
                } else if !broadcast {
                    self.unreachable(&p, 3);
                }
            }
            TCP if !broadcast => self.receive_tcp(&p),
            ICMP if !broadcast => self.receive_icmp(&p),
            _ if !broadcast => self.unreachable(&p, 2),
            _ => self.link.stats.dropped += 1,
        }
    }
    fn unreachable(&mut self, p: &Packet<'_>, code: u8) {
        let n = p.bytes.len().min(p.bytes.len() - p.data.len() + 8);
        if let Ok(b) = self.link.packet(p.dst, p.src, ICMP, n + 8, 64) {
            b[..8].fill(0);
            b[0] = 3;
            b[1] = code;
            b[8..].copy_from_slice(&p.bytes[..n]);
            let c = checksum(b);
            put16(b, 2, c);
        }
    }
    fn receive_icmp(&mut self, p: &Packet<'_>) {
        if p.data.len() < 8 || checksum(p.data) != 0 {
            self.link.stats.dropped += 1;
            return;
        }
        self.link.stats.icmp += 1;
        for s in &mut self.sockets {
            if s.active()
                && s.proto == Protocol::Icmp
                && !s.shut_read
                && (s.local.ip.is_unspecified() || s.local.ip == p.dst)
                && s.peer.is_none_or(|peer| peer.ip == p.src)
                && s.rx.datagram(Endpoint::new(p.src, 0), p.bytes).is_err()
            {
                self.link.stats.dropped += 1;
            }
        }
        if p.data[0] == 8 && p.data[1] == 0 {
            if let Ok(b) = self.link.packet(p.dst, p.src, ICMP, p.data.len(), 64) {
                b.copy_from_slice(p.data);
                b[0] = 0;
                put16(b, 2, 0);
                let c = checksum(b);
                put16(b, 2, c);
            }
        } else if p.data[0] == 3 && p.data.len() >= 8 + IP + 8 {
            // ICMP errors quote the original IP header and the first eight bytes.
            let q = &p.data[8..];
            let header = usize::from(q[0] & 15) * 4;
            if q[0] >> 4 != 4
                || header < IP
                || q.len() < header + 8
                || q[9] != UDP
                || ip(q, 12) != p.dst
            {
                return;
            }
            let local = Endpoint::new(ip(q, 12), u16be(q, header));
            let peer = Endpoint::new(ip(q, 16), u16be(q, header + 2));
            if let Some(s) = self.sockets.iter_mut().find(|s| {
                s.active() && s.proto == Protocol::Udp && s.local == local && s.peer == Some(peer)
            }) {
                s.error = Some(if p.data[1] == 3 {
                    crate::Error::Refused
                } else {
                    crate::Error::Unreachable
                });
            }
        }
    }
}
