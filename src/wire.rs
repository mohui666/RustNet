//! Byte-oriented wire formats. All input lengths are checked before indexing.
//! No alignment requirements, transmuted C types, or host endianness assumptions.
use crate::{Endpoint, Ip, MTU, Mac};

pub const IPV4: u16 = 0x0800;
pub const ARP: u16 = 0x0806;
pub const ETH: usize = 14;
pub const IP: usize = 20;
pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

pub fn u16be(data: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([data[i], data[i + 1]])
}
pub fn u32be(data: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]])
}
pub fn put16(data: &mut [u8], i: usize, x: u16) {
    data[i..i + 2].copy_from_slice(&x.to_be_bytes());
}
pub fn put32(data: &mut [u8], i: usize, x: u32) {
    data[i..i + 4].copy_from_slice(&x.to_be_bytes());
}
pub fn ip(data: &[u8], i: usize) -> Ip {
    Ip::from_bits(u32be(data, i))
}
fn sum(mut seed: u32, data: &[u8]) -> u32 {
    let (pairs, odd) = data.as_chunks::<2>();
    for word in pairs {
        seed += u32::from(u16::from_be_bytes(*word));
    }
    if let [last] = odd {
        seed += u32::from(*last) << 8;
    }
    seed
}
fn finish(mut n: u32) -> u16 {
    while n > 0xffff {
        n = (n & 0xffff) + (n >> 16);
    }
    !(n as u16)
}
/// Internet checksum, including odd-length payloads. Can be used for ICMP.
pub fn checksum(bytes: &[u8]) -> u16 {
    // Fold between even-sized chunks to keep the accumulator bounded.
    finish(
        bytes
            .chunks(65536)
            .fold(0, |n, b| u32::from(!finish(sum(n, b)))),
    )
}
pub fn transport(src: Ip, dst: Ip, protocol: u8, data: &[u8]) -> u16 {
    let seed = sum(sum(0, &src.octets()), &dst.octets());
    finish(sum(seed + u32::from(protocol) + data.len() as u32, data))
}

pub fn ethernet(out: &mut [u8], dst: Mac, src: Mac, kind: u16) {
    out[..6].copy_from_slice(&dst);
    out[6..12].copy_from_slice(&src);
    put16(out, 12, kind);
}

pub fn arp(out: &mut [u8], from: (Mac, Ip), to: (Mac, Ip), reply: bool) {
    ethernet(out, if reply { to.0 } else { [255; 6] }, from.0, ARP);
    let a = &mut out[ETH..];
    a[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, if reply { 2 } else { 1 }]);
    a[8..14].copy_from_slice(&from.0);
    a[14..18].copy_from_slice(&from.1.octets());
    a[18..24].copy_from_slice(&to.0);
    a[24..28].copy_from_slice(&to.1.octets());
}
pub fn ipv4(out: &mut [u8], from: Ip, to: Ip, proto: u8, id: u16, ttl: u8) {
    let len = out.len() as u16;
    let h = &mut out[..IP];
    h.fill(0);
    h[0] = 0x45;
    put16(h, 2, len);
    put16(h, 4, id);
    put16(h, 6, 0x4000);
    h[8] = ttl;
    h[9] = proto;
    h[12..16].copy_from_slice(&from.octets());
    h[16..20].copy_from_slice(&to.octets());
    let check = checksum(h);
    put16(h, 10, check);
}

pub struct Packet<'a> {
    pub src: Ip,
    pub dst: Ip,
    pub kind: u8,
    pub data: &'a [u8],
    pub bytes: &'a [u8],
    pub fragment: u16,
}
impl<'a> Packet<'a> {
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        if raw.len() < IP || raw[0] >> 4 != 4 || raw[8] == 0 {
            return None;
        }
        let header = usize::from(raw[0] & 15) * 4;
        let len = usize::from(u16be(raw, 2));
        let bytes = raw.get(..len)?;
        let fragment = u16be(bytes, 6);
        if header < IP
            || header > len
            || len > MTU
            || fragment & 0x8000 != 0
            || checksum(&bytes[..header]) != 0
        {
            return None;
        }
        Some(Self {
            src: ip(bytes, 12),
            dst: ip(bytes, 16),
            kind: bytes[9],
            data: &bytes[header..],
            bytes,
            fragment: fragment & 0x3fff,
        })
    }
    pub fn udp(&self) -> Option<(Endpoint, Endpoint, &'a [u8])> {
        let b = self.data;
        if b.len() < 8 {
            return None;
        }
        let bytes = b.get(..usize::from(u16be(b, 4)))?;
        if bytes.len() < 8
            || u16be(bytes, 2) == 0
            || u16be(bytes, 6) != 0 && transport(self.src, self.dst, UDP, bytes) != 0
        {
            return None;
        }
        Some((
            Endpoint::new(self.src, u16be(b, 0)),
            Endpoint::new(self.dst, u16be(b, 2)),
            &bytes[8..],
        ))
    }
}

pub fn udp(out: &mut [u8], from: Endpoint, to: Endpoint, data: &[u8]) {
    put16(out, 0, from.port);
    put16(out, 2, to.port);
    put16(out, 4, out.len() as u16);
    put16(out, 6, 0);
    out[8..].copy_from_slice(data);
    let check = transport(from.ip, to.ip, UDP, out);
    put16(out, 6, if check == 0 { 0xffff } else { check });
}
