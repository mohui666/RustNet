//! Bounded IPv4 reassembly. Reject a whole datagram on overlaps or
//! conflicting tails; never expose partial data to a transport.
use crate::{Ip, MTU, wire::*};
type Key = (Ip, Ip, u8, u16);
#[derive(Clone, Copy)]
pub struct Reassembly {
    key: Option<Key>,
    expires: u64,
    present: [u64; 3],
    received: usize,
    highest: usize,
    end: Option<usize>,
    data: [u8; MTU],
}
impl Reassembly {
    pub const EMPTY: Self = Self {
        key: None,
        expires: 0,
        present: [0; 3],
        received: 0,
        highest: 0,
        end: None,
        data: [0; MTU],
    };
    pub fn collect(
        slots: &mut [Self],
        now: u64,
        p: &Packet<'_>,
        out: &mut [u8; MTU],
    ) -> Result<usize, ()> {
        let key = (p.src, p.dst, p.kind, u16be(p.bytes, 4));
        for slot in slots.iter_mut().filter(|s| s.expires <= now) {
            slot.key = None;
        }
        let i = slots
            .iter()
            .position(|s| s.key == Some(key))
            .or_else(|| slots.iter().position(|s| s.key.is_none()))
            .ok_or(())?;
        let s = &mut slots[i];
        if s.key.is_none() {
            *s = Self::EMPTY;
            s.expires = now.saturating_add(15_000);
        }
        s.key = None;
        let at = usize::from(p.fragment & 0x1fff) * 8;
        let more = p.fragment & 0x2000 != 0;
        let end = at + p.data.len();
        if p.data.is_empty()
            || p.bytes[0] != 0x45
            || u16be(p.bytes, 6) & 0x4000 != 0
            || end > MTU - IP
            || more && !p.data.len().is_multiple_of(8)
            || s.end.is_some_and(|tail| end > tail || !more || end == tail)
            || !more && s.highest > end
        {
            return Err(());
        }
        for b in at / 8..end.div_ceil(8) {
            let mask = 1 << (b % 64);
            if s.present[b / 64] & mask != 0 {
                return Err(());
            }
            s.present[b / 64] |= mask;
        }
        if !more {
            s.end = Some(end);
        }
        s.highest = s.highest.max(end);
        s.received += p.data.len();
        if at == 0 {
            s.data[..IP].copy_from_slice(&p.bytes[..IP]);
        }
        s.data[IP + at..IP + end].copy_from_slice(p.data);
        if s.end != Some(s.received) {
            s.key = Some(key);
            return Ok(0);
        }
        let len = IP + s.received;
        out[..len].copy_from_slice(&s.data[..len]);
        put16(out, 2, len as u16);
        put16(out, 6, 0);
        put16(out, 10, 0);
        let check = checksum(&out[..IP]);
        put16(out, 10, check);
        Ok(len)
    }
}
