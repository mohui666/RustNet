//! Fixed-size receive storage. UDP preserves message boundaries, even for
//! empty datagrams. TCP reads may split or combine segments.
use crate::Receive;
use crate::{Endpoint, Error, Result};

pub const CAPACITY: usize = 4096;
const MESSAGES: usize = 8;
#[derive(Clone, Copy)]
pub struct Queue {
    bytes: [u8; CAPACITY],
    start: usize,
    length: usize,
    messages: [(Endpoint, usize); MESSAGES],
    count: usize,
}
impl Queue {
    pub const EMPTY: Self = Self {
        bytes: [0; CAPACITY],
        start: 0,
        length: 0,
        messages: [(Endpoint::ANY, 0); MESSAGES],
        count: 0,
    };
    pub fn available(&self) -> usize {
        self.messages
            .first()
            .filter(|_| self.count != 0)
            .map_or(self.length, |(_, n)| *n)
    }
    pub fn readable(&self) -> bool {
        self.count != 0 || self.length != 0
    }
    pub fn room(&self) -> usize {
        CAPACITY - self.length
    }
    pub fn push(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.room());
        let pos = (self.start + self.length) % CAPACITY;
        let tail = n.min(CAPACITY - pos);
        self.bytes[pos..pos + tail].copy_from_slice(&data[..tail]);
        self.bytes[..n - tail].copy_from_slice(&data[tail..n]);
        self.length += n;
        n
    }
    pub fn datagram(&mut self, from: Endpoint, data: &[u8]) -> Result<()> {
        if data.len() > self.room() || self.count == MESSAGES {
            return Err(Error::WouldBlock);
        }
        self.messages[self.count] = (from, data.len());
        self.count += 1;
        self.push(data);
        Ok(())
    }
    pub fn read(&mut self, buf: &mut [u8], mode: Receive) -> (usize, Option<Endpoint>) {
        let datagram = (self.count > 0).then_some(self.messages[0]);
        let n = buf.len().min(self.available());
        let tail = n.min(CAPACITY - self.start);
        buf[..tail].copy_from_slice(&self.bytes[self.start..self.start + tail]);
        buf[tail..n].copy_from_slice(&self.bytes[..n - tail]);
        if mode == Receive::Consume {
            let consumed = if let Some((_, size)) = datagram {
                self.messages.copy_within(1..self.count, 0);
                self.count -= 1;
                size
            } else {
                n
            };
            self.length -= consumed;
            self.start = (self.start + consumed) % CAPACITY;
        }
        (n, datagram.map(|m| m.0))
    }
}
