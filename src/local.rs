//! Unix-domain stream and datagram sockets. Names are supplied by the
//! embedding OS. Named and anonymous endpoints share the same lifetime rules.
use crate::{
    Endpoint, Error, Handle, Ready, Result,
    queue::{CAPACITY, Queue},
};
use crate::{Receive, Shutdown};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name([u8; 108]);
impl Name {
    pub const UNNAMED: Self = Self([0; 108]);
    pub fn new(path: &[u8]) -> Result<Self> {
        if path.is_empty() || path.len() > 108 || path.contains(&0) {
            return Err(Error::Invalid);
        }
        let mut n = Self::UNNAMED;
        n.0[..path.len()].copy_from_slice(path);
        Ok(n)
    }
    pub fn path(&self) -> &[u8] {
        &self.0[..self.0.iter().position(|&x| x == 0).unwrap_or(self.0.len())]
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Stream,
    Datagram,
}
#[derive(Clone, Copy)]
struct Entry {
    id: u64,
    kind: Kind,
    name: Name,
    peer: Option<Handle>,
    remote: Name,
    parent: Option<Handle>,
    backlog: usize,
    read_closed: bool,
    write_closed: bool,
    peer_write_closed: bool,
    data: Queue,
    senders: [Name; 8],
    count: usize,
}
impl Entry {
    const EMPTY: Self = Self {
        id: 0,
        kind: Kind::Stream,
        name: Name::UNNAMED,
        peer: None,
        remote: Name::UNNAMED,
        parent: None,
        backlog: 0,
        read_closed: false,
        write_closed: false,
        peer_write_closed: false,
        data: Queue::EMPTY,
        senders: [Name::UNNAMED; 8],
        count: 0,
    };
}
pub struct Local<const N: usize> {
    entries: [Entry; N],
    next: u64,
}
impl<const N: usize> Default for Local<N> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const N: usize> Local<N> {
    pub const fn new() -> Self {
        Self {
            entries: [Entry::EMPTY; N],
            next: 0,
        }
    }
    fn get(&self, h: Handle) -> Result<&Entry> {
        self.entries
            .get(h.index)
            .filter(|s| s.id == h.generation)
            .ok_or(Error::BadHandle)
    }
    fn get_mut(&mut self, h: Handle) -> Result<&mut Entry> {
        self.get(h)?;
        Ok(&mut self.entries[h.index])
    }
    fn find(&self, name: Name) -> Option<Handle> {
        self.entries
            .iter()
            .enumerate()
            .find(|(_, s)| {
                s.id != 0
                    && s.name == name
                    && (s.kind == Kind::Datagram || s.peer.is_none())
                    && name != Name::UNNAMED
            })
            .map(|(index, s)| Handle {
                index,
                generation: s.id,
            })
    }
    pub fn socket(&mut self, kind: Kind) -> Result<Handle> {
        let index = self
            .entries
            .iter()
            .position(|s| s.id == 0)
            .ok_or(Error::NoBuffers)?;
        self.next = self.next.wrapping_add(1).max(1);
        self.entries[index] = Entry {
            id: self.next,
            kind,
            ..Entry::EMPTY
        };
        Ok(Handle {
            index,
            generation: self.next,
        })
    }
    pub fn pair(&mut self, kind: Kind) -> Result<[Handle; 2]> {
        let a = self.socket(kind)?;
        let b = match self.socket(kind) {
            Ok(h) => h,
            Err(e) => {
                self.close(a)?;
                return Err(e);
            }
        };
        self.entries[a.index].peer = Some(b);
        self.entries[b.index].peer = Some(a);
        Ok([a, b])
    }
    pub fn kind(&self, h: Handle) -> Result<Kind> {
        Ok(self.get(h)?.kind)
    }
    pub fn name(&self, h: Handle) -> Result<Name> {
        Ok(self.get(h)?.name)
    }
    pub fn peer(&self, h: Handle) -> Result<Name> {
        let s = self.get(h)?;
        s.peer.map(|_| s.remote).ok_or(Error::NotConnected)
    }
    pub fn available(&self, h: Handle) -> Result<usize> {
        Ok(self.get(h)?.data.available())
    }
    pub fn bind(&mut self, h: Handle, name: Name) -> Result<()> {
        if self.get(h)?.name != Name::UNNAMED || name == Name::UNNAMED {
            return Err(Error::Invalid);
        }
        if self.find(name).is_some() {
            return Err(Error::AddressInUse);
        }
        self.entries[h.index].name = name;
        Ok(())
    }
    pub fn listen(&mut self, h: Handle, n: usize) -> Result<()> {
        let s = self.get_mut(h)?;
        if s.kind != Kind::Stream || s.name == Name::UNNAMED || s.peer.is_some() {
            return Err(Error::Invalid);
        }
        s.backlog = n.clamp(1, N.max(1));
        Ok(())
    }
    pub fn connect(&mut self, h: Handle, name: Name) -> Result<()> {
        let a = self.get(h)?;
        let b = self.find(name).ok_or(Error::Refused)?;
        let listener = self.get(b)?;
        if listener.kind != a.kind {
            return Err(Error::Unsupported);
        }
        let p = if a.kind == Kind::Datagram {
            b
        } else {
            if a.peer.is_some() || a.backlog > 0 {
                return Err(Error::Connected);
            }
            if listener.backlog == 0 || b == h {
                return Err(Error::Refused);
            }
            if self
                .entries
                .iter()
                .filter(|s| s.id != 0 && s.parent == Some(b))
                .count()
                >= listener.backlog
            {
                return Err(Error::WouldBlock);
            }
            let remote = a.name;
            let c = self.socket(Kind::Stream)?;
            let s = &mut self.entries[c.index];
            s.name = name;
            s.peer = Some(h);
            s.remote = remote;
            s.parent = Some(b);
            c
        };
        self.entries[h.index].peer = Some(p);
        self.entries[h.index].remote = name;
        Ok(())
    }
    fn waiting(&self, h: Handle) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, s)| s.id != 0 && s.parent == Some(h))
            .min_by_key(|(_, s)| s.id)
            .map(|(i, _)| i)
    }
    pub fn accept(&mut self, h: Handle) -> Result<(Handle, Name)> {
        if self.get(h)?.backlog == 0 {
            return Err(Error::Invalid);
        }
        let index = self.waiting(h).ok_or(Error::WouldBlock)?;
        let s = &mut self.entries[index];
        s.parent = None;
        Ok((
            Handle {
                index,
                generation: s.id,
            },
            s.remote,
        ))
    }
    pub fn send(&mut self, h: Handle, to: Option<Name>, data: &[u8]) -> Result<usize> {
        let a = self.get(h)?;
        let (kind, from) = (a.kind, a.name);
        if a.write_closed {
            return Err(Error::BrokenPipe);
        }
        let peer = match to {
            Some(_) if kind == Kind::Stream => return Err(Error::Connected),
            Some(name) => self.find(name).ok_or(Error::Refused)?,
            None => a.peer.ok_or(Error::NotConnected)?,
        };
        let b = self.get_mut(peer).map_err(|_| Error::BrokenPipe)?;
        if b.kind != kind {
            return Err(Error::Unsupported);
        }
        if b.read_closed {
            return Err(Error::BrokenPipe);
        }
        if kind == Kind::Stream {
            let n = b.data.push(data);
            if n == 0 && !data.is_empty() {
                return Err(Error::WouldBlock);
            }
            Ok(n)
        } else {
            if b.peer.is_some_and(|other| other != h) {
                return Err(Error::Refused);
            }
            if data.len() > CAPACITY {
                return Err(Error::TooLarge);
            }
            b.data.datagram(Endpoint::ANY, data)?;
            b.senders[b.count] = from;
            b.count += 1;
            Ok(data.len())
        }
    }
    pub fn recv(&mut self, h: Handle, buf: &mut [u8], mode: Receive) -> Result<(usize, Name)> {
        let s = self.get_mut(h)?;
        let stream = s.kind == Kind::Stream;
        if stream && s.peer.is_none() {
            return Err(Error::NotConnected);
        }
        if s.read_closed || stream && (buf.is_empty() || !s.data.readable() && s.peer_write_closed)
        {
            return Ok((0, s.remote));
        }
        if !s.data.readable() {
            return Err(Error::WouldBlock);
        }
        let (n, _) = s.data.read(buf, mode);
        let source = if stream { s.remote } else { s.senders[0] };
        if !stream && mode == Receive::Consume {
            s.senders.copy_within(1..s.count, 0);
            s.count -= 1;
        }
        Ok((n, source))
    }
    pub fn shutdown(&mut self, h: Handle, how: Shutdown) -> Result<()> {
        let (read, write) = (how != Shutdown::Write, how != Shutdown::Read);
        let s = self.get_mut(h)?;
        let peer = s.peer.ok_or(Error::NotConnected)?;
        s.read_closed |= read;
        s.write_closed |= write;
        if write
            && s.kind == Kind::Stream
            && let Ok(b) = self.get_mut(peer)
        {
            b.peer_write_closed = true;
        }
        Ok(())
    }
    pub fn ready(&self, h: Handle) -> Result<Ready> {
        let s = self.get(h)?;
        if s.backlog > 0 {
            return Ok(Ready {
                read: self.waiting(h).is_some(),
                ..Ready::default()
            });
        }
        let peer = s.peer.and_then(|p| self.get(p).ok());
        Ok(Ready {
            read: s.data.readable() || s.read_closed || s.peer_write_closed,
            write: s.write_closed
                || peer.map_or(s.kind == Kind::Datagram || s.peer.is_some(), |p| {
                    p.read_closed || p.data.room() > 0 && p.count < p.senders.len()
                }),
            error: false,
        })
    }
    pub fn close(&mut self, h: Handle) -> Result<()> {
        let s = self.get(h)?;
        if s.kind == Kind::Stream
            && let Some(peer) = s.peer
            && let Ok(other) = self.get_mut(peer)
        {
            other.peer_write_closed = true;
        }
        self.entries[h.index].id = 0;
        for i in 0..N {
            if self.entries[i].id != 0 && self.entries[i].parent == Some(h) {
                if let Some(p) = self.entries[i].peer
                    && let Ok(other) = self.get_mut(p)
                {
                    other.peer_write_closed = true;
                }
                self.entries[i].id = 0;
            }
        }
        Ok(())
    }
}
