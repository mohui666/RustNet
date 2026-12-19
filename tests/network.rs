use rustnet::{Config, Device, Endpoint, Error, Ip, MAX_UDP, Protocol, Stack, State, checksum};
use std::collections::VecDeque;

#[derive(Default)]
struct Nic {
    inbound: VecDeque<Vec<u8>>,
    sent: Vec<Vec<u8>>,
    busy: bool,
}
impl Device for Nic {
    fn receive(&mut self, b: &mut [u8]) -> Option<usize> {
        let frame = self.inbound.pop_front()?;
        if frame.len() <= b.len() {
            b[..frame.len()].copy_from_slice(&frame);
        }
        Some(frame.len())
    }
    fn transmit(&mut self, b: &[u8]) -> bool {
        if self.busy {
            return false;
        }
        self.sent.push(b.to_vec());
        true
    }
}
fn config(n: u8) -> Config {
    Config {
        mac: [2, 3, 4, 5, 6, n],
        address: Ip::new(192, 0, 2, n),
        prefix: 24,
        gateway: Ip::UNSPECIFIED,
    }
}
type Host = Stack<8>;
struct Pair {
    a: Host,
    b: Host,
    na: Nic,
    nb: Nic,
    now: u64,
}
impl Pair {
    fn new() -> Self {
        Self {
            a: Host::new(config(1), u32::MAX - 65_000),
            b: Host::new(config(2), 3),
            na: Nic::default(),
            nb: Nic::default(),
            now: 0,
        }
    }
    fn poll(&mut self, n: usize) {
        for _ in 0..n {
            self.a.poll(&mut self.na, self.now);
            self.nb.inbound.extend(self.na.sent.drain(..));
            self.b.poll(&mut self.nb, self.now);
            self.na.inbound.extend(self.nb.sent.drain(..));
            self.now += 10;
        }
    }
    fn udp(&mut self) -> (rustnet::Handle, rustnet::Handle, Endpoint) {
        let tx = self.a.socket(Protocol::Udp).unwrap();
        let rx = self.b.socket(Protocol::Udp).unwrap();
        let addr = self
            .b
            .bind(rx, Endpoint::new(config(2).address, 8123))
            .unwrap();
        (tx, rx, addr)
    }
}

#[test]
fn wire_checksum_odd_and_long() {
    assert_eq!(checksum(&[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7]), 0x220d);
    assert_eq!(checksum(&[1, 2, 3]), 0xfbfd);
    assert_eq!(checksum(&[0xff; 131_073]), 0x00ff);
}
#[test]
fn udp_over_ethernet_arp_cache_and_message_boundaries() {
    let mut p = Pair::new();
    let (tx, rx, addr) = p.udp();
    assert_eq!(
        p.a.send(tx, Some(addr), &[0; MAX_UDP + 1]),
        Err(Error::TooLarge)
    );
    p.a.send(tx, Some(addr), b"abcdefg").unwrap();
    p.a.send(tx, Some(addr), b"").unwrap();
    p.a.send(tx, Some(addr), b"next").unwrap();
    p.poll(4);
    let mut buf = [0; 5];
    let (n, from) = p.b.recv(rx, &mut buf, rustnet::Receive::Peek).unwrap();
    assert_eq!(n, 5);
    assert_eq!(&buf, b"abcde");
    assert_eq!(
        p.b.recv(rx, &mut buf, rustnet::Receive::Consume).unwrap().0,
        5
    );
    assert!(p.b.ready(rx).unwrap().read);
    assert_eq!(
        p.b.recv(rx, &mut buf, rustnet::Receive::Consume).unwrap().0,
        0
    );
    assert_eq!(
        p.b.recv(rx, &mut buf, rustnet::Receive::Consume).unwrap().0,
        4
    );
    assert_eq!(&buf[..4], b"next");
    assert_eq!(
        p.b.recv(rx, &mut buf, rustnet::Receive::Consume),
        Err(Error::WouldBlock)
    );
    assert_eq!(from.ip, config(1).address);
    assert_eq!(p.a.stats().tx, 4);
    assert_eq!(p.b.stats().tx, 1);
    assert_eq!(
        p.a.neighbors().next(),
        Some((config(2).address, config(2).mac))
    );
    p.b.send(rx, Some(from), b"reply").unwrap();
    p.poll(2);
    assert_eq!(
        p.a.recv(tx, &mut buf, rustnet::Receive::Consume),
        Ok((5, addr))
    );
    assert_eq!(&buf, b"reply");
    p.now += 60_000;
    p.poll(1);
    assert_eq!(p.b.neighbors().count(), 0);
}
#[test]
fn different_hosts_echo_icmp_and_udp_refusal() {
    let mut p = Pair::new();
    let icmp = p.a.socket(Protocol::Icmp).unwrap();
    let mut ping = [8, 0, 0, 0, 7, 8, 0, 1, 42];
    let c = checksum(&ping);
    ping[2..4].copy_from_slice(&c.to_be_bytes());
    p.a.send(icmp, Some(Endpoint::new(config(2).address, 0)), &ping)
        .unwrap();
    p.poll(4);
    let mut b = [0; 64];
    let (n, peer) = p.a.recv(icmp, &mut b, rustnet::Receive::Consume).unwrap();
    assert_eq!((n, peer.ip, b[20], b[28]), (29, config(2).address, 0, 42));
    assert_eq!(checksum(&b[20..n]), 0);
    let d = p.a.socket(Protocol::Udp).unwrap();
    p.a.connect(d, Endpoint::new(peer.ip, 5555)).unwrap();
    p.a.send(d, None, b"closed").unwrap();
    p.poll(3);
    assert_eq!(
        p.a.recv(d, &mut b, rustnet::Receive::Consume),
        Err(Error::Refused)
    );
}

#[test]
fn tcp_retries_lost_data_acks_and_half_close() {
    let mut p = Pair::new();
    let listen = p.b.socket(Protocol::Tcp).unwrap();
    let dst =
        p.b.bind(listen, Endpoint::new(config(2).address, 80))
            .unwrap();
    p.b.listen(listen, 1).unwrap();
    let client = p.a.socket(Protocol::Tcp).unwrap();
    assert_eq!(p.a.connect(client, dst), Err(Error::InProgress));
    assert_eq!(p.b.accept(listen), Err(Error::WouldBlock));
    p.poll(4);
    assert!(p.b.ready(listen).unwrap().read);
    let (server, peer) = p.b.accept(listen).unwrap();
    assert_eq!(peer, p.a.info(client).unwrap().local);
    p.a.connect(client, dst).unwrap();
    assert_eq!(p.a.info(client).unwrap().state, State::Established);
    p.a.send(client, None, b"missing").unwrap();
    p.a.poll(&mut p.na, p.now);
    p.na.sent.clear();
    p.poll(55);
    let mut data = [0; 2048];
    assert_eq!(
        p.b.recv(server, &mut data, rustnet::Receive::Consume)
            .unwrap()
            .0,
        7
    );
    assert_eq!(&data[..7], b"missing");
    assert_eq!(p.a.stats().retransmits, 1);
    p.a.send(client, None, b"unique").unwrap();
    p.poll(1);
    p.na.inbound.clear();
    p.poll(55);
    assert_eq!(
        p.b.recv(server, &mut data, rustnet::Receive::Consume)
            .unwrap()
            .0,
        6
    );
    assert_eq!(
        p.b.recv(server, &mut data, rustnet::Receive::Consume),
        Err(Error::WouldBlock)
    );
    assert_eq!(p.a.stats().retransmits, 2);
    p.a.shutdown(client, rustnet::Shutdown::Write).unwrap();
    p.poll(4);
    assert_eq!(
        p.b.recv(server, &mut data, rustnet::Receive::Consume)
            .unwrap()
            .0,
        0
    );
    assert_eq!(p.a.send(client, None, b"x"), Err(Error::BrokenPipe));
    p.b.send(server, None, b"tail").unwrap();
    p.b.close(server).unwrap();
    p.poll(6);
    assert_eq!(
        p.a.recv(client, &mut data, rustnet::Receive::Consume)
            .unwrap()
            .0,
        4
    );
    assert_eq!(&data[..4], b"tail");
    assert_eq!(
        p.a.recv(client, &mut data, rustnet::Receive::Consume)
            .unwrap()
            .0,
        0
    );
    p.a.close(client).unwrap();
    p.b.close(listen).unwrap();
    p.now += 31_000;
    p.poll(1);
    assert_eq!(p.a.connections().count() + p.b.connections().count(), 0);
}

#[test]
fn loopback_works_without_device_and_rejects_stale_handles() {
    let mut stack = Host::new(Config::OFFLINE, 7);
    let mut nic = Nic::default();
    let server = stack.socket(Protocol::Tcp).unwrap();
    let addr = stack
        .bind(server, Endpoint::new(Ip::LOCALHOST, 5050))
        .unwrap();
    stack.listen(server, 4).unwrap();
    let client = stack.socket(Protocol::Tcp).unwrap();
    assert_eq!(stack.bind(client, addr), Err(Error::AddressInUse));
    assert_eq!(stack.connect(client, addr), Err(Error::InProgress));
    stack.poll(&mut nic, 0);
    stack.connect(client, addr).unwrap();
    let (child, _) = stack.accept(server).unwrap();
    let bytes = [77; 1400];
    for i in 0..15 {
        assert_eq!(stack.send(client, None, &bytes), Ok(bytes.len()));
        stack.poll(&mut nic, i);
        let mut b = [0; 1400];
        assert_eq!(
            stack
                .recv(child, &mut b, rustnet::Receive::Consume)
                .unwrap()
                .0,
            b.len()
        );
        assert_eq!(b, bytes);
        stack.poll(&mut nic, i);
    }
    stack.close(server).unwrap();
    let other = stack.socket(Protocol::Tcp).unwrap();
    assert_eq!(stack.close(server), Err(Error::BadHandle));
    assert_eq!(stack.connect(other, addr), Err(Error::InProgress));
    stack.poll(&mut nic, 100);
    assert_eq!(stack.connect(other, addr), Err(Error::Refused));
    assert!(nic.sent.is_empty());
    assert!(stack.stats().loopback > 40);
}

#[test]
fn malformed_frames_and_busy_adapter_are_bounded() {
    let mut p = Pair::new();
    let (tx, rx, addr) = p.udp();
    p.a.send(tx, Some(addr), b"ok").unwrap();
    p.poll(1);
    p.na.busy = true;
    p.poll(1);
    assert!(!p.b.ready(rx).unwrap().read);
    p.na.busy = false;
    p.a.poll(&mut p.na, p.now);
    let frame = p.na.sent.pop().unwrap();
    for n in 0..44 {
        p.nb.inbound.push_back(frame[..n].to_vec());
    }
    for i in [14, 16, 20, 25, 35, 38, 42, 43] {
        let mut bad = frame.clone();
        bad[i] ^= 0x80;
        p.nb.inbound.push_back(bad);
    }
    p.nb.inbound.push_back(vec![0; 2000]);
    p.poll(4);
    assert!(!p.b.ready(rx).unwrap().read);
    assert!(p.b.stats().dropped >= 53);
    p.nb.inbound.push_back(frame);
    p.poll(1);
    assert!(p.b.ready(rx).unwrap().read);
}

#[test]
fn reordered_ipv4_fragments_and_overlaps() {
    let mut p = Pair::new();
    let (tx, rx, addr) = p.udp();
    let data = [99; 111];
    p.a.send(tx, Some(addr), &data).unwrap();
    p.poll(1);
    p.a.poll(&mut p.na, p.now);
    let packet = p.na.sent.pop().unwrap();
    let fragment = |start: usize, end: usize, more: bool| {
        let mut out = packet[..34].to_vec();
        out.extend_from_slice(&packet[34 + start..34 + end]);
        out[16..18].copy_from_slice(&((20 + end - start) as u16).to_be_bytes());
        let bits = (start as u16 / 8) | if more { 0x2000 } else { 0 };
        out[20..22].copy_from_slice(&bits.to_be_bytes());
        out[24..26].fill(0);
        let check = checksum(&out[14..34]);
        out[24..26].copy_from_slice(&check.to_be_bytes());
        out
    };
    p.nb.inbound.push_back(fragment(0, 64, true));
    p.nb.inbound.push_back(fragment(56, 119, false));
    p.poll(1);
    assert!(!p.b.ready(rx).unwrap().read);
    p.nb.inbound.push_back(fragment(64, 119, false));
    p.nb.inbound.push_back(fragment(0, 64, true));
    p.poll(1);
    let mut b = [0; 111];
    assert_eq!(
        p.b.recv(rx, &mut b, rustnet::Receive::Consume).unwrap().0,
        111
    );
    assert_eq!(b, data);
}

#[test]
fn missing_host_times_out_and_unroutable_is_rejected() {
    let mut stack = Host::new(config(1), 1);
    let mut nic = Nic::default();
    let h = stack.socket(Protocol::Tcp).unwrap();
    let remote = Endpoint::new(config(2).address, 9090);
    assert_eq!(
        stack.connect(h, Endpoint::new(Ip::new(198, 51, 100, 10), 80)),
        Err(Error::Unreachable)
    );
    assert_eq!(stack.connect(h, remote), Err(Error::InProgress));
    for i in 0..40 {
        stack.poll(&mut nic, 1000 * i);
    }
    assert_eq!(stack.connect(h, remote), Err(Error::TimedOut));
    assert_eq!(stack.stats().retransmits, 5);
}
