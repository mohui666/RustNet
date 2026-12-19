use rustnet::{
    Error,
    local::{Kind, Local, Name},
};
#[test]
fn fifo_accept_socketpair_and_half_close() {
    let mut table = Local::<8>::new();
    let listener = table.socket(Kind::Stream).unwrap();
    let name = Name::new(b"/tmp/local").unwrap();
    table.bind(listener, name).unwrap();
    table.listen(listener, 1).unwrap();
    let a = table.socket(Kind::Stream).unwrap();
    let b = table.socket(Kind::Stream).unwrap();
    table.connect(a, name).unwrap();
    assert!(table.ready(listener).unwrap().read);
    assert_eq!(table.connect(b, name), Err(Error::WouldBlock));
    let (peer, _) = table.accept(listener).unwrap();
    table.connect(b, name).unwrap();
    table.close(listener).unwrap();
    let mut data = [0; 8];
    assert_eq!(
        table
            .recv(b, &mut data, rustnet::Receive::Consume)
            .unwrap()
            .0,
        0
    );
    table.send(a, None, b"abc").unwrap();
    table.shutdown(a, rustnet::Shutdown::Write).unwrap();
    assert_eq!(
        table
            .recv(peer, &mut data, rustnet::Receive::Consume)
            .unwrap()
            .0,
        3
    );
    assert_eq!(&data[..3], b"abc");
    assert_eq!(
        table
            .recv(peer, &mut data, rustnet::Receive::Consume)
            .unwrap()
            .0,
        0
    );
    table.send(peer, None, b"ok").unwrap();
    assert_eq!(
        table
            .recv(a, &mut data, rustnet::Receive::Consume)
            .unwrap()
            .0,
        2
    );
    table.close(peer).unwrap();
    let [tx, rx] = table.pair(Kind::Stream).unwrap();
    table.send(tx, None, b"reply").unwrap();
    assert_eq!(
        table
            .recv(rx, &mut data, rustnet::Receive::Consume)
            .unwrap()
            .0,
        5
    );
    table.close(rx).unwrap();
    assert_eq!(table.send(tx, None, b""), Err(Error::BrokenPipe));
}
#[test]
fn named_datagrams_peek_and_address() {
    let mut table = Local::<2>::new();
    let a = table.socket(Kind::Datagram).unwrap();
    let b = table.socket(Kind::Datagram).unwrap();
    let src = Name::new(b"/tmp/a").unwrap();
    let dst = Name::new(b"/tmp/b").unwrap();
    table.bind(a, src).unwrap();
    table.bind(b, dst).unwrap();
    for _ in 0..8 {
        table.send(a, Some(dst), b"aaa").unwrap();
    }
    assert_eq!(table.send(a, Some(dst), b"aaa"), Err(Error::WouldBlock));
    assert_eq!(
        table.recv(b, &mut [0; 1], rustnet::Receive::Peek),
        Ok((1, src))
    );
    assert_eq!(
        table.recv(b, &mut [0; 8], rustnet::Receive::Consume),
        Ok((3, src))
    );
}
#[test]
fn pair_allocation_is_atomic() {
    let mut t = Local::<1>::new();
    assert_eq!(t.pair(Kind::Stream), Err(Error::NoBuffers));
    assert!(t.socket(Kind::Stream).is_ok());
}
