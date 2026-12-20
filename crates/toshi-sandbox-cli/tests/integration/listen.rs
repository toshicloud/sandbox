//! The listeners the live cases try to reach from inside the box: a loopback port and a unix socket, each served
//! on a thread of its own and counting what reaches it.

use std::io::Write;
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A loopback listener that answers each connection `pong` and counts it, with its port.
pub(crate) fn tcp() -> (String, Arc<AtomicUsize>) {
    tcp_on("127.0.0.1")
}

/// A listener on `host` that answers each connection `pong` and counts it, with its port.
pub(crate) fn tcp_on(host: &str) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((host, 0)).expect("the host address binds");
    let port = listener.local_addr().expect("the bound port").port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            count.fetch_add(1, Ordering::SeqCst);
            let _ = stream.write_all(b"pong\n");
        }
    });
    (port.to_string(), accepted)
}

/// A unix socket bound at `path` that counts each connection.
pub(crate) fn unix(path: &str) -> Arc<AtomicUsize> {
    let listener = UnixListener::bind(path).expect("the socket binds");
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    std::thread::spawn(move || {
        while let Ok(stream) = listener.accept() {
            count.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    accepted
}
