//! A loopback address that refuses connections for as long as a test needs.
//!
//! Binding port 0, dropping the listener and using the port leaves it free for
//! any other test or process to take, and the "closed" address then answers.
//! The port held here is the local end of an open connection: nothing listens
//! on it, so connecting is refused, and no `bind` of port 0 is given it.
//!
//! A socket that is bound and never listens would not do: macOS drops what is
//! sent to it, so a connection times out instead of being refused.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

use url::Url;

/// A loopback port nobody listens on: connecting to it is refused, and no other
/// server is given it until this value is dropped.
///
/// On Linux no socket can bind it at all. On macOS one that asks for this very
/// port with `SO_REUSEADDR` still can, which no test does: ports come from
/// binding port 0.
pub struct ClosedPort {
    /// Its local address is the closed one. Neither end is used.
    _client: TcpStream,
    _server: TcpStream,
    addr: SocketAddr,
}

impl ClosedPort {
    /// Take a free loopback port.
    ///
    /// # Panics
    /// If no loopback connection can be made.
    #[must_use]
    pub fn hold() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a loopback port");
        let client = TcpStream::connect(listener.local_addr().expect("the bound address"))
            .expect("connect over loopback");
        let addr = client.local_addr().expect("the connected address");
        // Another process may have connected to the listener first.
        let server = loop {
            let (server, peer) = listener.accept().expect("accept over loopback");
            if peer == addr {
                break server;
            }
        };
        Self {
            _client: client,
            _server: server,
            addr,
        }
    }

    /// The address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The address as an `http` URL.
    ///
    /// # Panics
    /// Never: a socket address always makes a URL.
    #[must_use]
    pub fn url(&self) -> Url {
        Url::parse(&format!("http://{}/", self.addr)).expect("a URL for a socket address")
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::TcpStream;

    use tokio::net::TcpSocket;

    use super::ClosedPort;

    #[test]
    fn a_held_port_refuses_connections_and_cannot_be_bound() {
        let held = ClosedPort::hold();
        let connected = TcpStream::connect(held.addr()).map(|_| ());
        assert_eq!(
            connected.unwrap_err().kind(),
            ErrorKind::ConnectionRefused,
            "connecting to {}",
            held.addr()
        );
        // Without SO_REUSEADDR, so that macOS refuses it too.
        let socket = TcpSocket::new_v4().unwrap();
        assert_eq!(
            socket.bind(held.addr()).unwrap_err().kind(),
            ErrorKind::AddrInUse,
            "binding {}",
            held.addr()
        );
        // With it, as most servers bind: only Linux refuses.
        #[cfg(target_os = "linux")]
        assert_eq!(
            std::net::TcpListener::bind(held.addr())
                .map(|_| ())
                .unwrap_err()
                .kind(),
            ErrorKind::AddrInUse,
            "listening on {}",
            held.addr()
        );
    }
}
