//! The demo's listening sockets, every one on loopback.
//!
//! The agent API and the demo API are only ever addressed as `127.0.0.1`. The
//! approval page is addressed as `localhost`, which `WebAuthn` needs, and which
//! may mean `::1` as well as `127.0.0.1`: the demo holds the port on both, so
//! that no other program can answer in its place.

use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context as _, Result, bail};
use rustix::io::Errno;
use tokio::net::{TcpListener, TcpSocket};

/// How many ports to try for the approval page. Another program holding the
/// same port on `::1` is rare, so a machine that gets this far has something
/// else wrong.
const PORT_TRIES: u32 = 16;

/// Connections the kernel queues for a listener, as in the standard library
/// and tokio.
const BACKLOG: u32 = 1024;

/// Refuse anything but a loopback address. The demo identifies every caller
/// as the owner, so it must never be reachable from another machine.
fn check_loopback(addr: SocketAddr) -> Result<()> {
    let ip: IpAddr = addr.ip();
    if ip.is_loopback() {
        Ok(())
    } else {
        bail!("the demo listens on loopback only, and refuses {addr}")
    }
}

/// Every listening socket of the demo.
pub(crate) struct Listeners {
    pub(crate) api: TcpListener,
    pub(crate) approval: Localhost,
    pub(crate) target: TcpListener,
}

impl Listeners {
    pub(crate) async fn bind() -> Result<Self> {
        Ok(Self {
            api: bind_ipv4().await?,
            approval: Localhost::bind(bind_ipv6).await?,
            target: bind_ipv4().await?,
        })
    }
}

/// One port held on every address `localhost` can mean on this machine.
pub(crate) struct Localhost {
    pub(crate) ipv4: TcpListener,
    /// `None` only on a machine without an IPv6 loopback address.
    pub(crate) ipv6: Option<TcpListener>,
}

impl Localhost {
    /// Hold a free port of `127.0.0.1`, and the same one of `::1` with
    /// `bind_ipv6`. When another program has it there, try another port.
    async fn bind(mut bind_ipv6: impl FnMut(u16) -> std::io::Result<TcpListener>) -> Result<Self> {
        for _ in 0..PORT_TRIES {
            let ipv4 = bind_ipv4().await?;
            let port = ipv4.local_addr()?.port();
            match bind_ipv6(port) {
                Ok(ipv6) => {
                    check_loopback(ipv6.local_addr()?)?;
                    return Ok(Self {
                        ipv4,
                        ipv6: Some(ipv6),
                    });
                }
                Err(e) if e.kind() == ErrorKind::AddrInUse => {}
                Err(e) if no_ipv6_loopback(&e) => return Ok(Self { ipv4, ipv6: None }),
                Err(e) => {
                    return Err(e).with_context(|| format!("binding port {port} of [::1]"));
                }
            }
        }
        bail!(
            "found no port free on both 127.0.0.1 and [::1] in {PORT_TRIES} tries: \
             other programs hold them on [::1]"
        )
    }
}

/// Whether `error` says that this machine has no `::1`, so that nothing can
/// listen there: IPv6 is not in the kernel, or no interface has the address.
fn no_ipv6_loopback(error: &Error) -> bool {
    error.kind() == ErrorKind::AddrNotAvailable
        || error.raw_os_error() == Some(Errno::AFNOSUPPORT.raw_os_error())
}

/// A listener on a free port of `127.0.0.1`.
async fn bind_ipv4() -> Result<TcpListener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .context("binding a port of 127.0.0.1")?;
    check_loopback(listener.local_addr()?)?;
    Ok(listener)
}

/// A listener on `port` of `::1`, for IPv6 only.
fn bind_ipv6(port: u16) -> std::io::Result<TcpListener> {
    let socket = TcpSocket::new_v6()?;
    rustix::net::sockopt::set_ipv6_v6only(&socket, true)?;
    // As the standard library and tokio do: a closed connection still in
    // TIME_WAIT does not hold the port, a listener does.
    socket.set_reuseaddr(true)?;
    socket.bind((Ipv6Addr::LOCALHOST, port).into())?;
    socket.listen(BACKLOG)
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};
    use std::net::{Ipv6Addr, SocketAddr};

    use rustix::io::Errno;

    use super::{Localhost, PORT_TRIES, bind_ipv6, check_loopback, no_ipv6_loopback};

    #[test]
    fn loopback_is_the_only_address_accepted() {
        let addr = |text: &str| text.parse::<SocketAddr>().unwrap();
        check_loopback(addr("127.0.0.1:8080")).unwrap();
        check_loopback(addr("[::1]:8080")).unwrap();
        for other in [
            "0.0.0.0:8080",
            "[::]:8080",
            "192.0.2.10:8080",
            "198.51.100.1:8080",
            "[2001:db8::1]:8080",
        ] {
            let error = check_loopback(addr(other)).unwrap_err().to_string();
            assert!(error.contains("loopback"), "{error}");
        }
    }

    /// Another program holds the first port on `::1`, with a real socket. On a
    /// machine without `::1` no program can, and the demo runs without it.
    #[tokio::test]
    async fn a_port_another_program_holds_on_ipv6_is_not_used() {
        let mut other_program = None;
        let mut tried = Vec::new();
        let bound = Localhost::bind(|port| {
            tried.push(port);
            if other_program.is_none() {
                other_program = Some(bind_ipv6(port)?);
            }
            bind_ipv6(port)
        })
        .await
        .unwrap();

        let port = bound.ipv4.local_addr().unwrap().port();
        let Some(other_program) = other_program else {
            assert!(bound.ipv6.is_none());
            std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap_err();
            return;
        };
        let held = other_program.local_addr().unwrap().port();
        assert!(tried.contains(&held), "{tried:?}");
        assert_ne!(port, held);
        let ipv6 = bound.ipv6.unwrap();
        assert_eq!(
            ipv6.local_addr().unwrap(),
            format!("[::1]:{port}").parse().unwrap()
        );
        assert!(rustix::net::sockopt::ipv6_v6only(&ipv6).unwrap());
    }

    #[tokio::test]
    async fn gives_up_after_a_bounded_number_of_ports() {
        let mut tries = 0;
        let error = Localhost::bind(|_| {
            tries += 1;
            Err(ErrorKind::AddrInUse.into())
        })
        .await
        .err()
        .unwrap()
        .to_string();
        assert_eq!(tries, PORT_TRIES);
        assert!(error.contains("no port free on both"), "{error}");
    }

    #[tokio::test]
    async fn runs_on_ipv4_alone_only_without_an_ipv6_loopback() {
        for errno in [Errno::ADDRNOTAVAIL, Errno::AFNOSUPPORT] {
            assert!(no_ipv6_loopback(&errno.into()), "{errno}");
            let bound = Localhost::bind(|_| Err(errno.into())).await.unwrap();
            assert!(bound.ipv6.is_none(), "{errno}");
        }
        for errno in [Errno::ACCESS, Errno::MFILE, Errno::INVAL] {
            let error = Localhost::bind(|_| Err(Error::from(errno)))
                .await
                .err()
                .unwrap();
            assert!(error.to_string().contains("[::1]"), "{error}");
        }
    }
}
