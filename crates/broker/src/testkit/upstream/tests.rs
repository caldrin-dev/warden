use std::net::{Ipv4Addr, SocketAddr};

use url::Url;

use super::HttpsUpstream;

/// A second address is one the server does not hold: a client that tries it first reaches
/// whatever process has that port there, and the test fails by chance.
#[tokio::test]
async fn the_origin_leads_to_the_listener_and_nowhere_else() {
    let upstream = HttpsUpstream::start().await;
    let origin = Url::parse(&upstream.origin()).unwrap();
    let (host, port) = (origin.host_str().unwrap(), origin.port().unwrap());
    let reached: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .unwrap()
        .collect();
    assert_eq!(reached, [SocketAddr::from((Ipv4Addr::LOCALHOST, port))]);
}
