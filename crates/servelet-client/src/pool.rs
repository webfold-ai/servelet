use std::sync::{Mutex, OnceLock};
use wirefold::{Coord, CoordMap};
use tokio::net::TcpStream;

use crate::stream::Stream;
#[cfg(feature = "tls")]
use crate::stream::tls_config;
use servelet_core::{host_port, Error, Result, Uri};

const POOL_CAP_PER_IDENTITY: usize = 32;
type Pool = Mutex<CoordMap<u64, Vec<Stream>>>;

/// The mutex guards a LIFO stack of idle connections per scheme, host and port.
/// Only fully consumed connections with no buffered bytes enter the pool.
fn pool() -> &'static Pool {
    static POOL: OnceLock<Pool> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(CoordMap::coordinate()))
}

pub(crate) fn identity_for(uri: &Uri) -> Result<String> {
    let (host, port) = host_port(uri)?;
    let scheme = uri.scheme_str().unwrap_or("http");
    Ok(format!("{scheme}://{host}:{port}"))
}

fn pool_take(identity: &str) -> Option<Stream> {
    let mut guard = pool().lock().unwrap();
    let key = identity.coord();
    let mut conns = guard.remove(&key)?;
    let popped = conns.pop();
    if !conns.is_empty() {
        guard.put(key, conns);
    }
    popped
}

pub(crate) fn pool_put(identity: &str, conn: Stream) {
    let mut guard = pool().lock().unwrap();
    let key = identity.coord();
    let mut conns = guard.remove(&key).unwrap_or_default();
    if conns.len() < POOL_CAP_PER_IDENTITY {
        conns.push(conn);
    }
    guard.put(key, conns);
}

/// Report reuse so a stale socket can be retried once on a fresh connection.
pub(crate) async fn connect(
    uri: &Uri,
    resolve: &std::collections::HashMap<String, std::net::SocketAddr>,
) -> Result<(Stream, bool)> {
    match pool_take(&identity_for(uri)?) {
        Some(stream) => Ok((stream, true)),
        None => Ok((connect_fresh(uri, resolve).await?, false)),
    }
}

/// Always open a brand new connection, bypassing the pool entirely — used for the initial
/// connect when nothing's pooled, and for the guaranteed-fresh retry after a pooled connection's
/// first write fails. `resolve` overrides the socket address a host connects to (reqwest's
/// `.resolve()`) while keeping the ORIGINAL hostname for TLS SNI — only the IP changes.
pub(crate) async fn connect_fresh(
    uri: &Uri,
    resolve: &std::collections::HashMap<String, std::net::SocketAddr>,
) -> Result<Stream> {
    // Refuse before any network I/O: without the `tls` feature an https URL must not resolve or dial
    // the host at all (the DNS query alone would disclose it), it must fail by name immediately.
    #[cfg(not(feature = "tls"))]
    if uri.scheme_str() == Some("https") {
        return Err(Error::Tls(
            "an https:// URL needs this crate's `tls` feature (rustls, tokio-rustls and the \
             system trust store); it is off by default so a plaintext consumer links no TLS \
             stack -- turn it on with `features = [\"tls\"]`"
                .to_string(),
        ));
    }
    let (host, port) = host_port(uri)?;
    let dial_target = resolve.get(&host).copied();
    let tcp = match dial_target {
        Some(addr) => TcpStream::connect(addr).await?,
        None => TcpStream::connect(format!("{}:{}", host, port)).await?,
    };
    tcp.set_nodelay(true)?;
    match uri.scheme_str() {
        #[cfg(feature = "tls")]
        Some("https") => {
            let server_name = rustls_pki_types::ServerName::try_from(host.clone())
                .map_err(|e| Error::Tls(format!("invalid hostname {host:?}: {e}")))?
                .to_owned();
            let connector = tokio_rustls::TlsConnector::from(tls_config());
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| Error::Tls(format!("handshake with {host} failed: {e}")))?;
            Ok(Stream::Tls(Box::new(tls)))
        }
        _ => Ok(Stream::Plain(tcp)),
    }
}
