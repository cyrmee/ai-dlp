//! Windows has no firewall that redirects: ai-dlp turns the packets itself (WinDivert), and
//! notes here where each connection was going.

use crate::listen::fold_mapped;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{LazyLock, RwLock};
use tokio::net::TcpStream;

/// The client's address -> where it was going.
static GOING: LazyLock<RwLock<HashMap<SocketAddr, SocketAddr>>> = LazyLock::new(RwLock::default);

/// `client` opened a connection to `destination`, which was turned to the proxy.
pub fn turned(client: SocketAddr, destination: SocketAddr) {
    let mut going = GOING.write().unwrap_or_else(|e| e.into_inner());
    going.insert(client, destination);
}

/// The connection of `client` is over.
pub fn ended(client: SocketAddr) {
    let mut going = GOING.write().unwrap_or_else(|e| e.into_inner());
    going.remove(&client);
}

/// The destination the client meant. Fails for a connection that was not turned.
pub(crate) fn original_destination(conn: &TcpStream) -> io::Result<SocketAddr> {
    let client = fold_mapped(conn.peer_addr()?);
    let going = GOING.read().unwrap_or_else(|e| e.into_inner());
    let destination = going.get(&client).copied();
    destination.ok_or_else(|| io::Error::other("the connection was not turned"))
}
