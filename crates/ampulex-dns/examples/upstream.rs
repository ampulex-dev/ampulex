//! Fake upstream for benchmarks. Answers every A query with 192.0.2.1 and all
//! others without data, over UDP, after a fixed delay.
//!
//!     cargo run --release -p ampulex-dns --example upstream -- 0.0.0.0:53 10
//!
//! Arguments: address, milliseconds before each answer.

use ampulex_dns::wire::{LocalData, Query, write_local};
use std::{sync::Arc, time::Duration};
use tokio::{net::UdpSocket, time::sleep};

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [address, delay] = arguments.as_slice() else {
        eprintln!("usage: upstream <address:port> <milliseconds>");
        std::process::exit(2);
    };
    let delay = Duration::from_millis(delay.parse().expect("a number of milliseconds"));
    let socket = Arc::new(UdpSocket::bind(address).await.expect("a free UDP port"));
    let mut buffer = [0; 4096];
    loop {
        let Ok((length, peer)) = socket.recv_from(&mut buffer).await else { continue };
        let Ok(query) = Query::parse(&buffer[..length]) else { continue };
        let mut answer = Vec::new();
        let address = ["192.0.2.1".parse().expect("an address")];
        write_local(&mut answer, &buffer[..length], &query, 0, LocalData::Addresses(&address), 3600, 1232);
        let socket = socket.clone();
        tokio::spawn(async move {
            sleep(delay).await;
            let _ = socket.send_to(&answer, peer).await;
        });
    }
}
