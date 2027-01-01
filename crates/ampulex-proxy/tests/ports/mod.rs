//! Ports for programs under test, which open them themselves.
//!
//! They are below the range that systems hand out for port 0. Tests run in
//! parallel, also in processes of their own, so each process takes blocks of
//! ports and holds the first port of a block to keep others out of it.

use std::{
    net::{Ipv4Addr, TcpListener, UdpSocket},
    sync::{LazyLock, Mutex, PoisonError},
};

const FIRST: u16 = 12_000;
const BLOCK: u16 = 64;
const BLOCKS: u32 = 281;

pub struct Ports {
    /// The block to try next.
    block: u32,
    held: Vec<TcpListener>,
    left: std::ops::Range<u16>,
}

impl Ports {
    pub const fn starting_at(block: u32) -> Self {
        Self { block, held: Vec::new(), left: 0..0 }
    }

    /// A port that is free for TCP and UDP on 127.0.0.1.
    pub fn free(&mut self) -> u16 {
        loop {
            let Some(port) = self.left.next() else {
                self.take_block();
                continue;
            };
            let address = (Ipv4Addr::LOCALHOST, port);
            if TcpListener::bind(address).is_ok() && UdpSocket::bind(address).is_ok() {
                return port;
            }
        }
    }

    fn take_block(&mut self) {
        for _ in 0..BLOCKS {
            let first = FIRST + (self.block % BLOCKS) as u16 * BLOCK;
            self.block = self.block.wrapping_add(1);
            if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, first)) {
                self.held.push(listener);
                self.left = first + 1..first + BLOCK;
                return;
            }
        }
        panic!("free blocks of test ports: 0 of {BLOCKS} | expected: at least one");
    }
}

pub fn free_port() -> u16 {
    static PORTS: LazyLock<Mutex<Ports>> =
        LazyLock::new(|| Mutex::new(Ports::starting_at(std::process::id())));
    PORTS.lock().unwrap_or_else(PoisonError::into_inner).free()
}
