//! Stands in for the proxy module in builds without it, such as OpenWrt minimal.

use crate::{journal::Journal, lists::Lists};
use ampulex_dns::Resolver;
use ampulex_protocol::{
    api::{PairCertified, ProxyStatus},
    config::Config,
    net::InterfaceAddress,
};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Notify;

pub const IS_BUILT: bool = false;
const MISSING: &str = "this build has no proxy";

pub struct Launcher;

impl Launcher {
    pub fn direct(_: PathBuf) -> Self {
        Self
    }
}

#[derive(Default)]
pub struct Abilities {
    pub isolated_ca: bool,
    pub firewall: bool,
}

/// The proxy of the paired instance, which this build has no use for.
#[expect(dead_code, reason = "only a proxy reads them")]
pub struct OtherProxy {
    pub address: SocketAddr,
    pub is_preferred: bool,
    pub share: u8,
}

pub struct ProxyModule {
    pub rules_changed: Notify,
}

impl ProxyModule {
    pub fn new(_: Launcher, _: Arc<Resolver>, _: Arc<Journal>, _: &Path) -> Arc<Self> {
        Arc::new(Self { rules_changed: Notify::new() })
    }
    pub fn abilities(&self) -> Abilities {
        Abilities::default()
    }
    pub fn can_share(&self) -> bool {
        false
    }
    pub fn share(&self, _: Vec<IpAddr>, _: bool) {}
    pub fn share_result(&self) -> Option<Result<Vec<(IpAddr, String)>, String>> {
        Some(Err("this build cannot hold them | expected: the full build, started as root on Linux".into()))
    }
    pub fn configure(&self, _: &Config, _: &[InterfaceAddress]) {}
    pub fn configure_networks(&self, _: &Config, _: &[InterfaceAddress]) {}
    pub fn status(&self) -> ProxyStatus {
        ProxyStatus { error: Some(MISSING.into()), ..ProxyStatus::default() }
    }
    pub fn warnings(&self, config: &Config) -> Vec<String> {
        if config.proxy.enabled {
            vec![format!("proxy.enabled has no effect: {MISSING}")]
        } else {
            Vec::new()
        }
    }
    pub fn ca_pem(&self) -> Option<String> {
        None
    }
    pub async fn rotate_ca(&self) -> Result<(), String> {
        Err(MISSING.into())
    }
    pub fn clear_passthrough(&self) {}
    pub fn set_other(&self, _: Option<OtherProxy>, _: &[IpAddr]) {}
    pub fn listening(&self) -> Vec<SocketAddr> {
        Vec::new()
    }
    pub fn ca(&self) -> Option<(String, bool)> {
        None
    }
    pub async fn joining_key(&self) -> Result<String, String> {
        Err(MISSING.into())
    }
    pub async fn certify(&self, _: String, _: String) -> Result<PairCertified, String> {
        Err(MISSING.into())
    }
    pub async fn join_ca(&self, _: PairCertified) -> Result<(), String> {
        Err(MISSING.into())
    }
    pub async fn end_connections(&self, _: Vec<String>) {}
    pub async fn run(self: Arc<Self>, _: Arc<Lists>, _: impl Fn() -> Arc<Config> + Send + Sync + 'static) {}
}
