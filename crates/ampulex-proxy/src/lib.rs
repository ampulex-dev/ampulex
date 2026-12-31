//! The proxy process. It holds the CA key and handles untrusted traffic, so it
//! runs apart from DNS: if it crashes, names still resolve.

mod connection;
mod enroll;
mod exchange;
#[cfg(not(fuzzing))]
mod hello;
#[cfg(fuzzing)]
pub mod hello;
pub mod ipc;
mod link;
mod origin;
mod relay;
mod rules;
mod saved;
mod sessions;
mod state;
mod upkeep;

use ampulex_ca::Authority;
use ampulex_platform::listen::{BindFailure, Listeners, ReadyListener, release_claimed};
use aws_lc_rs::hmac;
use ipc::{Bootstrap, Report, Settings, ToCore, ToProxy};
use link::Link;
use rules::RuleLoader;
use saved::SavedRules;
use state::Shared;
use std::{future::Future, io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    task::JoinHandle,
    time::{Instant, sleep_until},
};

/// Short, because redirected traffic depends on noticing silence quickly.
pub const REPORT_INTERVAL: Duration = Duration::from_secs(1);
/// How long after a failure to listen the next try comes, as for the core's own
/// listeners. Another program may give up the port, or an address may appear.
pub const LISTEN_RETRY: Duration = Duration::from_secs(15);

impl Shared {
    fn renew_intermediate(&self) {
        let name = self.settings.load().name.clone();
        match Authority::open(&self.ca_directory, &name) {
            // One that could not be renewed comes here every minute.
            Ok(authority) if authority.is_same_intermediate(&self.authority.load()) => {}
            Ok(authority) => {
                if let Some(problem) = authority.problem() {
                    eprintln!("ampulexd: {problem}");
                }
                self.authority.store(Arc::new(authority));
            }
            Err(error) => eprintln!("ampulexd: cannot renew the intermediate certificate: {error}"),
        }
    }
}

/// Listeners of the proxy process.
#[derive(Default)]
struct Services {
    explicit: Listeners,
    transparent: Listeners,
    enroll: Listeners,
    enroll_test: Listeners,
}

fn accept<F: Future<Output = ()> + Send + 'static>(
    shared: &Arc<Shared>,
    address: SocketAddr,
    handle: impl Fn(Arc<Shared>, TcpStream, SocketAddr) -> F + Send + Sync + 'static,
) -> io::Result<JoinHandle<()>> {
    let listener = ReadyListener::open(address)?;
    let shared = shared.clone();
    Ok(tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) if shared.allows(peer.ip()) => {
                    tokio::spawn(handle(shared.clone(), stream, peer));
                }
                Ok(_) => {}
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }))
}

impl Services {
    async fn apply(&mut self, shared: &Arc<Shared>, settings: &Settings) -> Vec<String> {
        // Two settings can exchange their ports.
        release_claimed([
            (&mut self.explicit, &settings.explicit),
            (&mut self.transparent, &settings.transparent),
            (&mut self.enroll, &settings.enroll),
            (&mut self.enroll_test, &settings.enroll_test),
        ])
        .await;
        let explicit = self.explicit.apply(&settings.explicit, |address| {
            accept(shared, address, |shared, stream, peer| async move {
                if let Some(slot) = shared.take_slot(peer.ip()) {
                    connection::explicit(shared, stream, peer, slot).await;
                }
            })
        });
        let explicit = explicit.await;
        let transparent = self.transparent.apply(&settings.transparent, |address| {
            accept(shared, address, |shared, stream, peer| async move {
                if let Some(slot) = shared.take_slot(peer.ip()) {
                    connection::transparent(shared, stream, peer, slot).await;
                }
            })
        });
        let transparent = transparent.await;
        let enroll = self.enroll.apply(&settings.enroll, |address| {
            accept(shared, address, |shared, stream, peer| async move {
                // The page is small, so visitors count as ordinary connections.
                if let Some(_slot) = shared.take_slot(peer.ip()) {
                    enroll::serve_http(shared, stream).await;
                }
            })
        });
        let enroll = enroll.await;
        let test = self.enroll_test.apply(&settings.enroll_test, |address| {
            accept(shared, address, |shared, stream, peer| async move {
                if let Some(_slot) = shared.take_slot(peer.ip()) {
                    let _ = enroll::serve_test(shared, stream).await;
                }
            })
        });
        let test = test.await;
        describe([
            ("Proxy", explicit),
            ("Transparent proxy", transparent),
            ("Enrollment page", enroll),
            ("Trust test", test),
        ])
    }
}

/// The failures of each service, as the panel shows them.
fn describe<const N: usize>(failures: [(&str, Vec<BindFailure>); N]) -> Vec<String> {
    failures
        .into_iter()
        .flat_map(|(service, failures)| {
            failures
                .into_iter()
                .filter(|f| !f.is_missing_loopback())
                .map(move |f| format!("{service} cannot listen on {}: {}", f.address, f.error))
        })
        .collect()
}

/// Moves the listeners to the settings and notes what failed. Returns when to
/// try again, which matters only after a failure.
async fn listen(services: &mut Services, shared: &Arc<Shared>) -> Instant {
    let settings = shared.settings.load_full();
    shared.failures.store(Arc::new(services.apply(shared, &settings).await));
    Instant::now() + LISTEN_RETRY
}

/// The message of this second: a report if it differs from the last one.
fn sign_of_life(last: &mut Option<Report>, report: Report) -> ToCore {
    if last.as_ref() == Some(&report) {
        return ToCore::Alive;
    }
    *last = Some(report.clone());
    ToCore::Status(Box::new(report))
}

/// Runs until the core goes away.
pub async fn run(bootstrap: Bootstrap) -> Result<(), String> {
    run_with_roots(bootstrap, state::public_roots()).await
}

/// Like [`run`], with other authorities for origin servers. For tests.
pub async fn run_with_roots(bootstrap: Bootstrap, roots: rustls::RootCertStore) -> Result<(), String> {
    let ca_directory = PathBuf::from(bootstrap.ca);
    let (link, mut incoming) = Link::connect(bootstrap.port, bootstrap.token)
        .await
        .map_err(|e| format!("cannot reach the core: {e}"))?;
    let authority = match Authority::open(&ca_directory, &bootstrap.name) {
        Ok(authority) => authority,
        Err(error) => {
            // The panel should show the reason, so the core has to get it first.
            let _ = link.send(ToCore::Fatal(error.clone())).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            return Err(error);
        }
    };
    // The first message always carries the settings.
    let settings = match link::receive(&link, &mut incoming).await {
        Ok(ToProxy::Configure(settings)) => *settings,
        Ok(_) => return Err("the core did not send settings first".into()),
        Err(error) => return Err(format!("the core closed the connection: {error}")),
    };
    let origin_sessions = state::origin_sessions();
    let shared = Arc::new(Shared {
        settings: arc_swap::ArcSwap::from_pointee(settings),
        link: link.clone(),
        engines: Default::default(),
        authority: arc_swap::ArcSwap::from_pointee(authority),
        // A directory of its own, so that cleaning up never touches the CA.
        saved_rules: SavedRules::new(ca_directory.join("url-rules")),
        ca_directory,
        origin_tls: state::origin_tls(roots, origin_sessions.clone()),
        origin_sessions,
        path_key: hmac::Key::new(hmac::HMAC_SHA256, state::random_token().as_bytes()),
        totals: state::Totals::default(),
        connections: Default::default(),
        per_client: Default::default(),
        failures: Default::default(),
    });
    let mut services = Services::default();
    let mut retry_at = listen(&mut services, &shared).await;

    let reporter = shared.clone();
    tokio::spawn(async move {
        let mut upkeep = upkeep::Upkeep::default();
        // One process serves one connection, so a new core gets a full report.
        let mut last = None;
        for count in 0u64.. {
            if reporter.link.send(sign_of_life(&mut last, reporter.report())).await.is_err() {
                return;
            }
            // The intermediate certificate ends once a year, and this process
            // may run for longer than that. A clock that was ahead can be set
            // right at any time.
            if count % 60 == 59 && reporter.authority.load().needs_renewal() {
                reporter.renew_intermediate();
            }
            upkeep.step(&reporter);
            tokio::time::sleep(REPORT_INTERVAL).await;
        }
    });

    let rules = RuleLoader::default();
    loop {
        // A message may be half read, so the same future waits through retries.
        let receiving = link::receive(&link, &mut incoming);
        tokio::pin!(receiving);
        let received = loop {
            tokio::select! {
                received = &mut receiving => break received,
                () = sleep_until(retry_at), if !shared.failures.load().is_empty() => {
                    retry_at = listen(&mut services, &shared).await;
                }
            }
        };
        // The core ended or was replaced, so this process has no purpose.
        let Ok(message) = received else { return Ok(()) };
        match message {
            ToProxy::Decision { id, decision } => link.answer(id, decision),
            ToProxy::Configure(settings) => {
                shared.settings.store(Arc::from(settings));
                retry_at = listen(&mut services, &shared).await;
            }
            ToProxy::BeginRules { generation, sets, resources } => {
                rules.begin(&shared, generation, sets, resources);
            }
            ToProxy::ListPart { generation, text } => rules.add_part(generation, &text),
            ToProxy::List { generation, text } => rules.finish_list(generation, Some(&text)),
            ToProxy::DropList { generation } => rules.finish_list(generation, None),
            ToProxy::RotateCa => {
                let name = shared.settings.load().name.clone();
                match Authority::rotate(&shared.ca_directory, &name) {
                    Ok(authority) => shared.authority.store(Arc::new(authority)),
                    // Whoever asked waits for the new certificate or for this.
                    Err(error) => {
                        let _ = link.send(ToCore::CaNotReplaced(error)).await;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_loopback_of_ipv6_is_no_failure() {
        let failed = |address: &str| BindFailure {
            address: address.parse().unwrap(),
            error: io::ErrorKind::AddrNotAvailable.into(),
        };
        let found = describe([("Proxy", vec![failed("[::1]:8080"), failed("[fd00::1]:8080")])]);
        let is_expected = found.len() == 1 && found[0].starts_with("Proxy cannot listen on [fd00::1]:8080: ");
        assert!(is_expected, "failures: {found:?} | expected: only the one of [fd00::1]:8080");
    }

    #[test]
    fn a_report_is_sent_first_and_when_it_changed() {
        let mut last = None;
        let idle = Report { pid: 7, ..Report::default() };
        let busy = Report { connections: 1, ..idle.clone() };
        let sent = [&idle, &idle, &idle, &busy, &busy, &idle].map(|report| {
            match sign_of_life(&mut last, report.clone()) {
                ToCore::Status(sent) => Some(sent.connections),
                ToCore::Alive => None,
                other => panic!("expected: Status or Alive | received: {other:?}"),
            }
        });
        assert_eq!(sent, [Some(0), None, None, Some(1), None, Some(0)]);
    }
}
