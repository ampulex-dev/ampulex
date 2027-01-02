//! Password, sessions, API tokens and the one-time setup token.

use ampulex_platform::lock;
use ampulex_protocol::{
    api::{ApiToken, CreatedToken, TokenScope},
    net::household,
};
use aws_lc_rs::{constant_time::verify_slices_are_equal, digest, pbkdf2, rand};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt::{self, Write as _},
    fs, io,
    net::IpAddr,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// OWASP's recommendation for PBKDF2-HMAC-SHA256. It needs no extra memory,
/// which matters on a router.
const ITERATIONS: NonZeroU32 = NonZeroU32::new(if cfg!(test) { 1_000 } else { 600_000 }).unwrap();
const MIN_PASSWORD: usize = 8;
const MAX_PASSWORD: usize = 1024;
const MAX_SESSIONS: usize = 64;
const MAX_TOKENS: usize = 64;
/// Wrong passwords from one address before it has to wait.
const FREE_ATTEMPTS: u32 = 5;
const MAX_LOCKOUT: Duration = Duration::from_secs(300);
const MAX_TRACKED: usize = 1024;

#[derive(Clone, Default, Serialize, Deserialize)]
struct Stored {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password: Option<PasswordHash>,
    #[serde(default)]
    tokens: Vec<StoredToken>,
}

#[derive(Clone, Serialize, Deserialize)]
struct PasswordHash {
    iterations: NonZeroU32,
    salt: String,
    hash: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredToken {
    id: String,
    name: String,
    created: u64,
    /// SHA-256. Tokens are random, so a slow hash would add nothing. That of a
    /// limited token comes after its scope, as in `metrics:5e88...`: a version
    /// without that scope finds no token with such a hash and refuses it, where
    /// it would ignore a field that it does not know and grant full access.
    hash: String,
}

impl StoredToken {
    /// The name of the scope, if it is limited, and the hash of the token.
    fn parts(&self) -> (Option<&str>, &str) {
        self.hash.rsplit_once(':').map_or((None, &self.hash), |(scope, hash)| (Some(scope), hash))
    }

    /// `None` for a scope that this version does not know.
    fn scope(&self) -> Option<TokenScope> {
        match self.parts().0 {
            None => Some(TokenScope::Full),
            Some(name) => TokenScope::LIMITED.into_iter().find(|scope| scope.as_str() == name),
        }
    }
}

/// What the file keeps of a token.
fn stored_hash(scope: TokenScope, token: &str) -> String {
    let hash = sha256(token);
    if scope == TokenScope::Full { hash } else { format!("{scope}:{hash}") }
}

struct Session {
    csrf: String,
    expires: Instant,
}

#[derive(Clone, Copy)]
struct Attempts {
    failures: u32,
    retry_at: Instant,
}

#[derive(Default)]
struct State {
    stored: Stored,
    /// Keyed by the hash of the cookie, so memory dumps hold no usable cookie.
    sessions: HashMap<String, Session>,
    attempts: HashMap<IpAddr, Attempts>,
    setup_token: Option<String>,
}

pub struct Auth {
    path: PathBuf,
    /// Token of the local command-line client.
    local_token: String,
    state: Mutex<State>,
    /// Held while the file is written, which can take long. Every change of the
    /// stored credentials holds it, so changes are saved in the order made.
    saving: Mutex<()>,
    write: Writer,
}

/// Replaces the credential file. Tests pass their own disk.
type Writer = Box<dyn Fn(&Path, &[u8]) -> io::Result<()> + Send + Sync>;

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    Wrong,
    /// Seconds to wait.
    Locked(u64),
    AlreadySetUp,
    Weak,
    Storage(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wrong => f.write_str("wrong password or token"),
            Self::Locked(seconds) => write!(f, "too many attempts; try again in {seconds} seconds"),
            Self::AlreadySetUp => f.write_str("a password is already set"),
            Self::Weak => {
                write!(
                    f,
                    "invalid password | expected: at least {MIN_PASSWORD} characters and at most {MAX_PASSWORD} bytes"
                )
            }
            Self::Storage(error) => write!(f, "cannot save credentials: {error}"),
        }
    }
}

pub struct NewSession {
    pub cookie: String,
    pub csrf: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// Hexadecimal secret from the system's random generator.
fn secret<const N: usize>() -> String {
    let mut bytes = [0; N];
    rand::fill(&mut bytes).expect("the system random generator must work; secrets depend on it");
    hex(&bytes)
}

fn sha256(text: &str) -> String {
    hex(digest::digest(&digest::SHA256, text.as_bytes()).as_ref())
}

/// Compares secrets without revealing where they differ.
pub fn same(a: &str, b: &str) -> bool {
    verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

#[cfg(test)]
thread_local! {
    /// Slow password derivations made by this thread.
    static DERIVATIONS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

fn count_derivation() {
    #[cfg(test)]
    DERIVATIONS.with(|count| count.set(count.get() + 1));
}

fn hash_password(password: &str) -> PasswordHash {
    count_derivation();
    let salt = secret::<16>();
    let mut hash = [0; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, ITERATIONS, salt.as_bytes(), password.as_bytes(), &mut hash);
    PasswordHash { iterations: ITERATIONS, salt, hash: hex(&hash) }
}

fn verify_password(password: &str, stored: &PasswordHash) -> bool {
    count_derivation();
    let (salt, hash) = (stored.salt.as_bytes(), unhex(&stored.hash));
    password.len() <= MAX_PASSWORD
        && pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, stored.iterations, salt, password.as_bytes(), &hash)
            .is_ok()
}

impl Auth {
    /// Loads credentials from `path`. Without a password, a setup token is created.
    pub fn open(path: PathBuf) -> io::Result<Self> {
        let stored: Stored = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Stored::default(),
            Err(error) => return Err(error),
        };
        let setup_token = stored.password.is_none().then(secret::<16>);
        let state = State { stored, setup_token, ..State::default() };
        let write: Writer = Box::new(ampulex_platform::files::write_private);
        Ok(Self {
            path,
            local_token: secret::<32>(),
            state: Mutex::new(state),
            saving: Mutex::default(),
            write,
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    pub fn local_token(&self) -> &str {
        &self.local_token
    }

    /// Whether this is the token of the command-line client on this machine.
    pub fn is_local_token(&self, token: &str) -> bool {
        same(&self.local_token, token)
    }

    #[cfg(test)]
    pub(crate) fn set_writer(
        &mut self,
        write: impl Fn(&Path, &[u8]) -> io::Result<()> + Send + Sync + 'static,
    ) {
        self.write = Box::new(write);
    }

    /// Present until the first password is set.
    pub fn setup_token(&self) -> Option<String> {
        self.state().setup_token.clone()
    }

    /// Changes a copy of the stored credentials, writes it and only then puts
    /// it in use. `state` is free during the write, so sessions and tokens are
    /// still checked. `change` returns `None` when there is nothing to save,
    /// and `commit` runs together with the swap.
    fn update<T>(
        &self,
        change: impl FnOnce(&mut Stored) -> Option<T>,
        commit: impl FnOnce(&mut State),
    ) -> Result<Option<T>, AuthError> {
        let _saving = lock(&self.saving);
        let mut stored = self.state().stored.clone();
        let Some(result) = change(&mut stored) else { return Ok(None) };
        let bytes = serde_json::to_vec_pretty(&stored).map_err(|e| AuthError::Storage(e.to_string()))?;
        (self.write)(&self.path, &bytes).map_err(|e| AuthError::Storage(e.to_string()))?;
        let mut state = self.state();
        state.stored = stored;
        commit(&mut state);
        Ok(Some(result))
    }

    fn check_lock(state: &State, client: IpAddr) -> Result<(), AuthError> {
        match state.attempts.get(&household(client)) {
            Some(a) if a.failures >= FREE_ATTEMPTS && a.retry_at > Instant::now() => {
                Err(AuthError::Locked(a.retry_at.duration_since(Instant::now()).as_secs() + 1))
            }
            _ => Ok(()),
        }
    }

    fn note_failure(state: &mut State, client: IpAddr) {
        let client = household(client);
        if state.attempts.len() >= MAX_TRACKED && !state.attempts.contains_key(&client) {
            let now = Instant::now();
            state.attempts.retain(|_, a| a.retry_at > now);
            // Forgetting everyone would free those who are locked out now.
            if state.attempts.len() >= MAX_TRACKED
                && let Some(first) = state.attempts.iter().min_by_key(|(_, a)| a.retry_at).map(|(ip, _)| *ip)
            {
                state.attempts.remove(&first);
            }
        }
        let attempts =
            state.attempts.entry(client).or_insert(Attempts { failures: 0, retry_at: Instant::now() });
        attempts.failures = attempts.failures.saturating_add(1);
        let over = attempts.failures.saturating_sub(FREE_ATTEMPTS).min(16);
        attempts.retry_at = Instant::now() + Duration::from_secs(1 << over).min(MAX_LOCKOUT);
    }

    /// Slow by design; run it outside the async threads.
    pub fn login(&self, client: IpAddr, password: &str, lifetime: Duration) -> Result<NewSession, AuthError> {
        let stored = {
            let mut state = self.state();
            Self::check_lock(&state, client)?;
            // Counted before the slow part, so parallel guesses cannot slip through.
            Self::note_failure(&mut state, client);
            state.stored.password.clone()
        };
        if !stored.is_some_and(|stored| verify_password(password, &stored)) {
            return Err(AuthError::Wrong);
        }
        let mut state = self.state();
        state.attempts.remove(&household(client));
        Ok(Self::start_session(&mut state, lifetime))
    }

    fn start_session(state: &mut State, lifetime: Duration) -> NewSession {
        let now = Instant::now();
        state.sessions.retain(|_, s| s.expires > now);
        if state.sessions.len() >= MAX_SESSIONS {
            let oldest = state.sessions.iter().min_by_key(|(_, s)| s.expires).map(|(key, _)| key.clone());
            oldest.and_then(|key| state.sessions.remove(&key));
        }
        let session = NewSession { cookie: secret::<32>(), csrf: secret::<16>() };
        state
            .sessions
            .insert(sha256(&session.cookie), Session { csrf: session.csrf.clone(), expires: now + lifetime });
        session
    }

    /// Sets the first password.
    pub fn setup(
        &self,
        client: IpAddr,
        token: &str,
        password: &str,
        lifetime: Duration,
    ) -> Result<NewSession, AuthError> {
        {
            let mut state = self.state();
            Self::check_lock(&state, client)?;
            let Some(expected) = &state.setup_token else { return Err(AuthError::AlreadySetUp) };
            if !same(expected, token.trim()) {
                Self::note_failure(&mut state, client);
                return Err(AuthError::Wrong);
            }
        }
        self.set_password(password)?;
        Ok(Self::start_session(&mut self.state(), lifetime))
    }

    /// Replaces the password after a check of the current one. All sessions
    /// end and a new one starts. Slow by design, like [`login`](Self::login).
    pub fn change_password(
        &self,
        client: IpAddr,
        current: &str,
        new: &str,
        lifetime: Duration,
    ) -> Result<NewSession, AuthError> {
        self.login(client, current, lifetime)?;
        self.set_password(new)?;
        Ok(Self::start_session(&mut self.state(), lifetime))
    }

    /// Replaces the password and ends all sessions.
    pub fn set_password(&self, password: &str) -> Result<(), AuthError> {
        // Some characters take several bytes.
        if password.chars().count() < MIN_PASSWORD || password.len() > MAX_PASSWORD {
            return Err(AuthError::Weak);
        }
        let hash = hash_password(password);
        let replace = |stored: &mut Stored| {
            stored.password = Some(hash);
            Some(())
        };
        self.update(replace, |state| {
            state.setup_token = None;
            state.sessions.clear();
        })?;
        Ok(())
    }

    /// CSRF token of a valid session cookie.
    pub fn session(&self, cookie: &str) -> Option<String> {
        let state = self.state();
        let session = state.sessions.get(&sha256(cookie))?;
        (session.expires > Instant::now()).then(|| session.csrf.clone())
    }

    pub fn logout(&self, cookie: &str) {
        self.state().sessions.remove(&sha256(cookie));
    }

    /// What a token may do. `None` when it is not valid.
    pub fn token_scope(&self, token: &str) -> Option<TokenScope> {
        if self.is_local_token(token) {
            return Some(TokenScope::Full);
        }
        let hash = sha256(token);
        let state = self.state();
        state.stored.tokens.iter().find(|stored| same(stored.parts().1, &hash))?.scope()
    }

    /// Whether there is a token with just this scope.
    pub fn has_scope(&self, scope: TokenScope) -> bool {
        self.state().stored.tokens.iter().any(|token| token.scope() == Some(scope))
    }

    /// Revokes all tokens with just this scope.
    pub fn delete_scope(&self, scope: TokenScope) -> Result<(), AuthError> {
        let remove = |stored: &mut Stored| {
            let before = stored.tokens.len();
            stored.tokens.retain(|token| token.scope() != Some(scope));
            (stored.tokens.len() != before).then_some(())
        };
        self.update(remove, |_| {}).map(drop)
    }

    pub fn tokens(&self) -> Vec<ApiToken> {
        let state = self.state();
        let tokens = state.stored.tokens.iter();
        tokens
            .map(|t| ApiToken {
                id: t.id.clone(),
                name: t.name.clone(),
                created: t.created,
                scope: t.scope(),
            })
            .collect()
    }

    /// `None` when there are too many tokens already.
    pub fn create_token(&self, name: &str, scope: TokenScope) -> Result<Option<CreatedToken>, AuthError> {
        let add = |stored: &mut Stored| {
            if stored.tokens.len() >= MAX_TOKENS {
                return None;
            }
            let (id, token) = (secret::<4>(), format!("ampulex_{}", secret::<32>()));
            let created = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let name = name.chars().filter(|c| !c.is_control()).take(64).collect();
            stored.tokens.push(StoredToken {
                id: id.clone(),
                name,
                created,
                hash: stored_hash(scope, &token),
            });
            Some(CreatedToken { id, token })
        };
        self.update(add, |_| {})
    }

    pub fn delete_token(&self, id: &str) -> Result<bool, AuthError> {
        let remove = |stored: &mut Stored| {
            let before = stored.tokens.len();
            stored.tokens.retain(|t| t.id != id);
            (stored.tokens.len() != before).then_some(())
        };
        Ok(self.update(remove, |_| {})?.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    const WEEK: Duration = Duration::from_secs(7 * 86_400);

    struct TestAuth {
        auth: Auth,
        path: PathBuf,
    }

    impl TestAuth {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("ampulex-auth-{name}-{}.json", std::process::id()));
            let _ = fs::remove_file(&path);
            Self { auth: Auth::open(path.clone()).unwrap(), path }
        }
        fn ready(name: &str) -> Self {
            let test = Self::new(name);
            test.auth.set_password("correct horse").unwrap();
            test
        }
    }

    impl Drop for TestAuth {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn setup_token_works_once() {
        let test = TestAuth::new("setup");
        let token = test.auth.setup_token().unwrap();
        assert_eq!(test.auth.setup(ip(1), "guess", "long enough", WEEK).err(), Some(AuthError::Wrong));
        assert_eq!(test.auth.setup(ip(1), &token, "short", WEEK).err(), Some(AuthError::Weak));
        let seven_in_nine_bytes = "\u{f1}and\u{fa}es";
        assert_eq!(test.auth.setup(ip(1), &token, seven_in_nine_bytes, WEEK).err(), Some(AuthError::Weak));
        let session = test.auth.setup(ip(1), &token, "long enough", WEEK).unwrap();
        assert_eq!(test.auth.session(&session.cookie), Some(session.csrf));
        assert_eq!(test.auth.setup(ip(1), &token, "another one", WEEK).err(), Some(AuthError::AlreadySetUp));
        let reopened = Auth::open(test.path.clone()).unwrap();
        assert_eq!(reopened.setup_token(), None);
        assert!(reopened.login(ip(1), "long enough", WEEK).is_ok());
    }

    #[test]
    fn repeated_failures_lock_one_address() {
        let test = TestAuth::ready("lock");
        for _ in 0..FREE_ATTEMPTS {
            assert_eq!(test.auth.login(ip(1), "wrong", WEEK).err(), Some(AuthError::Wrong));
        }
        assert!(matches!(test.auth.login(ip(1), "correct horse", WEEK), Err(AuthError::Locked(1..))));
        assert!(test.auth.login(ip(2), "correct horse", WEEK).is_ok(), "other addresses are unaffected");

        let v6 = |text: &str| text.parse::<IpAddr>().unwrap();
        for n in 0..FREE_ATTEMPTS {
            let _ = test.auth.login(v6(&format!("2001:db8::{n}")), "wrong", WEEK);
        }
        let neighbor = test.auth.login(v6("2001:db8::ffff"), "correct horse", WEEK);
        assert!(matches!(neighbor, Err(AuthError::Locked(1..))), "the same IPv6 network");
        assert!(test.auth.login(v6("2001:db8:0:1::1"), "correct horse", WEEK).is_ok());
    }

    #[test]
    fn a_full_table_keeps_the_longest_lockouts() {
        let mut state = State::default();
        for _ in 0..FREE_ATTEMPTS + 5 {
            Auth::note_failure(&mut state, ip(1));
        }
        for n in 0..MAX_TRACKED as u32 + 100 {
            Auth::note_failure(&mut state, IpAddr::from((0x0a00_0000 + n).to_be_bytes()));
        }
        assert_eq!(state.attempts.len(), MAX_TRACKED);
        assert!(Auth::check_lock(&state, ip(1)).is_err());
    }

    #[test]
    fn password_change_and_logout_end_sessions() {
        let test = TestAuth::ready("sessions");
        let first = test.auth.login(ip(1), "correct horse", WEEK).unwrap();
        let second = test.auth.login(ip(1), "correct horse", WEEK).unwrap();
        test.auth.logout(&first.cookie);
        assert_eq!(test.auth.session(&first.cookie), None);
        assert!(test.auth.session(&second.cookie).is_some());
        test.auth.set_password("battery staple").unwrap();
        assert_eq!(test.auth.session(&second.cookie), None);
        let expired = test.auth.login(ip(1), "battery staple", Duration::ZERO).unwrap();
        assert_eq!(test.auth.session(&expired.cookie), None);
    }

    #[test]
    fn sessions_and_tokens_are_bounded() {
        let test = TestAuth::ready("bounds");
        for _ in 0..MAX_SESSIONS + 5 {
            Auth::start_session(&mut test.auth.state(), WEEK);
        }
        assert_eq!(test.auth.state().sessions.len(), MAX_SESSIONS);
        for _ in 0..MAX_TOKENS {
            assert!(test.auth.create_token("x", TokenScope::Full).unwrap().is_some());
        }
        assert!(test.auth.create_token("x", TokenScope::Full).unwrap().is_none());
    }

    #[test]
    fn tokens_are_stored_hashed_and_can_be_revoked() {
        let test = TestAuth::ready("tokens");
        let created = test.auth.create_token("backup\nscript", TokenScope::Full).unwrap().unwrap();
        assert!(
            test.auth.token_scope(&created.token).is_some() && test.auth.token_scope("ampulex_0").is_none()
        );
        assert_eq!(test.auth.token_scope(test.auth.local_token()), Some(TokenScope::Full));
        assert_eq!(test.auth.tokens()[0].name, "backupscript");
        let file = fs::read_to_string(&test.path).unwrap();
        assert!(!file.contains(&created.token) && !file.contains("correct horse"));
        assert!(
            test.auth.delete_token(&created.id).unwrap() && !test.auth.delete_token(&created.id).unwrap()
        );
        assert_eq!(test.auth.token_scope(&created.token), None);
    }

    #[test]
    fn a_limited_token_keeps_its_scope_and_unknown_scopes_are_refused() {
        let test = TestAuth::ready("scopes");
        let create = |scope| test.auth.create_token("x", scope).unwrap().unwrap().token;
        let (full, limited) = (create(TokenScope::Full), create(TokenScope::Metrics));
        let scopes = |auth: &Auth| [&full, &limited].map(|token| auth.token_scope(token));
        let known = [Some(TokenScope::Full), Some(TokenScope::Metrics)];
        assert_eq!(scopes(&test.auth), known);
        assert_eq!(scopes(&Auth::open(test.path.clone()).unwrap()), known, "after a restart");

        let file = fs::read_to_string(&test.path).unwrap();
        // Versions without scopes compare the whole hash.
        assert!(!file.contains(&format!("\"{}\"", sha256(&limited))), "valid for an older version: {file}");
        fs::write(&test.path, file.replace("metrics:", "pairing:")).unwrap();
        let downgraded = Auth::open(test.path.clone()).unwrap();
        assert_eq!(scopes(&downgraded), [Some(TokenScope::Full), None], "a scope of a later version");
        assert_eq!(downgraded.tokens()[1].scope, None);
        downgraded.create_token("x", TokenScope::Full).unwrap();
        let file = fs::read_to_string(&test.path).unwrap();
        assert!(file.contains(&format!("pairing:{}", sha256(&limited))), "expected the token kept: {file}");
    }

    #[test]
    fn all_tokens_of_one_scope_go_at_once() {
        let test = TestAuth::ready("delete-scope");
        let create = |scope| test.auth.create_token("x", scope).unwrap().unwrap().token;
        let (full, metrics) = (create(TokenScope::Full), create(TokenScope::Metrics));
        assert!(!test.auth.has_scope(TokenScope::Pair));
        let pair = [create(TokenScope::Pair), create(TokenScope::Pair)];
        assert!(test.auth.has_scope(TokenScope::Pair));
        test.auth.delete_scope(TokenScope::Pair).unwrap();
        assert!(!test.auth.has_scope(TokenScope::Pair));
        assert_eq!(pair.map(|token| test.auth.token_scope(&token)), [None, None]);
        let kept = [&full, &metrics].map(|token| test.auth.token_scope(token));
        assert_eq!(kept, [Some(TokenScope::Full), Some(TokenScope::Metrics)]);
    }

    #[test]
    fn tokens_from_before_scopes_are_full() {
        let test = TestAuth::new("old-tokens");
        let hash = sha256("ampulex_old");
        let token = format!(r#"{{ "id": "ab12", "name": "script", "created": 1, "hash": "{hash}" }}"#);
        fs::write(&test.path, format!(r#"{{ "tokens": [{token}] }}"#)).unwrap();
        let auth = Auth::open(test.path.clone()).unwrap();
        assert_eq!(auth.token_scope("ampulex_old"), Some(TokenScope::Full));
        assert_eq!(auth.tokens()[0].scope, Some(TokenScope::Full));
    }

    /// A disk whose writes wait until the test lets them finish.
    struct ParkedDisk {
        writing: mpsc::Receiver<()>,
        finish: mpsc::Sender<()>,
    }

    impl ParkedDisk {
        fn install(auth: &mut Auth) -> Self {
            let (started, writing) = mpsc::channel();
            let (finish, finished) = mpsc::channel::<()>();
            let finished = Mutex::new(finished);
            auth.set_writer(move |_, _| {
                started.send(()).unwrap();
                finished.lock().unwrap().recv().map_err(io::Error::other)
            });
            Self { writing, finish }
        }
    }

    #[test]
    fn sessions_and_tokens_are_checked_while_the_file_is_written() {
        let mut test = TestAuth::ready("parked");
        let disk = ParkedDisk::install(&mut test.auth);
        let auth = &test.auth;
        type Change = fn(&Auth);
        let changes: [(&str, Change); 3] = [
            ("a new password", |auth| auth.set_password("battery staple").unwrap()),
            ("a new token", |auth| drop(auth.create_token("x", TokenScope::Full).unwrap())),
            ("a removed token", |auth| {
                let id = auth.tokens()[0].id.clone();
                auth.delete_token(&id).unwrap();
            }),
        ];
        for (what, change) in changes {
            std::thread::scope(|scope| {
                // Owned here, so that a failed check also ends the write.
                let finish = disk.finish.clone();
                scope.spawn(move || change(auth));
                disk.writing.recv().unwrap();
                let is_free = auth.state.try_lock().is_ok();
                finish.send(()).unwrap();
                assert!(
                    is_free,
                    "{what} | expected the state to be free during the write | received: locked"
                );
            });
        }
    }

    #[test]
    fn a_change_that_cannot_be_saved_is_not_used() {
        let mut test = TestAuth::ready("full-disk");
        let kept = test.auth.create_token("kept", TokenScope::Full).unwrap().unwrap();
        let session = test.auth.login(ip(1), "correct horse", WEEK).unwrap();
        test.auth.set_writer(|_, _| Err(io::Error::from(io::ErrorKind::StorageFull)));
        assert!(matches!(test.auth.set_password("battery staple"), Err(AuthError::Storage(_))));
        assert!(matches!(test.auth.create_token("lost", TokenScope::Full), Err(AuthError::Storage(_))));
        assert!(matches!(test.auth.delete_token(&kept.id), Err(AuthError::Storage(_))));
        assert!(test.auth.session(&session.cookie).is_some(), "no password change, so the session stays");
        assert!(test.auth.token_scope(&kept.token).is_some());
        assert_eq!(test.auth.tokens().len(), 1);
        assert!(test.auth.login(ip(1), "correct horse", WEEK).is_ok());
    }

    #[test]
    fn a_password_change_derives_one_hash_for_each_password() {
        let test = TestAuth::ready("change");
        let change = |current: &str| test.auth.change_password(ip(1), current, "battery staple", WEEK);
        assert_eq!(change("wrong").err(), Some(AuthError::Wrong));
        let before = DERIVATIONS.with(std::cell::Cell::get);
        let session = change("correct horse").unwrap();
        assert_eq!(DERIVATIONS.with(std::cell::Cell::get) - before, 2, "check the current, hash the new");
        assert_eq!(test.auth.session(&session.cookie), Some(session.csrf));
    }
}
