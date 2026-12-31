//! Tells a connection that stopped answering, because a lost path reports no
//! error for many minutes.

use super::MAX_SILENCE;
use std::{
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
    time::Duration,
};
use tokio::time::Instant;

/// What a connection with many queries in flight owes an answer.
pub struct Silence {
    start: Instant,
    /// Queries that wait for the response to begin.
    unanswered: AtomicU32,
    /// Milliseconds from `start`, plus 1, to the oldest query since the last
    /// answer; 0 when nothing is owed. Queries that were given up count too,
    /// because they tell the same about the connection.
    since: AtomicU64,
}

impl Default for Silence {
    fn default() -> Self {
        Self { start: Instant::now(), unanswered: AtomicU32::new(0), since: AtomicU64::new(0) }
    }
}

/// One query from when it is sent until its response begins. Dropping it also
/// covers a query that was cancelled.
pub struct Owed<'a>(&'a Silence);

impl Owed<'_> {
    pub fn answered(self) {
        self.0.heard(self.0.unanswered.load(Ordering::Relaxed) > 1);
    }
}

impl Drop for Owed<'_> {
    fn drop(&mut self) {
        self.0.unanswered.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Silence {
    /// Milliseconds since the connection began.
    pub fn millis(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
    pub fn send(&self) -> Owed<'_> {
        self.unanswered.fetch_add(1, Ordering::Relaxed);
        self.asked();
        Owed(self)
    }
    /// A query left. A connection that lists its queries itself calls this, and
    /// [`Self::heard`] for each answer, in place of [`Self::send`].
    pub fn asked(&self) {
        // Keeps the older time when one is already owed.
        let _ = self.since.compare_exchange(0, self.millis() + 1, Ordering::Relaxed, Ordering::Relaxed);
    }
    /// An answer came. With `others`, more queries wait for theirs.
    pub fn heard(&self, others: bool) {
        let since = if others { self.millis() + 1 } else { 0 };
        self.since.store(since, Ordering::Relaxed);
    }
    /// Whether queries were left without any answer for [`MAX_SILENCE`].
    pub fn is_silent(&self) -> bool {
        let since = self.since.load(Ordering::Relaxed);
        since != 0 && Duration::from_millis((self.millis() + 1).saturating_sub(since)) >= MAX_SILENCE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::sleep;

    #[tokio::test(start_paused = true)]
    async fn silence_counts_from_the_oldest_query_without_an_answer() {
        let silence = Silence::default();
        sleep(MAX_SILENCE * 2).await;
        assert!(!silence.is_silent(), "nothing was asked");
        let slow = silence.send();
        sleep(MAX_SILENCE - Duration::from_millis(1)).await;
        assert!(!silence.is_silent(), "silent before {MAX_SILENCE:?}");
        silence.send().answered();
        sleep(MAX_SILENCE - Duration::from_millis(1)).await;
        assert!(!silence.is_silent(), "silent although it just answered");
        // A query that is given up stays owed.
        drop(slow);
        sleep(Duration::from_millis(1)).await;
        assert!(silence.is_silent(), "not silent after {MAX_SILENCE:?} without an answer");
        silence.send().answered();
        assert!(!silence.is_silent(), "silent after an answer to the only query");
    }
}
