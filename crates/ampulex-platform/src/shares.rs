//! Counts what each client holds, so that one cannot take what all share.

use crate::lock;
use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Arc, Mutex},
};

/// How many shares each holder has. Holders without any take no memory.
pub struct Shares<K>(Mutex<HashMap<K, u32>>);

impl<K> Default for Shares<K> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

/// One share; dropping it gives it back.
pub struct Share<K: Copy + Eq + Hash> {
    shares: Arc<Shares<K>>,
    holder: K,
    /// The shares of the holder when it got this one, which is one of them.
    pub count: u32,
}

impl<K: Copy + Eq + Hash> Shares<K> {
    /// Always gives a share. Whether its holder has too many is for the caller
    /// to say, who then drops it.
    pub fn take(self: &Arc<Self>, holder: K) -> Share<K> {
        let mut holders = lock(&self.0);
        let count = holders.entry(holder).or_default();
        *count += 1;
        Share { shares: self.clone(), holder, count: *count }
    }

    /// Holders with at least one share.
    pub fn holders(&self) -> usize {
        lock(&self.0).len()
    }
}

impl<K: Copy + Eq + Hash> Drop for Share<K> {
    fn drop(&mut self) {
        let mut holders = lock(&self.shares.0);
        if let Some(count) = holders.get_mut(&self.holder) {
            *count -= 1;
            if *count == 0 {
                holders.remove(&self.holder);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_are_counted_for_each_holder_and_come_back() {
        let shares = Arc::new(Shares::default());
        let (first, second, other) = (shares.take("a"), shares.take("a"), shares.take("b"));
        assert_eq!((first.count, second.count, other.count), (1, 2, 1));
        drop(first);
        assert_eq!(shares.take("a").count, 2, "after one of two came back");
        drop((second, other));
        assert_eq!(shares.holders(), 0, "holders after all shares came back");
    }
}
