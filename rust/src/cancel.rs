//! Ending a request from another thread, as Go's `context` ends one: cancelled, or past a
//! deadline, or because the one it was made from ended. A request given a [`Cancel`]
//! stops where it is (connecting, waiting for headers, in a retry's pause, part-way
//! through its body) once it ends, with Go's words for why.

use std::fmt;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

/// Why a [`Cancel`] ended: Go's `context.Canceled` and `context.DeadlineExceeded`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ended {
    /// Ended by [`Cancel::cancel`]: "context canceled".
    Canceled,
    /// Its deadline passed: "context deadline exceeded", which is a timeout.
    DeadlineExceeded,
}

impl fmt::Display for Ended {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Ended::Canceled => "context canceled",
            Ended::DeadlineExceeded => "context deadline exceeded",
        })
    }
}

impl std::error::Error for Ended {}

impl Ended {
    /// Go's `Timeout()`: a deadline that passed is one, a cancel isn't.
    pub fn is_timeout(&self) -> bool {
        *self == Ended::DeadlineExceeded
    }
}

struct Shared {
    state: Mutex<State>,
    cv: Condvar,
    tx: tokio::sync::watch::Sender<Option<Ended>>,
}

#[derive(Default)]
struct State {
    ended: Option<Ended>,
    children: Vec<Weak<Shared>>,
}

/// Ends the requests given it, from any thread: Go's `context.Context` with its cancel.
/// Clones are the same one. Give it to a request with [`crate::Request::cancel_on`].
///
/// ```no_run
/// let run = netclient::Cancel::new();
/// // A watch that ends after 4 minutes, or sooner when `run` is cancelled.
/// let watch = run.child_with_timeout(std::time::Duration::from_secs(240));
/// let req = netclient::Request::get("https://example.home/stream").cancel_on(&watch);
/// // On another thread: run.cancel();
/// # let _ = req;
/// ```
#[derive(Clone)]
pub struct Cancel {
    shared: Arc<Shared>,
}

impl fmt::Debug for Cancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cancel")
            .field("ended", &self.ended())
            .finish()
    }
}

impl Default for Cancel {
    fn default() -> Cancel {
        Cancel::new()
    }
}

impl Cancel {
    /// One that ends only when cancelled: Go's `context.WithCancel`.
    pub fn new() -> Cancel {
        Cancel {
            shared: Arc::new(Shared {
                state: Mutex::default(),
                cv: Condvar::new(),
                tx: tokio::sync::watch::Sender::new(None),
            }),
        }
    }

    /// One that ends by itself once `d` has passed: Go's `context.WithTimeout`.
    pub fn with_timeout(d: Duration) -> Cancel {
        let c = Cancel::new();
        c.end_after(d);
        c
    }

    /// One that ends when this one does, or when cancelled itself.
    pub fn child(&self) -> Cancel {
        let child = Cancel::new();
        let ended = {
            let mut state = self.shared.state.lock().unwrap();
            state.children.retain(|c| c.strong_count() > 0);
            if state.ended.is_none() {
                state.children.push(Arc::downgrade(&child.shared));
            }
            state.ended
        };
        if let Some(why) = ended {
            child.end(why);
        }
        child
    }

    /// A child that also ends by itself once `d` has passed: Go's `context.WithTimeout`
    /// of this one.
    pub fn child_with_timeout(&self, d: Duration) -> Cancel {
        let child = self.child();
        child.end_after(d);
        child
    }

    /// Ends it, and every child of it, unless it has ended already.
    pub fn cancel(&self) {
        self.end(Ended::Canceled);
    }

    /// Why it ended, or none while it hasn't: Go's `ctx.Err()`.
    pub fn ended(&self) -> Option<Ended> {
        self.shared.state.lock().unwrap().ended
    }

    /// Waits `d`, or less once it ends: Go's select on `ctx.Done()` and `time.After(d)`.
    pub fn sleep(&self, d: Duration) -> Result<(), Ended> {
        let until = Instant::now().checked_add(d);
        let mut state = self.shared.state.lock().unwrap();
        loop {
            if let Some(why) = state.ended {
                return Err(why);
            }
            let left = match until {
                Some(until) => until.saturating_duration_since(Instant::now()),
                None => Duration::MAX,
            };
            if left.is_zero() {
                return Ok(());
            }
            state = self.shared.cv.wait_timeout(state, left).unwrap().0;
        }
    }

    /// Waits until it ends, and says why.
    pub fn wait(&self) -> Ended {
        let mut state = self.shared.state.lock().unwrap();
        loop {
            if let Some(why) = state.ended {
                return why;
            }
            state = self.shared.cv.wait(state).unwrap();
        }
    }

    /// Resolves once it ends, for the network threads' selects.
    pub(crate) fn done(&self) -> impl std::future::Future<Output = Ended> + Send + 'static {
        let mut rx = self.shared.tx.subscribe();
        async move {
            let why = rx.wait_for(Option::is_some).await.ok().and_then(|why| *why);
            match why {
                Some(why) => why,
                // The sender lives as long as the Cancel; a dropped one never ends.
                None => std::future::pending().await,
            }
        }
    }

    fn end_after(&self, d: Duration) {
        let weak = Arc::downgrade(&self.shared);
        crate::runtime().spawn(async move {
            tokio::time::sleep(d).await;
            if let Some(shared) = weak.upgrade() {
                Cancel { shared }.end(Ended::DeadlineExceeded);
            }
        });
    }

    fn end(&self, why: Ended) {
        let children = {
            let mut state = self.shared.state.lock().unwrap();
            if state.ended.is_some() {
                return;
            }
            state.ended = Some(why);
            std::mem::take(&mut state.children)
        };
        self.shared.cv.notify_all();
        self.shared.tx.send_replace(Some(why));
        for child in children.iter().filter_map(Weak::upgrade) {
            Cancel { shared: child }.end(why);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cancel_ends_it_and_its_children_with_gos_words() {
        let parent = Cancel::new();
        let child = parent.child();
        let grandchild = child.child_with_timeout(Duration::from_secs(3600));
        assert_eq!(grandchild.ended(), None);
        parent.cancel();
        assert_eq!(child.ended(), Some(Ended::Canceled));
        assert_eq!(grandchild.ended(), Some(Ended::Canceled));
        assert_eq!(grandchild.to_owned().wait().to_string(), "context canceled");
        // A later end changes nothing; a child of an ended one starts ended.
        parent.end(Ended::DeadlineExceeded);
        assert_eq!(parent.ended(), Some(Ended::Canceled));
        assert_eq!(parent.child().ended(), Some(Ended::Canceled));
    }

    #[test]
    fn a_child_ending_leaves_its_parent() {
        let parent = Cancel::new();
        parent.child().cancel();
        assert_eq!(parent.ended(), None);
    }

    #[test]
    fn a_deadline_ends_it_as_a_timeout() {
        let c = Cancel::with_timeout(Duration::from_millis(50));
        let why = c.wait();
        assert_eq!(why, Ended::DeadlineExceeded);
        assert!(why.is_timeout());
        assert_eq!(why.to_string(), "context deadline exceeded");
        assert!(!Ended::Canceled.is_timeout());
    }

    #[test]
    fn sleep_ends_early_when_cancelled() {
        let c = Cancel::new();
        assert_eq!(c.sleep(Duration::from_millis(1)), Ok(()));
        let other = c.clone();
        let t = std::thread::spawn(move || other.sleep(Duration::from_secs(3600)));
        c.cancel();
        assert_eq!(t.join().unwrap(), Err(Ended::Canceled));
    }
}
