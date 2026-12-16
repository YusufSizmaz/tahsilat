//! One-time 3D Secure pages and provider resume state, in memory only.
//!
//! They can contain card fields, so they are never stored, cloned into records,
//! printed or serialized; they expire, and they are wiped when dropped.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use tahsilat::crypto::ct_eq;
use tahsilat::ResumeState;
use zeroize::Zeroize;

use crate::application::ports::SessionVault;
use crate::domain::unix_now;

/// How long a 3D Secure hand-off page (which may contain card fields) lives.
pub const PAGE_TTL_SECS: u64 = 15 * 60;

/// The 3D Secure page for one order.
struct PendingPage {
    token: String,
    html: String,
    expires_at: u64,
}

impl std::fmt::Debug for PendingPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingPage").field("expires_at", &self.expires_at).finish_non_exhaustive()
    }
}

impl Drop for PendingPage {
    fn drop(&mut self) {
        self.html.zeroize();
        self.token.zeroize();
    }
}

#[derive(Default)]
pub struct MemoryVault {
    pages: Mutex<HashMap<String, PendingPage>>,
    /// Provider state between start and completion, with its expiry.
    resume: Mutex<HashMap<String, (ResumeState, u64)>>,
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl SessionVault for MemoryVault {
    fn put_page(&self, order_id: &str, token: String, html: String) {
        locked(&self.pages)
            .insert(order_id.to_string(), PendingPage { token, html, expires_at: unix_now() + PAGE_TTL_SECS });
    }

    fn take_page(&self, order_id: &str, token: &str) -> Option<String> {
        let mut pages = locked(&self.pages);
        if !ct_eq(&pages.get(order_id)?.token, token) {
            return None;
        }
        let page = pages.remove(order_id)?;
        (page.expires_at > unix_now()).then(|| page.html.clone())
    }

    fn put_resume(&self, order_id: &str, state: ResumeState) {
        // Same lifetime as the page plus time for the shopper at the bank.
        locked(&self.resume).insert(order_id.to_string(), (state, unix_now() + 2 * PAGE_TTL_SECS));
    }

    fn resume(&self, order_id: &str) -> Option<ResumeState> {
        locked(&self.resume).get(order_id).filter(|(_, exp)| *exp > unix_now()).map(|(s, _)| s.clone())
    }

    fn forget(&self, order_id: &str) {
        locked(&self.pages).remove(order_id);
        locked(&self.resume).remove(order_id);
    }

    fn sweep(&self) {
        let now = unix_now();
        locked(&self.pages).retain(|_, p| p.expires_at > now);
        locked(&self.resume).retain(|_, (_, exp)| *exp > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_are_one_time_and_expire() {
        let vault = MemoryVault::default();
        vault.put_page("A", "tok".into(), "<html/>".into());
        assert_eq!(vault.take_page("A", "wrong"), None);
        assert_eq!(vault.take_page("A", "tok").as_deref(), Some("<html/>"));
        assert_eq!(vault.take_page("A", "tok"), None);

        vault.put_page("B", "tok".into(), "card fields".into());
        locked(&vault.pages).get_mut("B").unwrap().expires_at = 0;
        assert_eq!(format!("{:?}", locked(&vault.pages)["B"]), "PendingPage { expires_at: 0, .. }");
        vault.sweep();
        assert!(locked(&vault.pages).is_empty());
    }

    #[test]
    fn resume_state_lives_until_the_order_is_forgotten() {
        let vault = MemoryVault::default();
        vault.put_resume("A", ResumeState("xid".into()));
        assert!(vault.resume("A").is_some());
        vault.forget("A");
        assert!(vault.resume("A").is_none());
    }
}
