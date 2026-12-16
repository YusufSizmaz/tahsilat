use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use crate::application::ports::{OrderGuard, OrderLocks};

/// Per-order locks in this process. Enough because the server is a single replica.
#[derive(Default)]
pub struct MemoryLocks {
    busy: Arc<Mutex<HashSet<String>>>,
}

/// Held while an operation that talks to the provider runs for an order.
struct Held {
    busy: Arc<Mutex<HashSet<String>>>,
    order_id: String,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.busy.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.order_id);
    }
}

impl OrderLocks for MemoryLocks {
    fn try_lock(&self, order_id: &str) -> Option<OrderGuard> {
        let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        busy.insert(order_id.to_string())
            .then(|| Box::new(Held { busy: self.busy.clone(), order_id: order_id.to_string() }) as OrderGuard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_lock_is_exclusive_and_released_on_drop() {
        let locks = MemoryLocks::default();
        let lock = locks.try_lock("A").unwrap();
        assert!(locks.try_lock("A").is_none());
        assert!(locks.try_lock("B").is_some());
        drop(lock);
        assert!(locks.try_lock("A").is_some());
    }
}
