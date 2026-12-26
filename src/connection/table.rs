//! Generic outgoing request table mapping request ids to pending entries.

use pv_link_core::ids::{RequestIds, Role};
use std::collections::HashMap;
use std::collections::hash_map::Entry;

/// Tracks in-flight outgoing requests keyed by role-owned request id.
pub(crate) struct RequestTable<T> {
    ids: RequestIds,
    pending: HashMap<u32, T>,
}

impl<T> RequestTable<T> {
    pub(crate) fn new(role: Role) -> Self {
        Self {
            ids: RequestIds::new(role),
            pending: HashMap::new(),
        }
    }

    /// Allocate the next free request id for this role, skipping any id still pending.
    pub(crate) fn register(&mut self, entry: T) -> u32 {
        loop {
            let id = self.ids.next_id();
            if let Entry::Vacant(slot) = self.pending.entry(id) {
                slot.insert(entry);
                return id;
            }
        }
    }

    pub(crate) fn take(&mut self, id: u32) -> Option<T> {
        self.pending.remove(&id)
    }

    #[cfg(any(feature = "ws", test))]
    pub(crate) fn get(&self, id: u32) -> Option<&T> {
        self.pending.get(&id)
    }

    pub(crate) fn drain(&mut self) -> Vec<T> {
        self.pending.drain().map(|(_, entry)| entry).collect()
    }

    #[cfg(any(feature = "ws", test))]
    pub(crate) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_role_parity_ids_and_supports_get_take_drain() {
        let mut dialer = RequestTable::new(Role::Dialer);
        assert!(dialer.is_empty());
        let id1 = dialer.register("first");
        let id2 = dialer.register("second");
        assert_eq!((id1, id2), (1, 3));
        assert_eq!(dialer.get(id1), Some(&"first"));
        assert!(!dialer.is_empty());

        assert_eq!(dialer.take(id1), Some("first"));
        assert_eq!(dialer.take(id1), None);
        assert_eq!(dialer.drain(), vec!["second"]);
        assert!(dialer.is_empty());

        let mut acceptor = RequestTable::new(Role::Acceptor);
        assert_eq!(acceptor.register("a"), 2);
        assert_eq!(acceptor.register("b"), 4);
    }

    #[test]
    fn skips_ids_that_are_still_pending() {
        let mut table = RequestTable::new(Role::Dialer);
        // Reserve the next two dialer ids (1 and 3) as if still pending after wrap.
        table.pending.insert(1, "old-1");
        table.pending.insert(3, "old-3");

        let allocated = table.register("fresh");
        assert_eq!(allocated, 5);
        assert_eq!(table.get(1), Some(&"old-1"));
        assert_eq!(table.get(3), Some(&"old-3"));
        assert_eq!(table.get(5), Some(&"fresh"));
    }
}
