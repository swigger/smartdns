use crate::config::CacheConfig;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub norm_qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub enum CacheLookup {
    Fresh {
        raw_resp: Arc<[u8]>,
        elapsed_secs: u32,
    },
    Stale {
        raw_resp: Arc<[u8]>,
    },
    Miss,
}

struct CacheValue {
    raw_resp: Arc<[u8]>,
    inserted_at: Instant,
    expires_at: Instant,
    stale_until: Instant,
}

struct LruNode {
    key: CacheKey,
    val: CacheValue,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Strictly bounded O(1) LRU cache with zero unsafe code and zero external dependencies.
struct BoundedLru {
    max_entries: usize,
    nodes: Vec<Option<LruNode>>,
    free: Vec<usize>,
    index: HashMap<CacheKey, usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl BoundedLru {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            nodes: Vec::new(),
            free: Vec::new(),
            index: HashMap::new(),
            head: None,
            tail: None,
        }
    }

    fn get_and_touch(&mut self, key: &CacheKey) -> Option<&CacheValue> {
        let &idx = self.index.get(key)?;
        self.move_to_front(idx);
        self.nodes[idx].as_ref().map(|n| &n.val)
    }

    fn insert(&mut self, key: CacheKey, val: CacheValue) {
        if self.max_entries == 0 {
            return;
        }
        if let Some(&idx) = self.index.get(&key) {
            if let Some(node) = self.nodes[idx].as_mut() {
                node.val = val;
            }
            self.move_to_front(idx);
            return;
        }

        while self.index.len() >= self.max_entries {
            if !self.evict_tail() {
                break;
            }
        }

        let node = LruNode {
            key: key.clone(),
            val,
            prev: None,
            next: None,
        };
        let idx = if let Some(slot) = self.free.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        self.index.insert(key, idx);
        self.push_front(idx);
    }

    fn remove(&mut self, key: &CacheKey) {
        if let Some(idx) = self.index.remove(key) {
            self.detach(idx);
            self.nodes[idx] = None;
            self.free.push(idx);
        }
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.detach(idx);
        self.push_front(idx);
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = match self.nodes[idx].as_ref() {
            Some(n) => (n.prev, n.next),
            None => return,
        };
        if let Some(p) = prev {
            if let Some(pn) = self.nodes[p].as_mut() {
                pn.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            if let Some(nn) = self.nodes[n].as_mut() {
                nn.prev = prev;
            }
        } else {
            self.tail = prev;
        }
        if let Some(cur) = self.nodes[idx].as_mut() {
            cur.prev = None;
            cur.next = None;
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(cur) = self.nodes[idx].as_mut() {
            cur.prev = None;
            cur.next = old_head;
        }
        if let Some(oh) = old_head {
            if let Some(ohn) = self.nodes[oh].as_mut() {
                ohn.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn evict_tail(&mut self) -> bool {
        let Some(t) = self.tail else {
            return false;
        };
        self.detach(t);
        if let Some(node) = self.nodes[t].take() {
            self.index.remove(&node.key);
        }
        self.free.push(t);
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.index.len()
    }
}

/// DNS cache with bounded LRU, TTL clamping, negative caching, serve-stale, and singleflight.
pub struct DnsCache {
    cfg: CacheConfig,
    lru: Mutex<BoundedLru>,
    inflight: Arc<Mutex<HashMap<CacheKey, Arc<InflightSlot>>>>,
    refreshing: Arc<Mutex<HashSet<CacheKey>>>,
}

struct InflightSlot {
    notify: Notify,
    result: Mutex<Option<Result<Arc<[u8]>, String>>>,
}

pub enum FlightRole {
    Leader(FlightLeader),
    Follower(FlightFollower),
}

pub struct FlightLeader {
    key: CacheKey,
    slot: Arc<InflightSlot>,
    map: Arc<Mutex<HashMap<CacheKey, Arc<InflightSlot>>>>,
    completed: bool,
}

impl FlightLeader {
    pub fn complete(mut self, res: Result<Arc<[u8]>, String>) {
        self.finish_inner(res);
    }

    fn finish_inner(&mut self, res: Result<Arc<[u8]>, String>) {
        if self.completed {
            return;
        }
        self.completed = true;
        if let Ok(mut guard) = self.slot.result.lock() {
            *guard = Some(res);
        }
        if let Ok(mut map) = self.map.lock() {
            map.remove(&self.key);
        }
        self.slot.notify.notify_waiters();
    }
}

impl Drop for FlightLeader {
    fn drop(&mut self) {
        if !self.completed {
            self.finish_inner(Err("in-flight leader cancelled".to_string()));
        }
    }
}

pub struct FlightFollower {
    slot: Arc<InflightSlot>,
}

impl FlightFollower {
    pub async fn wait(self) -> Result<Arc<[u8]>, String> {
        loop {
            // Register notification BEFORE checking result to prevent lost wakeups!
            let notified = self.slot.notify.notified();
            if let Ok(guard) = self.slot.result.lock() {
                if let Some(ref res) = *guard {
                    return res.clone();
                }
            }
            notified.await;
        }
    }
}

/// Guard ensuring only one background stale-refresh runs per cache key at a time.
pub struct StaleRefreshGuard {
    key: CacheKey,
    set: Arc<Mutex<HashSet<CacheKey>>>,
}

impl Drop for StaleRefreshGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.set.lock() {
            guard.remove(&self.key);
        }
    }
}

impl DnsCache {
    pub fn new(cfg: CacheConfig) -> Self {
        let cap = if cfg.enabled { cfg.max_entries } else { 0 };
        Self {
            cfg,
            lru: Mutex::new(BoundedLru::new(cap)),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            refreshing: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub fn lookup(&self, key: &CacheKey) -> CacheLookup {
        if !self.cfg.enabled || self.cfg.max_entries == 0 {
            return CacheLookup::Miss;
        }
        let now = Instant::now();
        let Ok(mut lru) = self.lru.lock() else {
            return CacheLookup::Miss;
        };

        let Some(val) = lru.get_and_touch(key) else {
            return CacheLookup::Miss;
        };

        if now < val.expires_at {
            let elapsed = now.saturating_duration_since(val.inserted_at).as_secs() as u32;
            return CacheLookup::Fresh {
                raw_resp: Arc::clone(&val.raw_resp),
                elapsed_secs: elapsed,
            };
        }

        if self.cfg.serve_stale && now < val.stale_until {
            return CacheLookup::Stale {
                raw_resp: Arc::clone(&val.raw_resp),
            };
        }

        // Completely expired past stale window -> evict
        lru.remove(key);
        CacheLookup::Miss
    }

    pub fn insert(&self, key: CacheKey, raw_resp: Arc<[u8]>, upstream_ttl: Option<u32>, is_negative: bool) {
        if !self.cfg.enabled || self.cfg.max_entries == 0 {
            return;
        }
        let ttl_secs = if is_negative {
            match upstream_ttl {
                Some(t) => t.min(self.cfg.negative_ttl).max(1),
                None => self.cfg.negative_ttl.max(1),
            }
        } else {
            let base = upstream_ttl.unwrap_or(self.cfg.min_ttl);
            base.clamp(self.cfg.min_ttl, self.cfg.max_ttl.max(self.cfg.min_ttl))
        };

        if ttl_secs == 0 {
            return;
        }

        let now = Instant::now();
        let expires_at = now + Duration::from_secs(ttl_secs as u64);
        let stale_until = if self.cfg.serve_stale {
            expires_at + Duration::from_secs(self.cfg.stale_ttl as u64)
        } else {
            expires_at
        };

        if let Ok(mut lru) = self.lru.lock() {
            lru.insert(
                key,
                CacheValue {
                    raw_resp,
                    inserted_at: now,
                    expires_at,
                    stale_until,
                },
            );
        }
    }

    /// Enter singleflight deduplication for `key`.
    pub fn enter_flight(&self, key: CacheKey) -> FlightRole {
        let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&key) {
            return FlightRole::Follower(FlightFollower {
                slot: Arc::clone(existing),
            });
        }
        let slot = Arc::new(InflightSlot {
            notify: Notify::new(),
            result: Mutex::new(None),
        });
        map.insert(key.clone(), Arc::clone(&slot));
        FlightRole::Leader(FlightLeader {
            key,
            slot,
            map: Arc::clone(&self.inflight),
            completed: false,
        })
    }

    /// Acquire a per-key background refresh token (returns `None` if already refreshing).
    pub fn try_begin_stale_refresh(&self, key: CacheKey) -> Option<StaleRefreshGuard> {
        let mut set = self.refreshing.lock().ok()?;
        if set.insert(key.clone()) {
            Some(StaleRefreshGuard {
                key,
                set: Arc::clone(&self.refreshing),
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bounded_lru_eviction_order() {
        let mut lru = BoundedLru::new(2);
        let now = Instant::now();
        let mk_val = |b: u8| CacheValue {
            raw_resp: Arc::from(vec![b]),
            inserted_at: now,
            expires_at: now + Duration::from_secs(60),
            stale_until: now + Duration::from_secs(120),
        };
        let k1 = CacheKey { norm_qname: "a.com".into(), qtype: 1, qclass: 1 };
        let k2 = CacheKey { norm_qname: "b.com".into(), qtype: 1, qclass: 1 };
        let k3 = CacheKey { norm_qname: "c.com".into(), qtype: 1, qclass: 1 };

        lru.insert(k1.clone(), mk_val(1));
        lru.insert(k2.clone(), mk_val(2));
        // Touch k1 so k2 becomes LRU
        assert_eq!(lru.get_and_touch(&k1).unwrap().raw_resp[0], 1);
        lru.insert(k3.clone(), mk_val(3));

        assert_eq!(lru.len(), 2);
        assert!(lru.get_and_touch(&k2).is_none());
        assert_eq!(lru.get_and_touch(&k1).unwrap().raw_resp[0], 1);
        assert_eq!(lru.get_and_touch(&k3).unwrap().raw_resp[0], 3);
    }

    #[tokio::test]
    async fn test_singleflight_coalescing() {
        let cache = Arc::new(DnsCache::new(CacheConfig::default()));
        let key = CacheKey {
            norm_qname: "example.com".into(),
            qtype: 1,
            qclass: 1,
        };

        let leader = match cache.enter_flight(key.clone()) {
            FlightRole::Leader(l) => l,
            FlightRole::Follower(_) => panic!("expected leader"),
        };
        let follower = match cache.enter_flight(key.clone()) {
            FlightRole::Follower(f) => f,
            FlightRole::Leader(_) => panic!("expected follower"),
        };

        let waiter = tokio::spawn(async move { follower.wait().await });
        tokio::task::yield_now().await;
        leader.complete(Ok(Arc::from(vec![0xDE, 0xAD])));

        let res = waiter.await.unwrap().unwrap();
        assert_eq!(&*res, &[0xDE, 0xAD]);
    }
}
