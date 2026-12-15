use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(3600);
const MAX_TRACKED_IPS: usize = 50_000;

/// Sliding-window per-IP rate limiter (requests per hour).
pub struct IpRateLimiter {
    limit: usize,
    entries: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl IpRateLimiter {
    pub fn new(limit_per_hour: usize) -> Self {
        Self {
            limit: limit_per_hour.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Checks and records one request for `ip`.
    /// Returns `Ok(remaining)` or `Err(retry_after_secs)`.
    pub fn check_and_record(&self, ip: &str) -> Result<usize, u64> {
        let now = Instant::now();
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if map.len() >= MAX_TRACKED_IPS && !map.contains_key(ip) {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= WINDOW {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });

            if map.len() >= MAX_TRACKED_IPS {
                if let Some(oldest_ip) = map
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_ip);
                }
            }
        }

        let queue = map.entry(ip.to_string()).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= WINDOW {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= self.limit {
            let oldest = queue.front().copied().unwrap_or(now);
            let elapsed = now.duration_since(oldest);
            let retry_after = WINDOW.saturating_sub(elapsed).as_secs().max(1);
            return Err(retry_after);
        }

        queue.push_back(now);
        Ok(self.limit - queue.len())
    }
}

/// Limits concurrent active sandbox executions per client IP.
pub struct IpConcurrencyLimiter {
    max_per_ip: usize,
    active: Arc<Mutex<HashMap<String, usize>>>,
}

impl IpConcurrencyLimiter {
    pub fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip: max_per_ip.max(1),
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn try_acquire(&self, ip: &str) -> Option<IpConcurrencyGuard> {
        let mut map = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = map.get(ip).copied().unwrap_or(0);
        if count >= self.max_per_ip {
            return None;
        }
        map.insert(ip.to_string(), count + 1);
        Some(IpConcurrencyGuard {
            ip: ip.to_string(),
            active: Arc::clone(&self.active),
        })
    }
}

/// RAII guard releasing the IP's in-flight execution slot when dropped.
pub struct IpConcurrencyGuard {
    ip: String,
    active: Arc<Mutex<HashMap<String, usize>>>,
}

impl Drop for IpConcurrencyGuard {
    fn drop(&mut self) {
        let mut map = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = map.get_mut(&self.ip) {
            if *count <= 1 {
                map.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}
