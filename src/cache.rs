//! Internal cache abstraction used by the core runtime.
//!
//! The core depends on this synchronous interface rather than on a concrete
//! backend so future cache backends (for example Redis) can be introduced
//! without rewriting the callback path.
//!
//! # Go / TypeScript orientation
//!
//! `pub(crate) trait CacheService` defines an *interface* visible only inside
//! this crate (like Go's unexported interfaces, or TypeScript's
//! `interface CacheService` in a non-exported module).  Any type that
//! implements `get`, `put`, `remove`, and `clear` satisfies the trait.
//!
//! `Arc<dyn CacheService>` is a shared, reference-counted pointer to a
//! heap-allocated value whose concrete type is hidden behind the trait.
//! In Go this would be an interface value (e.g. `CacheService`) stored in a
//! struct; in TypeScript it would be an object satisfying the interface stored
//! as a field.  The `Arc` wrapper is needed because the cache is shared between
//! the core and potentially multiple threads calling auth callbacks concurrently.

use std::sync::Arc;
use std::time::Duration;

use moka::policy::Expiry;
use moka::sync::Cache;
use rand::Rng;

use crate::config::RustAuthConfig;
use crate::ffi;

const MAX_CACHE_ENTRIES: u64 = 65_536;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum CacheBucket {
    AuthUser,
    AuthAcl,
}

pub(crate) trait CacheService: Send + Sync {
    fn get(&self, bucket: CacheBucket, key: &str) -> Option<ffi::rust_auth_auth_result>;
    fn put(&self, bucket: CacheBucket, key: &str, result: ffi::rust_auth_auth_result);
    fn remove(&self, bucket: CacheBucket, key: &str);
    fn clear(&self, bucket: Option<CacheBucket>);
}

#[derive(Copy, Clone, Debug)]
struct ExpiryPolicy {
    ttl_seconds: i32,
    jitter_seconds: i32,
    refresh_on_read: bool,
}

impl ExpiryPolicy {
    fn new(ttl_seconds: i32, jitter_seconds: i32, refresh_on_read: bool) -> Self {
        Self {
            ttl_seconds,
            jitter_seconds,
            refresh_on_read,
        }
    }

    fn expiration_with_jitter(&self) -> Duration {
        if self.ttl_seconds <= 0 {
            return Duration::ZERO;
        }

        if self.jitter_seconds <= 0 {
            return Duration::from_secs(self.ttl_seconds as u64);
        }

        let mut rng = rand::thread_rng();
        let offset = rng.gen_range(-self.jitter_seconds..=self.jitter_seconds);
        let adjusted_seconds = (self.ttl_seconds + offset).max(0);
        Duration::from_secs(adjusted_seconds as u64)
    }
}

impl Expiry<String, ffi::rust_auth_auth_result> for ExpiryPolicy {
    fn expire_after_create(
        &self,
        _key: &String,
        _value: &ffi::rust_auth_auth_result,
        _created_at: std::time::Instant,
    ) -> Option<Duration> {
        Some(self.expiration_with_jitter())
    }

    fn expire_after_read(
        &self,
        _key: &String,
        _value: &ffi::rust_auth_auth_result,
        _read_at: std::time::Instant,
        current_duration: Option<Duration>,
        _last_modified_at: std::time::Instant,
    ) -> Option<Duration> {
        if self.refresh_on_read {
            Some(self.expiration_with_jitter())
        } else {
            current_duration
        }
    }

    fn expire_after_update(
        &self,
        _key: &String,
        _value: &ffi::rust_auth_auth_result,
        _updated_at: std::time::Instant,
        _current_duration: Option<Duration>,
    ) -> Option<Duration> {
        Some(self.expiration_with_jitter())
    }
}

struct MokaCacheService {
    auth_user: Cache<String, ffi::rust_auth_auth_result>,
    auth_acl: Cache<String, ffi::rust_auth_auth_result>,
}

impl MokaCacheService {
    fn build_cache(
        ttl_seconds: i32,
        jitter_seconds: i32,
        refresh_on_read: bool,
    ) -> Cache<String, ffi::rust_auth_auth_result> {
        Cache::builder()
            .max_capacity(MAX_CACHE_ENTRIES)
            .expire_after(ExpiryPolicy::new(
                ttl_seconds,
                jitter_seconds,
                refresh_on_read,
            ))
            .build()
    }

    fn new(
        auth_cache_seconds: i32,
        acl_cache_seconds: i32,
        auth_jitter_seconds: i32,
        acl_jitter_seconds: i32,
        cache_refresh: bool,
    ) -> Self {
        Self {
            auth_user: Self::build_cache(auth_cache_seconds, auth_jitter_seconds, cache_refresh),
            auth_acl: Self::build_cache(acl_cache_seconds, acl_jitter_seconds, cache_refresh),
        }
    }

    fn cache_for_bucket(&self, bucket: CacheBucket) -> &Cache<String, ffi::rust_auth_auth_result> {
        match bucket {
            CacheBucket::AuthUser => &self.auth_user,
            CacheBucket::AuthAcl => &self.auth_acl,
        }
    }
}

impl CacheService for MokaCacheService {
    fn get(&self, bucket: CacheBucket, key: &str) -> Option<ffi::rust_auth_auth_result> {
        self.cache_for_bucket(bucket).get(key)
    }

    fn put(&self, bucket: CacheBucket, key: &str, result: ffi::rust_auth_auth_result) {
        self.cache_for_bucket(bucket)
            .insert(key.to_string(), result);
    }

    fn remove(&self, bucket: CacheBucket, key: &str) {
        self.cache_for_bucket(bucket).invalidate(key);
    }

    fn clear(&self, bucket: Option<CacheBucket>) {
        match bucket {
            Some(CacheBucket::AuthUser) => self.auth_user.invalidate_all(),
            Some(CacheBucket::AuthAcl) => self.auth_acl.invalidate_all(),
            None => {
                self.auth_user.invalidate_all();
                self.auth_acl.invalidate_all();
            }
        }
    }
}

pub(crate) fn build_cache_service(config: &RustAuthConfig) -> Arc<dyn CacheService> {
    let auth_cache_seconds = config.auth_cache_seconds.max(0);
    let acl_cache_seconds = config.acl_cache_seconds.max(0);
    let auth_jitter_seconds = config.auth_jitter_seconds.clamp(0, auth_cache_seconds);
    let acl_jitter_seconds = config.acl_jitter_seconds.clamp(0, acl_cache_seconds);

    let cache = Arc::new(MokaCacheService::new(
        auth_cache_seconds,
        acl_cache_seconds,
        auth_jitter_seconds,
        acl_jitter_seconds,
        config.cache_refresh,
    ));

    if config.cache_reset {
        cache.clear(None);
    }

    cache
}

#[cfg(test)]
pub(crate) fn build_cache_service_for_tests(
    cache_refresh: bool,
    auth_cache_seconds: i32,
    acl_cache_seconds: i32,
    auth_jitter_seconds: i32,
    acl_jitter_seconds: i32,
) -> Arc<dyn CacheService> {
    Arc::new(MokaCacheService::new(
        auth_cache_seconds.max(0),
        acl_cache_seconds.max(0),
        auth_jitter_seconds.clamp(0, auth_cache_seconds.max(0)),
        acl_jitter_seconds.clamp(0, acl_cache_seconds.max(0)),
        cache_refresh,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn stores_and_reads_per_bucket() {
        let cache = MokaCacheService::new(30, 30, 0, 0, false);

        cache.put(
            CacheBucket::AuthUser,
            "same-key",
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
        );
        cache.put(
            CacheBucket::AuthAcl,
            "same-key",
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED,
        );

        assert_eq!(
            cache.get(CacheBucket::AuthUser, "same-key"),
            Some(ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED)
        );
        assert_eq!(
            cache.get(CacheBucket::AuthAcl, "same-key"),
            Some(ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED)
        );
    }

    #[test]
    fn refresh_on_read_extends_entry_lifetime() {
        let cache = MokaCacheService::new(1, 1, 0, 0, true);

        cache.put(
            CacheBucket::AuthUser,
            "refresh-key",
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
        );

        thread::sleep(Duration::from_millis(600));
        assert_eq!(
            cache.get(CacheBucket::AuthUser, "refresh-key"),
            Some(ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED)
        );

        thread::sleep(Duration::from_millis(600));
        assert_eq!(
            cache.get(CacheBucket::AuthUser, "refresh-key"),
            Some(ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED)
        );
    }

    #[test]
    fn no_refresh_keeps_original_deadline() {
        let cache = MokaCacheService::new(1, 1, 0, 0, false);

        cache.put(
            CacheBucket::AuthAcl,
            "no-refresh-key",
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
        );

        thread::sleep(Duration::from_millis(600));
        assert_eq!(
            cache.get(CacheBucket::AuthAcl, "no-refresh-key"),
            Some(ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED)
        );

        thread::sleep(Duration::from_millis(600));
        assert_eq!(cache.get(CacheBucket::AuthAcl, "no-refresh-key"), None);
    }
}
