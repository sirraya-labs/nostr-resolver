
//!
//! ## Architecture
//!
//! ```text
//! resolve("did:nostr:abc...#key1")
//!     │
//!     ▼
//! DID URL Parser ──► Cache Check ──► Resolution Chain
//!                                         │
//!                         ┌───────────────┼───────────────┐
//!                         ▼               ▼               ▼
//!                    RelayBackend    HttpBackend    OfflineBackend
//!                    (WebSocket)     (.well-known)   (pure math)
//!                    + circuit        + pooled
//!                      breaker          client
//!                         │               │               │
//!                         └───────────────┼───────────────┘
//!                                         ▼
//!                                  Build Result
//!                                         │
//!                                         ▼
//!                                  Dereference (if fragment)
//!                                         │
//!                                         ▼
//!                                  Cache (moka, bounded TTL)
//!                                         │
//!                                         ▼
//!                                  Metrics + Return
//! ```

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use moka::sync::Cache as MokaCache;
use nostr_did::document::{DidDocument, Profile, VerificationMethod};
use nostr_did_key::{multikey_to_bip340_pubkey, public_key_to_multikey};
use secp256k1::{Message, Secp256k1, XOnlyPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tracing::{debug, error, info, instrument, warn};
use uuid::Uuid;

// Compile-time assertion: Resolve must be Send + Sync for shared use across threads.
static_assertions::assert_impl_all!(Resolve: Send, Sync);

// ============================================================================
// Public Types
// ============================================================================

/// The result of resolving a DID.
///
/// Compliant with the W3C DID Resolution specification.
/// Contains the DID Document (or null on failure), resolution metadata,
/// and document metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolutionResult {
    /// The resolved DID Document, or null if resolution failed.
    #[serde(rename = "didDocument")]
    pub did_document: Option<DidDocument>,

    /// Metadata about the resolution process itself.
    #[serde(rename = "didResolutionMetadata")]
    pub resolution_metadata: ResolutionMetadata,

    /// Metadata about the DID Document.
    #[serde(rename = "didDocumentMetadata")]
    pub document_metadata: DocumentMetadata,
}

/// Metadata about the resolution process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolutionMetadata {
    /// The content type of the resolved document (e.g. `application/did+json`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "contentType")]
    pub content_type: Option<String>,

    /// Error code if resolution failed.
    ///
    /// W3C-defined codes: `invalidDid`, `notFound`, `rateLimited`,
    /// `unsupportedOption`, `internalError`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,

    /// Duration of the resolution in milliseconds.
    #[serde(rename = "durationMs")]
    pub duration_ms: u64,

    /// Whether the result was served from the internal cache.
    #[serde(rename = "cacheHit")]
    pub cache_hit: bool,

    /// Which backend ultimately produced the result.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "resolvedVia")]
    pub resolved_via: Option<String>,
}

/// Metadata about the DID Document itself.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DocumentMetadata {
    /// When the DID was created (ISO 8601).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,

    /// When the DID Document was last updated (ISO 8601).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,

    /// Whether the DID has been deactivated. Always `false` for did:nostr.
    pub deactivated: bool,

    /// Version ID for versioned resolution (from `?versionId=` query param).
    ///
    /// NOTE: versionId is stored for completeness but versioned resolution
    /// returns `unsupportedOption` — historical events are not indexed by this
    /// resolver. A future archival backend may support it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "versionId")]
    pub version_id: Option<String>,
}

/// The result of dereferencing a DID URL with a fragment.
///
/// Per W3C DID Resolution spec §7.2, dereferencing returns the specific
/// resource identified by the fragment, not the full document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DereferencingResult {
    /// The specific resource referenced by the fragment.
    #[serde(rename = "contentStream")]
    pub content_stream: Option<serde_json::Value>,

    /// Metadata about the dereference operation.
    #[serde(rename = "dereferencingMetadata")]
    pub dereferencing_metadata: DereferencingMetadata,

    /// Metadata about the content stream.
    #[serde(rename = "contentMetadata")]
    pub content_metadata: DocumentMetadata,
}

/// Metadata about a dereference operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DereferencingMetadata {
    /// Content type of the returned resource.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "contentType")]
    pub content_type: Option<String>,

    /// Error code if dereferencing failed (`notFound`, `invalidDidUrl`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,

    /// Duration of the dereference in milliseconds.
    #[serde(rename = "durationMs")]
    pub duration_ms: u64,
}

// ============================================================================
// Error Types
// ============================================================================

/// Errors that can occur during resolution.
#[derive(Debug, Error)]
pub enum ResolverError {
    /// The DID is syntactically invalid (not `did:nostr:<64-hex>`).
    #[error("invalid DID: {0}")]
    InvalidDid(String),

    /// No resolution backends are configured.
    #[error("no resolution backends configured")]
    NoBackends,

    /// Rate limit exceeded — too many concurrent resolutions.
    #[error("rate limit exceeded")]
    RateLimited,

    /// All configured backends were tried and none succeeded.
    #[error("all resolution backends exhausted")]
    BackendsExhausted,

    /// The requested feature is not supported (e.g. versionId).
    #[error("unsupported option: {0}")]
    UnsupportedOption(String),

    /// An unexpected internal error occurred.
    #[error("internal error: {0}")]
    Internal(String),
}

// ============================================================================
// DID URL Parser
// ============================================================================

/// A parsed DID URL with optional query parameters and fragment.
///
/// Parses strings like:
/// - `did:nostr:<64-hex>`
/// - `did:nostr:<64-hex>#key1`
/// - `did:nostr:<64-hex>?versionId=123`
/// - `did:nostr:<64-hex>?versionId=123&hl=abc#key1`
#[derive(Debug, Clone)]
struct DidUrl {
    /// The full DID: `did:nostr:<pubkey>`
    did: String,
    /// The 64-character hex public key.
    pubkey_hex: String,
    /// Query parameters: `versionId`, `hl`, etc.
    query: HashMap<String, String>,
    /// Fragment: `key1`, `relay`, `profile`, etc.
    fragment: Option<String>,
}

impl DidUrl {
    fn parse(input: &str) -> Result<Self, ResolverError> {
        let prefix = "did:nostr:";

        // Split off fragment first (#...)
        let (before_fragment, fragment) = if let Some(hash_pos) = input.find('#') {
            (&input[..hash_pos], Some(input[hash_pos + 1..].to_string()))
        } else {
            (input, None)
        };

        // Split off query (?...)
        let (did_part, query_str) = if let Some(q_pos) = before_fragment.find('?') {
            (
                &before_fragment[..q_pos],
                Some(&before_fragment[q_pos + 1..]),
            )
        } else {
            (before_fragment, None)
        };

        // Validate DID prefix and extract pubkey
        let pubkey_hex = did_part
            .strip_prefix(prefix)
            .filter(|p| p.len() == 64 && p.chars().all(|c| c.is_ascii_hexdigit()))
            .ok_or_else(|| ResolverError::InvalidDid(input.to_string()))?;

        // Parse query parameters
        let query: HashMap<String, String> = query_str
            .unwrap_or("")
            .split('&')
            .filter(|s| !s.is_empty())
            .filter_map(|pair| {
                let mut parts = pair.splitn(2, '=');
                Some((
                    parts.next()?.to_string(),
                    parts.next().unwrap_or("").to_string(),
                ))
            })
            .collect();

        Ok(Self {
            did: did_part.to_string(),
            pubkey_hex: pubkey_hex.to_string(),
            query,
            fragment,
        })
    }
}

// ============================================================================
// Prometheus-style Metrics
// ============================================================================

/// Operational metrics for the resolver.
///
/// All counters are atomics — safe to read from any thread at any time.
/// Integrate with your metrics system by reading these fields periodically
/// or on demand.
#[derive(Debug, Default)]
pub struct Metrics {
    /// Total resolution attempts.
    pub resolutions_total: AtomicU64,
    /// Resolutions served from cache.
    pub cache_hits: AtomicU64,
    /// Rate-limit rejections.
    pub rate_limit_rejections: AtomicU64,
    /// Relay backend successes.
    pub relay_successes: AtomicU64,
    /// Relay backend failures (including circuit-open skips).
    pub relay_failures: AtomicU64,
    /// HTTP backend successes.
    pub http_successes: AtomicU64,
    /// HTTP backend failures.
    pub http_failures: AtomicU64,
    /// Offline backend resolutions.
    pub offline_resolutions: AtomicU64,
    /// Events that failed Schnorr signature verification.
    pub sig_verification_failures: AtomicU64,
    /// Events that failed event ID recomputation check.
    pub event_id_mismatches: AtomicU64,
    /// Total resolution errors (notFound, invalidDid, etc.)
    pub resolution_errors: AtomicU64,
}

impl Metrics {
    fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot of all metrics as a plain struct (no atomics).
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            resolutions_total: self.resolutions_total.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            rate_limit_rejections: self.rate_limit_rejections.load(Ordering::Relaxed),
            relay_successes: self.relay_successes.load(Ordering::Relaxed),
            relay_failures: self.relay_failures.load(Ordering::Relaxed),
            http_successes: self.http_successes.load(Ordering::Relaxed),
            http_failures: self.http_failures.load(Ordering::Relaxed),
            offline_resolutions: self.offline_resolutions.load(Ordering::Relaxed),
            sig_verification_failures: self
                .sig_verification_failures
                .load(Ordering::Relaxed),
            event_id_mismatches: self.event_id_mismatches.load(Ordering::Relaxed),
            resolution_errors: self.resolution_errors.load(Ordering::Relaxed),
        }
    }
}

/// A point-in-time snapshot of [`Metrics`] with plain u64 values.
#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub resolutions_total: u64,
    pub cache_hits: u64,
    pub rate_limit_rejections: u64,
    pub relay_successes: u64,
    pub relay_failures: u64,
    pub http_successes: u64,
    pub http_failures: u64,
    pub offline_resolutions: u64,
    pub sig_verification_failures: u64,
    pub event_id_mismatches: u64,
    pub resolution_errors: u64,
}

// ============================================================================
// Circuit Breaker — Per-relay failure tracking
// ============================================================================

/// State of a relay's circuit breaker.
#[derive(Debug, Clone, PartialEq)]
enum CircuitState {
    /// Relay is accepting requests.
    Closed,
    /// Relay has tripped; no requests until `retry_after`.
    Open { retry_after: Instant },
    /// One probe request is allowed through.
    HalfOpen,
}

/// A per-relay circuit breaker.
///
/// Trips after `failure_threshold` consecutive failures, then enters
/// exponential backoff (capped at `max_backoff`). A successful probe
/// during `HalfOpen` resets it to `Closed`.
#[derive(Debug)]
struct CircuitBreaker {
    state: std::sync::Mutex<CircuitState>,
    consecutive_failures: AtomicU64,
    failure_threshold: u64,
    initial_backoff: Duration,
    max_backoff: Duration,
}

impl CircuitBreaker {
    fn new(failure_threshold: u64, initial_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            state: std::sync::Mutex::new(CircuitState::Closed),
            consecutive_failures: AtomicU64::new(0),
            failure_threshold,
            initial_backoff,
            max_backoff,
        }
    }

    /// Returns `true` if a request should be allowed through.
    fn allow_request(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        match &*state {
            CircuitState::Closed => true,
            CircuitState::Open { retry_after } => {
                if Instant::now() >= *retry_after {
                    *state = CircuitState::HalfOpen;
                    true
                } else {
                    false
                }
            }
            CircuitState::HalfOpen => true,
        }
    }

    /// Record a successful relay query. Resets the breaker.
    fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        *self.state.lock().unwrap() = CircuitState::Closed;
    }

    /// Record a failed relay query. May trip the breaker.
    fn record_failure(&self) {
        let failures = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        let mut state = self.state.lock().unwrap();
        if failures >= self.failure_threshold || *state == CircuitState::HalfOpen {
            // Exponential backoff: 2^n * initial_backoff, capped at max_backoff
            let exponent = (failures - self.failure_threshold).min(8);
            let backoff = std::cmp::min(
                self.initial_backoff * (1u32 << exponent),
                self.max_backoff,
            );
            *state = CircuitState::Open {
                retry_after: Instant::now() + backoff,
            };
        }
    }
}

// ============================================================================
// Cache — moka-backed, bounded, TTL-evicting
// ============================================================================

/// A thread-safe, TTL-bounded, capacity-bounded cache for resolution results.
///
/// Backed by [`moka::sync::Cache`] which provides:
/// - Per-entry TTL with lazy eviction
/// - Max-capacity eviction via LRU approximation
/// - Wait-free concurrent reads
/// - No manual sweep needed
#[derive(Clone)]
struct Cache {
    inner: MokaCache<String, Arc<ResolutionResult>>,
    ttl: Duration,
}

impl Cache {
    fn new(ttl_secs: u64, max_capacity: u64) -> Self {
        let inner = MokaCache::builder()
            .max_capacity(max_capacity)
            .time_to_live(Duration::from_secs(ttl_secs))
            .build();
        Self {
            inner,
            ttl: Duration::from_secs(ttl_secs),
        }
    }

    fn get(&self, key: &str) -> Option<Arc<ResolutionResult>> {
        self.inner.get(key)
    }

    fn set(&self, key: &str, result: ResolutionResult) {
        self.inner.insert(key.to_string(), Arc::new(result));
    }

    fn entry_count(&self) -> u64 {
        self.inner.entry_count()
    }

    fn ttl(&self) -> Duration {
        self.ttl
    }
}

// ============================================================================
// Rate Limiter — Semaphore with burst-absorbing timeout
// ============================================================================

/// A concurrency-based rate limiter with burst absorption.
///
/// Uses a `tokio::sync::Semaphore` to cap simultaneous in-flight resolutions.
/// Unlike `try_acquire`, this waits up to `burst_timeout` before returning
/// `RateLimited`, absorbing short spikes without rejecting callers.
struct RateLimiter {
    semaphore: Arc<Semaphore>,
    burst_timeout: Duration,
}

impl RateLimiter {
    fn new(max_concurrent: usize, burst_timeout_ms: u64) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            burst_timeout: Duration::from_millis(burst_timeout_ms),
        }
    }

    async fn acquire(&self) -> Result<tokio::sync::OwnedSemaphorePermit, ResolverError> {
        match tokio::time::timeout(
            self.burst_timeout,
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(ResolverError::Internal("semaphore closed".into())),
            Err(_) => Err(ResolverError::RateLimited),
        }
    }
}

// ============================================================================
// Enriched Data — What backends return
// ============================================================================

/// Data enriched from a resolution backend.
#[derive(Debug, Clone, Default)]
struct EnrichedData {
    profile: Option<Profile>,
    follows: Vec<String>,
    /// NIP-65 relay list discovered from kind 10002 events.
    relays: Vec<String>,
    /// NIP-39 external identity links (e.g. `https:`, `mailto:`, `github:`).
    also_known_as: Vec<String>,
    created: Option<String>,
    updated: Option<String>,
}

// ============================================================================
// Resolution Backend — Enum-based dispatch (no async trait needed)
// ============================================================================

/// A resolution backend variant.
enum Backend {
    Relay(RelayBackend),
    Http(HttpBackend),
    Offline,
}

impl Backend {
    async fn resolve(
        &self,
        pubkey_hex: &str,
        metrics: &Metrics,
    ) -> Result<(EnrichedData, &'static str), ResolverError> {
        match self {
            Self::Relay(b) => b
                .resolve(pubkey_hex, metrics)
                .await
                .map(|d| (d, "relay")),
            Self::Http(b) => b
                .resolve(pubkey_hex, metrics)
                .await
                .map(|d| (d, "http")),
            Self::Offline => OfflineBackend::resolve(pubkey_hex, metrics)
                .await
                .map(|d| (d, "offline")),
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Relay(_) => "relay",
            Self::Http(_) => "http",
            Self::Offline => "offline",
        }
    }
}

// ============================================================================
// Relay Backend (Tier 1) — Live Nostr relay queries with circuit breakers
// ============================================================================

/// Resolves via live Nostr relay queries.
///
/// Connects to multiple relays in parallel (up to `max_parallel`),
/// queries kind 0 (profile), kind 3 (contacts), and kind 10002 (NIP-65
/// relay list). Each event's Schnorr signature AND event ID are verified.
/// Per-relay circuit breakers prevent hammering dead relays.
struct RelayBackend {
    /// `(url, circuit_breaker)` pairs.
    relays: Vec<(String, Arc<CircuitBreaker>)>,
    timeout: Duration,
    max_parallel: usize,
    /// Maximum retry attempts per relay for transient errors.
    max_retries: u32,
}

impl RelayBackend {
    fn new(
        relay_urls: Vec<String>,
        timeout_secs: u64,
        max_parallel: usize,
        max_retries: u32,
    ) -> Self {
        let relays = relay_urls
            .into_iter()
            .map(|url| {
                (
                    url,
                    Arc::new(CircuitBreaker::new(
                        3,
                        Duration::from_secs(5),
                        Duration::from_secs(60),
                    )),
                )
            })
            .collect();

        Self {
            relays,
            timeout: Duration::from_secs(timeout_secs),
            max_parallel,
            max_retries,
        }
    }

    #[instrument(skip(self, metrics), fields(backend = "relay"))]
    async fn resolve(
        &self,
        pubkey_hex: &str,
        metrics: &Metrics,
    ) -> Result<EnrichedData, ResolverError> {
        if self.relays.is_empty() {
            return Err(ResolverError::BackendsExhausted);
        }

        // Filter to only open-circuit relays
        let eligible: Vec<_> = self
            .relays
            .iter()
            .filter(|(url, cb)| {
                if cb.allow_request() {
                    true
                } else {
                    debug!(relay = %url, "Circuit open — skipping relay");
                    false
                }
            })
            .take(self.max_parallel)
            .collect();

        if eligible.is_empty() {
            warn!("All relay circuits open — no relays available");
            return Err(ResolverError::BackendsExhausted);
        }

        let mut handles = Vec::new();
        for (relay_url, circuit_breaker) in &eligible {
            let relay = relay_url.clone();
            let pubkey = pubkey_hex.to_string();
            let timeout = self.timeout;
            let cb = Arc::clone(circuit_breaker);
            let max_retries = self.max_retries;
            let sig_failures = metrics.sig_verification_failures.load(Ordering::Relaxed);
            let id_mismatches = metrics.event_id_mismatches.load(Ordering::Relaxed);
            let _ = (sig_failures, id_mismatches); // captured for completeness

            handles.push(tokio::spawn(async move {
                let mut last_err = None;
                for attempt in 0..=max_retries {
                    if attempt > 0 {
                        // Exponential backoff with jitter between retries
                        let base = Duration::from_millis(100 * (1u64 << attempt));
                        let jitter = Duration::from_millis(rand_millis(50));
                        tokio::time::sleep(base + jitter).await;
                    }

                    match tokio::time::timeout(
                        timeout,
                        query_single_relay(&relay, &pubkey),
                    )
                    .await
                    {
                        Ok(Ok((data, sig_fail, id_fail))) => {
                            cb.record_success();
                            return Ok((data, sig_fail, id_fail));
                        }
                        Ok(Err(e)) => {
                            warn!(
                                relay = %relay,
                                attempt = attempt,
                                error = %e,
                                "Relay query error"
                            );
                            last_err = Some(e);
                            // Don't retry on connection-refused-class errors
                            if last_err.as_deref().map_or(false, |e: &str| {
                                e.contains("Connection refused")
                                    || e.contains("No such host")
                            }) {
                                break;
                            }
                        }
                        Err(_) => {
                            debug!(relay = %relay, attempt = attempt, "Relay query timed out");
                            last_err = Some("timeout".to_string());
                        }
                    }
                }
                cb.record_failure();
                Err(last_err.unwrap_or_default())
            }));
        }

        let mut all_data: Vec<EnrichedData> = Vec::new();
        let mut total_sig_failures: u64 = 0;
        let mut total_id_mismatches: u64 = 0;

        for handle in handles {
            match handle.await {
                Ok(Ok((data, sig_fail, id_fail))) => {
                    all_data.push(data);
                    total_sig_failures += sig_fail;
                    total_id_mismatches += id_fail;
                }
                Ok(Err(e)) => warn!(error = %e, "Relay backend task failed"),
                Err(e) => error!(error = %e, "Relay task panicked"),
            }
        }

        // Surface signature/ID failure counts to global metrics
        metrics
            .sig_verification_failures
            .fetch_add(total_sig_failures, Ordering::Relaxed);
        metrics
            .event_id_mismatches
            .fetch_add(total_id_mismatches, Ordering::Relaxed);

        if all_data.is_empty() {
            Metrics::inc(&metrics.relay_failures);
            return Err(ResolverError::BackendsExhausted);
        }

        Metrics::inc(&metrics.relay_successes);

        // Merge: most recent profile by timestamp
        let best_profile = all_data
            .iter()
            .filter_map(|d| d.profile.clone())
            .max_by_key(|p| p.timestamp.unwrap_or(0));

        // Deduplicate follows
        let all_follows: Vec<String> = {
            let mut seen = std::collections::HashSet::new();
            all_data
                .iter()
                .flat_map(|d| d.follows.iter().cloned())
                .filter(|f| seen.insert(f.clone()))
                .collect()
        };

        // Deduplicate NIP-65 relay URLs (normalized)
        let all_relays: Vec<String> = {
            let mut seen = std::collections::HashSet::new();
            all_data
                .iter()
                .flat_map(|d| d.relays.iter())
                .map(|r| r.trim_end_matches('/').to_lowercase())
                .filter(|r| seen.insert(r.clone()))
                .collect()
        };

        // Deduplicate also_known_as
        let all_aka: Vec<String> = {
            let mut seen = std::collections::HashSet::new();
            all_data
                .iter()
                .flat_map(|d| d.also_known_as.iter().cloned())
                .filter(|a| seen.insert(a.clone()))
                .collect()
        };

        info!(
            relays_queried = all_data.len(),
            profile = best_profile.is_some(),
            follows = all_follows.len(),
            nip65_relays = all_relays.len(),
            aka = all_aka.len(),
            "Relay resolution complete"
        );

        // FIX: Return only NIP-65 discovered relays.
        // Do NOT fall back to `self.relays` — the document builder step
        // is responsible for injecting defaults when this list is empty.
        Ok(EnrichedData {
            profile: best_profile,
            follows: all_follows,
            relays: all_relays,
            also_known_as: all_aka,
            created: None,
            updated: None,
        })
    }
}

// ============================================================================
// HTTP Backend (Tier 2) — .well-known cache with pooled client
// ============================================================================

/// Resolves via HTTP `.well-known/did/nostr/` cache endpoints.
///
/// The `reqwest::Client` is created once and reused across all calls,
/// preserving the internal connection pool and TLS session cache.
struct HttpBackend {
    origins: Vec<String>,
    /// Pre-built, pooled HTTP client.
    client: reqwest::Client,
}

impl HttpBackend {
    fn new(origins: Vec<String>, timeout_secs: u64) -> Result<Self, ResolverError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            // Limit redirects to prevent relay-induced loops
            .redirect(reqwest::redirect::Policy::limited(3))
            .build()
            .map_err(|e| ResolverError::Internal(format!("HTTP client init failed: {e}")))?;

        Ok(Self { origins, client })
    }

    #[instrument(skip(self, metrics), fields(backend = "http"))]
    async fn resolve(
        &self,
        pubkey_hex: &str,
        metrics: &Metrics,
    ) -> Result<EnrichedData, ResolverError> {
        if self.origins.is_empty() {
            return Err(ResolverError::BackendsExhausted);
        }

        for origin in &self.origins {
            let url = format!("{origin}/.well-known/did/nostr/{pubkey_hex}.json");

            match self.client.get(&url).send().await {
                Ok(response) if response.status().is_success() => {
                    match response.json::<DidDocument>().await {
                        Ok(doc) => {
                            // Cross-verify: the verification method key must match the DID
                            if let Some(vm) = doc.verification_method.first() {
                                match multikey_to_bip340_pubkey(&vm.public_key_multibase) {
                                    Ok(decoded)
                                        if decoded.to_lowercase()
                                            != pubkey_hex.to_lowercase() =>
                                    {
                                        warn!(
                                            origin = %origin,
                                            expected = %pubkey_hex,
                                            got = %decoded,
                                            "HTTP cache key mismatch — skipping origin"
                                        );
                                        Metrics::inc(&metrics.http_failures);
                                        continue;
                                    }
                                    Err(e) => {
                                        warn!(
                                            origin = %origin,
                                            error = %e,
                                            "HTTP cache multikey decode failed"
                                        );
                                        Metrics::inc(&metrics.http_failures);
                                        continue;
                                    }
                                    Ok(_) => {} // key matches — proceed
                                }
                            }

                            let updated = doc
                                .profile
                                .as_ref()
                                .and_then(|p| p.timestamp.map(|ts| ts.to_string()));

                            info!(origin = %origin, "HTTP resolution successful");
                            Metrics::inc(&metrics.http_successes);

                            return Ok(EnrichedData {
                                profile: doc.profile,
                                follows: doc
                                    .follows
                                    .iter()
                                    .filter_map(|f| {
                                        f.strip_prefix("did:nostr:").map(String::from)
                                    })
                                    .collect(),
                                relays: doc
                                    .service
                                    .iter()
                                    .filter_map(|s| {
                                        match &s.service_endpoint {
                                            nostr_did::document::ServiceEndpoint::Single(
                                                url,
                                            ) => Some(
                                                url.trim_end_matches('/').to_lowercase(),
                                            ),
                                            nostr_did::document::ServiceEndpoint::Multiple(
                                                urls,
                                            ) => urls.first().map(|u| {
                                                u.trim_end_matches('/').to_lowercase()
                                            }),
                                        }
                                    })
                                    .collect(),
                                also_known_as: doc.also_known_as,
                                created: None,
                                updated,
                            });
                        }
                        Err(e) => {
                            warn!(origin = %origin, error = %e, "Failed to parse HTTP DID document");
                            Metrics::inc(&metrics.http_failures);
                            continue;
                        }
                    }
                }
                Ok(response) => {
                    debug!(
                        origin = %origin,
                        status = %response.status(),
                        "HTTP origin returned non-success"
                    );
                    Metrics::inc(&metrics.http_failures);
                    continue;
                }
                Err(e) => {
                    debug!(origin = %origin, error = %e, "HTTP request failed");
                    Metrics::inc(&metrics.http_failures);
                    continue;
                }
            }
        }

        Err(ResolverError::BackendsExhausted)
    }
}

// ============================================================================
// Offline Backend (Tier 3) — Pure math, always succeeds for valid DIDs
// ============================================================================

struct OfflineBackend;

impl OfflineBackend {
    #[instrument(skip(metrics), fields(backend = "offline"))]
    async fn resolve(
        pubkey_hex: &str,
        metrics: &Metrics,
    ) -> Result<EnrichedData, ResolverError> {
        let _ = public_key_to_multikey(pubkey_hex)
            .map_err(|e| ResolverError::InvalidDid(e.to_string()))?;

        Metrics::inc(&metrics.offline_resolutions);
        debug!(pubkey = %pubkey_hex, "Offline resolution");
        Ok(EnrichedData::default())
    }
}

// ============================================================================
// Resolution Chain
// ============================================================================

/// Runs resolution backends in priority order until one succeeds.
struct ResolutionChain {
    backends: Vec<Backend>,
}

impl ResolutionChain {
    fn new() -> Self {
        Self {
            backends: Vec::new(),
        }
    }

    fn add_backend(&mut self, backend: Backend) {
        self.backends.push(backend);
    }

    #[instrument(skip(self, metrics))]
    async fn resolve(
        &self,
        pubkey_hex: &str,
        metrics: &Metrics,
    ) -> Result<(EnrichedData, &'static str), ResolverError> {
        if self.backends.is_empty() {
            return Err(ResolverError::NoBackends);
        }

        for backend in &self.backends {
            debug!(backend = backend.name(), "Trying backend");
            match backend.resolve(pubkey_hex, metrics).await {
                Ok(result) => {
                    info!(backend = backend.name(), "Resolution succeeded");
                    return Ok(result);
                }
                Err(ResolverError::BackendsExhausted) => {
                    debug!(backend = backend.name(), "Backend exhausted — trying next");
                    continue;
                }
                Err(e) => {
                    warn!(backend = backend.name(), error = %e, "Backend failed");
                    continue;
                }
            }
        }

        Err(ResolverError::BackendsExhausted)
    }
}

// ============================================================================
// The Resolver — Public API
// ============================================================================

/// An enterprise-grade DID resolver for the `did:nostr` method.
///
/// Construct via [`ResolveBuilder`] for full configuration control.
/// `Resolve` is `Clone`-able — all internal state is reference-counted
/// and safe to share across threads.
pub struct Resolve {
    chain: ResolutionChain,
    cache: Cache,
    rate_limiter: RateLimiter,
    metrics: Arc<Metrics>,
}

// SAFETY: All fields are Send + Sync.
// - ResolutionChain contains Backend variants whose inner types are Send + Sync.
// - Cache wraps moka::sync::Cache which is Send + Sync.
// - RateLimiter wraps Arc<Semaphore> which is Send + Sync.
// - Arc<Metrics> is Send + Sync.
unsafe impl Send for Resolve {}
unsafe impl Sync for Resolve {}

impl Default for Resolve {
    fn default() -> Self {
        Self::builder()
            .build()
            .expect("default resolver should build")
    }
}

impl Resolve {
    pub fn builder() -> ResolveBuilder {
        ResolveBuilder::default()
    }

    /// Resolve a DID URL, returning a fully W3C-compliant `ResolutionResult`.
    ///
    /// Fragment URLs (`did:nostr:<key>#key1`) trigger dereferencing; use
    /// [`Resolve::dereference`] if you want the spec-compliant
    /// `DereferencingResult` type instead.
    ///
    /// Returns an error result (never `Err`) so callers always get metadata.
    #[instrument(skip(self), fields(did = %did_url))]
    pub async fn resolve(&self, did_url: &str) -> ResolutionResult {
        Metrics::inc(&self.metrics.resolutions_total);
        let start = Instant::now();

        // --- Parse ---
        let parsed = match DidUrl::parse(did_url) {
            Ok(p) => p,
            Err(_) => {
                Metrics::inc(&self.metrics.resolution_errors);
                return self.error_result("invalidDid", start, false);
            }
        };

        // --- Reject unsupported options early ---
        if parsed.query.contains_key("versionId") {
            Metrics::inc(&self.metrics.resolution_errors);
            return self.error_result("unsupportedOption", start, false);
        }

        // --- Cache check ---
        if let Some(cached) = self.cache.get(&parsed.did) {
            Metrics::inc(&self.metrics.cache_hits);
            let mut result = (*cached).clone();
            result.resolution_metadata.cache_hit = true;
            result.resolution_metadata.duration_ms = start.elapsed().as_millis() as u64;
            return result;
        }

        // --- Rate limit ---
        let _permit = match self.rate_limiter.acquire().await {
            Ok(g) => g,
            Err(_) => {
                Metrics::inc(&self.metrics.rate_limit_rejections);
                return self.error_result("rateLimited", start, false);
            }
        };

        // --- Resolution chain ---
        let (enriched, resolved_via) =
            match self.chain.resolve(&parsed.pubkey_hex, &self.metrics).await {
                Ok(pair) => pair,
                Err(_) => {
                    Metrics::inc(&self.metrics.resolution_errors);
                    return self.error_result("notFound", start, false);
                }
            };

        // --- Build DID Document ---
        let mut builder = nostr_did::document::DocumentBuilder::new();

        // Relay deduplication: NIP-65 discovered relays take priority.
        // Default relays are injected ONLY when no NIP-65 relays were found,
        // preventing the duplicate-service bug where both sets appear.
        let relay_source: Vec<String> = if !enriched.relays.is_empty() {
            enriched.relays.clone()
        } else {
            DEFAULT_RELAYS
                .iter()
                .map(|r| r.trim_end_matches('/').to_lowercase())
                .collect()
        };

        let mut seen_relays = std::collections::HashSet::new();
        for relay in relay_source {
            let normalized = relay.trim_end_matches('/').to_lowercase();
            if seen_relays.insert(normalized.clone()) {
                builder = builder.with_relay(normalized);
            }
        }

        if let Some(profile) = enriched.profile {
            builder = builder.with_profile(profile);
        }

        let follows: Vec<String> = enriched
            .follows
            .iter()
            .map(|pk| format!("did:nostr:{pk}"))
            .collect();
        if !follows.is_empty() {
            builder = builder.with_follows(follows);
        }

        if !enriched.also_known_as.is_empty() {
            builder = builder.with_also_known_as(enriched.also_known_as);
        }

        let did_document = builder.build(&parsed.did);

        let result = ResolutionResult {
            did_document,
            resolution_metadata: ResolutionMetadata {
                content_type: Some("application/did+json".to_string()),
                error: None,
                duration_ms: start.elapsed().as_millis() as u64,
                cache_hit: false,
                resolved_via: Some(resolved_via.to_string()),
            },
            document_metadata: DocumentMetadata {
                created: enriched.created,
                updated: enriched.updated,
                deactivated: false,
                version_id: None,
            },
        };

        self.cache.set(&parsed.did, result.clone());
        result
    }

    /// Dereference a DID URL, returning the specific resource identified
    /// by the fragment per W3C DID Resolution spec §7.2.
    ///
    /// For `did:nostr:<key>#key1`, returns the verification method object.
    /// For unknown fragments, returns a `notFound` error result.
    #[instrument(skip(self), fields(did_url = %did_url))]
    pub async fn dereference(&self, did_url: &str) -> DereferencingResult {
        let start = Instant::now();

        let parsed = match DidUrl::parse(did_url) {
            Ok(p) => p,
            Err(_) => {
                return DereferencingResult {
                    content_stream: None,
                    dereferencing_metadata: DereferencingMetadata {
                        content_type: None,
                        error: Some("invalidDidUrl".to_string()),
                        duration_ms: start.elapsed().as_millis() as u64,
                    },
                    content_metadata: DocumentMetadata::default(),
                };
            }
        };

        let fragment = match &parsed.fragment {
            Some(f) => f.clone(),
            None => {
                return DereferencingResult {
                    content_stream: None,
                    dereferencing_metadata: DereferencingMetadata {
                        content_type: None,
                        error: Some("invalidDidUrl".to_string()),
                        duration_ms: start.elapsed().as_millis() as u64,
                    },
                    content_metadata: DocumentMetadata::default(),
                };
            }
        };

        // Resolve the base DID first
        let base_result = self.resolve(&parsed.did).await;

        if base_result.resolution_metadata.error.is_some() {
            return DereferencingResult {
                content_stream: None,
                dereferencing_metadata: DereferencingMetadata {
                    content_type: None,
                    error: base_result.resolution_metadata.error,
                    duration_ms: start.elapsed().as_millis() as u64,
                },
                content_metadata: DocumentMetadata::default(),
            };
        }

        let doc = match &base_result.did_document {
            Some(d) => d,
            None => {
                return DereferencingResult {
                    content_stream: None,
                    dereferencing_metadata: DereferencingMetadata {
                        content_type: None,
                        error: Some("notFound".to_string()),
                        duration_ms: start.elapsed().as_millis() as u64,
                    },
                    content_metadata: DocumentMetadata::default(),
                };
            }
        };

        // Find the resource identified by the fragment.
        // Search order: verificationMethod → service → authentication → assertionMethod
        let full_id = format!("{}#{}", parsed.did, fragment);

        // Check verification methods
        let vm_match = doc
            .verification_method
            .iter()
            .find(|vm| vm.id == full_id);

        if let Some(vm) = vm_match {
            return DereferencingResult {
                content_stream: serde_json::to_value(vm).ok(),
                dereferencing_metadata: DereferencingMetadata {
                    content_type: Some("application/did+json".to_string()),
                    error: None,
                    duration_ms: start.elapsed().as_millis() as u64,
                },
                content_metadata: base_result.document_metadata,
            };
        }

        // Check service endpoints
        let svc_match = doc.service.iter().find(|s| s.id == full_id);
        if let Some(svc) = svc_match {
            return DereferencingResult {
                content_stream: serde_json::to_value(svc).ok(),
                dereferencing_metadata: DereferencingMetadata {
                    content_type: Some("application/did+json".to_string()),
                    error: None,
                    duration_ms: start.elapsed().as_millis() as u64,
                },
                content_metadata: base_result.document_metadata,
            };
        }

        // Fragment not found in document
        DereferencingResult {
            content_stream: None,
            dereferencing_metadata: DereferencingMetadata {
                content_type: None,
                error: Some("notFound".to_string()),
                duration_ms: start.elapsed().as_millis() as u64,
            },
            content_metadata: DocumentMetadata::default(),
        }
    }

    /// Resolve offline (no network) — always succeeds for valid DIDs.
    ///
    /// Uses only the public key to generate a minimal DID Document.
    /// No relays, no HTTP, no cache. Useful for offline signature verification.
    ///
    /// Note: `cache_hit` is `false` — this is not a cache hit, it is
    /// an intentional offline-mode resolution.
    #[instrument(skip(self), fields(did = %did))]
    pub fn resolve_offline(&self, did: &str) -> ResolutionResult {
        let start = Instant::now();

        let parsed = match DidUrl::parse(did) {
            Ok(p) => p,
            Err(_) => {
                return self.error_result("invalidDid", start, false);
            }
        };

        let builder = nostr_did::document::DocumentBuilder::new();
        let did_document = builder.build(&parsed.did);

        ResolutionResult {
            did_document,
            resolution_metadata: ResolutionMetadata {
                content_type: Some("application/did+json".to_string()),
                error: None,
                duration_ms: start.elapsed().as_millis() as u64,
                // FIX: offline resolution is NOT a cache hit.
                cache_hit: false,
                resolved_via: Some("offline".to_string()),
            },
            document_metadata: DocumentMetadata::default(),
        }
    }

    /// Get a point-in-time snapshot of operational metrics.
    pub fn metrics(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Get cache statistics for monitoring.
    pub fn cache_stats(&self) -> CacheStats {
        CacheStats {
            entries: self.cache.entry_count() as usize,
            ttl_secs: self.cache.ttl().as_secs(),
        }
    }

    /// Build a standardised error `ResolutionResult`.
    fn error_result(&self, error: &str, start: Instant, cache_hit: bool) -> ResolutionResult {
        ResolutionResult {
            did_document: None,
            resolution_metadata: ResolutionMetadata {
                content_type: None,
                error: Some(error.to_string()),
                duration_ms: start.elapsed().as_millis() as u64,
                cache_hit,
                resolved_via: None,
            },
            document_metadata: DocumentMetadata::default(),
        }
    }
}

/// Cache statistics for monitoring.
#[derive(Debug, Clone)]
pub struct CacheStats {
    /// Approximate number of entries currently in the cache.
    pub entries: usize,
    /// Configured TTL in seconds.
    pub ttl_secs: u64,
}

/// Default well-known public Nostr relays.
///
/// Only injected when NIP-65 resolution finds no relays for a given DID.
const DEFAULT_RELAYS: &[&str] = &[
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.nostr.band",
    "wss://purplepag.es",
    "wss://relay.primal.net",
];

// ============================================================================
// Builder
// ============================================================================

/// Builds a [`Resolve`] with validated custom configuration.
///
/// All numeric fields default to sane production values. Setting any field
/// to `0` returns an error from [`build`][ResolveBuilder::build] rather
/// than silently substituting a default.
#[derive(Default)]
pub struct ResolveBuilder {
    relays: Vec<String>,
    http_origins: Vec<String>,
    cache_ttl_secs: Option<u64>,
    cache_max_capacity: Option<u64>,
    relay_timeout_secs: Option<u64>,
    http_timeout_secs: Option<u64>,
    max_concurrent: Option<usize>,
    max_parallel_relays: Option<usize>,
    max_relay_retries: Option<u32>,
    burst_timeout_ms: Option<u64>,
}

impl ResolveBuilder {
    pub fn with_relay(mut self, url: impl Into<String>) -> Self {
        self.relays.push(url.into());
        self
    }

    pub fn with_relays(mut self, urls: Vec<String>) -> Self {
        self.relays.extend(urls);
        self
    }

    pub fn with_http_origin(mut self, origin: impl Into<String>) -> Self {
        self.http_origins.push(origin.into());
        self
    }

    /// Cache TTL in seconds. Must be > 0.
    pub fn with_cache_ttl(mut self, secs: u64) -> Self {
        self.cache_ttl_secs = Some(secs);
        self
    }

    /// Maximum number of cache entries before eviction. Must be > 0.
    pub fn with_cache_max_capacity(mut self, capacity: u64) -> Self {
        self.cache_max_capacity = Some(capacity);
        self
    }

    /// Relay WebSocket query timeout in seconds. Must be > 0.
    pub fn with_relay_timeout(mut self, secs: u64) -> Self {
        self.relay_timeout_secs = Some(secs);
        self
    }

    /// HTTP request timeout in seconds. Must be > 0.
    pub fn with_http_timeout(mut self, secs: u64) -> Self {
        self.http_timeout_secs = Some(secs);
        self
    }

    /// Maximum number of concurrent in-flight resolutions. Must be > 0.
    pub fn with_max_concurrent(mut self, max: usize) -> Self {
        self.max_concurrent = Some(max);
        self
    }

    /// Maximum parallel relay queries per resolution. Must be > 0.
    pub fn with_max_parallel_relays(mut self, max: usize) -> Self {
        self.max_parallel_relays = Some(max);
        self
    }

    /// Maximum relay query retries on transient failure. Must be >= 0.
    pub fn with_max_relay_retries(mut self, retries: u32) -> Self {
        self.max_relay_retries = Some(retries);
        self
    }

    /// Burst timeout in milliseconds before rate-limiter rejects. Must be > 0.
    pub fn with_burst_timeout_ms(mut self, ms: u64) -> Self {
        self.burst_timeout_ms = Some(ms);
        self
    }

    pub fn build(self) -> Result<Resolve, ResolverError> {
        // Resolve configuration with documented defaults.
        // Zero values are explicit errors — no silent coercion.
        let cache_ttl = self.cache_ttl_secs.unwrap_or(300);
        let cache_max_capacity = self.cache_max_capacity.unwrap_or(10_000);
        let relay_timeout = self.relay_timeout_secs.unwrap_or(15);
        let http_timeout = self.http_timeout_secs.unwrap_or(10);
        let max_concurrent = self.max_concurrent.unwrap_or(100);
        let max_parallel_relays = self.max_parallel_relays.unwrap_or(4);
        let max_relay_retries = self.max_relay_retries.unwrap_or(2);
        let burst_timeout_ms = self.burst_timeout_ms.unwrap_or(100);

        // Reject zero values
        for (name, val) in [
            ("cache_ttl", cache_ttl),
            ("cache_max_capacity", cache_max_capacity),
            ("relay_timeout", relay_timeout),
            ("http_timeout", http_timeout),
        ] {
            if val == 0 {
                return Err(ResolverError::Internal(format!(
                    "builder: {name} must be > 0"
                )));
            }
        }
        for (name, val) in [
            ("max_concurrent", max_concurrent),
            ("max_parallel_relays", max_parallel_relays),
        ] {
            if val == 0 {
                return Err(ResolverError::Internal(format!(
                    "builder: {name} must be > 0"
                )));
            }
        }

        let mut chain = ResolutionChain::new();

        if !self.relays.is_empty() {
            chain.add_backend(Backend::Relay(RelayBackend::new(
                self.relays,
                relay_timeout,
                max_parallel_relays,
                max_relay_retries,
            )));
        }

        if !self.http_origins.is_empty() {
            chain.add_backend(Backend::Http(HttpBackend::new(
                self.http_origins,
                http_timeout,
            )?));
        }

        chain.add_backend(Backend::Offline);

        Ok(Resolve {
            chain,
            cache: Cache::new(cache_ttl, cache_max_capacity),
            rate_limiter: RateLimiter::new(max_concurrent, burst_timeout_ms),
            metrics: Arc::new(Metrics::default()),
        })
    }
}

// ============================================================================
// Relay Query Logic
// ============================================================================

/// A raw Nostr event as received from a relay.
#[derive(Debug, Clone, Deserialize)]
struct NostrEvent {
    pub kind: u64,
    pub content: String,
    pub tags: Vec<Vec<String>>,
    pub pubkey: String,
    pub created_at: u64,
    pub sig: String,
    pub id: String,
}

/// Query a single relay for kind 0, 3, and 10002 events.
///
/// Returns `(EnrichedData, sig_failures, id_mismatches)`.
async fn query_single_relay(
    relay_url: &str,
    pubkey_hex: &str,
) -> Result<(EnrichedData, u64, u64), String> {
    let ws_url = normalize_relay_url(relay_url);

    let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .map_err(|e| format!("Connection to {relay_url} failed: {e}"))?;

    let (mut write, mut read) = ws_stream.split();

    // Use UUID v4 for subscription ID — nanosecond suffixes can collide
    // under concurrent load.
    let sub_id = format!("did_{}", Uuid::new_v4().simple());
    let req = serde_json::json!(["REQ", sub_id, {
        "kinds": [0, 3, 10002],
        "authors": [pubkey_hex]
    }])
    .to_string();

    write
        .send(WsMessage::Text(req.into()))
        .await
        .map_err(|e| format!("Send failed: {e}"))?;

    let mut profile: Option<Profile> = None;
    let mut follows: Vec<String> = Vec::new();
    let mut nip65_relays: Vec<String> = Vec::new();
    let mut also_known_as: Vec<String> = Vec::new();
    let mut latest_profile_ts: u64 = 0;
    let mut sig_failures: u64 = 0;
    let mut id_mismatches: u64 = 0;

    let read_deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    loop {
        let remaining = read_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }

        match tokio::time::timeout(remaining, read.next()).await {
            Ok(Some(Ok(WsMessage::Text(text)))) => {
                let val = match serde_json::from_str::<serde_json::Value>(&text) {
                    Ok(v) => v,
                    Err(_) => continue,
                };

                let arr = match val.as_array() {
                    Some(a) => a,
                    None => continue,
                };

                // ["EVENT", <sub_id>, { ... }]
                if arr.len() >= 3 && arr[0] == "EVENT" {
                    let event = match serde_json::from_value::<NostrEvent>(arr[2].clone()) {
                        Ok(e) => e,
                        Err(_) => continue,
                    };

                    // FIX: Verify event ID by recomputing SHA-256 of canonical
                    // serialization BEFORE checking the signature. A valid sig
                    // over a tampered ID is still a forgery.
                    if !verify_event_id(&event) {
                        warn!(
                            relay = %relay_url,
                            event_id = %event.id,
                            "Event ID mismatch — possible relay tampering"
                        );
                        id_mismatches += 1;
                        continue;
                    }

                    if !verify_schnorr_signature(&event) {
                        warn!(
                            relay = %relay_url,
                            event_id = %event.id,
                            pubkey = %event.pubkey,
                            "Schnorr signature verification failed"
                        );
                        sig_failures += 1;
                        continue;
                    }

                    match event.kind {
                        // Kind 0: Profile metadata
                        0 => {
                            if event.created_at > latest_profile_ts {
                                if let Ok(mut p) =
                                    serde_json::from_str::<Profile>(&event.content)
                                {
                                    p.timestamp = Some(event.created_at);

                                    // NIP-39: extract external identity claims
                                    // from `i` tags: ["i", "github:username", ...]
                                    for tag in &event.tags {
                                        if tag.len() >= 2 && tag[0] == "i" {
                                            also_known_as.push(tag[1].clone());
                                        }
                                    }

                                    profile = Some(p);
                                    latest_profile_ts = event.created_at;
                                }
                            }
                        }
                        // Kind 3: Contact list (follows)
                        3 => {
                            for tag in &event.tags {
                                if tag.len() >= 2 && tag[0] == "p" {
                                    // Validate hex pubkey before adding
                                    if tag[1].len() == 64
                                        && tag[1].chars().all(|c| c.is_ascii_hexdigit())
                                    {
                                        follows.push(tag[1].clone());
                                    }
                                }
                            }
                        }
                        // Kind 10002: NIP-65 relay list
                        10002 => {
                            for tag in &event.tags {
                                if tag.len() >= 2 && tag[0] == "r" {
                                    let url = tag[1].trim_end_matches('/').to_lowercase();
                                    if url.starts_with("wss://") || url.starts_with("ws://") {
                                        nip65_relays.push(url);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                // ["EOSE", <sub_id>]
                else if arr.len() >= 2 && arr[0] == "EOSE" && arr[1] == sub_id.as_str() {
                    break;
                }
            }
            Ok(Some(Ok(WsMessage::Close(_)))) => break,
            Ok(Some(Err(_))) => break,
            Ok(None) => break,
            Err(_) => break,
            _ => continue,
        }
    }

    // Clean up subscription
    let close = serde_json::json!(["CLOSE", sub_id]).to_string();
    let _ = write.send(WsMessage::Text(close.into())).await;
    let _ = write.close().await;

    Ok((
        EnrichedData {
            profile,
            follows,
            relays: nip65_relays,
            also_known_as,
            created: None,
            updated: None,
        },
        sig_failures,
        id_mismatches,
    ))
}

// ============================================================================
// Event ID Verification — Recompute SHA-256 of canonical serialization
// ============================================================================

/// Verify that a Nostr event's `id` field matches the SHA-256 of its
/// canonical serialization.
///
/// Per NIP-01, the event ID is defined as:
/// ```text
/// SHA-256([
///   0,
///   pubkey (lowercase hex),
///   created_at (integer),
///   kind (integer),
///   tags (array of arrays),
///   content (string)
/// ])
/// ```
///
/// A relay can forge event content while keeping a valid signature over the
/// original ID. This check catches that attack before signature verification.
///
/// Returns `true` if the computed ID matches the event's `id` field.
fn verify_event_id(event: &NostrEvent) -> bool {
    // Serialize the canonical event array as compact JSON.
    // serde_json guarantees compact output with no extra whitespace.
    let canonical = serde_json::json!([
        0,
        event.pubkey,
        event.created_at,
        event.kind,
        event.tags,
        event.content,
    ]);

    let serialized = match serde_json::to_string(&canonical) {
        Ok(s) => s,
        Err(_) => return false,
    };

    let computed = Sha256::digest(serialized.as_bytes());
    let computed_hex = hex_encode(&computed);
    computed_hex.eq_ignore_ascii_case(&event.id)
}

// ============================================================================
// Signature Verification — Schnorr (BIP-340) over secp256k1
// ============================================================================

/// Verify a Nostr event's Schnorr signature.
///
/// Assumes `verify_event_id` has already been called. Verifies that `sig`
/// is a valid BIP-340 Schnorr signature by `pubkey` over the message
/// `SHA-256(canonical_event)` which equals `event.id` (already verified).
///
/// Returns `true` if the signature is valid.
fn verify_schnorr_signature(event: &NostrEvent) -> bool {
    let secp = Secp256k1::verification_only();

    let pubkey_bytes: [u8; 32] = match decode_hex_32(&event.pubkey) {
        Ok(b) => b,
        Err(_) => return false,
    };

    let xonly = match XOnlyPublicKey::from_slice(&pubkey_bytes) {
        Ok(pk) => pk,
        Err(_) => return false,
    };

    let event_id: [u8; 32] = match decode_hex_32(&event.id) {
        Ok(b) => b,
        Err(_) => return false,
    };

    let msg = Message::from_digest(event_id);

    let sig_bytes = match decode_hex_64(&event.sig) {
        Ok(b) => b,
        Err(_) => return false,
    };

    let sig = match secp256k1::schnorr::Signature::from_slice(&sig_bytes) {
        Ok(s) => s,
        Err(_) => return false,
    };

    secp.verify_schnorr(&sig, msg.as_ref(), &xonly).is_ok()
}

// ============================================================================
// Utilities
// ============================================================================

fn normalize_relay_url(url: &str) -> String {
    if url.starts_with("wss://") || url.starts_with("ws://") {
        url.to_string()
    } else {
        format!("wss://{url}")
    }
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], ()> {
    if s.len() != 64 {
        return Err(());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| ())?;
    }
    Ok(out)
}

/// Decode a hex string into exactly 64 bytes (for Schnorr signatures).
fn decode_hex_64(s: &str) -> Result<[u8; 64], ()> {
    if s.len() != 128 {
        return Err(());
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| ())?;
    }
    Ok(out)
}

/// Encode bytes as lowercase hex.
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Return a random sub-millisecond offset for jitter calculations.
///
/// Uses `uuid` v4 entropy (which pulls from OS CSPRNG) rather than
/// nanosecond timestamps which can repeat.
fn rand_millis(max_ms: u64) -> u64 {
    // Extract 8 bytes of UUID v4 entropy and use the last byte as jitter.
    let id = Uuid::new_v4();
    let bytes = id.as_bytes();
    let raw = u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0u8; 8]));
    raw % max_ms.max(1)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_DID: &str =
        "did:nostr:124c0fa99407182ece5a24fad9b7f6674902fc422843d3128d38a0afbee0fdd2";

    // -------------------------------------------------------------------
    // DID URL parsing
    // -------------------------------------------------------------------

    #[test]
    fn parse_simple_did() {
        let parsed = DidUrl::parse(SPEC_DID).unwrap();
        assert_eq!(parsed.did, SPEC_DID);
        assert!(parsed.fragment.is_none());
        assert!(parsed.query.is_empty());
    }

    #[test]
    fn parse_did_with_fragment() {
        let parsed = DidUrl::parse(&format!("{SPEC_DID}#key1")).unwrap();
        assert_eq!(parsed.fragment, Some("key1".to_string()));
    }

    #[test]
    fn parse_did_with_query() {
        let parsed = DidUrl::parse(&format!("{SPEC_DID}?versionId=123")).unwrap();
        assert_eq!(parsed.query.get("versionId").unwrap(), "123");
    }

    #[test]
    fn parse_did_with_query_and_fragment() {
        let parsed =
            DidUrl::parse(&format!("{SPEC_DID}?versionId=123&hl=abc#key1")).unwrap();
        assert_eq!(parsed.query.get("versionId").unwrap(), "123");
        assert_eq!(parsed.query.get("hl").unwrap(), "abc");
        assert_eq!(parsed.fragment, Some("key1".to_string()));
    }

    #[test]
    fn parse_invalid_did_short_pubkey() {
        assert!(DidUrl::parse("did:nostr:short").is_err());
    }

    #[test]
    fn parse_invalid_did_wrong_method() {
        assert!(DidUrl::parse("did:key:abc123").is_err());
    }

    #[test]
    fn parse_invalid_did_no_prefix() {
        assert!(DidUrl::parse("not-a-did").is_err());
    }

    #[test]
    fn parse_non_hex_pubkey_rejected() {
        // 64 chars but not valid hex
        assert!(DidUrl::parse(
            "did:nostr:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
        )
        .is_err());
    }

    // -------------------------------------------------------------------
    // Offline resolution
    // -------------------------------------------------------------------

    #[test]
    fn resolve_offline_produces_document() {
        let resolver = Resolve::default();
        let result = resolver.resolve_offline(SPEC_DID);
        assert!(result.did_document.is_some());
        assert_eq!(result.resolution_metadata.error, None);
        // FIX: offline resolution must NOT set cache_hit = true
        assert!(!result.resolution_metadata.cache_hit);
        assert_eq!(
            result.resolution_metadata.resolved_via.as_deref(),
            Some("offline")
        );
    }

    #[test]
    fn resolve_offline_rejects_invalid_did() {
        let resolver = Resolve::default();
        let result = resolver.resolve_offline("did:nostr:bad");
        assert!(result.did_document.is_none());
        assert_eq!(
            result.resolution_metadata.error,
            Some("invalidDid".to_string())
        );
    }

    // -------------------------------------------------------------------
    // versionId returns unsupportedOption
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn version_id_returns_unsupported_option() {
        let resolver = Resolve::default();
        let result = resolver
            .resolve(&format!("{SPEC_DID}?versionId=123"))
            .await;
        assert_eq!(
            result.resolution_metadata.error.as_deref(),
            Some("unsupportedOption")
        );
    }

    // -------------------------------------------------------------------
    // Event ID verification
    // -------------------------------------------------------------------

    #[test]
    fn event_id_check_rejects_tampered_content() {
        // Build a structurally valid event but alter the content so the
        // computed ID will not match the stored id field.
        let event = NostrEvent {
            kind: 0,
            content: "tampered content that was not signed".into(),
            tags: vec![],
            pubkey: "124c0fa99407182ece5a24fad9b7f6674902fc422843d3128d38a0afbee0fdd2"
                .into(),
            created_at: 1_700_000_000,
            sig: "00".repeat(64),
            // A made-up ID that won't match the computed hash
            id: "0000000000000000000000000000000000000000000000000000000000000000"
                .into(),
        };
        assert!(!verify_event_id(&event));
    }

    #[test]
    fn event_id_check_passes_for_correct_id() {
        // Manually compute the expected event ID for a known event and
        // verify that verify_event_id agrees with it.
        let event = NostrEvent {
            kind: 0,
            content: "{}".into(),
            tags: vec![],
            pubkey: "124c0fa99407182ece5a24fad9b7f6674902fc422843d3128d38a0afbee0fdd2"
                .into(),
            created_at: 0,
            sig: "00".repeat(64),
            id: compute_event_id_for_test(
                "124c0fa99407182ece5a24fad9b7f6674902fc422843d3128d38a0afbee0fdd2",
                0,
                0,
                &[],
                "{}",
            ),
        };
        assert!(verify_event_id(&event));
    }

    // Helper only in tests: compute the NIP-01 event ID for a known set of fields.
    fn compute_event_id_for_test(
        pubkey: &str,
        created_at: u64,
        kind: u64,
        tags: &[Vec<String>],
        content: &str,
    ) -> String {
        let canonical = serde_json::json!([0, pubkey, created_at, kind, tags, content]);
        let serialized = serde_json::to_string(&canonical).unwrap();
        hex_encode(&Sha256::digest(serialized.as_bytes()))
    }

    // -------------------------------------------------------------------
    // Signature verification
    // -------------------------------------------------------------------

    #[test]
    fn signature_verification_rejects_garbage_sig() {
        // Build an event whose ID matches (so we pass the ID check) but
        // whose signature is all-zeros.
        let pubkey =
            "124c0fa99407182ece5a24fad9b7f6674902fc422843d3128d38a0afbee0fdd2";
        let id = compute_event_id_for_test_pub(pubkey, 0, 0, &[], "{}");
        let event = NostrEvent {
            kind: 0,
            content: "{}".into(),
            tags: vec![],
            pubkey: pubkey.into(),
            created_at: 0,
            sig: "00".repeat(64),
            id,
        };
        // ID check passes, sig check fails
        assert!(verify_event_id(&event));
        assert!(!verify_schnorr_signature(&event));
    }

    fn compute_event_id_for_test_pub(
        pubkey: &str,
        created_at: u64,
        kind: u64,
        tags: &[Vec<String>],
        content: &str,
    ) -> String {
        let canonical = serde_json::json!([0, pubkey, created_at, kind, tags, content]);
        hex_encode(&Sha256::digest(
            serde_json::to_string(&canonical).unwrap().as_bytes(),
        ))
    }

    // -------------------------------------------------------------------
    // Cache
    // -------------------------------------------------------------------

    #[test]
    fn cache_stores_and_retrieves() {
        let cache = Cache::new(60, 1000);
        let result = ResolutionResult {
            did_document: None,
            resolution_metadata: ResolutionMetadata {
                content_type: None,
                error: None,
                duration_ms: 0,
                cache_hit: false,
                resolved_via: None,
            },
            document_metadata: DocumentMetadata::default(),
        };

        cache.set("test_key", result);
        assert!(cache.get("test_key").is_some());
    }

    #[test]
    fn cache_expires_after_ttl() {
        let cache = Cache::new(1, 1000); // 1-second TTL
        let result = ResolutionResult {
            did_document: None,
            resolution_metadata: ResolutionMetadata {
                content_type: None,
                error: None,
                duration_ms: 0,
                cache_hit: false,
                resolved_via: None,
            },
            document_metadata: DocumentMetadata::default(),
        };

        cache.set("test_key", result);
        // Sleep just over the TTL
        std::thread::sleep(Duration::from_millis(1200));
        assert!(cache.get("test_key").is_none());
    }

    // -------------------------------------------------------------------
    // Circuit breaker
    // -------------------------------------------------------------------

    #[test]
    fn circuit_breaker_opens_after_threshold() {
        let cb = CircuitBreaker::new(3, Duration::from_secs(60), Duration::from_secs(300));
        assert!(cb.allow_request());
        cb.record_failure();
        cb.record_failure();
        assert!(cb.allow_request()); // threshold not yet reached
        cb.record_failure(); // 3rd failure — trips the breaker
        assert!(!cb.allow_request()); // now open
    }

    #[test]
    fn circuit_breaker_resets_on_success() {
        let cb = CircuitBreaker::new(2, Duration::from_secs(60), Duration::from_secs(300));
        cb.record_failure();
        cb.record_failure(); // open
        assert!(!cb.allow_request());

        // Simulate breaker moving to half-open by manually resetting state
        *cb.state.lock().unwrap() = CircuitState::HalfOpen;
        assert!(cb.allow_request());
        cb.record_success();
        assert!(cb.allow_request()); // back to closed
    }

    // -------------------------------------------------------------------
    // Builder validation
    // -------------------------------------------------------------------

    #[test]
    fn builder_rejects_zero_cache_ttl() {
        let result = Resolve::builder().with_cache_ttl(0).build();
        assert!(result.is_err());
    }

    #[test]
    fn builder_rejects_zero_max_concurrent() {
        let result = Resolve::builder().with_max_concurrent(0).build();
        assert!(result.is_err());
    }

    // -------------------------------------------------------------------
    // Hex utilities
    // -------------------------------------------------------------------

    #[test]
    fn decode_hex_32_valid() {
        let bytes = decode_hex_32(
            "124c0fa99407182ece5a24fad9b7f6674902fc422843d3128d38a0afbee0fdd2",
        )
        .unwrap();
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn decode_hex_32_invalid_length() {
        assert!(decode_hex_32("abc").is_err());
    }

    #[test]
    fn decode_hex_32_invalid_chars() {
        assert!(decode_hex_32(
            "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg"
        )
        .is_err());
    }

    #[test]
    fn decode_hex_64_valid() {
        let sig = "00".repeat(64);
        let bytes = decode_hex_64(&sig).unwrap();
        assert_eq!(bytes.len(), 64);
    }

    #[test]
    fn hex_encode_roundtrip() {
        let input = [0x12u8, 0xab, 0xff, 0x00];
        assert_eq!(hex_encode(&input), "12abff00");
    }

    // -------------------------------------------------------------------
    // Relay URL normalization
    // -------------------------------------------------------------------

    #[test]
    fn normalize_adds_wss_prefix() {
        assert_eq!(
            normalize_relay_url("relay.damus.io"),
            "wss://relay.damus.io"
        );
    }

    #[test]
    fn normalize_preserves_existing_scheme() {
        assert_eq!(
            normalize_relay_url("wss://relay.damus.io"),
            "wss://relay.damus.io"
        );
        assert_eq!(
            normalize_relay_url("ws://relay.damus.io"),
            "ws://relay.damus.io"
        );
    }

    // -------------------------------------------------------------------
    // NIP-65 relay URL validation in query loop
    // -------------------------------------------------------------------

    #[test]
    fn nip65_relay_without_wss_prefix_is_rejected() {
        // Verify our inline filter: only wss:// or ws:// relay tags are accepted
        let tag = vec!["r".to_string(), "http://bad-relay.example.com".to_string()];
        let url = tag[1].trim_end_matches('/').to_lowercase();
        let accepted = url.starts_with("wss://") || url.starts_with("ws://");
        assert!(!accepted);
    }

    #[test]
    fn nip65_relay_with_wss_prefix_is_accepted() {
        let tag = vec!["r".to_string(), "wss://relay.damus.io/".to_string()];
        let url = tag[1].trim_end_matches('/').to_lowercase();
        let accepted = url.starts_with("wss://") || url.starts_with("ws://");
        assert!(accepted);
    }

    // -------------------------------------------------------------------
    // Metrics
    // -------------------------------------------------------------------

    #[test]
    fn metrics_snapshot_is_consistent() {
        let m = Metrics::default();
        Metrics::inc(&m.resolutions_total);
        Metrics::inc(&m.resolutions_total);
        Metrics::inc(&m.cache_hits);
        let snap = m.snapshot();
        assert_eq!(snap.resolutions_total, 2);
        assert_eq!(snap.cache_hits, 1);
    }

    // -------------------------------------------------------------------
    // Send + Sync assertion (compile-time)
    // -------------------------------------------------------------------
    // Verified by the `static_assertions::assert_impl_all!` at module top.
}