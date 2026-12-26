use anyhow::Result;
use reqwest::blocking::Response;
use reqwest::StatusCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Bounded exponential backoff + jitter configuration for transient Apple
/// network calls (Notary v2, S3 SigV4, CloudKit, and Apple RFC 3161 TSA).
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    pub max_attempts: usize,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(16),
        }
    }
}

impl RetryPolicy {
    #[cfg(test)]
    pub const fn fast_for_tests() -> Self {
        Self {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(2),
            max_backoff: Duration::from_millis(10),
        }
    }
}

/// Returns `true` for HTTP statuses that are safe to retry with backoff
/// (408 Request Timeout, 429 Too Many Requests, and 5xx Server Errors).
pub fn is_transient_status(status: StatusCode) -> bool {
    status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
}

fn parse_retry_after(resp: &Response) -> Option<Duration> {
    let raw = resp.headers().get("retry-after")?.to_str().ok()?.trim();
    let secs: u64 = raw.parse().ok()?;
    Some(Duration::from_secs(secs))
}

static JITTER_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Computes a bounded exponential backoff with ±25% jitter so concurrent CI
/// jobs do not stampede Apple endpoints in lockstep.
pub fn compute_backoff(
    attempt_index: usize,
    policy: RetryPolicy,
    retry_after: Option<Duration>,
) -> Duration {
    if let Some(ra) = retry_after {
        return ra.min(policy.max_backoff);
    }

    let shift = attempt_index.min(16) as u32;
    let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
    let base = policy
        .initial_backoff
        .saturating_mul(factor)
        .min(policy.max_backoff);

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let seq = JITTER_COUNTER.fetch_add(1, Ordering::Relaxed);
    // SplitMix64 avalanche for lightweight, dependency-free jitter.
    let mut x = nanos ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;

    // Map x to [750, 1250] per-mille (±25% around base), clamped to max_backoff.
    let permille = 750 + (x % 501);
    let base_ms = base.as_millis() as u64;
    let jittered_ms = base_ms.saturating_mul(permille) / 1000;
    Duration::from_millis(jittered_ms).min(policy.max_backoff)
}

/// Executes an idempotent HTTP request closure with bounded exponential backoff
/// + jitter on transient HTTP 408/429/5xx responses and transport errors.
pub fn send_with_retry<F>(policy: RetryPolicy, op_name: &str, send_fn: F) -> Result<Response>
where
    F: FnMut() -> std::result::Result<Response, reqwest::Error>,
{
    send_with_retry_until(policy, None, op_name, send_fn)
}

/// Executes an idempotent HTTP request closure with bounded exponential backoff
/// + jitter on transient HTTP 408/429/5xx responses and transport errors, never
///   exceeding `deadline` if provided.
pub fn send_with_retry_until<F>(
    policy: RetryPolicy,
    deadline: Option<std::time::Instant>,
    op_name: &str,
    mut send_fn: F,
) -> Result<Response>
where
    F: FnMut() -> std::result::Result<Response, reqwest::Error>,
{
    send_with_retry_until_fallible(policy, deadline, op_name, || Ok(send_fn()))
}

pub(crate) fn send_with_retry_until_fallible<F>(
    policy: RetryPolicy,
    deadline: Option<std::time::Instant>,
    op_name: &str,
    mut send_fn: F,
) -> Result<Response>
where
    F: FnMut() -> Result<std::result::Result<Response, reqwest::Error>>,
{
    let attempts = policy.max_attempts.max(1);
    for attempt in 0..attempts {
        if let Some(dl) = deadline {
            if dl
                .saturating_duration_since(std::time::Instant::now())
                .is_zero()
            {
                anyhow::bail!("{op_name} timed out before attempt {}", attempt + 1);
            }
        }
        let is_last = attempt + 1 == attempts;
        match send_fn()? {
            Ok(resp) => {
                if !is_transient_status(resp.status()) || is_last {
                    return Ok(resp);
                }
                let retry_after = parse_retry_after(&resp);
                let delay = compute_backoff(attempt, policy, retry_after);
                let sleep_dur = if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        anyhow::bail!("{op_name} timed out before retry backoff");
                    }
                    delay.min(rem)
                } else {
                    delay
                };
                tracing::warn!(
                    op = op_name,
                    attempt = attempt + 1,
                    max_attempts = attempts,
                    status = %resp.status(),
                    delay_ms = sleep_dur.as_millis() as u64,
                    "Transient HTTP status; retrying with backoff"
                );
                std::thread::sleep(sleep_dur);
            }
            Err(err) => {
                if is_last {
                    return Err(anyhow::Error::from(err)
                        .context(format!("{op_name} failed after {attempts} attempt(s)")));
                }
                let delay = compute_backoff(attempt, policy, None);
                let sleep_dur = if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        return Err(anyhow::Error::from(err)
                            .context(format!("{op_name} timed out before retry backoff")));
                    }
                    delay.min(rem)
                } else {
                    delay
                };
                tracing::warn!(
                    op = op_name,
                    attempt = attempt + 1,
                    max_attempts = attempts,
                    error = %err,
                    delay_ms = sleep_dur.as_millis() as u64,
                    "Transient HTTP transport error; retrying with backoff"
                );
                std::thread::sleep(sleep_dur);
            }
        }
    }
    unreachable!("RetryPolicy attempts is guaranteed >= 1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_backoff_is_bounded_and_honors_retry_after() {
        let policy = RetryPolicy {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(2),
        };
        for attempt in 0..10 {
            let d = compute_backoff(attempt, policy, None);
            assert!(
                d <= policy.max_backoff,
                "backoff {d:?} exceeded max_backoff"
            );
        }
        assert_eq!(
            compute_backoff(0, policy, Some(Duration::from_secs(1))),
            Duration::from_secs(1)
        );
        assert_eq!(
            compute_backoff(0, policy, Some(Duration::from_secs(30))),
            Duration::from_secs(2)
        );
    }
}
