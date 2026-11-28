//! Admission to password work: a shared capacity bound, per-username failure tracking with
//! lockout (at most 4,096 usernames), and CAPTCHA gating when the workers are busy.
use crate::{
    LocalPasswordEngine, LoginError,
    error::Error,
    local_captcha::{LocalCaptcha, LocalCaptchaChallenge},
    local_password::LocalPasswordWorkers,
};
use broker_security::LocalAuthPurpose;
use std::{
    collections::HashMap,
    fmt,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const TRACKED_USERNAMES: usize = 4096;
#[derive(Clone, Copy, Debug)]
pub struct LocalPasswordAdmissionPolicy {
    pub max_failures: NonZeroUsize,
    pub window: Duration,
    pub lockout: Duration,
    pub workers: NonZeroUsize,
    pub saturation_multiplier: NonZeroUsize,
    pub max_tracked: NonZeroUsize,
}
impl LocalPasswordAdmissionPolicy {
    pub fn validate(&self) -> Result<(), Error> {
        let configuration = || Error::invalid("configuration", "invalid password admission policy");
        let now = Instant::now();
        let capacity = self
            .workers
            .get()
            .checked_mul(self.saturation_multiplier.get())
            .ok_or_else(configuration)?;
        if capacity > tokio::sync::Semaphore::MAX_PERMITS
            || self.window.is_zero()
            || self.lockout.is_zero()
            || self.max_tracked.get() != TRACKED_USERNAMES
            || now.checked_add(self.window).is_none()
            || now.checked_add(self.lockout).is_none()
            || self.window.checked_add(self.lockout).is_none()
        {
            return Err(configuration());
        }
        Ok(())
    }
}
struct Attempt {
    window_start: Instant,
    failures: usize,
    blocked_until: Option<Instant>,
    last_seen: Instant,
    active: usize,
}
impl Attempt {
    fn refresh_window(&mut self, now: Instant, window: Duration) {
        if now.saturating_duration_since(self.window_start) >= window {
            self.window_start = now;
            self.failures = 0;
            // A concurrent result may cross the window after another worker
            // starts a lockout. Its independent expiry remains authoritative.
            self.blocked_until = self.blocked_until.filter(|until| *until > now);
        }
    }
}
struct State {
    closed: bool,
    occupied: usize,
    attempts: HashMap<String, Attempt>,
}
struct AdmissionState {
    policy: LocalPasswordAdmissionPolicy,
    capacity: usize,
    state: Mutex<State>,
}
/// One trusted startup owner, shared across initial password and password changes.
/// This owner creates no SQL identity, factor, session or OAuth authority.
pub struct LocalPasswordAdmission {
    state: Arc<AdmissionState>,
    worker_owner: Arc<LocalPasswordWorkers>,
    pub(crate) captcha: LocalCaptcha,
}
impl fmt::Debug for LocalPasswordAdmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalPasswordAdmission([REDACTED])")
    }
}
impl LocalPasswordAdmission {
    pub fn new(
        policy: LocalPasswordAdmissionPolicy,
        engine: &LocalPasswordEngine,
        captcha: LocalCaptcha,
    ) -> Result<Self, Error> {
        policy.validate()?;
        if engine.physical_workers() != policy.workers.get()
            || !captcha.compatible(policy.workers, policy.saturation_multiplier)
        {
            return Err(Error::invalid(
                "configuration",
                "password admission does not match the password workers",
            ));
        }
        Ok(Self {
            worker_owner: Arc::clone(engine.worker_owner()),
            state: Arc::new(AdmissionState {
                policy,
                capacity: policy.workers.get() * policy.saturation_multiplier.get(),
                state: Mutex::new(State {
                    closed: false,
                    occupied: 0,
                    attempts: HashMap::new(),
                }),
            }),
            captcha,
        })
    }
    pub fn challenge(&self, purpose: LocalAuthPurpose) -> Option<LocalCaptchaChallenge> {
        self.captcha.challenge(purpose)
    }
    /// Public options observe the existing occupancy without reserving work.
    /// Authentication still captures and checks its own admitted occupancy.
    pub fn next_password_challenge(
        &self,
        purpose: LocalAuthPurpose,
    ) -> Result<Option<LocalCaptchaChallenge>, Error> {
        let state = self.state.state.lock().map_err(|_| Error::closed())?;
        if state.closed {
            return Err(Error::closed());
        }
        let next = state.occupied.saturating_add(1);
        Ok(if self.captcha.required(next) {
            self.captcha.challenge(purpose)
        } else {
            None
        })
    }
    /// Close logical admission, then await `engine.close()` before SQL shutdown.
    pub fn close(&self) {
        self.state
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed = true;
    }
    pub(crate) fn admit(
        &self,
        username: Option<&str>,
        original: Instant,
    ) -> Result<(Arc<PasswordWorkLease>, usize), LoginError> {
        let mut state = self.state.state.lock().map_err(|_| Error::closed())?;
        let now = Instant::now();
        if now >= original {
            return Err(Error::deadline().into());
        }
        if state.closed {
            return Err(Error::closed().into());
        }
        if state.occupied == self.state.capacity {
            return Err(LoginError::RateLimited(Duration::from_secs(1)));
        }
        if let Some(username) = username {
            // `validate` proved the sum is representable.
            let stale = self.state.policy.window + self.state.policy.lockout;
            state.attempts.retain(|_, entry| {
                entry.active != 0
                    || entry.blocked_until.is_some_and(|until| until > now)
                    || now.saturating_duration_since(entry.last_seen) <= stale
            });
            if !state.attempts.contains_key(username) && state.attempts.len() == TRACKED_USERNAMES {
                return Err(Error::unavailable(
                    "authentication_unavailable",
                    "local authentication is unavailable",
                )
                .into());
            }
            let entry = state
                .attempts
                .entry(username.to_owned())
                .or_insert(Attempt {
                    window_start: now,
                    failures: 0,
                    blocked_until: None,
                    last_seen: now,
                    active: 0,
                });
            if let Some(until) = entry.blocked_until.filter(|until| *until > now) {
                return Err(LoginError::RateLimited(until.duration_since(now)));
            }
            entry.refresh_window(now, self.state.policy.window);
            entry.active += 1;
            entry.last_seen = now;
        }
        state.occupied += 1;
        let occupancy = state.occupied;
        Ok((
            Arc::new(PasswordWorkLease {
                owner: Arc::clone(&self.state),
                username: username.map(str::to_owned),
            }),
            occupancy,
        ))
    }
    pub(crate) fn matches_engine(&self, engine: &LocalPasswordEngine) -> bool {
        Arc::ptr_eq(&self.worker_owner, engine.worker_owner())
    }
}
/// One admitted unit of password work; dropping it releases the admission.
pub struct PasswordWorkLease {
    owner: Arc<AdmissionState>,
    username: Option<String>,
}
impl PasswordWorkLease {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.owner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub(crate) fn check_work(&self, original: Instant) -> Result<(), Error> {
        if Instant::now() >= original {
            return Err(Error::deadline());
        }
        if self.state().closed {
            return Err(Error::closed());
        }
        Ok(())
    }
    /// The remaining lockout for this username, if one started after admission.
    pub(crate) fn locked_for(&self) -> Option<Duration> {
        let now = Instant::now();
        let name = self.username.as_ref()?;
        let until = self.state().attempts.get(name)?.blocked_until?;
        (until > now).then(|| until.duration_since(now))
    }
    pub(crate) fn incorrect(&self) {
        let policy = self.owner.policy;
        let now = Instant::now();
        let mut state = self.state();
        let Some(entry) = self
            .username
            .as_ref()
            .and_then(|n| state.attempts.get_mut(n))
        else {
            return;
        };
        entry.refresh_window(now, policy.window);
        entry.failures = entry.failures.saturating_add(1);
        entry.last_seen = now;
        if entry.failures >= policy.max_failures.get() {
            // `validate` proved `now + lockout` is representable.
            entry.blocked_until = now.checked_add(policy.lockout);
        }
    }
    pub(crate) fn succeeded(&self) {
        let now = Instant::now();
        let mut state = self.state();
        // Keep the entry until all concurrent same-username leases finish. Removing
        // it here would let an old lease decrement a newly created entry's count.
        if let Some(entry) = self
            .username
            .as_ref()
            .and_then(|n| state.attempts.get_mut(n))
        {
            entry.failures = 0;
            entry.blocked_until = None;
            entry.window_start = now;
            entry.last_seen = now;
        }
    }
}
impl Drop for PasswordWorkLease {
    fn drop(&mut self) {
        let mut state = self.state();
        state.occupied -= 1;
        if let Some(name) = &self.username {
            let remove = state.attempts.get_mut(name).is_some_and(|entry| {
                entry.active -= 1;
                entry.active == 0 && entry.failures == 0 && entry.blocked_until.is_none()
            });
            if remove {
                state.attempts.remove(name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalCaptchaConfiguration;
    use broker_security::LocalPasswordHasher;
    use zeroize::Zeroizing;
    fn n(value: usize) -> NonZeroUsize {
        NonZeroUsize::new(value).unwrap()
    }
    fn policy(saturation: usize) -> LocalPasswordAdmissionPolicy {
        LocalPasswordAdmissionPolicy {
            max_failures: n(2),
            window: Duration::from_secs(60),
            lockout: Duration::from_secs(60),
            workers: n(1),
            saturation_multiplier: n(saturation),
            max_tracked: n(TRACKED_USERNAMES),
        }
    }
    async fn admission(saturation: usize) -> (Arc<LocalPasswordEngine>, LocalPasswordAdmission) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let engine = Arc::new(
            LocalPasswordEngine::new(
                LocalPasswordHasher::new(Zeroizing::new(vec![0x57; 32].into_boxed_slice()))
                    .unwrap(),
                n(1),
                deadline,
            )
            .await
            .unwrap(),
        );
        let captcha =
            LocalCaptcha::new(LocalCaptchaConfiguration::Disabled, n(1), n(saturation)).unwrap();
        let admission = LocalPasswordAdmission::new(policy(saturation), &engine, captcha).unwrap();
        (engine, admission)
    }
    fn later() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    #[test]
    fn policy_bounds_and_fixed_window() {
        assert!(policy(2).validate().is_ok());
        for broken in [
            LocalPasswordAdmissionPolicy {
                window: Duration::ZERO,
                ..policy(2)
            },
            LocalPasswordAdmissionPolicy {
                lockout: Duration::ZERO,
                ..policy(2)
            },
            LocalPasswordAdmissionPolicy {
                max_tracked: n(TRACKED_USERNAMES + 1),
                ..policy(2)
            },
        ] {
            assert!(broken.validate().is_err());
        }
        let now = Instant::now();
        let window = Duration::from_secs(1);
        let mut entry = Attempt {
            window_start: now,
            failures: 2,
            blocked_until: None,
            last_seen: now,
            active: 1,
        };
        entry.refresh_window(now + window - Duration::from_nanos(1), window);
        assert_eq!(entry.failures, 2);
        entry.refresh_window(now + window, window);
        assert_eq!(entry.failures, 0);
    }

    #[tokio::test]
    async fn failures_lock_a_username_and_success_clears_them() {
        let (_engine, admission) = admission(2).await;
        for _ in 0..2 {
            let (lease, _) = admission.admit(Some("alice"), later()).unwrap();
            lease.incorrect();
        }
        assert!(matches!(
            admission.admit(Some("alice"), later()),
            Err(LoginError::RateLimited(_))
        ));
        // Other usernames are unaffected; a success resets the counter.
        let (lease, _) = admission.admit(Some("bob"), later()).unwrap();
        lease.incorrect();
        lease.succeeded();
        drop(lease);
        let (lease, _) = admission.admit(Some("bob"), later()).unwrap();
        assert!(lease.locked_for().is_none());
    }

    #[tokio::test]
    async fn capacity_and_close_refuse_new_work() {
        let (_engine, admission) = admission(1).await;
        let (held, occupancy) = admission.admit(None, later()).unwrap();
        assert_eq!(occupancy, 1);
        assert!(matches!(
            admission.admit(Some("alice"), later()),
            Err(LoginError::RateLimited(wait)) if wait == Duration::from_secs(1)
        ));
        drop(held);
        admission.admit(None, later()).unwrap();
        admission.close();
        assert!(matches!(
            admission.admit(None, later()),
            Err(LoginError::Failed(e)) if e.code == "closed"
        ));
    }
}
