//! Revocable window-lease registry with composite identity, monotonic expiry,
//! fail-closed overflow/restart/lock revocation, and request_id replay protection.

use agent_runtime_protocol::{
    Capability, ExecutionEvidence, RefusalCode, RevocationReason, StageRecord, WindowIdentity,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

pub const MAX_REPLAY_IDS: usize = 4096;
pub const MAX_REQUEST_ID_BYTES: usize = 128;

#[derive(Debug, Clone)]
pub struct WindowLease {
    pub lease_id: String,
    pub consumer_id: String,
    pub identity: WindowIdentity,
    pub capabilities: HashSet<Capability>,
    pub allow_same_client_popups: bool,
    pub geometry: Option<[i32; 4]>,
    pub expires_at: Instant,
    pub revoked: Option<RevocationReason>,
}

pub struct LeaseRegistry {
    compositor_instance_id: String,
    session_locked: bool,
    event_stream_synced: bool,
    last_event_seq: Option<u64>,
    next_lease_seq: u64,
    leases: HashMap<String, WindowLease>,
    seen_request_ids: HashSet<String>,
    /// FIFO order of `(request_id, lease_id)` entries for bounded pruning.
    seen_request_order: VecDeque<(String, Option<String>)>,
    revocations_total: u64,
}

#[derive(Debug)]
pub struct ValidationRefusal {
    pub code: RefusalCode,
    pub message: String,
    pub evidence: ExecutionEvidence,
}

impl LeaseRegistry {
    pub fn new(compositor_instance_id: impl Into<String>) -> Self {
        Self {
            compositor_instance_id: compositor_instance_id.into(),
            session_locked: false,
            event_stream_synced: true,
            last_event_seq: None,
            next_lease_seq: 1,
            leases: HashMap::new(),
            seen_request_ids: HashSet::new(),
            seen_request_order: VecDeque::new(),
            revocations_total: 0,
        }
    }

    pub fn compositor_instance_id(&self) -> &str {
        &self.compositor_instance_id
    }

    pub fn session_locked(&self) -> bool {
        self.session_locked
    }

    pub fn event_stream_synced(&self) -> bool {
        self.event_stream_synced
    }

    pub fn replay_cache_len(&self) -> usize {
        self.seen_request_ids.len()
    }

    pub fn active_lease_count(&self, now: Instant) -> usize {
        self.leases
            .values()
            .filter(|l| l.revoked.is_none() && now < l.expires_at)
            .count()
    }

    pub fn revocations_total(&self) -> u64 {
        self.revocations_total
    }

    fn record_request_id_for_lease(&mut self, request_id: &str, lease_id: Option<&str>) -> bool {
        if request_id.is_empty() || request_id.len() > MAX_REQUEST_ID_BYTES {
            return false;
        }
        if self.seen_request_ids.contains(request_id) {
            return false;
        }
        if self.seen_request_ids.len() >= MAX_REPLAY_IDS {
            return false;
        }
        let owned = request_id.to_owned();
        self.seen_request_ids.insert(owned.clone());
        self.seen_request_order
            .push_back((owned, lease_id.map(ToOwned::to_owned)));
        true
    }

    /// Record a request_id for duplicate suppression. Returns `false` if invalid,
    /// already seen, or the replay cache is at capacity (`MAX_REPLAY_IDS`).
    pub fn register_request_id(&mut self, request_id: &str) -> bool {
        self.record_request_id_for_lease(request_id, None)
    }

    /// Remove expired/revoked leases and release replay cache entries bound to
    /// those inactive leases. Returns the number of leases removed.
    pub fn prune_inactive_leases(&mut self, now: Instant) -> usize {
        for lease in self.leases.values_mut() {
            if lease.revoked.is_none() && now >= lease.expires_at {
                lease.revoked = Some(RevocationReason::Expired);
                self.revocations_total += 1;
            }
        }
        let before = self.leases.len();
        self.leases.retain(|_, lease| lease.revoked.is_none());
        let removed = before.saturating_sub(self.leases.len());

        let leases = &self.leases;
        let seen = &mut self.seen_request_ids;
        self.seen_request_order.retain(|(req_id, lease_id)| match lease_id {
            Some(id) if !leases.contains_key(id) => {
                seen.remove(req_id);
                false
            }
            _ => true,
        });

        removed
    }

    /// Mint a lease after external approval broker verification.
    pub fn mint_lease(
        &mut self,
        consumer_id: impl Into<String>,
        identity: WindowIdentity,
        capabilities: impl IntoIterator<Item = Capability>,
        geometry: Option<[i32; 4]>,
        ttl: Duration,
        now: Instant,
    ) -> Result<WindowLease, RefusalCode> {
        if self.session_locked {
            return Err(RefusalCode::SessionLocked);
        }
        if !self.event_stream_synced {
            return Err(RefusalCode::EventStreamDesynced);
        }
        if identity.compositor_instance_id != self.compositor_instance_id {
            return Err(RefusalCode::CompositorRestarted);
        }

        let lease_id = format!("lease-{}-{}", self.compositor_instance_id, self.next_lease_seq);
        self.next_lease_seq += 1;
        let lease = WindowLease {
            lease_id: lease_id.clone(),
            consumer_id: consumer_id.into(),
            identity,
            capabilities: capabilities.into_iter().collect(),
            allow_same_client_popups: false, // default-deny
            geometry,
            expires_at: now + ttl,
            revoked: None,
        };
        self.leases.insert(lease_id, lease.clone());
        Ok(lease)
    }

    pub fn validate_action(
        &mut self,
        lease_id: &str,
        identity: &WindowIdentity,
        capability: Capability,
        geometry: Option<[i32; 4]>,
        request_id: &str,
        now: Instant,
    ) -> Result<ExecutionEvidence, Box<ValidationRefusal>> {
        let refuse = |code: RefusalCode, msg: &str| {
            Err(Box::new(ValidationRefusal {
                code,
                message: msg.to_owned(),
                evidence: ExecutionEvidence::refused_before_dispatch(msg),
            }))
        };

        if self.session_locked {
            return refuse(RefusalCode::SessionLocked, "session is locked");
        }
        if !self.event_stream_synced {
            return refuse(
                RefusalCode::EventStreamDesynced,
                "event stream desynced; snapshot reconciliation required",
            );
        }
        if identity.compositor_instance_id != self.compositor_instance_id {
            return refuse(
                RefusalCode::CompositorRestarted,
                "compositor instance id mismatch",
            );
        }
        if request_id.is_empty() || request_id.len() > MAX_REQUEST_ID_BYTES {
            return refuse(
                RefusalCode::InvalidRequest,
                "request_id must be non-empty and at most 128 bytes",
            );
        }
        if self.seen_request_ids.contains(request_id) {
            return refuse(RefusalCode::DuplicateRequestId, "duplicate request_id");
        }

        let Some(lease) = self.leases.get_mut(lease_id) else {
            return refuse(RefusalCode::LeaseNotFound, "lease not found");
        };

        if let Some(reason) = lease.revoked {
            return refuse(
                RefusalCode::LeaseRevoked,
                &format!("lease revoked: {reason:?}"),
            );
        }
        if now >= lease.expires_at {
            lease.revoked = Some(RevocationReason::Expired);
            self.revocations_total += 1;
            return refuse(RefusalCode::LeaseExpired, "lease expired");
        }
        if &lease.identity != identity {
            return refuse(
                RefusalCode::IdentityMismatch,
                "window identity tuple mismatch",
            );
        }
        if !lease.capabilities.contains(&capability) {
            return refuse(
                RefusalCode::InsufficientCapability,
                "lease lacks requested capability",
            );
        }
        if let Some(expected) = lease.geometry
            && geometry != Some(expected)
        {
            return refuse(
                RefusalCode::GeometryChanged,
                "window geometry missing or changed since lease/capture",
            );
        }

        if !self.record_request_id_for_lease(request_id, Some(lease_id)) {
            return refuse(
                RefusalCode::InvalidRequest,
                "replay cache capacity reached; prune inactive leases",
            );
        }

        Ok(ExecutionEvidence {
            accepted: StageRecord::confirmed("runtime_lease_validator"),
            dispatched: StageRecord::unsupported("validation_only"),
            delivered: StageRecord::unsupported("validation_only"),
            processed: StageRecord::unsupported("validation_only"),
            verified: StageRecord::unknown("awaiting_postcondition"),
        })
    }

    pub fn revoke_lease(&mut self, lease_id: &str, reason: RevocationReason) -> bool {
        let Some(lease) = self.leases.get_mut(lease_id) else {
            return false;
        };
        if lease.revoked.is_some() {
            return false;
        }
        lease.revoked = Some(reason);
        self.revocations_total += 1;
        true
    }

    pub fn revoke_window(&mut self, window_id: u64, reason: RevocationReason) -> usize {
        let mut count = 0;
        for lease in self.leases.values_mut() {
            if lease.revoked.is_none() && lease.identity.window_id == window_id {
                lease.revoked = Some(reason);
                count += 1;
            }
        }
        self.revocations_total += count as u64;
        count
    }

    pub fn revoke_all(&mut self, reason: RevocationReason) -> usize {
        let mut count = 0;
        for lease in self.leases.values_mut() {
            if lease.revoked.is_none() {
                lease.revoked = Some(reason);
                count += 1;
            }
        }
        self.revocations_total += count as u64;
        count
    }

    pub fn on_event_seq(&mut self, seq: u64) -> bool {
        if seq == 0 {
            self.on_event_overflow();
            return false;
        }
        if let Some(last) = self.last_event_seq {
            match last.checked_add(1) {
                Some(expected) if seq == expected => {
                    self.last_event_seq = Some(seq);
                    true
                }
                _ => {
                    self.on_event_overflow();
                    false
                }
            }
        } else {
            self.last_event_seq = Some(seq);
            true
        }
    }

    pub fn on_event_overflow(&mut self) -> usize {
        self.event_stream_synced = false;
        self.revoke_all(RevocationReason::EventOverflow)
    }

    pub fn on_snapshot_reconciled(&mut self, new_seq: u64) {
        self.last_event_seq = (new_seq != 0).then_some(new_seq);
        self.event_stream_synced = true;
    }

    pub fn on_session_lock(&mut self, locked: bool) -> usize {
        self.session_locked = locked;
        if locked {
            self.revoke_all(RevocationReason::SessionLocked)
        } else {
            0
        }
    }

    pub fn on_compositor_restart(&mut self, new_instance_id: impl Into<String>) -> usize {
        let revoked = self.revoke_all(RevocationReason::CompositorRestart);
        self.compositor_instance_id = new_instance_id.into();
        self.last_event_seq = None;
        self.event_stream_synced = false;
        revoked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(inst: &str, win: u64, surf: u64, generation: u64) -> WindowIdentity {
        WindowIdentity {
            compositor_instance_id: inst.to_owned(),
            window_id: win,
            surface_id: surf,
            mapping_generation: generation,
        }
    }

    #[test]
    fn handles_10000_lifecycle_transitions_with_zero_stale_authorizations() {
        let mut reg = LeaseRegistry::new("inst-1");
        let base = Instant::now();
        let mut stale_accepts = 0u64;

        for i in 1..=10_000u64 {
            let wid = 0x1800_0000 + i;
            let ident = id("inst-1", wid, i * 10, 1);
            let lease = reg
                .mint_lease(
                    "milo",
                    ident.clone(),
                    [Capability::Observe, Capability::Input],
                    Some([0, 0, 800, 600]),
                    Duration::from_secs(30),
                    base,
                )
                .expect("mint should succeed");

            // Valid action accepted once
            assert!(reg
                .validate_action(
                    &lease.lease_id,
                    &ident,
                    Capability::Input,
                    Some([0, 0, 800, 600]),
                    &format!("req-ok-{i}"),
                    base,
                )
                .is_ok());

            // Duplicate request_id must be rejected
            let dup = reg.validate_action(
                &lease.lease_id,
                &ident,
                Capability::Input,
                Some([0, 0, 800, 600]),
                &format!("req-ok-{i}"),
                base,
            );
            assert!(matches!(
                dup,
                Err(ref e) if e.code == RefusalCode::DuplicateRequestId
            ));

            // Destroy window & verify stale lease is immediately refused
            let reason = if i % 2 == 0 {
                RevocationReason::WindowDestroyed
            } else {
                RevocationReason::UnmappedOrRemapped
            };
            assert_eq!(reg.revoke_window(wid, reason), 1);

            if reg
                .validate_action(
                    &lease.lease_id,
                    &ident,
                    Capability::Input,
                    Some([0, 0, 800, 600]),
                    &format!("req-stale-{i}"),
                    base,
                )
                .is_ok()
            {
                stale_accepts += 1;
            }

            reg.prune_inactive_leases(base);
        }

        assert_eq!(stale_accepts, 0);
        assert_eq!(reg.active_lease_count(base), 0);
        assert_eq!(reg.revocations_total(), 10_000);
        assert_eq!(reg.replay_cache_len(), 0);
    }

    #[test]
    fn revokes_all_leases_on_restart_and_rejects_reused_window_id() {
        let mut reg = LeaseRegistry::new("inst-a");
        let now = Instant::now();
        let old_id = id("inst-a", 0x1800_0001, 1, 1);
        let lease = reg
            .mint_lease("milo", old_id.clone(), [Capability::Capture], None, Duration::from_secs(60), now)
            .unwrap();

        assert_eq!(reg.on_compositor_restart("inst-b"), 1);
        assert!(!reg.event_stream_synced());
        reg.on_snapshot_reconciled(1);

        let err = reg
            .validate_action(&lease.lease_id, &old_id, Capability::Capture, None, "r1", now)
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::CompositorRestarted);

        let same_num_new_inst = id("inst-b", 0x1800_0001, 1, 1);
        let err2 = reg
            .validate_action(&lease.lease_id, &same_num_new_inst, Capability::Capture, None, "r2", now)
            .unwrap_err();
        assert_eq!(err2.code, RefusalCode::LeaseRevoked);
    }

    #[test]
    fn event_seq_gap_triggers_fail_closed_overflow_revocation() {
        let mut reg = LeaseRegistry::new("inst-1");
        let now = Instant::now();
        assert!(reg.on_event_seq(1));
        let ident = id("inst-1", 42, 7, 1);
        let lease = reg
            .mint_lease("milo", ident.clone(), [Capability::Observe], None, Duration::from_secs(60), now)
            .unwrap();

        // Jump from 1 -> 3 simulates dropped event
        assert!(!reg.on_event_seq(3));
        assert!(!reg.event_stream_synced());
        let err = reg
            .validate_action(&lease.lease_id, &ident, Capability::Observe, None, "r1", now)
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::EventStreamDesynced);
    }

    #[test]
    fn session_lock_revokes_and_blocks_new_leases() {
        let mut reg = LeaseRegistry::new("inst-1");
        let now = Instant::now();
        let ident = id("inst-1", 10, 2, 1);
        let lease = reg
            .mint_lease("milo", ident.clone(), [Capability::Input], None, Duration::from_secs(60), now)
            .unwrap();

        assert_eq!(reg.on_session_lock(true), 1);
        assert!(matches!(
            reg.mint_lease("milo", ident.clone(), [Capability::Observe], None, Duration::from_secs(60), now),
            Err(RefusalCode::SessionLocked)
        ));
        let err = reg
            .validate_action(&lease.lease_id, &ident, Capability::Input, None, "r1", now)
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::SessionLocked);
    }

    #[test]
    fn geometry_change_refuses_coordinate_action_before_dispatch() {
        let mut reg = LeaseRegistry::new("inst-1");
        let now = Instant::now();
        let ident = id("inst-1", 10, 2, 1);
        let lease = reg
            .mint_lease(
                "milo",
                ident.clone(),
                [Capability::Input],
                Some([10, 20, 800, 600]),
                Duration::from_secs(60),
                now,
            )
            .unwrap();

        let err = reg
            .validate_action(
                &lease.lease_id,
                &ident,
                Capability::Input,
                Some([15, 20, 800, 600]),
                "r1",
                now,
            )
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::GeometryChanged);
        assert_eq!(err.evidence.dispatched.status, agent_runtime_protocol::StageStatus::Failed);
    }

    #[test]
    fn uncertain_dispatched_evidence_forbids_auto_retry() {
        let ev = ExecutionEvidence {
            accepted: StageRecord::confirmed("runtime"),
            dispatched: StageRecord::confirmed("compositor"),
            delivered: StageRecord::confirmed("wl_display_sync"),
            processed: StageRecord::unsupported("raw_wayland_input"),
            verified: StageRecord::unknown("no_predicate_supplied"),
        };
        assert!(ev.must_not_auto_retry());
    }

    #[test]
    fn duplicate_request_id_while_locked_still_returns_session_locked() {
        let mut reg = LeaseRegistry::new("inst-1");
        let now = Instant::now();
        let ident = id("inst-1", 10, 2, 1);
        let lease = reg
            .mint_lease("milo", ident.clone(), [Capability::Input], None, Duration::from_secs(60), now)
            .unwrap();

        assert!(reg
            .validate_action(&lease.lease_id, &ident, Capability::Input, None, "dup-req", now)
            .is_ok());
        reg.on_session_lock(true);

        let err = reg
            .validate_action(&lease.lease_id, &ident, Capability::Input, None, "dup-req", now)
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::SessionLocked);
    }

    #[test]
    fn empty_and_oversized_request_ids_return_invalid_request_without_poisoning_cache() {
        let mut reg = LeaseRegistry::new("inst-1");
        let now = Instant::now();
        let ident = id("inst-1", 10, 2, 1);
        let lease = reg
            .mint_lease("milo", ident.clone(), [Capability::Input], None, Duration::from_secs(60), now)
            .unwrap();

        let err_empty = reg
            .validate_action(&lease.lease_id, &ident, Capability::Input, None, "", now)
            .unwrap_err();
        assert_eq!(err_empty.code, RefusalCode::InvalidRequest);

        let big = "a".repeat(MAX_REQUEST_ID_BYTES + 1);
        let err_big = reg
            .validate_action(&lease.lease_id, &ident, Capability::Input, None, &big, now)
            .unwrap_err();
        assert_eq!(err_big.code, RefusalCode::InvalidRequest);

        // Missing lease refusal also must not poison replay cache.
        let err_missing = reg
            .validate_action("missing", &ident, Capability::Input, None, "retry-ok", now)
            .unwrap_err();
        assert_eq!(err_missing.code, RefusalCode::LeaseNotFound);
        assert_eq!(reg.replay_cache_len(), 0);

        // Reusing "retry-ok" against a valid lease must succeed.
        assert!(reg
            .validate_action(&lease.lease_id, &ident, Capability::Input, None, "retry-ok", now)
            .is_ok());
        assert_eq!(reg.replay_cache_len(), 1);
    }

    #[test]
    fn event_seq_rejects_zero_and_handles_u64_max_without_wrap() {
        let mut reg = LeaseRegistry::new("inst-1");
        assert!(!reg.on_event_seq(0));
        assert!(!reg.event_stream_synced());

        reg.on_snapshot_reconciled(u64::MAX - 1);
        assert!(reg.on_event_seq(u64::MAX));
        assert!(reg.event_stream_synced());

        // Next event after u64::MAX cannot wrap to 0 or increment; must fail closed.
        assert!(!reg.on_event_seq(0));
        assert!(!reg.event_stream_synced());
    }

    #[test]
    fn geometry_bound_lease_rejects_missing_geometry() {
        let mut reg = LeaseRegistry::new("inst-1");
        let now = Instant::now();
        let ident = id("inst-1", 10, 2, 1);
        let lease = reg
            .mint_lease(
                "milo",
                ident.clone(),
                [Capability::Input],
                Some([10, 20, 800, 600]),
                Duration::from_secs(60),
                now,
            )
            .unwrap();

        let err = reg
            .validate_action(&lease.lease_id, &ident, Capability::Input, None, "r-none", now)
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::GeometryChanged);
        assert_eq!(reg.replay_cache_len(), 0);
    }

    #[test]
    fn replay_cache_fails_closed_at_capacity_until_pruned() {
        let mut reg = LeaseRegistry::new("inst-1");
        let now = Instant::now();
        let ident = id("inst-1", 10, 2, 1);
        let lease = reg
            .mint_lease("milo", ident.clone(), [Capability::Observe], None, Duration::from_secs(60), now)
            .unwrap();

        for i in 0..MAX_REPLAY_IDS {
            assert!(reg
                .validate_action(
                    &lease.lease_id,
                    &ident,
                    Capability::Observe,
                    None,
                    &format!("r-{i}"),
                    now,
                )
                .is_ok());
        }
        assert_eq!(reg.replay_cache_len(), MAX_REPLAY_IDS);

        let err = reg
            .validate_action(&lease.lease_id, &ident, Capability::Observe, None, "r-overflow", now)
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::InvalidRequest);

        assert_eq!(reg.revoke_window(10, RevocationReason::WindowDestroyed), 1);
        assert_eq!(reg.prune_inactive_leases(now), 1);
        assert_eq!(reg.replay_cache_len(), 0);
    }
}
