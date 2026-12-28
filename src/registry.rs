//! The PEP's episodes (E1, A1).
//!
//! For each live episode the registry holds its actor's two senders, its intent and its rate
//! bucket (T1); for each intent, its ledger (R1), which the episode's actor hands back when it
//! stops. An intent has at most one live episode, an ended one whose upstream legs are still
//! running included, and at most `limits.episodes` are live in all (E1).
//!
//! Connection threads use only [`Registry::admit`], which admits an Episode Token and gives back
//! the episode's [`AgentSender`]. Starting, ending, approving and the rest take `&HostAuthority`,
//! which only the control thread and the actors hold, so F-13's boundary is the compiler's.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

use crate::actor::{self, AgentSender, HostMessage, HostSender, Services};
use crate::config::IntentConfig;
use crate::control::{
    ControlError, PendingPayment, Reconciliation, UnresolvedList, UnresolvedPayment,
};
use crate::engine::{
    EntityClaims, EntityKind, HostAuthority, Ledger, PepEngine, Reconciled, RestoredReservation,
    Shared, StoreError, ToolPins, UnresolvedEntities, encode_ulid,
};
use crate::jcs;
use crate::journal::{Record, Replay, SettledPayment};
use crate::tokens::{
    EpisodeClaims, EpisodeStates, Es256Signer, MAX_TOKEN_BYTES, admit_minted_episode,
    mint_episode_token,
};

/// The Week 2 `client_id` claim (E1); Week 5's RAR replaces it.
pub const CLIENT_ID: &str = "pep-sidecar-week2";
/// Episodes whose tokens the registry remembers, ended ones included, until they expire.
pub const MAX_REMEMBERED_EPISODES: usize = 4096;
/// How long `end` waits for the actor to release its waiting payments.
pub const END_TIMEOUT: Duration = Duration::from_secs(5);

/// The registry's fixed inputs.
#[derive(Debug, Clone)]
pub struct RegistryConfig {
    /// The configured intents, by name.
    pub intents: BTreeMap<String, IntentConfig>,
    /// The pins.
    pub pins: ToolPins,
    /// The agent's uid, the token's `peer_uid` (M1).
    pub agent_uid: u32,
    /// Live episodes at once (E1).
    pub episodes: usize,
    /// Admitted connections one episode may hold at once (RV5 D2), [`connection_share`].
    pub connection_share: usize,
    /// Calls an episode may make at once (T1).
    pub call_burst: u32,
    /// Calls per second an episode may sustain (T1).
    pub call_rate_per_s: u32,
    /// An episode with no call for this long is over (T1).
    pub idle_secs: u64,
    /// How long an Episode Token lasts.
    pub lifetime_secs: u64,
    /// Clock skew allowed on token times.
    pub skew_secs: u64,
}

/// Whether an intent's payments claim their entity PEP-wide (RV5 V1), as an invoice intent's do.
/// An intent the config no longer names may have been one, so it counts (fail closed).
fn claims_invoices(intent: Option<&IntentConfig>) -> bool {
    intent.is_none_or(|known| known.intent.entities.ids.kind() == EntityKind::Invoice)
}

/// What the journal's replay blocks PEP-wide, before any episode starts: the entities with an
/// unresolved payment (R1, RV4 #1), and the invoices earlier boots paid or left unresolved
/// (RV5 V1).
///
/// # Errors
///
/// Returns a [`StoreError`] if a count of claims overflows.
pub fn restore_blocks(
    replay: &Replay,
    intents: &BTreeMap<String, IntentConfig>,
) -> Result<(Arc<UnresolvedEntities>, Arc<EntityClaims>), StoreError> {
    let unresolved = UnresolvedEntities::empty();
    let claims = EntityClaims::empty();
    for (intent, ledger) in &replay.ledgers {
        for (id, payment) in &ledger.unresolved {
            unresolved.insert(&payment.entity, *id)?;
        }
        if claims_invoices(intents.get(intent)) {
            for (entity, uses) in &ledger.entity_uses {
                claims.restore(entity, *uses)?;
            }
        }
    }
    Ok((Arc::new(unresolved), Arc::new(claims)))
}

/// An episode's share of the agent socket's pool. An admitted connection is never evicted, so
/// without a share one token's slow calls could hold every slot (RV5 D2).
#[must_use]
pub fn connection_share(connections: usize, episodes: usize) -> usize {
    connections.checked_div(episodes).unwrap_or(0).max(1)
}

/// A connection's admission: the episode's sender, and its hold on one of the episode's
/// connections, given back on drop.
#[derive(Debug)]
pub struct Admitted {
    agent: AgentSender,
    held: Arc<AtomicUsize>,
}

impl Admitted {
    /// The episode's sender.
    #[must_use]
    pub const fn agent(&self) -> &AgentSender {
        &self.agent
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.held.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A started episode, as `start_episode` returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// The fresh eid (E1).
    pub eid: u128,
    /// Its Episode Token.
    pub token: String,
    /// The token's expiry, in Unix seconds.
    pub exp: u64,
}

/// Why a connection's token was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// A missing, invalid, expired, idle or ended token: `PEP_DENIED` (U1 step 14).
    Denied,
    /// The episode's rate limit, or a PEP fault: `PEP_UNAVAILABLE` (U1 step 15).
    Unavailable,
    /// The episode already holds its share of connections: `PEP_UNAVAILABLE` (RV5 D2).
    OverShare,
}

/// A token bucket, in thousandths of a call, so whole-number arithmetic suffices.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    millicalls: u64,
    last_ms: u64,
}

struct Live {
    claims: EpisodeClaims,
    token_digest: String,
    agent: AgentSender,
    host: HostSender,
    bucket: Bucket,
    admitted: Arc<AtomicUsize>,
    ending: bool,
}

struct Inner {
    ledgers: BTreeMap<String, Ledger>,
    /// The payments the operator reconciled, by their original (eid, rid): a repeat succeeds,
    /// and `not_executed` may be corrected (F-10).
    settled: BTreeMap<(u128, u64), SettledPayment>,
    live: BTreeMap<u128, Live>,
    /// The intents with a live episode, or with a `reconcile` waiting for the disk.
    busy: BTreeSet<String>,
    /// The digest of each live episode's token, to its eid. The PEP is the only issuer and the
    /// only verifier, and a token has one encoding, so a token whose exact bytes this boot did
    /// not mint is refused with no signature check, and with no crypto under this lock (T1,
    /// RV5 V6). State stays keyed by eid.
    by_token: BTreeMap<String, u128>,
    /// Set while a run that may have lost journal records awaits `resume`: its boot id, or why,
    /// and the failed-fsync marker to remove, if there is one (R1).
    unclean: Option<(String, Option<PathBuf>)>,
}

impl Inner {
    /// The unresolved or reconciled payment `id`: its intent, its details, and its latest result
    /// if it was reconciled.
    fn payment(&self, id: (u128, u64)) -> Option<(&str, &RestoredReservation, Option<Reconciled>)> {
        self.ledgers
            .iter()
            .find_map(|(intent, ledger)| {
                let payment = ledger.unresolved.get(&id)?;
                Some((intent.as_str(), payment, None))
            })
            .or_else(|| {
                let settled = self.settled.get(&id)?;
                Some((
                    settled.intent.as_str(),
                    &settled.payment,
                    Some(settled.result),
                ))
            })
    }
}

/// The PEP's episodes.
pub struct Registry {
    config: RegistryConfig,
    episode_key: Es256Signer,
    states: EpisodeStates,
    shared: Shared,
    services: Arc<Services>,
    started: Instant,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Registry")
            .field("states", &self.states)
            .finish_non_exhaustive()
    }
}

impl Registry {
    /// A registry whose intents start from `ledgers`, and which remembers the reconciled payments
    /// `settled`, both from the journal's replay (R1). The Episode Token key is `episode_key`,
    /// separate from the Call Proof key (E1).
    #[must_use]
    pub fn new(
        config: RegistryConfig,
        episode_key: Es256Signer,
        ledgers: BTreeMap<String, Ledger>,
        settled: BTreeMap<(u128, u64), SettledPayment>,
        shared: Shared,
        services: Arc<Services>,
    ) -> Arc<Self> {
        let states =
            EpisodeStates::new(MAX_REMEMBERED_EPISODES, config.idle_secs, config.skew_secs);
        Arc::new(Self {
            config,
            episode_key,
            states,
            shared,
            services,
            started: Instant::now(),
            inner: Mutex::new(Inner {
                ledgers,
                settled,
                live: BTreeMap::new(),
                busy: BTreeSet::new(),
                by_token: BTreeMap::new(),
                unclean: None,
            }),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Inner>, ControlError> {
        self.inner.lock().map_err(|_| ControlError::Unavailable)
    }

    /// Refuses every `start_episode` until [`Self::resume`]: the run on the kernel with boot id
    /// `previous` may have lost its last journal records, or a journal fsync failed and left
    /// `marker` (R1). With no episode, no call runs.
    pub fn hold_until_resumed(&self, previous: String, marker: Option<PathBuf>) {
        // A poisoned lock already refuses every start.
        if let Ok(mut inner) = self.inner.lock() {
            inner.unclean = Some((previous, marker));
        }
    }

    /// `resume` (R1): journals the operator's resume, fsynced, then removes the marker a failed
    /// fsync or a journal hole left, if any, then lets episodes start. Does nothing if nothing is
    /// held. The record comes first, so no failure can leave a run with neither: a marker that
    /// outlives its `resumed` record holds the next boot too (fail closed).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Unavailable`] if the journal refuses the record or the marker
    /// cannot be removed; the hold stays, and the marker with it.
    pub fn resume(&self, _host: &HostAuthority) -> Result<(), ControlError> {
        let mut inner = self.lock()?;
        if let Some((previous, marker)) = inner.unclean.clone() {
            self.services
                .journal
                .commit(&[Record::Resumed { previous }])
                .map_err(|_| ControlError::Unavailable)?;
            if let Some(marker) = marker {
                match std::fs::remove_file(&marker) {
                    Err(error) if error.kind() != io::ErrorKind::NotFound => {
                        return Err(ControlError::Unavailable);
                    }
                    _ => {}
                }
            }
            inner.unclean = None;
        }
        Ok(())
    }

    /// `start_episode` (E1): a fresh eid, an engine built from the intent's ledger, its actor,
    /// and its Episode Token.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::UnknownIntent`], [`ControlError::IntentBusy`] while the intent
    /// has a live episode, [`ControlError::EpisodesFull`] once `limits.episodes` are live,
    /// [`ControlError::Refused`] if the engine refuses the intent, or
    /// [`ControlError::Unavailable`] for a PEP fault.
    pub fn start(
        self: &Arc<Self>,
        host: &HostAuthority,
        intent_name: &str,
    ) -> Result<Started, ControlError> {
        let configured = self
            .config
            .intents
            .get(intent_name)
            .ok_or(ControlError::UnknownIntent)?;
        let now = (self.services.now)().map_err(|_| ControlError::Unavailable)?;
        let mut inner = self.lock()?;
        if inner.unclean.is_some() {
            return Err(ControlError::NeedsResume);
        }
        if inner.busy.contains(intent_name) {
            return Err(ControlError::IntentBusy);
        }
        if inner.busy.len() >= self.config.episodes {
            return Err(ControlError::EpisodesFull);
        }
        let eid = self.new_id(now)?;
        let mut intent = configured.intent.clone();
        intent.episode_id = eid;
        let ledger = inner
            .ledgers
            .get(intent_name)
            .cloned()
            .unwrap_or_else(Ledger::empty);
        let engine = PepEngine::new(
            host,
            intent.clone(),
            self.config.pins.clone(),
            configured.seq.clone(),
            self.shared.clone(),
            ledger,
        )
        .map_err(|_| ControlError::Refused)?;
        let exp = now
            .checked_add(self.config.lifetime_secs)
            .ok_or(ControlError::Unavailable)?;
        let claims = EpisodeClaims {
            eid,
            intent_digest: intent.intent_digest.clone(),
            sub: intent_name.to_owned(),
            client_id: CLIENT_ID.to_owned(),
            peer_uid: self.config.agent_uid,
            release_epoch: self.config.pins.release_epoch,
            rar_digest: intent.intent_digest.clone(),
            iat: now,
            exp,
        };
        let token = mint_episode_token(&self.episode_key, &claims)
            .map_err(|_| ControlError::Unavailable)?;
        self.states
            .start(eid, exp, now)
            .map_err(|_| ControlError::Unavailable)?;
        let registry = Arc::clone(self);
        let name = intent_name.to_owned();
        let (agent, host_sender, _thread) = actor::spawn(
            engine,
            name.clone(),
            Arc::clone(&self.services),
            Box::new(move |ledger| registry.finish(&name, eid, ledger)),
        )
        .map_err(|_| ControlError::Unavailable)?;
        inner.busy.insert(intent_name.to_owned());
        let token_digest = jcs::sha256_b64url(token.as_bytes());
        inner.by_token.insert(token_digest.clone(), eid);
        inner.live.insert(
            eid,
            Live {
                claims,
                token_digest,
                agent,
                host: host_sender,
                bucket: Bucket {
                    // A burst too large to count starts empty (fail closed).
                    millicalls: u64::from(self.config.call_burst)
                        .checked_mul(1000)
                        .unwrap_or(0),
                    last_ms: self.now_ms(),
                },
                admitted: Arc::new(AtomicUsize::new(0)),
                ending: false,
            },
        );
        Ok(Started { eid, token, exp })
    }

    /// The actor stopped: keep the intent's ledger for its next episode, and free the intent.
    fn finish(&self, intent: &str, eid: u128, ledger: Ledger) {
        // A poisoned registry refuses every later start, so a ledger it cannot keep is never
        // replaced by a stale one.
        if let Ok(mut inner) = self.inner.lock() {
            inner.ledgers.insert(intent.to_owned(), ledger);
            inner.busy.remove(intent);
            if let Some(live) = inner.live.remove(&eid) {
                inner.by_token.remove(&live.token_digest);
            }
        }
    }

    /// `end_episode` (E1): every later use of its tokens is refused, and its waiting payments
    /// are released; upstream legs finish, and the intent stays busy until the last one does.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::UnknownEpisode`] if the episode is not live.
    pub fn end(&self, _host: &HostAuthority, eid: u128) -> Result<(), ControlError> {
        let sender = {
            let mut inner = self.lock()?;
            let live = inner
                .live
                .get_mut(&eid)
                .ok_or(ControlError::UnknownEpisode)?;
            live.ending = true;
            live.host.clone()
        };
        // Refuse the episode's tokens before its actor hears of the end. An episode the table
        // has already dropped has no token left to refuse.
        drop(self.states.end(eid));
        let (reply, answer) = mpsc::sync_channel(1);
        if sender.send(HostMessage::End { reply }).is_ok() {
            let _ = answer.recv_timeout(END_TIMEOUT);
        }
        Ok(())
    }

    /// Ends every live episode that is idle, expired or already ended in the token table, so
    /// its intent can start another. Returns the eids it ended.
    pub fn reap(&self, host: &HostAuthority, now: u64) -> Vec<u128> {
        let over: Vec<u128> = match self.inner.lock() {
            Ok(inner) => inner
                .live
                .iter()
                .filter(|(eid, live)| !live.ending && self.states.is_over(**eid, now))
                .map(|(eid, _)| *eid)
                .collect(),
            Err(_) => Vec::new(),
        };
        over.into_iter()
            .filter(|eid| self.end(host, *eid).is_ok())
            .collect()
    }

    /// The host side of a live episode, for approvals and trusted inputs.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::UnknownEpisode`] if the episode is not live.
    pub fn host(&self, _host: &HostAuthority, eid: u128) -> Result<HostSender, ControlError> {
        self.lock()?
            .live
            .get(&eid)
            .filter(|live| !live.ending)
            .map(|live| live.host.clone())
            .ok_or(ControlError::UnknownEpisode)
    }

    /// Every payment awaiting approval, in every live episode.
    #[must_use]
    pub fn pending(&self, _host: &HostAuthority) -> Vec<PendingPayment> {
        let senders: Vec<HostSender> = match self.inner.lock() {
            Ok(inner) => inner.live.values().map(|live| live.host.clone()).collect(),
            Err(_) => Vec::new(),
        };
        let mut payments = Vec::new();
        for sender in senders {
            let (reply, answer) = mpsc::sync_channel(1);
            if sender.send(HostMessage::Pending { reply }).is_ok()
                && let Ok(found) = answer.recv_timeout(END_TIMEOUT)
            {
                payments.extend(found);
            }
        }
        payments
    }

    /// `unresolved` (F-10): every unresolved payment of the idle intents, and the intents left
    /// out because an episode is live, whose payments may still change.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Unavailable`] if the registry is poisoned: an empty list would
    /// read as "nothing unresolved".
    pub fn unresolved(&self, _host: &HostAuthority) -> Result<UnresolvedList, ControlError> {
        let inner = self.lock()?;
        let mut payments = Vec::new();
        for (intent, ledger) in &inner.ledgers {
            if inner.busy.contains(intent) {
                continue;
            }
            for (&(eid, rid), payment) in &ledger.unresolved {
                payments.push(UnresolvedPayment {
                    intent: intent.clone(),
                    eid,
                    rid,
                    payment: payment.clone(),
                });
            }
        }
        Ok(UnresolvedList {
            payments,
            busy: inner.busy.iter().cloned().collect(),
        })
    }

    /// `reconcile` (F-10): ends one unresolved payment as the operator found it, or corrects one
    /// from `not_executed` to `executed`, by [`Ledger::reconcile`]. Repeating the latest result
    /// succeeds and writes nothing. It works while the PEP is held ([`Self::hold_until_resumed`]),
    /// and for an intent the config no longer names.
    ///
    /// Only while the intent is idle, so the intent's stored ledger is the current one, and no
    /// finishing episode can replace it with an older one. The intent is busy while the record
    /// is fsynced, without the registry's lock, so other episodes do not wait on the disk. The
    /// entity is unblocked last: every earlier stop leaves it blocked.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::IntentBusy`] while the intent has a live episode, or an ended one
    /// whose upstream leg is running; [`ControlError::UnknownPayment`];
    /// [`ControlError::Mismatch`] if the key or the amount differ from the reservation's;
    /// [`ControlError::AlreadyExecuted`] for `not_executed` after `executed`; or
    /// [`ControlError::Unavailable`] for a PEP fault. After a failed journal write nothing has
    /// changed in memory, but the record may be on disk: list `unresolved` again after a restart.
    pub fn reconcile(
        &self,
        _host: &HostAuthority,
        request: &Reconciliation,
    ) -> Result<(), ControlError> {
        let id = (request.eid, request.rid);
        let result = request.evidence.result();
        let (settled, before, ledger) = {
            let mut inner = self.lock()?;
            // A live episode's own payments are in no stored ledger yet.
            if inner.live.contains_key(&request.eid) {
                return Err(ControlError::IntentBusy);
            }
            let (intent, payment, before) =
                inner.payment(id).ok_or(ControlError::UnknownPayment)?;
            if inner.busy.contains(intent) {
                return Err(ControlError::IntentBusy);
            }
            if payment.idempotency_key != request.idempotency_key
                || payment.amount_minor != request.amount_minor
            {
                return Err(ControlError::Mismatch);
            }
            match before {
                Some(latest) if latest == result => return Ok(()),
                Some(Reconciled::Executed) => return Err(ControlError::AlreadyExecuted),
                Some(Reconciled::NotExecuted) | None => {}
            }
            // Worked out before the record is written, so nothing can fail between the two.
            let mut ledger = inner
                .ledgers
                .get(intent)
                .cloned()
                .ok_or(ControlError::Unavailable)?;
            ledger
                .reconcile(id, payment, result)
                .ok_or(ControlError::Unavailable)?;
            let settled = SettledPayment {
                intent: intent.to_owned(),
                payment: payment.clone(),
                result,
            };
            inner.busy.insert(settled.intent.clone());
            (settled, before, ledger)
        };
        let committed = self.services.journal.commit(&[Record::Reconciled {
            eid: request.eid,
            rid: request.rid,
            evidence: request.evidence,
        }]);
        let intent = settled.intent.clone();
        // A poisoned registry refuses every later request, so the intent stays busy with it.
        let mut inner = self.lock()?;
        let applied = match committed {
            Ok(()) => {
                inner.ledgers.insert(intent.clone(), ledger);
                let entity = settled.payment.entity.clone();
                inner.settled.insert(id, settled);
                self.unblock(&intent, &entity, id, before, result)
            }
            Err(_) => Err(ControlError::Unavailable),
        };
        inner.busy.remove(&intent);
        applied
    }

    /// The PEP-wide half of a `reconcile`: the invoice's claim, then the unresolved set, last.
    /// `before` is the payment's earlier result, if it was reconciled before.
    fn unblock(
        &self,
        intent: &str,
        entity: &str,
        id: (u128, u64),
        before: Option<Reconciled>,
        result: Reconciled,
    ) -> Result<(), ControlError> {
        let shared = &self.shared;
        // `restore_blocks` took this payment's claim at boot, or its engine did, by the same test.
        if claims_invoices(self.config.intents.get(intent)) {
            match (before, result) {
                // The claim it held is kept.
                (None, Reconciled::Executed) => {}
                (_, Reconciled::NotExecuted) => shared.claims.release(entity),
                // A correction: `not_executed` gave the claim back.
                (Some(_), Reconciled::Executed) => shared
                    .claims
                    .restore(entity, 1)
                    .map_err(|_| ControlError::Unavailable)?,
            }
        }
        shared
            .unresolved
            .remove(entity, id)
            .map_err(|_| ControlError::Unavailable)
    }

    /// The intent's ledger, as its last finished episode or `reconcile` left it.
    #[must_use]
    pub fn ledger(&self, intent: &str) -> Option<Ledger> {
        self.inner.lock().ok()?.ledgers.get(intent).cloned()
    }

    /// Admits one use of `token` on a connection from `peer_uid` (U1 steps 14 and 15): its
    /// exact bytes must be those of a live episode's token, and it must find a call in the
    /// episode's rate bucket and a connection in its share.
    ///
    /// # Errors
    ///
    /// Returns [`Admission::Denied`] for the token, [`Admission::Unavailable`] for the rate limit
    /// or a PEP fault, or [`Admission::OverShare`] past the episode's share of connections.
    pub fn admit(&self, token: &str, peer_uid: u32, now: u64) -> Result<Admitted, Admission> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(Admission::Denied);
        }
        // Outside the lock: every episode and the control socket need it.
        let digest = jcs::sha256_b64url(token.as_bytes());
        let now_ms = self.now_ms();
        let mut inner = self.inner.lock().map_err(|_| Admission::Unavailable)?;
        let eid = *inner.by_token.get(&digest).ok_or(Admission::Denied)?;
        let config = &self.config;
        let live = inner.live.get_mut(&eid).ok_or(Admission::Denied)?;
        // An ended episode's tokens are refused by the token table (T1), which `end` updates
        // before the actor hears of it.
        admit_minted_episode(
            &live.claims,
            peer_uid,
            config.pins.release_epoch,
            &self.states,
            now,
        )
        .map_err(|_| Admission::Denied)?;
        if !take(
            &mut live.bucket,
            now_ms,
            config.call_burst,
            config.call_rate_per_s,
        ) {
            return Err(Admission::Unavailable);
        }
        let share = config.connection_share;
        let held = Arc::clone(&live.admitted);
        held.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
            (count < share).then(|| count.saturating_add(1))
        })
        .map_err(|_| Admission::OverShare)?;
        Ok(Admitted {
            agent: live.agent.clone(),
            held,
        })
    }

    /// A fresh PEP-assigned id for one agent call (M1): a ULID, unique across boots.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Unavailable`] if the clock or the entropy fails.
    pub fn call_id(&self) -> Result<String, ControlError> {
        let now = (self.services.now)().map_err(|_| ControlError::Unavailable)?;
        self.new_id(now).map(encode_ulid)
    }

    /// Milliseconds since the registry started, from the monotonic clock.
    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// A fresh ULID: the time, then 80 random bits.
    fn new_id(&self, now: u64) -> Result<u128, ControlError> {
        let mut entropy = self
            .services
            .entropy
            .lock()
            .map_err(|_| ControlError::Unavailable)?;
        let millis = now.checked_mul(1000).ok_or(ControlError::Unavailable)?;
        new_ulid(&mut **entropy, millis).map_err(|_| ControlError::Unavailable)
    }
}

/// Takes one call from `bucket` at `now_ms`, after refilling it at `rate_per_s` up to
/// `burst`. A clock that steps back refills nothing.
fn take(bucket: &mut Bucket, now_ms: u64, burst: u32, rate_per_s: u32) -> bool {
    const ONE: u64 = 1000;
    let cap = u64::from(burst).checked_mul(ONE).unwrap_or(0);
    // Saturating gives 0, no refill, the stricter outcome; the clock is monotonic anyway.
    let elapsed = now_ms.saturating_sub(bucket.last_ms);
    // `rate_per_s` calls per second is `rate_per_s` thousandths of a call per millisecond.
    let refill = elapsed.checked_mul(u64::from(rate_per_s)).unwrap_or(cap);
    bucket.millicalls = bucket
        .millicalls
        .checked_add(refill)
        .map_or(cap, |total| total.min(cap));
    bucket.last_ms = bucket.last_ms.max(now_ms);
    match bucket.millicalls.checked_sub(ONE) {
        Some(left) => {
            bucket.millicalls = left;
            true
        }
        None => false,
    }
}

/// A ULID from `now_ms` (its low 48 bits) and 80 bits read from `entropy`.
///
/// # Errors
///
/// Returns the error of reading `entropy`.
pub fn new_ulid(entropy: &mut dyn Read, now_ms: u64) -> io::Result<u128> {
    let mut bytes = [0u8; 16];
    let time = now_ms.to_be_bytes();
    if let (Some(head), Some(low)) = (bytes.get_mut(..6), time.get(2..)) {
        head.copy_from_slice(low);
    }
    if let Some(tail) = bytes.get_mut(6..) {
        entropy.read_exact(tail)?;
    }
    Ok(u128::from_be_bytes(bytes))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use crate::actor::{Upstream, UpstreamFailure};
    use crate::engine::{
        Confidentiality, Entities, EntitySet, InMemoryLabelStore, Limits, PepIntent, SeqPolicy,
        ServerStates,
    };
    use crate::forward::UpstreamRequest;
    use crate::jcs::{self, ParseOptions};
    use crate::journal::{Evidence, Journal, OutcomeKind, replay, spawn_writer};
    use crate::lockfile::parse_payload;
    use crate::tokens::EPISODE_MAX_LIFETIME_SECS;
    use crate::tokens::{os_entropy, unix_now};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    const PINS: &str = r#"{"lockfile_version":1,"release_epoch":7,"stores":{},
      "servers":{"a":{"endpoint":"http://a/mcp","identity":"spiffe://a","protocol_version":"2026-07-28","discover":{},"tools":{
        "get_ticket":{"definition":{"name":"get_ticket"},"policy":{"effect":"read","args":[{"pointer":"/id","role":"data"}],
          "sink_clearance":"confidential","output_label":{"conf":"internal","integ":"untrusted_external"},"max_result_bytes":65536,"max_result_nodes":1024,
          "strict_schema":{"type":"object","additionalProperties":false,"properties":{"id":{"type":"string"}}}}}}}}}"#;
    const AGENT: u32 = 20_001;

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    #[derive(Debug)]
    struct Silent;

    impl Upstream for Silent {
        fn call(&self, _: &UpstreamRequest, _: Duration) -> Result<Vec<u8>, UpstreamFailure> {
            Err(UpstreamFailure::Lost)
        }
    }

    struct Fixture {
        registry: Arc<Registry>,
        dir: PathBuf,
        /// The registry's journal, for tests that make it refuse.
        journal: crate::journal::JournalHandle,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.dir));
        }
    }

    /// Answers nothing, after `delay`.
    #[derive(Debug)]
    struct Slow(Duration);

    impl Upstream for Slow {
        fn call(&self, _: &UpstreamRequest, _: Duration) -> Result<Vec<u8>, UpstreamFailure> {
            thread::sleep(self.0);
            Err(UpstreamFailure::Lost)
        }
    }

    fn fixture(episodes: usize, call_burst: u32, idle_secs: u64) -> Fixture {
        fixture_with(Arc::new(Silent), episodes, call_burst, idle_secs)
    }

    fn fixture_with(
        upstream: Arc<dyn Upstream>,
        episodes: usize,
        call_burst: u32,
        idle_secs: u64,
    ) -> Fixture {
        fixture_after(&[], upstream, episodes, call_burst, idle_secs)
    }

    /// A PEP that booted on a journal of `records`.
    fn fixture_after(
        records: &[Record],
        upstream: Arc<dyn Upstream>,
        episodes: usize,
        call_burst: u32,
        idle_secs: u64,
    ) -> Fixture {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("pep-registry-{}-{n}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let (journal, _) =
            Journal::open(&dir.join("journal.jsonl"), &dir.join("journal.lock")).unwrap();
        let (handle, _writer) = spawn_writer(journal).unwrap();
        let journal = handle.clone();
        handle.commit(records).unwrap();
        let replayed = replay(records).unwrap();
        let value = jcs::parse_with(PINS.as_bytes(), &ParseOptions::definition())
            .unwrap()
            .value;
        let lockfile = parse_payload(&value, "pins").unwrap();
        let intent = |name: &str, ids: EntitySet| IntentConfig {
            intent: PepIntent {
                episode_id: 0,
                intent_digest: format!("sha-256:{name}"),
                release_epoch: 7,
                lockfile_digest: lockfile.digest.clone(),
                limits: Limits {
                    currency: "USD".to_owned(),
                    per_call_max_minor: 100,
                    cumulative_max_minor: 100,
                    max_calls: 1,
                    step_up_over_minor: 100,
                    max_declines: 1,
                },
                entities: Entities {
                    ids,
                    per_entity_max_uses: 1,
                },
            },
            seq: SeqPolicy::Unconstrained,
        };
        let mut intents = BTreeMap::new();
        for name in ["a", "b", "c"] {
            let ids = EntitySet::RecipientIds(["rcpt_A".to_owned()].into());
            intents.insert(name.to_owned(), intent(name, ids));
        }
        for name in ["i", "j"] {
            let ids = EntitySet::InvoiceIds(["INV-1".to_owned()].into());
            intents.insert(name.to_owned(), intent(name, ids));
        }
        let (unresolved, claims) = restore_blocks(&replayed, &intents).unwrap();
        let servers = Arc::new(ServerStates::empty());
        servers.set_serving("a").unwrap();
        let shared = Shared {
            labels: Arc::new(InMemoryLabelStore::with_capacity(100)),
            servers,
            unresolved,
            claims,
        };
        let services = Arc::new(Services {
            host: Arc::new(HostAuthority::for_tests()),
            journal: handle,
            proof_key: Es256Signer::from_secret_bytes(&[3; 32]).unwrap(),
            entropy: Mutex::new(Box::new(os_entropy().unwrap())),
            upstream,
            pins: lockfile.pins.clone(),
            step_up_timeout: Duration::from_secs(5),
            upstream_timeout: Duration::from_secs(5),
            now: unix_now,
            log: Arc::new(crate::decision_log::DecisionLog::disabled()),
        });
        let config = RegistryConfig {
            intents,
            pins: lockfile.pins,
            agent_uid: AGENT,
            episodes,
            connection_share: 2,
            call_burst,
            call_rate_per_s: 1,
            idle_secs,
            lifetime_secs: EPISODE_MAX_LIFETIME_SECS,
            skew_secs: 2,
        };
        let registry = Registry::new(
            config,
            Es256Signer::from_secret_bytes(&[4; 32]).unwrap(),
            replayed.ledgers,
            replayed.settled,
            shared,
            services,
        );
        Fixture {
            registry,
            dir,
            journal,
        }
    }

    fn host() -> HostAuthority {
        HostAuthority::for_tests()
    }

    fn now() -> u64 {
        unix_now().unwrap()
    }

    /// Starts `intent` once its previous episode has stopped.
    fn start_when_free(registry: &Arc<Registry>, intent: &str) -> Started {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match registry.start(&host(), intent) {
                Err(ControlError::IntentBusy) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                other => return other.unwrap(),
            }
        }
    }

    #[test]
    fn one_live_episode_per_intent_and_a_limit_on_all() {
        let fixture = fixture(2, 10, 1800);
        let registry = &fixture.registry;
        let a = registry.start(&host(), "a").unwrap();
        assert!(registry.admit(&a.token, AGENT, now()).is_ok());
        assert_eq!(registry.start(&host(), "a"), Err(ControlError::IntentBusy));
        let b = registry.start(&host(), "b").unwrap();
        assert_ne!(a.eid, b.eid);
        assert_eq!(
            registry.start(&host(), "c"),
            Err(ControlError::EpisodesFull)
        );
        assert_eq!(
            registry.start(&host(), "zz"),
            Err(ControlError::UnknownIntent)
        );
        registry.end(&host(), a.eid).unwrap();
        registry.end(&host(), b.eid).unwrap();
    }

    #[test]
    fn a_held_registry_starts_no_episode_until_resumed() {
        let fixture = fixture(2, 10, 1800);
        let registry = &fixture.registry;
        // Nothing held: resume is a no-op that journals nothing.
        registry.resume(&host()).unwrap();
        registry.hold_until_resumed("0c7a3f6e-1b2d-4e5f-8a9b-0c1d2e3f4a5b".to_owned(), None);
        assert_eq!(registry.start(&host(), "a"), Err(ControlError::NeedsResume));
        registry.resume(&host()).unwrap();
        let a = registry.start(&host(), "a").unwrap();
        registry.end(&host(), a.eid).unwrap();
        let journal = std::fs::read_to_string(fixture.dir.join("journal.jsonl")).unwrap();
        let lines: Vec<&str> = journal.split('\0').next().unwrap().lines().collect();
        assert_eq!(
            lines,
            [r#"{"previous":"0c7a3f6e-1b2d-4e5f-8a9b-0c1d2e3f4a5b","type":"resumed"}"#]
        );
    }

    #[test]
    fn a_resume_the_journal_refuses_keeps_the_marker_and_the_hold() {
        let fixture = fixture(2, 10, 1800);
        let registry = &fixture.registry;
        let marker = fixture.dir.join("journal.jsonl.unsynced");
        std::fs::write(&marker, b"").unwrap();
        registry.hold_until_resumed("unsynced".to_owned(), Some(marker.clone()));
        // The journal now refuses every append, as it does after a failed fsync.
        fixture
            .journal
            .close(&Record::Stopped {
                boot_id: "00000000-0000-4000-8000-000000000000".to_owned(),
            })
            .unwrap();
        assert_eq!(registry.resume(&host()), Err(ControlError::Unavailable));
        // With no `resumed` record, the marker must survive to hold the next boot.
        assert!(marker.exists());
        assert_eq!(registry.start(&host(), "a"), Err(ControlError::NeedsResume));
    }

    #[test]
    fn resume_removes_the_failed_fsync_marker() {
        let fixture = fixture(2, 10, 1800);
        let registry = &fixture.registry;
        let marker = fixture.dir.join("journal.jsonl.unsynced");
        std::fs::write(&marker, b"").unwrap();
        registry.hold_until_resumed("unsynced".to_owned(), Some(marker.clone()));
        assert_eq!(registry.start(&host(), "a"), Err(ControlError::NeedsResume));
        registry.resume(&host()).unwrap();
        assert!(!marker.exists());
        registry.start(&host(), "a").unwrap();
    }

    #[test]
    fn tokens_are_bound_to_their_peer_their_key_and_a_live_episode() {
        let fixture = fixture(2, 10, 1800);
        let registry = &fixture.registry;
        let started = registry.start(&host(), "a").unwrap();
        assert_eq!(
            registry.admit(&started.token, AGENT + 1, now()).err(),
            Some(Admission::Denied)
        );
        assert_eq!(
            registry.admit("eyJ.not.a-token", AGENT, now()).err(),
            Some(Admission::Denied)
        );
        let other = foreign_token();
        assert_eq!(
            registry.admit(&other, AGENT, now()).err(),
            Some(Admission::Denied)
        );
        registry.end(&host(), started.eid).unwrap();
        assert_eq!(
            registry.admit(&started.token, AGENT, now()).err(),
            Some(Admission::Denied)
        );
    }

    /// A token for an episode of another registry, signed with another key.
    fn foreign_token() -> String {
        let other = fixture(1, 10, 1800);
        let started = other.registry.start(&host(), "a").unwrap();
        other.registry.end(&host(), started.eid).unwrap();
        started.token
    }

    #[test]
    fn an_ended_episode_refuses_tokens_while_its_legs_run() {
        // E1: after end the episode stays live until its last upstream leg is done; its
        // tokens are refused from the moment it ends.
        let fixture = fixture_with(Arc::new(Slow(Duration::from_millis(400))), 1, 10, 1800);
        let registry = &fixture.registry;
        let started = registry.start(&host(), "a").unwrap();
        let admitted = registry.admit(&started.token, AGENT, now()).unwrap();
        let pep_id = encode_ulid(42);
        let (reply, answer) = mpsc::sync_channel(1);
        admitted
            .agent()
            .send(actor::AgentMessage::Call {
                pep_id: pep_id.clone(),
                request: format!(
                    r#"{{"id":"{pep_id}","jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{"id":"T-1"}},"name":"get_ticket"}}}}"#
                )
                .into_bytes(),
                peer_uid: 0,
                reply,
                leg: Arc::default(),
            })
            .unwrap();
        // Let the call reach its worker before ending.
        thread::sleep(Duration::from_millis(100));
        registry.end(&host(), started.eid).unwrap();
        assert_eq!(registry.start(&host(), "a"), Err(ControlError::IntentBusy));
        assert_eq!(
            registry.admit(&started.token, AGENT, now()).err(),
            Some(Admission::Denied)
        );
        // The leg still finishes, and its outcome reaches the agent.
        assert_eq!(
            answer.recv_timeout(Duration::from_secs(5)).unwrap(),
            actor::CallReply::Unavailable
        );
        let next = start_when_free(registry, "a");
        registry.end(&host(), next.eid).unwrap();
    }

    // ---- reconcile (F-10) ----

    /// An earlier boot's episode.
    const OLD: u128 = 0x0191_0000_0000_0000_0000_0000_0000_0001;

    /// A payment of 40 that an earlier boot forwarded and never heard of again.
    fn unresolved_payment(rid: u64, intent: &str, entity: &str) -> [Record; 2] {
        [
            Record::Reserve {
                intent: intent.to_owned(),
                eid: OLD,
                rid,
                entity: entity.to_owned(),
                amount_minor: 40,
                currency: "USD".to_owned(),
                action_digest: "sha-256:x".to_owned(),
                idempotency_key: format!("pep-{rid}"),
            },
            Record::Forwarded { eid: OLD, rid },
        ]
    }

    fn after(records: &[Record]) -> Fixture {
        fixture_after(records, Arc::new(Silent), 2, 10, 1800)
    }

    fn found(rid: u64, evidence: Evidence) -> Reconciliation {
        Reconciliation {
            eid: OLD,
            rid,
            idempotency_key: format!("pep-{rid}"),
            amount_minor: 40,
            evidence,
        }
    }

    impl Fixture {
        fn reconcile(&self, rid: u64, evidence: Evidence) -> Result<(), ControlError> {
            self.registry.reconcile(&host(), &found(rid, evidence))
        }

        fn records(&self) -> Vec<Record> {
            let bytes = std::fs::read(self.dir.join("journal.jsonl")).unwrap();
            bytes
                .split(|&byte| byte == 0)
                .next()
                .unwrap()
                .split(|&byte| byte == b'\n')
                .filter(|line| !line.is_empty())
                .map(|line| Record::parse(line).unwrap())
                .collect()
        }

        /// Whether a new payment to `entity` is blocked: by an unresolved one, or, for an
        /// invoice, by its one claim.
        fn blocked(&self, entity: &str) -> (bool, bool) {
            let shared = &self.registry.shared;
            (
                shared.unresolved.contains(entity),
                !shared.claims.allows(entity, 1),
            )
        }

        /// The state in memory is the one a restart would replay from the journal, and blocks
        /// the same entities.
        fn matches_its_journal(&self) {
            let replayed = replay(&self.records()).unwrap();
            let (unresolved, claims) =
                restore_blocks(&replayed, &self.registry.config.intents).unwrap();
            for entity in ["rcpt_A", "INV-1"] {
                assert_eq!(
                    self.blocked(entity),
                    (unresolved.contains(entity), !claims.allows(entity, 1)),
                    "{entity}"
                );
            }
            let inner = self.registry.inner.lock().unwrap();
            assert_eq!(inner.ledgers, replayed.ledgers);
            assert_eq!(inner.settled, replayed.settled);
        }
    }

    #[test]
    fn two_unresolved_payments_to_one_recipient_end_one_at_a_time() {
        let records = [
            unresolved_payment(1, "a", "rcpt_A"),
            unresolved_payment(2, "b", "rcpt_A"),
        ]
        .concat();
        let fixture = after(&records);
        // An episode's start inserts its restored payment into the set again.
        let started = fixture.registry.start(&host(), "a").unwrap();
        fixture.registry.end(&host(), started.eid).unwrap();
        let next = start_when_free(&fixture.registry, "a");
        fixture.registry.end(&host(), next.eid).unwrap();
        wait_until_idle(&fixture.registry);
        assert!(fixture.blocked("rcpt_A").0);
        fixture.reconcile(1, Evidence::ProviderVoided).unwrap();
        assert!(
            fixture.blocked("rcpt_A").0,
            "the other payment is unresolved"
        );
        fixture.matches_its_journal();
        fixture.reconcile(2, Evidence::ExecutionRecord).unwrap();
        assert!(!fixture.blocked("rcpt_A").0);
        fixture.matches_its_journal();
    }

    fn wait_until_idle(registry: &Registry) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !registry.inner.lock().unwrap().busy.is_empty() {
            assert!(Instant::now() < deadline, "an episode never finished");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn each_reconciliation_moves_the_budget_the_use_and_the_claim() {
        // (evidence in order, committed, declined, whether the invoice stays claimed).
        let cases: [(&[Evidence], u64, u32, bool); 3] = [
            (&[Evidence::ExecutionRecord], 40, 0, true),
            (&[Evidence::ProviderDeclined], 0, 1, false),
            (
                &[Evidence::ProviderVoided, Evidence::OperatorWord],
                40,
                1,
                true,
            ),
        ];
        // `gone` is an intent the config no longer names: it may have paid invoices.
        for intent in ["i", "gone"] {
            for (evidence, committed, declined, claimed) in cases {
                let fixture = after(&unresolved_payment(1, intent, "INV-1"));
                assert_eq!(fixture.blocked("INV-1"), (true, true));
                for &kind in evidence {
                    fixture.reconcile(1, kind).unwrap();
                    fixture.matches_its_journal();
                }
                let ledger = fixture.registry.ledger(intent).unwrap();
                assert_eq!(
                    (ledger.committed_minor, ledger.declined, ledger.calls),
                    (committed, declined, 1),
                    "{evidence:?}"
                );
                assert!(ledger.unresolved.is_empty());
                assert_eq!(fixture.blocked("INV-1"), (false, claimed), "{evidence:?}");
            }
        }
    }

    #[test]
    fn a_recipient_payment_never_touches_the_invoice_claims() {
        // An invoice intent paid an invoice whose id is also a recipient's: only its own
        // reconciliation may give that claim back.
        let mut records = unresolved_payment(1, "i", "rcpt_A").to_vec();
        records.push(Record::Outcome {
            eid: OLD,
            rid: 1,
            result: OutcomeKind::Executed,
        });
        records.extend(unresolved_payment(2, "a", "rcpt_A"));
        let fixture = after(&records);
        fixture.reconcile(2, Evidence::ProviderVoided).unwrap();
        assert_eq!(fixture.blocked("rcpt_A"), (false, true));
        fixture.matches_its_journal();
    }

    #[test]
    fn a_reconciliation_must_name_its_payment_exactly() {
        let mut records = unresolved_payment(1, "i", "INV-1").to_vec();
        records.extend(unresolved_payment(3, "a", "rcpt_A"));
        records.push(Record::Outcome {
            eid: OLD,
            rid: 3,
            result: OutcomeKind::Executed,
        });
        let fixture = after(&records);
        let registry = &fixture.registry;
        let good = found(1, Evidence::ProviderVoided);
        let mut key = good.clone();
        key.idempotency_key = "pep-2".to_owned();
        let mut amount = good.clone();
        amount.amount_minor = 41;
        let mut eid = good.clone();
        eid.eid = OLD + 1;
        for (request, error) in [
            (key.clone(), ControlError::Mismatch),
            (amount, ControlError::Mismatch),
            (eid, ControlError::UnknownPayment),
            (
                found(2, Evidence::ProviderVoided),
                ControlError::UnknownPayment,
            ),
            // The broker settled this one, so it is not the operator's to end.
            (
                found(3, Evidence::ProviderVoided),
                ControlError::UnknownPayment,
            ),
        ] {
            assert_eq!(registry.reconcile(&host(), &request), Err(error));
        }
        assert_eq!(fixture.records(), records, "a refusal journals nothing");
        fixture.matches_its_journal();
        // The key must match for a repeat and a correction too.
        registry.reconcile(&host(), &good).unwrap();
        assert_eq!(
            registry.reconcile(&host(), &key),
            Err(ControlError::Mismatch)
        );
    }

    #[test]
    fn a_repeat_writes_nothing_and_executed_is_final() {
        let fixture = after(&unresolved_payment(1, "i", "INV-1"));
        fixture.reconcile(1, Evidence::ProviderVoided).unwrap();
        let once = fixture.records();
        fixture.reconcile(1, Evidence::NeverDelivered).unwrap();
        assert_eq!(fixture.records(), once);
        fixture.reconcile(1, Evidence::OperatorWord).unwrap();
        let twice = fixture.records();
        assert_eq!(twice.len(), once.len() + 1);
        fixture.reconcile(1, Evidence::ExecutionRecord).unwrap();
        assert_eq!(
            fixture.reconcile(1, Evidence::ProviderVoided),
            Err(ControlError::AlreadyExecuted)
        );
        assert_eq!(fixture.records(), twice);
        fixture.matches_its_journal();
        // After a restart too.
        let restarted = after(&twice);
        restarted.reconcile(1, Evidence::ExecutionRecord).unwrap();
        assert_eq!(
            restarted.reconcile(1, Evidence::ProviderVoided),
            Err(ControlError::AlreadyExecuted)
        );
        assert_eq!(restarted.records(), twice);
    }

    #[test]
    fn a_live_episode_or_a_running_leg_refuses_reconcile() {
        let mut records = unresolved_payment(1, "a", "rcpt_A").to_vec();
        records.extend(unresolved_payment(2, "b", "rcpt_A"));
        let slow = Arc::new(Slow(Duration::from_millis(600)));
        let fixture = fixture_after(&records, slow, 2, 10, 1800);
        let registry = &fixture.registry;
        fixture.reconcile(1, Evidence::ProviderVoided).unwrap();
        let started = registry.start(&host(), "a").unwrap();
        // A correction, a repeat, and a payment of the live episode itself.
        assert_eq!(
            fixture.reconcile(1, Evidence::OperatorWord),
            Err(ControlError::IntentBusy)
        );
        let mut own = found(1, Evidence::OperatorWord);
        own.eid = started.eid;
        assert_eq!(
            registry.reconcile(&host(), &own),
            Err(ControlError::IntentBusy)
        );
        let list = registry.unresolved(&host()).unwrap();
        assert_eq!(list.busy, ["a"]);
        let listed: Vec<_> = list.payments.iter().map(|p| (&*p.intent, p.rid)).collect();
        assert_eq!(listed, [("b", 2)]);
        // Another intent's payment is not held up.
        fixture.reconcile(2, Evidence::ExecutionRecord).unwrap();
        let admitted = registry.admit(&started.token, AGENT, now()).unwrap();
        let pep_id = encode_ulid(42);
        let (reply, answer) = mpsc::sync_channel(1);
        admitted
            .agent()
            .send(actor::AgentMessage::Call {
                pep_id: pep_id.clone(),
                request: format!(
                    r#"{{"id":"{pep_id}","jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{"id":"T-1"}},"name":"get_ticket"}}}}"#
                )
                .into_bytes(),
                peer_uid: 0,
                reply,
                leg: Arc::default(),
            })
            .unwrap();
        thread::sleep(Duration::from_millis(100));
        registry.end(&host(), started.eid).unwrap();
        assert_eq!(
            fixture.reconcile(1, Evidence::OperatorWord),
            Err(ControlError::IntentBusy),
            "the ended episode's leg is still running"
        );
        answer.recv_timeout(Duration::from_secs(5)).unwrap();
        wait_until_idle(registry);
        fixture.reconcile(1, Evidence::OperatorWord).unwrap();
        // The next episode starts from the corrected ledger, and leaves it so.
        let next = registry.start(&host(), "a").unwrap();
        registry.end(&host(), next.eid).unwrap();
        wait_until_idle(registry);
        assert_eq!(registry.ledger("a").unwrap().committed_minor, 40);
        fixture.matches_its_journal();
    }

    #[test]
    fn a_reconcile_the_journal_refuses_changes_nothing() {
        let records = unresolved_payment(1, "i", "INV-1");
        let fixture = after(&records);
        let before = fixture.registry.ledger("i");
        fixture
            .journal
            .close(&Record::Stopped {
                boot_id: "00000000-0000-4000-8000-000000000000".to_owned(),
            })
            .unwrap();
        for evidence in [Evidence::ProviderVoided, Evidence::ExecutionRecord] {
            assert_eq!(
                fixture.reconcile(1, evidence),
                Err(ControlError::Unavailable)
            );
        }
        assert_eq!(fixture.registry.ledger("i"), before);
        assert_eq!(fixture.blocked("INV-1"), (true, true));
        let list = fixture.registry.unresolved(&host()).unwrap();
        assert_eq!((list.payments.len(), list.busy.len()), (1, 0));
    }

    #[test]
    fn a_held_pep_lists_and_reconciles_but_starts_nothing() {
        let fixture = after(&unresolved_payment(1, "i", "INV-1"));
        let registry = &fixture.registry;
        registry.hold_until_resumed("hole".to_owned(), None);
        let list = registry.unresolved(&host()).unwrap();
        assert_eq!(
            list.payments,
            [UnresolvedPayment {
                intent: "i".to_owned(),
                eid: OLD,
                rid: 1,
                payment: RestoredReservation {
                    entity: "INV-1".to_owned(),
                    amount_minor: 40,
                    currency: "USD".to_owned(),
                    idempotency_key: "pep-1".to_owned(),
                },
            }]
        );
        fixture.reconcile(1, Evidence::ExecutionRecord).unwrap();
        assert!(registry.unresolved(&host()).unwrap().payments.is_empty());
        assert_eq!(registry.start(&host(), "i"), Err(ControlError::NeedsResume));
    }

    #[test]
    fn end_frees_the_intent_and_keeps_its_ledger() {
        let fixture = fixture(1, 10, 1800);
        let registry = &fixture.registry;
        let first = registry.start(&host(), "a").unwrap();
        let (reply, answer) = mpsc::sync_channel(1);
        registry
            .host(&host(), first.eid)
            .unwrap()
            .send(HostMessage::TrustedInput {
                input_id: "u1".to_owned(),
                value: br#"{"note":"confidential"}"#.to_vec(),
                conf: Confidentiality::Confidential,
                reply,
            })
            .unwrap();
        assert_eq!(answer.recv_timeout(Duration::from_secs(5)).unwrap(), Ok(()));
        registry.end(&host(), first.eid).unwrap();
        assert_eq!(
            registry.host(&host(), first.eid).err(),
            Some(ControlError::UnknownEpisode)
        );
        // The next episode of the intent starts from the first one's ledger (R1).
        let second = start_when_free(registry, "a");
        assert_ne!(second.eid, first.eid);
        assert_eq!(
            registry.ledger("a").unwrap().context_conf,
            Confidentiality::Confidential
        );
        registry.end(&host(), second.eid).unwrap();
    }

    #[test]
    fn an_episode_holds_at_most_its_share_of_connections() {
        assert_eq!(connection_share(32, 4), 8);
        assert_eq!(connection_share(4, 8), 1, "never none");
        assert_eq!(connection_share(4, 0), 1);
        let fixture = fixture(2, 50, 1800);
        let registry = &fixture.registry;
        let first = registry.start(&host(), "a").unwrap();
        let second = registry.start(&host(), "b").unwrap();
        let held: Vec<_> = (0..2)
            .map(|_| registry.admit(&first.token, AGENT, now()).unwrap())
            .collect();
        assert_eq!(
            registry.admit(&first.token, AGENT, now()).err(),
            Some(Admission::OverShare)
        );
        // Another episode's share is its own.
        assert!(registry.admit(&second.token, AGENT, now()).is_ok());
        drop(held);
        assert!(registry.admit(&first.token, AGENT, now()).is_ok());
    }

    #[test]
    fn the_rate_limit_answers_unavailable() {
        let fixture = fixture(1, 2, 1800);
        let registry = &fixture.registry;
        let started = registry.start(&host(), "a").unwrap();
        assert!(registry.admit(&started.token, AGENT, now()).is_ok());
        assert!(registry.admit(&started.token, AGENT, now()).is_ok());
        assert_eq!(
            registry.admit(&started.token, AGENT, now()).err(),
            Some(Admission::Unavailable)
        );
        registry.end(&host(), started.eid).unwrap();
    }

    #[test]
    fn idle_episodes_are_reaped() {
        let fixture = fixture(1, 10, 60);
        let registry = &fixture.registry;
        let started = registry.start(&host(), "a").unwrap();
        assert!(registry.reap(&host(), now()).is_empty());
        assert_eq!(registry.reap(&host(), now() + 120), vec![started.eid]);
        assert_eq!(
            registry.admit(&started.token, AGENT, now() + 120).err(),
            Some(Admission::Denied)
        );
        let next = start_when_free(registry, "a");
        registry.end(&host(), next.eid).unwrap();
    }

    #[test]
    fn ulids_carry_the_time_then_randomness() {
        let id = new_ulid(&mut io::repeat(0xab), 0x0123_4567_89ab).unwrap();
        assert_eq!(
            &id.to_be_bytes()[..6],
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab]
        );
        assert!(id.to_be_bytes()[6..].iter().all(|&byte| byte == 0xab));
        assert_eq!(encode_ulid(id).len(), 26);
        assert!(new_ulid(&mut io::empty(), 0).is_err());
    }
}
