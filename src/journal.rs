//! The R1 journal: what must survive a restart.
//!
//! One JCS-canonical JSON record per line, appended to a file on the PEP's own volume, under
//! an exclusive lock on its lock file ([`crate::peercred::take_lock`]):
//! - payment records: `reserve` when a reservation is made, `forwarded` at the point of
//!   forwarding (P1), and `outcome` when it ends;
//! - `reconciled`: the operator ended an unresolved payment ([`Ledger::reconcile`]);
//! - `taint`: one call's F-08 entries, as one record ([`crate::engine::LabelStore::record_all`]);
//! - `ratchet`: an intent's F-09 level, whenever it rises;
//! - `quarantine`: a server quarantined under a lockfile digest (RV4 #5).
//!
//! - `boot`, `stopped` and `resumed`: each run's kernel, its clean stop, and the operator's
//!   resume after a run whose last records may be lost ([`unclean_stop`]).
//!
//! At boot, [`Journal::open`] takes the lock, truncates a torn tail (bytes after the last
//! newline: an append whose write never completed, so its call was never forwarded), fsyncs,
//! and parses every other line, any of which, if malformed, stops the PEP. A hole is not a torn
//! tail: a NUL with more data after it means a page never reached the disk while a later one
//! did, so boot first keeps the file as it found it ([`Journal::hole`]) and leaves the
//! [`unsynced_marker`], which holds every start until the operator's `resume`. [`replay`] then
//! rebuilds each intent's [`Ledger`], the PEP-wide set of entities with an unresolved payment,
//! the quarantines and the taint.
//!
//! At run time one writer thread ([`spawn_writer`]) appends for every episode. Appends that
//! arrive together are written at once, with at most one fsync (group commit, RV3 A9). A call
//! waits only for its `forwarded` and `taint` records to be written, not fsynced: a syncer
//! thread fsyncs right behind them ([`spawn_writer_syncing_behind`]), so the disk's slow
//! flushes stay off the call path, and a kernel lost before that fsync is caught by the next
//! boot's [`unclean_stop`] (R1, G4). After any write or fsync error the journal refuses every
//! later append, so the PEP fails closed: after a failed fsync the file's state is unknown.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};

use crate::engine::{
    Confidentiality, ContentDigest, InMemoryLabelStore, Integrity, KeyPolicy, Label, LabelEntry,
    LabelStore, Ledger, Reconciled, RestoredReservation, StoreError, StoreKey, TaintIndex,
    decode_ulid, encode_ulid,
};
use crate::jcs::{self, JcsObject, JcsString, JcsValue, ParseOptions};
use crate::peercred::{PeerError, take_lock};

/// The journal file's mode: readable and writable by the PEP alone.
pub const JOURNAL_MODE: u32 = 0o600;
/// Longest journal line. Records are parsed under the definition profile, because one call's
/// taint record can hold up to 4,096 indexes with keys of up to 1 KiB, beyond the request
/// profile's 1 MiB and 8,192 values. A record beyond these limits is refused when it is
/// written, so every line written can be read back at boot.
pub const MAX_LINE_BYTES: usize = jcs::MAX_DEFINITION_BYTES;
/// Most values in one journal line.
pub const MAX_LINE_VALUES: usize = jcs::MAX_DEFINITION_NODES;
/// Appends that may wait for the writer.
pub const WRITER_QUEUE: usize = 1024;

/// Why the journal could not be opened, read or written.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    /// Another instance holds the lock, or the lock file failed its checks.
    #[error("journal lock: {0}")]
    Lock(#[from] PeerError),
    /// An I/O error.
    #[error("journal I/O: {0}")]
    Io(#[from] io::Error),
    /// The journal file is a symlink, not a regular file, not owned by the PEP, not mode 0600,
    /// or linked more than once.
    #[error("journal file failed its checks")]
    UnsafeFile,
    /// A complete line that is not a valid record. `line` counts from 1.
    #[error("journal line {line} is malformed")]
    Malformed {
        /// The line.
        line: usize,
    },
    /// A record that contradicts the records before it, such as an outcome with no
    /// reservation. `line` counts from 1.
    #[error("journal line {line} is inconsistent")]
    Inconsistent {
        /// The line.
        line: usize,
    },
    /// A record that cannot be encoded, such as an amount beyond the safe-integer range.
    #[error("record cannot be encoded")]
    Encoding,
    /// An earlier write or fsync failed, so every later append is refused.
    #[error("journal failed earlier")]
    Failed,
    /// The writer thread is gone.
    #[error("journal writer stopped")]
    Stopped,
}

/// How a payment's reservation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeKind {
    /// The broker reported it executed: committed.
    Executed,
    /// Not executed, and the tool never saw it, or the broker refused it: released.
    Refused,
    /// The tool declined it: released, and counted against `limits.max_declines` (RV5 D6).
    Declined,
    /// No explicit outcome: unresolved (`NeedsReconcile`).
    Unknown,
    /// Released before its point of forwarding: a decline, a step-up timeout, a disconnect, a
    /// failed re-check or `end_episode`.
    Released,
}

impl OutcomeKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Executed => "executed",
            Self::Refused => "refused",
            Self::Declined => "declined",
            Self::Unknown => "unknown",
            Self::Released => "released",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "executed" => Some(Self::Executed),
            "refused" => Some(Self::Refused),
            "declined" => Some(Self::Declined),
            "unknown" => Some(Self::Unknown),
            "released" => Some(Self::Released),
            _ => None,
        }
    }
}

/// What the operator found when they reconciled an unresolved payment (F-10). The PEP cannot
/// check it, so it journals what was claimed. Each kind supports exactly one result, and there is
/// no kind for a missing record, a pending payment or no answer: such a payment stays unresolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// Some record says it executed, whatever the others say.
    ExecutionRecord,
    /// Only the operator's word. It supports `executed` alone, which never frees money.
    OperatorWord,
    /// The provider's record of its F-07 key is a decline.
    ProviderDeclined,
    /// The provider voided its F-07 key, so a late arrival is refused.
    ProviderVoided,
    /// The broker's last line for its F-07 key is `rejected`, so it was never delivered, and the
    /// provider has no execution.
    NeverDelivered,
}

impl Evidence {
    const ALL: [Self; 5] = [
        Self::ExecutionRecord,
        Self::OperatorWord,
        Self::ProviderDeclined,
        Self::ProviderVoided,
        Self::NeverDelivered,
    ];

    /// The evidence's name, on the control socket and in the journal.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ExecutionRecord => "execution_record",
            Self::OperatorWord => "operator_word",
            Self::ProviderDeclined => "provider_declined",
            Self::ProviderVoided => "provider_voided",
            Self::NeverDelivered => "never_delivered",
        }
    }

    /// The evidence of that name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// The one result it supports.
    #[must_use]
    pub const fn result(self) -> Reconciled {
        match self {
            Self::ExecutionRecord | Self::OperatorWord => Reconciled::Executed,
            Self::ProviderDeclined | Self::ProviderVoided | Self::NeverDelivered => {
                Reconciled::NotExecuted
            }
        }
    }
}

/// A label-store index as journaled: store locations by their normalized parts, rebuilt
/// against the loaded pins at replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournaledIndex {
    /// [`TaintIndex::Location`].
    Location {
        /// Normalized store URI.
        uri: String,
        /// Normalized key.
        key: String,
    },
    /// [`TaintIndex::Below`].
    Below {
        /// Normalized store URI.
        uri: String,
        /// Normalized key.
        key: String,
    },
    /// [`TaintIndex::Content`].
    Content(String),
}

impl From<&TaintIndex> for JournaledIndex {
    fn from(index: &TaintIndex) -> Self {
        match index {
            TaintIndex::Location(key) => Self::Location {
                uri: key.uri().to_owned(),
                key: key.key().to_owned(),
            },
            TaintIndex::Below(key) => Self::Below {
                uri: key.uri().to_owned(),
                key: key.key().to_owned(),
            },
            TaintIndex::Content(digest) => Self::Content(digest.as_str().to_owned()),
        }
    }
}

impl JournaledIndex {
    /// The index under the loaded stores. `None` for a location whose store is no longer
    /// pinned, or whose key the store no longer accepts: no pinned tool can read it, so its
    /// taint cannot matter, and the record stays in the journal for a lockfile that pins the
    /// store again.
    #[must_use]
    pub fn rebuild(&self, stores: &BTreeMap<String, KeyPolicy>) -> Option<TaintIndex> {
        match self {
            Self::Location { uri, key } => StoreKey::new(uri, key, stores)
                .ok()
                .map(TaintIndex::Location),
            Self::Below { uri, key } => StoreKey::new(uri, key, stores).ok().map(TaintIndex::Below),
            Self::Content(digest) => ContentDigest::from_journaled(digest).map(TaintIndex::Content),
        }
    }
}

/// One journal record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// A payment reservation was made, step-up waits included.
    Reserve {
        /// The intent's config name, which keys its ledger.
        intent: String,
        /// The episode.
        eid: u128,
        /// The reservation.
        rid: u64,
        /// The paid entity.
        entity: String,
        /// The amount in minor units.
        amount_minor: u64,
        /// The intent's currency.
        currency: String,
        /// The payment's `action_digest`.
        action_digest: String,
        /// Its F-07 idempotency key.
        idempotency_key: String,
    },
    /// The reservation reached its point of forwarding (P1). Written before the upstream write,
    /// and fsynced right behind it ([`JournalHandle::write_ahead`]).
    Forwarded {
        /// The episode.
        eid: u128,
        /// The reservation.
        rid: u64,
    },
    /// The reservation ended.
    Outcome {
        /// The episode.
        eid: u128,
        /// The reservation.
        rid: u64,
        /// How.
        result: OutcomeKind,
    },
    /// The operator ended an unresolved payment, or corrected one to `executed` (F-10). Fsynced
    /// before it takes effect. Its line also names the evidence's result.
    Reconciled {
        /// The payment's original episode.
        eid: u128,
        /// The reservation.
        rid: u64,
        /// What the operator found.
        evidence: Evidence,
    },
    /// One call's F-08 entries. Written before the call is forwarded, and fsynced right behind
    /// it ([`JournalHandle::write_ahead`]).
    Taint {
        /// The writing episode.
        writer: u128,
        /// The label joined in.
        label: Label,
        /// The indexes.
        indexes: Vec<JournaledIndex>,
    },
    /// An intent's ratchet rose (F-09). Fsynced before the reply that depends on it (RV4 #4).
    Ratchet {
        /// The intent's config name.
        intent: String,
        /// The new level.
        conf: Confidentiality,
    },
    /// A server was quarantined under a lockfile digest (RV4 #5).
    Quarantine {
        /// The server.
        server_id: String,
        /// The loaded lockfile's digest.
        lockfile_digest: String,
    },
    /// The PEP started on the kernel with this boot id. Fsynced before it serves (R1).
    Boot {
        /// `/proc/sys/kernel/random/boot_id`.
        boot_id: String,
    },
    /// The PEP stopped cleanly: the last record of its run, fsynced, so every record before it
    /// is on disk whatever the kernel does next (R1).
    Stopped {
        /// The boot id of the kernel it ran on.
        boot_id: String,
    },
    /// The operator resumed the PEP after a run that may have lost its last records (R1).
    Resumed {
        /// The boot id of the run that ended without a clean stop.
        previous: String,
    },
}

impl Record {
    /// The record as one canonical JSON line, newline included.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::Encoding`] for an integer beyond the safe range, or a record
    /// beyond [`MAX_LINE_BYTES`] or [`MAX_LINE_VALUES`], which boot could not read back.
    pub fn to_line(&self) -> Result<Vec<u8>, JournalError> {
        let value = self.to_value()?;
        let mut out = value.to_canonical_bytes();
        if out.len() > MAX_LINE_BYTES || value.nodes().len() > MAX_LINE_VALUES {
            return Err(JournalError::Encoding);
        }
        out.push(b'\n');
        Ok(out)
    }

    fn to_value(&self) -> Result<JcsValue, JournalError> {
        let text = |value: &str| JcsValue::string(value);
        let int = |value: u64| {
            i64::try_from(value)
                .ok()
                .and_then(JcsValue::int)
                .ok_or(JournalError::Encoding)
        };
        let eid_text = |eid: u128| JcsValue::string(encode_ulid(eid));
        let members = match self {
            Self::Reserve {
                intent,
                eid,
                rid,
                entity,
                amount_minor,
                currency,
                action_digest,
                idempotency_key,
            } => vec![
                ("type", text("reserve")),
                ("intent", text(intent.as_str())),
                ("eid", eid_text(*eid)),
                ("rid", int(*rid)?),
                ("entity", text(entity.as_str())),
                ("amount_minor", int(*amount_minor)?),
                ("currency", text(currency.as_str())),
                ("action_digest", text(action_digest.as_str())),
                ("idempotency_key", text(idempotency_key.as_str())),
            ],
            Self::Forwarded { eid, rid } => vec![
                ("type", text("forwarded")),
                ("eid", eid_text(*eid)),
                ("rid", int(*rid)?),
            ],
            Self::Outcome { eid, rid, result } => vec![
                ("type", text("outcome")),
                ("eid", eid_text(*eid)),
                ("rid", int(*rid)?),
                ("result", text(result.name())),
            ],
            Self::Reconciled { eid, rid, evidence } => vec![
                ("type", text("reconciled")),
                ("eid", eid_text(*eid)),
                ("rid", int(*rid)?),
                ("result", text(evidence.result().name())),
                ("evidence", text(evidence.name())),
            ],
            Self::Taint {
                writer,
                label,
                indexes,
            } => vec![
                ("type", text("taint")),
                ("writer", eid_text(*writer)),
                ("label", label_value(*label)?),
                (
                    "indexes",
                    JcsValue::Array(
                        indexes
                            .iter()
                            .map(index_value)
                            .collect::<Result<Vec<_>, _>>()?,
                    ),
                ),
            ],
            Self::Ratchet { intent, conf } => vec![
                ("type", text("ratchet")),
                ("intent", text(intent.as_str())),
                ("conf", text(conf.name())),
            ],
            Self::Quarantine {
                server_id,
                lockfile_digest,
            } => vec![
                ("type", text("quarantine")),
                ("server_id", text(server_id.as_str())),
                ("lockfile_digest", text(lockfile_digest.as_str())),
            ],
            Self::Boot { boot_id } => vec![("type", text("boot")), ("boot_id", text(boot_id))],
            Self::Stopped { boot_id } => {
                vec![("type", text("stopped")), ("boot_id", text(boot_id))]
            }
            Self::Resumed { previous } => {
                vec![("type", text("resumed")), ("previous", text(previous))]
            }
        };
        object(members)
    }

    /// Parses one line, newline excluded. The line must be the record's canonical JSON.
    ///
    /// # Errors
    ///
    /// Returns `None` for anything else.
    #[must_use]
    pub fn parse(line: &[u8]) -> Option<Self> {
        let value = jcs::parse_with(line, &ParseOptions::definition())
            .ok()?
            .value;
        let record = Fields::of(&value)?;
        let parsed = match record.str("type")? {
            "reserve" => Self::Reserve {
                intent: record.str("intent")?.to_owned(),
                eid: record.eid("eid")?,
                rid: record.u64("rid")?,
                entity: record.str("entity")?.to_owned(),
                amount_minor: record.u64("amount_minor")?,
                currency: record.str("currency")?.to_owned(),
                action_digest: record.str("action_digest")?.to_owned(),
                idempotency_key: record.str("idempotency_key")?.to_owned(),
            },
            "forwarded" => Self::Forwarded {
                eid: record.eid("eid")?,
                rid: record.u64("rid")?,
            },
            "outcome" => Self::Outcome {
                eid: record.eid("eid")?,
                rid: record.u64("rid")?,
                result: OutcomeKind::from_name(record.str("result")?)?,
            },
            // Re-encoding below checks that its `result` is the one the evidence supports.
            "reconciled" => Self::Reconciled {
                eid: record.eid("eid")?,
                rid: record.u64("rid")?,
                evidence: Evidence::from_name(record.str("evidence")?)?,
            },
            "taint" => Self::Taint {
                writer: record.eid("writer")?,
                label: parse_label(record.get("label")?)?,
                indexes: record
                    .get("indexes")?
                    .as_array()?
                    .iter()
                    .map(parse_index)
                    .collect::<Option<Vec<_>>>()?,
            },
            "ratchet" => Self::Ratchet {
                intent: record.str("intent")?.to_owned(),
                conf: Confidentiality::from_name(record.str("conf")?)?,
            },
            "quarantine" => Self::Quarantine {
                server_id: record.str("server_id")?.to_owned(),
                lockfile_digest: record.str("lockfile_digest")?.to_owned(),
            },
            "boot" => Self::Boot {
                boot_id: record.str("boot_id")?.to_owned(),
            },
            "stopped" => Self::Stopped {
                boot_id: record.str("boot_id")?.to_owned(),
            },
            "resumed" => Self::Resumed {
                previous: record.str("previous")?.to_owned(),
            },
            _ => return None,
        };
        // Canonical, with exactly the record's members and canonical ULIDs: re-encoding gives
        // the same bytes.
        (parsed.to_value().ok()?.to_canonical_bytes() == line).then_some(parsed)
    }
}

fn object(members: Vec<(&str, JcsValue)>) -> Result<JcsValue, JournalError> {
    JcsObject::from_entries(
        members
            .into_iter()
            .map(|(key, value)| (JcsString::new(key), value))
            .collect(),
    )
    .map(JcsValue::Object)
    .map_err(|_| JournalError::Encoding)
}

fn label_value(label: Label) -> Result<JcsValue, JournalError> {
    object(vec![
        ("conf", JcsValue::string(label.conf.name())),
        ("integ", JcsValue::string(label.integ.name())),
    ])
}

fn parse_label(value: &JcsValue) -> Option<Label> {
    let fields = Fields::of(value)?;
    Some(Label::new(
        Confidentiality::from_name(fields.str("conf")?)?,
        Integrity::from_name(fields.str("integ")?)?,
    ))
}

fn index_value(index: &JournaledIndex) -> Result<JcsValue, JournalError> {
    let location = |uri: &str, key: &str| {
        object(vec![
            ("key", JcsValue::string(key)),
            ("uri", JcsValue::string(uri)),
        ])
    };
    match index {
        JournaledIndex::Location { uri, key } => object(vec![("location", location(uri, key)?)]),
        JournaledIndex::Below { uri, key } => object(vec![("below", location(uri, key)?)]),
        JournaledIndex::Content(digest) => {
            object(vec![("content", JcsValue::string(digest.as_str()))])
        }
    }
}

fn parse_index(value: &JcsValue) -> Option<JournaledIndex> {
    let object = value.as_object()?;
    let [(kind, inner)] = object.entries() else {
        return None;
    };
    let location = || {
        let fields = Fields::of(inner)?;
        Some((fields.str("uri")?.to_owned(), fields.str("key")?.to_owned()))
    };
    match kind.as_str() {
        "location" => location().map(|(uri, key)| JournaledIndex::Location { uri, key }),
        "below" => location().map(|(uri, key)| JournaledIndex::Below { uri, key }),
        "content" => inner
            .as_str()
            .map(|digest| JournaledIndex::Content(digest.to_owned())),
        _ => None,
    }
}

/// Typed reads of one record object. Unknown members are caught by re-encoding.
struct Fields<'a>(&'a JcsObject);

impl<'a> Fields<'a> {
    fn of(value: &'a JcsValue) -> Option<Self> {
        value.as_object().map(Self)
    }

    fn get(&self, key: &str) -> Option<&'a JcsValue> {
        self.0.get(key)
    }

    fn str(&self, key: &str) -> Option<&'a str> {
        self.get(key)?.as_str()
    }

    fn u64(&self, key: &str) -> Option<u64> {
        u64::try_from(self.get(key)?.as_i64()?).ok()
    }

    fn eid(&self, key: &str) -> Option<u128> {
        decode_ulid(self.str(key)?)
    }
}

/// What [`replay`] rebuilds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replay {
    /// Each intent's ledger, by the intent's config name. An intent the config no longer
    /// names keeps its ledger here; its unresolved entities still block (below).
    pub ledgers: BTreeMap<String, Ledger>,
    /// Every entity with an unresolved payment, in any intent (RV4 #1).
    pub unresolved: BTreeSet<String>,
    /// Every payment the operator reconciled, by its original (eid, rid), for repeats and
    /// corrections.
    pub settled: BTreeMap<(u128, u64), SettledPayment>,
    /// Every quarantine, as (`server_id`, `lockfile_digest`).
    pub quarantined: BTreeSet<(String, String)>,
    /// The taint records, in order.
    pub taint: Vec<(Vec<JournaledIndex>, LabelEntry)>,
}

/// A payment the operator reconciled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettledPayment {
    /// Its intent's config name.
    pub intent: String,
    /// The payment.
    pub payment: RestoredReservation,
    /// The latest result.
    pub result: Reconciled,
}

/// One reservation's history.
struct Payment {
    intent: String,
    details: RestoredReservation,
    forwarded: bool,
    outcome: Option<OutcomeKind>,
    /// What the operator's `reconcile` found, in order: at most `NotExecuted`, then `Executed`.
    reconciled: Vec<Reconciled>,
}

impl Payment {
    /// Whether a `reconcile` may record `result` next: on an unresolved payment, or to correct
    /// `NotExecuted` to `Executed` (F-10).
    fn may_reconcile(&self, result: Reconciled) -> bool {
        self.forwarded
            && matches!(self.outcome, None | Some(OutcomeKind::Unknown))
            && matches!(
                (self.reconciled.last(), result),
                (None, _) | (Some(Reconciled::NotExecuted), Reconciled::Executed)
            )
    }
}

/// Rebuilds the state the journal records (R1):
/// - every `reserve` counts in its intent's `calls`, released ones included (SPEC §3.1);
/// - an `executed` outcome counts in committed spend and in its entity's uses;
/// - a reservation forwarded with no outcome, or with `unknown`, is unresolved: restored by
///   its original (eid, rid), counted in reserved, calls and entity uses, and its entity is
///   blocked PEP-wide, until a `reconciled` record ends it ([`Ledger::reconcile`]);
/// - a reservation never forwarded, `refused` or `released` counts in calls only;
/// - a `declined` one counts in calls and in the intent's declines;
/// - an intent's ratchet is its highest level.
///
/// # Errors
///
/// Returns [`JournalError::Inconsistent`] for a record that contradicts the ones before it:
/// a repeated reservation, a forward or outcome with no reservation, a second forward or
/// outcome, `released` after `forwarded`, an upstream outcome with no `forwarded`, a
/// `reconciled` for a payment that is not unresolved, unless it corrects `not_executed` to
/// `executed`, or an outcome after a `reconciled`.
pub fn replay(records: &[Record]) -> Result<Replay, JournalError> {
    let mut payments: BTreeMap<(u128, u64), Payment> = BTreeMap::new();
    let mut state = Replay {
        ledgers: BTreeMap::new(),
        unresolved: BTreeSet::new(),
        settled: BTreeMap::new(),
        quarantined: BTreeSet::new(),
        taint: Vec::new(),
    };
    for (index, record) in records.iter().enumerate() {
        // Line numbers only label errors, so saturating cannot change a decision.
        let inconsistent = || JournalError::Inconsistent {
            line: index.saturating_add(1),
        };
        match record {
            Record::Reserve {
                intent,
                eid,
                rid,
                entity,
                amount_minor,
                currency,
                idempotency_key,
                ..
            } => {
                let payment = Payment {
                    intent: intent.clone(),
                    details: RestoredReservation {
                        entity: entity.clone(),
                        amount_minor: *amount_minor,
                        currency: currency.clone(),
                        idempotency_key: idempotency_key.clone(),
                    },
                    forwarded: false,
                    outcome: None,
                    reconciled: Vec::new(),
                };
                if payments.insert((*eid, *rid), payment).is_some() {
                    return Err(inconsistent());
                }
            }
            Record::Forwarded { eid, rid } => {
                let payment = payments
                    .get_mut(&(*eid, *rid))
                    .filter(|payment| !payment.forwarded && payment.outcome.is_none())
                    .ok_or_else(inconsistent)?;
                payment.forwarded = true;
            }
            Record::Outcome { eid, rid, result } => {
                let payment = payments
                    .get_mut(&(*eid, *rid))
                    .filter(|payment| payment.outcome.is_none() && payment.reconciled.is_empty())
                    .filter(|payment| payment.forwarded != (*result == OutcomeKind::Released))
                    .ok_or_else(inconsistent)?;
                payment.outcome = Some(*result);
            }
            Record::Reconciled { eid, rid, evidence } => {
                let result = evidence.result();
                let payment = payments
                    .get_mut(&(*eid, *rid))
                    .filter(|payment| payment.may_reconcile(result))
                    .ok_or_else(inconsistent)?;
                payment.reconciled.push(result);
            }
            Record::Taint {
                writer,
                label,
                indexes,
            } => state.taint.push((
                indexes.clone(),
                LabelEntry {
                    label: *label,
                    writer_episode: *writer,
                },
            )),
            Record::Ratchet { intent, conf } => {
                let ledger = ledger(&mut state.ledgers, intent);
                ledger.context_conf = ledger.context_conf.max(*conf);
            }
            Record::Quarantine {
                server_id,
                lockfile_digest,
            } => {
                state
                    .quarantined
                    .insert((server_id.clone(), lockfile_digest.clone()));
            }
            // Runs and their ends: [`unclean_stop`] reads them.
            Record::Boot { .. } | Record::Stopped { .. } | Record::Resumed { .. } => {}
        }
    }
    let overflow = || JournalError::Inconsistent {
        line: records.len(),
    };
    for (id, payment) in payments {
        let ledger = ledger(&mut state.ledgers, &payment.intent);
        ledger.calls = ledger.calls.checked_add(1).ok_or_else(overflow)?;
        let unresolved = match payment.outcome {
            Some(OutcomeKind::Executed) => {
                ledger.committed_minor = ledger
                    .committed_minor
                    .checked_add(payment.details.amount_minor)
                    .ok_or_else(overflow)?;
                false
            }
            Some(OutcomeKind::Declined) => {
                ledger.declined = ledger.declined.checked_add(1).ok_or_else(overflow)?;
                continue;
            }
            Some(OutcomeKind::Unknown) => true,
            None if payment.forwarded => true,
            // Never forwarded, refused or released: the use was released with it.
            None | Some(OutcomeKind::Refused | OutcomeKind::Released) => continue,
        };
        let uses = ledger
            .entity_uses
            .entry(payment.details.entity.clone())
            .or_insert(0);
        *uses = uses.checked_add(1).ok_or_else(overflow)?;
        if unresolved {
            ledger.unresolved.insert(id, payment.details.clone());
            for result in &payment.reconciled {
                ledger
                    .reconcile(id, &payment.details, *result)
                    .ok_or_else(overflow)?;
            }
            if let Some(result) = payment.reconciled.last() {
                state.settled.insert(
                    id,
                    SettledPayment {
                        intent: payment.intent,
                        payment: payment.details,
                        result: *result,
                    },
                );
            } else {
                state.unresolved.insert(payment.details.entity);
            }
        }
    }
    Ok(state)
}

/// Where Linux keeps the running kernel's boot id: a random UUID, new on every boot.
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// The running kernel's boot id, or `None` where there is none to read (macOS). Without one,
/// the PEP cannot tell its own crash from the kernel's, so it fsyncs before every forward.
#[must_use]
pub fn boot_id() -> Option<String> {
    let text = std::fs::read_to_string(BOOT_ID_PATH).ok()?;
    let id = text.trim();
    let uuid = id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        });
    uuid.then(|| id.to_owned())
}

/// The boot id of a run whose last records may be lost, if the PEP must wait for the operator
/// before it starts an episode (R1).
///
/// A record written with [`JournalHandle::write_ahead`] is in the kernel's page cache when its
/// call goes on, and on disk a moment later: it survives the PEP's own crash, and is lost only
/// if the kernel or the machine goes first. So a run's records are safe when the next run
/// started on the same kernel, or when the run ended with [`Record::Stopped`]. Otherwise the
/// next run waits for [`Record::Resumed`], and so does every run after it until one is written.
/// Records before the first [`Record::Boot`] were fsynced before every forward, so they are
/// safe. `boot_id` is this kernel's; with none, any run without a clean stop counts as lost.
#[must_use]
pub fn unclean_stop(records: &[Record], boot_id: Option<&str>) -> Option<String> {
    // The latest run: its boot id, and whether its `stopped` is the last record so far.
    let mut run: Option<(&str, bool)> = None;
    let mut lost: Option<String> = None;
    for record in records {
        match record {
            Record::Boot { boot_id: next } => {
                if let Some((previous, stopped)) = run
                    && !stopped
                    && previous != next.as_str()
                    && lost.is_none()
                {
                    lost = Some(previous.to_owned());
                }
                run = Some((next.as_str(), false));
            }
            Record::Stopped { boot_id: ended } => {
                if let Some((id, stopped)) = run.as_mut() {
                    *stopped = *id == ended.as_str();
                }
            }
            Record::Resumed { .. } => {
                lost = None;
                if let Some((_, stopped)) = run.as_mut() {
                    *stopped = false;
                }
            }
            _ => {
                if let Some((_, stopped)) = run.as_mut() {
                    *stopped = false;
                }
            }
        }
    }
    if let Some((previous, stopped)) = run
        && !stopped
        && boot_id != Some(previous)
        && lost.is_none()
    {
        lost = Some(previous.to_owned());
    }
    lost
}

fn ledger<'a>(ledgers: &'a mut BTreeMap<String, Ledger>, intent: &str) -> &'a mut Ledger {
    ledgers
        .entry(intent.to_owned())
        .or_insert_with(Ledger::empty)
}

/// The zero-filled space the journal keeps ahead of its last record.
const PREALLOCATED_BYTES: u64 = 1024 * 1024;

/// The open journal file, held under its lock.
#[derive(Debug)]
pub struct Journal {
    file: File,
    /// Where the next record goes.
    end: u64,
    /// How far the zero-filled space runs.
    capacity: u64,
    /// The marker a failed fsync behind, or a hole found at boot, leaves ([`unsynced_marker`]).
    marker: PathBuf,
    /// The copy boot kept of a journal with a hole ([`Journal::hole`]).
    hole: Option<PathBuf>,
    /// Whether a syncer fsyncs behind, so growing need not fsync on the writer's path.
    synced_behind: bool,
    _lock: File,
}

impl Journal {
    /// Takes the lock at `lock`, opens or creates the journal at `path`, truncates a torn
    /// tail, fsyncs, and parses every record.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::Lock`] if another instance holds the lock or the lock file
    /// fails its checks, [`JournalError::UnsafeFile`] if the journal file does, and
    /// [`JournalError::Malformed`] for a complete line that is not a record.
    pub fn open(path: &Path, lock: &Path) -> Result<(Self, Vec<Record>), JournalError> {
        let euid = nix::unistd::geteuid().as_raw();
        let lock = take_lock(lock, euid)?;
        let mut file = open_journal_file(path, euid)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        // The log ends at the first NUL, which no record holds: past it is preallocated space,
        // or what is left of writes no fsync ever covered.
        let used = bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(bytes.len());
        // Anything but zeros after that NUL is a hole: a page in the middle never reached the
        // disk while a later one did, which writing ahead of the fsync allows (R1). The later
        // records may be of calls that went on, so the file as found is kept, and the marker
        // holds every start until the operator's `resume`, before anything is truncated.
        let marker = unsynced_marker(path);
        let hole = if bytes
            .get(used..)
            .unwrap_or_default()
            .iter()
            .any(|&byte| byte != 0)
        {
            let kept = keep_aside(path, &bytes)?;
            make_marker(&marker)?;
            Some(kept)
        } else {
            None
        };
        let complete = match bytes
            .get(..used)
            .unwrap_or_default()
            .iter()
            .rposition(|&byte| byte == b'\n')
        {
            Some(last) => last.checked_add(1).ok_or(JournalError::Encoding)?,
            None => 0,
        };
        let end = u64::try_from(complete).map_err(|_| JournalError::Encoding)?;
        file.set_len(end)?;
        let capacity = preallocate(&file, end, PREALLOCATED_BYTES)?;
        let mut records = Vec::new();
        for (index, line) in bytes
            .get(..complete)
            .unwrap_or_default()
            .split_inclusive(|&byte| byte == b'\n')
            .enumerate()
        {
            // Line numbers only label errors, so saturating cannot change a decision.
            let malformed = JournalError::Malformed {
                line: index.saturating_add(1),
            };
            // Every line here ends with its newline; a blank one is malformed.
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            if line.is_empty() {
                return Err(malformed);
            }
            records.push(Record::parse(line).ok_or(malformed)?);
        }
        Ok((
            Self {
                file,
                end,
                capacity,
                marker,
                hole,
                synced_behind: false,
                _lock: lock,
            },
            records,
        ))
    }

    /// Where boot kept the journal as it found it, if the journal had a hole: a NUL with more
    /// data after it, so the records past the NUL may be of calls that went on. Boot replays
    /// only the records before the hole, and leaves the [`unsynced_marker`], so no episode
    /// starts until the operator has read the copy and sent `resume`.
    #[must_use]
    pub fn hole(&self) -> Option<&Path> {
        self.hole.as_deref()
    }
}

/// How many `.hole-N` names [`keep_aside`] tries before it gives up.
const MAX_HOLE_COPIES: u32 = 1000;

/// Keeps `bytes`, the journal at `path` as boot found it, at `<journal>.hole-N`, the first `N`
/// not taken: owner-only, never through a symlink, and durable with its directory entry
/// before boot truncates anything.
///
/// # Errors
///
/// The error of creating, writing or syncing the copy, or of finding no free name. Boot then
/// stops with the journal as it was (fail closed).
fn keep_aside(path: &Path, bytes: &[u8]) -> Result<PathBuf, JournalError> {
    for number in 1..=MAX_HOLE_COPIES {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".hole-{number}"));
        let copy = PathBuf::from(name);
        let created = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(JOURNAL_MODE)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&copy);
        let mut file = match created {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        };
        file.write_all(bytes)?;
        file.sync_all()?;
        sync_directory(&copy)?;
        return Ok(copy);
    }
    Err(io::Error::other("no free name for a copy of the journal").into())
}

/// Fsyncs the directory that holds `path`, so a file just created or removed there stays so
/// across a crash.
fn sync_directory(path: &Path) -> io::Result<()> {
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    File::open(directory)?.sync_all()
}

/// Zero-fills `bytes` of the file from `from`, durably, and returns where that ends. An fsync of
/// a file that grows must also commit its new size to the filesystem's own journal, which costs
/// more than a sync in place, so the file grows in large steps and records are written in place
/// (O1; `WEEK2_PLAN` R1).
fn preallocate(file: &File, from: u64, bytes: u64) -> Result<u64, JournalError> {
    let end = zero_fill(file, from, bytes)?;
    file.sync_all()?;
    Ok(end)
}

/// Zero-fills `bytes` of the file from `from`, not yet durably, and returns where that ends.
fn zero_fill(file: &File, from: u64, bytes: u64) -> Result<u64, JournalError> {
    let zeros = vec![0u8; usize::try_from(bytes).map_err(|_| JournalError::Encoding)?];
    file.write_all_at(&zeros, from)?;
    from.checked_add(bytes).ok_or(JournalError::Encoding)
}

/// The file a failed fsync behind leaves beside the journal at `path`: `<journal>.unsynced`.
/// After an fsync error the kernel may already have dropped the pages it could not write, so
/// even a restart on the same kernel cannot trust them, and the next boot holds episodes until
/// the operator's `resume`, which removes it (R1).
#[must_use]
pub fn unsynced_marker(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".unsynced");
    PathBuf::from(name)
}

/// Leaves the marker, durably if the disk still allows it. Best effort: the failure it marks is
/// the disk's, so it may fail too, which the log line already reports.
fn mark_unsynced(marker: &Path) {
    drop(make_marker(marker));
}

/// Leaves the marker durably: the file, owner-only and never through a symlink, and its
/// directory entry are fsynced. A marker that is already there is kept as it is.
///
/// # Errors
///
/// The error of creating the marker or of syncing it or its directory.
fn make_marker(marker: &Path) -> io::Result<()> {
    let created = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(JOURNAL_MODE)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(marker);
    match created {
        Ok(file) => file.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    sync_directory(marker)
}

/// An fsync of everything written so far, run by the syncer thread.
type SyncFn = Box<dyn FnMut() -> io::Result<()> + Send>;

/// Where the writer thread puts its batches: the journal, or a test double.
trait Sink: Send + 'static {
    /// Writes `bytes` at the end, then fsyncs if `sync`.
    fn write_batch(&mut self, bytes: &[u8], sync: bool) -> io::Result<()>;

    /// An fsync that another thread can run while this one writes, for syncing behind. A sink
    /// without one cannot sync behind.
    fn syncer(&mut self) -> io::Result<SyncFn> {
        Err(io::Error::other("this sink cannot sync behind"))
    }
}

impl Sink for Journal {
    fn syncer(&mut self) -> io::Result<SyncFn> {
        let file = self.file.try_clone()?;
        let marker = self.marker.clone();
        self.synced_behind = true;
        Ok(Box::new(move || {
            file.sync_data().inspect_err(|_| mark_unsynced(&marker))
        }))
    }

    fn write_batch(&mut self, bytes: &[u8], sync: bool) -> io::Result<()> {
        let length = u64::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let end = self
            .end
            .checked_add(length)
            .ok_or(io::ErrorKind::InvalidInput)?;
        if end > self.capacity {
            let more = PREALLOCATED_BYTES.max(length);
            // Syncing behind, the syncer's next `sync_data` makes the new size durable too, so a
            // call waiting for this write does not wait for that fsync.
            let grown = if self.synced_behind {
                zero_fill(&self.file, self.capacity, more)
            } else {
                preallocate(&self.file, self.capacity, more)
            };
            self.capacity = grown.map_err(|_| io::Error::other("the journal could not grow"))?;
        }
        self.file.write_all_at(bytes, self.end)?;
        self.end = end;
        if sync {
            self.file.sync_data()?;
        }
        Ok(())
    }
}

/// Opens the journal file: `O_NOFOLLOW`, `O_NONBLOCK`, created mode 0600 if absent, and
/// checked by fstat like the lock file.
fn open_journal_file(path: &Path, euid: u32) -> Result<File, JournalError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(JOURNAL_MODE)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let file = match options.clone().create_new(true).open(path) {
        Ok(file) => {
            file.set_permissions(Permissions::from_mode(JOURNAL_MODE))?;
            // The file's fsyncs do not cover its name: without this, a crash could take the
            // whole new journal, and with it every budget (R1).
            if let Some(parent) = path.parent() {
                File::open(parent)?.sync_all()?;
            }
            file
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            options.open(path).map_err(|error| {
                if error.raw_os_error() == Some(nix::libc::ELOOP) {
                    JournalError::UnsafeFile
                } else {
                    JournalError::Io(error)
                }
            })?
        }
        Err(error) if error.raw_os_error() == Some(nix::libc::ELOOP) => {
            return Err(JournalError::UnsafeFile);
        }
        Err(error) => return Err(JournalError::Io(error)),
    };
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file()
        || metadata.uid() != euid
        || metadata.mode() & 0o7777 != JOURNAL_MODE
        || metadata.nlink() != 1
    {
        return Err(JournalError::UnsafeFile);
    }
    Ok(file)
}

/// One append for the writer: encoded lines, whether they need an fsync, and where to answer.
struct Append {
    lines: Vec<u8>,
    sync: bool,
    /// The clean stop's record: nothing is written after it.
    last: bool,
    /// Where to answer, if anyone is waiting.
    done: Option<SyncSender<Result<(), JournalError>>>,
}

/// A handle every episode's actor uses to append. Cloning it is cheap.
#[derive(Debug, Clone)]
pub struct JournalHandle {
    queue: SyncSender<Append>,
    /// Whether a syncer thread fsyncs right behind each write ([`spawn_writer_syncing_behind`]).
    behind: bool,
}

impl JournalHandle {
    /// Appends `records` and waits until they are written, not necessarily fsynced: for
    /// `reserve` and `outcome`, which a later fsync, or none, covers (R1).
    ///
    /// # Errors
    ///
    /// Returns a [`JournalError`] if the journal failed, now or earlier.
    pub fn append(&self, records: &[Record]) -> Result<(), JournalError> {
        self.send(records, false, false)
    }

    /// Appends `records` and waits until they are fsynced: for `ratchet`, `quarantine`, `boot`,
    /// `resumed` and `reconciled`.
    ///
    /// # Errors
    ///
    /// Returns a [`JournalError`] if the journal failed, now or earlier.
    pub fn commit(&self, records: &[Record]) -> Result<(), JournalError> {
        self.send(records, true, false)
    }

    /// Appends `records` for a call that goes on once they return: `forwarded` and `taint`
    /// (R1). Under [`spawn_writer_syncing_behind`] it waits until they are written, so they are
    /// in the kernel's page cache and survive the PEP's own crash, and the syncer thread fsyncs
    /// them a moment later; a kernel that goes first is caught at the next boot
    /// ([`unclean_stop`]). Otherwise it waits for the fsync, as [`Self::commit`] does.
    ///
    /// # Errors
    ///
    /// Returns a [`JournalError`] if the journal failed, now or earlier.
    pub fn write_ahead(&self, records: &[Record]) -> Result<(), JournalError> {
        self.send(records, !self.behind, false)
    }

    /// Writes and fsyncs `record`, the clean stop's, and refuses every append after it, so it
    /// is the run's last record (R1).
    ///
    /// # Errors
    ///
    /// Returns a [`JournalError`] if the journal failed, now or earlier.
    pub fn close(&self, record: &Record) -> Result<(), JournalError> {
        self.send(std::slice::from_ref(record), true, true)
    }

    /// Queues `records` and returns: for `reserve` and `outcome`, which nothing has to wait for.
    /// A `reserve` is covered by its `forwarded`, a commit behind it in the same queue, so it
    /// reaches the file first; and losing an `outcome` replays its reservation as unresolved,
    /// which fails closed (R1). Waiting here would cost a call a whole fsync cycle of someone
    /// else's for nothing. A write that fails later latches the journal, so the next commit
    /// reports it.
    ///
    /// # Errors
    ///
    /// Returns a [`JournalError`] if the queue is full or the writer has stopped.
    pub fn enqueue(&self, records: &[Record]) -> Result<(), JournalError> {
        let mut lines = Vec::new();
        for record in records {
            lines.extend(record.to_line()?);
        }
        self.push(Append {
            lines,
            sync: false,
            last: false,
            done: None,
        })
    }

    fn send(&self, records: &[Record], sync: bool, last: bool) -> Result<(), JournalError> {
        let mut lines = Vec::new();
        for record in records {
            lines.extend(record.to_line()?);
        }
        let (done, answer) = mpsc::sync_channel(1);
        self.push(Append {
            lines,
            sync,
            last,
            done: Some(done),
        })?;
        answer.recv().map_err(|_| JournalError::Stopped)?
    }

    fn push(&self, append: Append) -> Result<(), JournalError> {
        match self.queue.try_send(append) {
            Ok(()) => Ok(()),
            // A full queue fails closed rather than stalling the caller unboundedly.
            Err(TrySendError::Full(_)) => Err(JournalError::Failed),
            Err(TrySendError::Disconnected(_)) => Err(JournalError::Stopped),
        }
    }
}

/// Starts the writer thread that owns `journal`. Every [`JournalHandle::write_ahead`] waits for
/// its fsync, as on a system with no boot id to tell the PEP's crash from the kernel's.
///
/// # Errors
///
/// Returns the error of spawning the thread.
pub fn spawn_writer(journal: Journal) -> io::Result<(JournalHandle, JoinHandle<()>)> {
    spawn_sink(journal, false)
}

/// [`spawn_writer`], with a syncer thread that fsyncs right behind every write that did not
/// fsync, so [`JournalHandle::write_ahead`] waits only for the write (R1). For a PEP that
/// records its kernel's boot id, so that a kernel lost before an fsync is caught at the next
/// boot ([`unclean_stop`]).
///
/// # Errors
///
/// Returns the error of spawning a thread or of opening the syncer's handle on the file.
pub fn spawn_writer_syncing_behind(
    journal: Journal,
) -> io::Result<(JournalHandle, JoinHandle<()>)> {
    spawn_sink(journal, true)
}

/// The writer's link to the syncer thread.
struct Behind {
    /// One pending kick at most: the syncer's next fsync starts after every write so far.
    kick: SyncSender<()>,
    /// Set by the syncer once an fsync fails; the writer then refuses every append.
    failed: Arc<AtomicBool>,
}

fn spawn_sink<S: Sink>(mut sink: S, behind: bool) -> io::Result<(JournalHandle, JoinHandle<()>)> {
    let syncer = if behind {
        Some(spawn_syncer(sink.syncer()?)?)
    } else {
        None
    };
    let (queue, appends) = mpsc::sync_channel(WRITER_QUEUE);
    let thread = thread::Builder::new()
        .name("journal-writer".to_owned())
        .spawn(move || run_writer(sink, &appends, syncer.as_ref()))?;
    Ok((JournalHandle { queue, behind }, thread))
}

/// Starts the thread that runs `sync` after each kick, until the writer goes. A failed fsync
/// leaves the file's state unknown, so it is never retried: the writer refuses every later
/// append, and the PEP fails closed.
fn spawn_syncer(mut sync: SyncFn) -> io::Result<Behind> {
    let (kick, kicks) = mpsc::sync_channel::<()>(1);
    let failed = Arc::new(AtomicBool::new(false));
    let latch = Arc::clone(&failed);
    thread::Builder::new()
        .name("journal-syncer".to_owned())
        .spawn(move || {
            while kicks.recv().is_ok() {
                if let Err(error) = sync() {
                    latch.store(true, Ordering::SeqCst);
                    drop(writeln!(
                        io::stderr().lock(),
                        "pep-sidecar: a journal fsync failed, refusing every later append; \
                         treat this run as stopped uncleanly: {error}"
                    ));
                    return;
                }
            }
        })?;
    Ok(Behind { kick, failed })
}

/// Why the writer refuses appends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusing {
    /// It writes them.
    No,
    /// A write or an fsync failed.
    Failed,
    /// The clean stop's record has been written.
    Closed,
}

/// Writes every append waiting together in one write and at most one fsync, then answers
/// them all, and kicks the syncer after a write that did not fsync. After an error, every
/// later append gets [`JournalError::Failed`]; after the clean stop's record,
/// [`JournalError::Stopped`].
fn run_writer<S: Sink>(mut sink: S, appends: &Receiver<Append>, behind: Option<&Behind>) {
    let mut refusing = Refusing::No;
    while let Ok(first) = appends.recv() {
        let mut batch = vec![first];
        batch.extend(appends.try_iter());
        // Nothing is written after the clean stop's record.
        let after = match batch.iter().position(|append| append.last) {
            Some(at) => batch.split_off(at.checked_add(1).unwrap_or(at)),
            None => Vec::new(),
        };
        if behind.is_some_and(|behind| behind.failed.load(Ordering::SeqCst))
            && refusing == Refusing::No
        {
            refusing = Refusing::Failed;
        }
        let sync = batch.iter().any(|append| append.sync);
        let result = match refusing {
            Refusing::No => {
                let bytes: Vec<u8> = batch
                    .iter()
                    .flat_map(|append| append.lines.iter().copied())
                    .collect();
                sink.write_batch(&bytes, sync).map_err(JournalError::Io)
            }
            Refusing::Failed => Err(JournalError::Failed),
            Refusing::Closed => Err(JournalError::Stopped),
        };
        match &result {
            Ok(()) => {
                if !sync && let Some(behind) = behind {
                    // A full channel already holds a kick, whose fsync starts after this write.
                    let _ = behind.kick.try_send(());
                }
                if batch.iter().any(|append| append.last) {
                    refusing = Refusing::Closed;
                }
            }
            Err(error) if refusing == Refusing::No => {
                // Once: the PEP keeps running, refusing what needs the journal, so say why.
                drop(writeln!(
                    io::stderr().lock(),
                    "pep-sidecar: the journal failed, refusing every later append: {error}"
                ));
                refusing = Refusing::Failed;
            }
            Err(_) => {}
        }
        let answer = |ok: bool| match (ok, refusing) {
            (true, _) => Ok(()),
            (false, Refusing::Closed) => Err(JournalError::Stopped),
            (false, _) => Err(JournalError::Failed),
        };
        for append in batch {
            // A caller that stopped waiting, or never did, has nothing to learn.
            if let Some(done) = append.done {
                drop(done.send(answer(result.is_ok())));
            }
        }
        for append in after {
            if let Some(done) = append.done {
                drop(done.send(answer(false)));
            }
        }
    }
}

/// The journal-backed [`LabelStore`] (R1): each call's entries are applied, which checks the
/// store's capacity, and then go in one `taint` record, written ahead of the call
/// ([`JournalHandle::write_ahead`]), which `record_all` waits for. So a replay can never
/// overflow the store, and a failed write or fsync leaves only extra taint in memory, which
/// fails closed; the journal then refuses everything else anyway.
#[derive(Debug)]
pub struct JournaledLabels {
    inner: InMemoryLabelStore,
    journal: JournalHandle,
}

impl JournaledLabels {
    /// A store of `capacity` entries, loaded with the replayed `taint` rebuilt against
    /// `stores`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CapacityExceeded`] if the replayed taint no longer fits.
    pub fn restore(
        capacity: usize,
        journal: JournalHandle,
        taint: &[(Vec<JournaledIndex>, LabelEntry)],
        stores: &BTreeMap<String, KeyPolicy>,
    ) -> Result<Arc<Self>, StoreError> {
        let inner = InMemoryLabelStore::with_capacity(capacity);
        for (indexes, entry) in taint {
            let rebuilt: Vec<TaintIndex> = indexes
                .iter()
                .filter_map(|index| index.rebuild(stores))
                .collect();
            inner.record_all(&rebuilt, *entry)?;
        }
        Ok(Arc::new(Self { inner, journal }))
    }
}

impl LabelStore for JournaledLabels {
    fn record_all(&self, indexes: &[TaintIndex], entry: LabelEntry) -> Result<(), StoreError> {
        if indexes.is_empty() {
            // Nothing to taint, so nothing to make durable: reads pay no fsync.
            return Ok(());
        }
        self.inner.record_all(indexes, entry)?;
        let record = Record::Taint {
            writer: entry.writer_episode,
            label: entry.label,
            indexes: indexes.iter().map(JournaledIndex::from).collect(),
        };
        self.journal
            .write_ahead(&[record])
            .map_err(|_| StoreError::Unavailable)
    }

    fn lookup(&self, index: &TaintIndex) -> Result<Option<Label>, StoreError> {
        self.inner.lookup(index)
    }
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
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!("pep-journal-{}-{n}", std::process::id()));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
            Self { path }
        }

        fn journal(&self) -> PathBuf {
            self.path.join("journal.jsonl")
        }

        fn lock(&self) -> PathBuf {
            self.path.join("journal.lock")
        }

        fn open(&self) -> Result<(Journal, Vec<Record>), JournalError> {
            Journal::open(&self.journal(), &self.lock())
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.path));
        }
    }

    const EID: u128 = 0x0192_7a3c_0000_0000_0000_0000_0000_0001;
    const OTHER: u128 = 0x0192_7a3c_0000_0000_0000_0000_0000_0002;

    fn reserve(eid: u128, rid: u64, intent: &str, entity: &str, amount_minor: u64) -> Record {
        Record::Reserve {
            intent: intent.to_owned(),
            eid,
            rid,
            entity: entity.to_owned(),
            amount_minor,
            currency: "USD".to_owned(),
            action_digest: "sha-256:j3XfycsYi2G8jSVocXUTiPN2JWbcwQfOK1L4pLAdI1E".to_owned(),
            idempotency_key: "pep-key".to_owned(),
        }
    }

    const fn forwarded(eid: u128, rid: u64) -> Record {
        Record::Forwarded { eid, rid }
    }

    const fn outcome(eid: u128, rid: u64, result: OutcomeKind) -> Record {
        Record::Outcome { eid, rid, result }
    }

    fn stores() -> BTreeMap<String, KeyPolicy> {
        BTreeMap::from([(
            "notes://agent".to_owned(),
            KeyPolicy {
                case_insensitive: false,
            },
        )])
    }

    fn location(key: &str) -> TaintIndex {
        TaintIndex::Location(StoreKey::new("notes://agent", key, &stores()).unwrap())
    }

    fn content() -> TaintIndex {
        TaintIndex::Content(
            ContentDigest::of(&JcsValue::string(
                "a value long enough to be content-indexed",
            ))
            .unwrap(),
        )
    }

    const SECRET_WRITE: Label = Label::new(Confidentiality::Secret, Integrity::UntrustedAgentWrite);

    fn every_kind() -> Vec<Record> {
        vec![
            reserve(EID, 1, "pay-invoices", "INV-1001", 30_000),
            forwarded(EID, 1),
            outcome(EID, 1, OutcomeKind::Executed),
            outcome(EID, 2, OutcomeKind::Refused),
            outcome(EID, 3, OutcomeKind::Unknown),
            outcome(EID, 4, OutcomeKind::Released),
            Record::Taint {
                writer: EID,
                label: SECRET_WRITE,
                indexes: vec![
                    JournaledIndex::from(&location("k1")),
                    JournaledIndex::from(&TaintIndex::Below(
                        StoreKey::new("notes://agent", "a", &stores()).unwrap(),
                    )),
                    JournaledIndex::from(&content()),
                ],
            },
            Record::Ratchet {
                intent: "pay-invoices".to_owned(),
                conf: Confidentiality::Confidential,
            },
            Record::Quarantine {
                server_id: "a".to_owned(),
                lockfile_digest: "sha-256:lock".to_owned(),
            },
            boot(KERNEL_A),
            stopped(KERNEL_A),
            Record::Resumed {
                previous: KERNEL_B.to_owned(),
            },
        ]
    }

    const KERNEL_A: &str = "0c7a3f6e-1b2d-4e5f-8a9b-0c1d2e3f4a5b";
    const KERNEL_B: &str = "9e8d7c6b-5a49-4382-a716-f5e4d3c2b1a0";
    const KERNEL_C: &str = "11111111-2222-4333-8444-555555555555";

    fn boot(boot_id: &str) -> Record {
        Record::Boot {
            boot_id: boot_id.to_owned(),
        }
    }

    fn stopped(boot_id: &str) -> Record {
        Record::Stopped {
            boot_id: boot_id.to_owned(),
        }
    }

    fn resumed(previous: &str) -> Record {
        Record::Resumed {
            previous: previous.to_owned(),
        }
    }

    #[test]
    fn records_round_trip_as_canonical_lines() {
        for record in every_kind() {
            let line = record.to_line().unwrap();
            assert_eq!(line.last(), Some(&b'\n'));
            let body = &line[..line.len() - 1];
            assert_eq!(jcs::canonicalize(body).unwrap(), body);
            assert_eq!(
                Record::parse(body),
                Some(record.clone()),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        assert_eq!(
            String::from_utf8(forwarded(EID, 7).to_line().unwrap()).unwrap(),
            format!(
                "{{\"eid\":\"{}\",\"rid\":7,\"type\":\"forwarded\"}}\n",
                encode_ulid(EID)
            )
        );
    }

    #[test]
    fn only_exact_records_parse() {
        let eid = encode_ulid(EID);
        for line in [
            format!(r#"{{"eid": "{eid}","rid":7,"type":"forwarded"}}"#),
            format!(r#"{{"eid":"{eid}","extra":1,"rid":7,"type":"forwarded"}}"#),
            format!(r#"{{"eid":"{eid}","type":"forwarded"}}"#),
            format!(
                r#"{{"eid":"{}","rid":7,"type":"forwarded"}}"#,
                eid.to_lowercase()
            ),
            format!(r#"{{"eid":"{eid}","rid":-7,"type":"forwarded"}}"#),
            format!(r#"{{"eid":"{eid}","rid":7,"type":"forward"}}"#),
            format!(r#"{{"eid":"{eid}","result":"lost","rid":7,"type":"outcome"}}"#),
            r#"{"conf":"top","intent":"i","type":"ratchet"}"#.to_owned(),
            format!(
                r#"{{"indexes":[{{"content":"sha-256:short"}}],"label":{{"conf":"secret","integ":"trusted"}},"type":"taint","writer":"{eid}"}}"#
            ),
            format!(
                r#"{{"indexes":[{{"content":"x","location":{{}}}}],"label":{{"conf":"secret","integ":"trusted"}},"type":"taint","writer":"{eid}"}}"#
            ),
            "[]".to_owned(),
            String::new(),
        ] {
            let parsed = Record::parse(line.as_bytes());
            // A content digest is checked when it is rebuilt, not when it is parsed.
            if line.contains("sha-256:short") {
                let Some(Record::Taint { indexes, .. }) = parsed else {
                    panic!("{line}");
                };
                assert_eq!(indexes[0].rebuild(&stores()), None);
                continue;
            }
            assert_eq!(parsed, None, "{line}");
        }
        assert!(matches!(
            reserve(EID, 1, "i", "e", 1 << 53).to_line(),
            Err(JournalError::Encoding)
        ));
    }

    #[test]
    fn the_largest_taint_record_reads_back() {
        // 4,096 indexes (the episode's label quota), each with a 1 KiB key: beyond the request
        // profile, within the journal's.
        let indexes: Vec<JournaledIndex> = (0..4096)
            .map(|n| JournaledIndex::Location {
                uri: "notes://agent".to_owned(),
                key: format!("{n:04}{}", "k".repeat(1020)),
            })
            .collect();
        let record = Record::Taint {
            writer: EID,
            label: SECRET_WRITE,
            indexes,
        };
        let line = record.to_line().unwrap();
        assert!(line.len() > jcs::MAX_REQUEST_BYTES);
        assert_eq!(Record::parse(&line[..line.len() - 1]), Some(record));
        let too_big = Record::Taint {
            writer: EID,
            label: SECRET_WRITE,
            indexes: vec![JournaledIndex::Content("x".repeat(MAX_LINE_BYTES)); 1],
        };
        assert!(matches!(too_big.to_line(), Err(JournalError::Encoding)));
    }

    fn ledger_of<'a>(replay: &'a Replay, intent: &str) -> &'a Ledger {
        replay.ledgers.get(intent).unwrap()
    }

    #[test]
    fn replay_counts_declines_but_not_refusals() {
        let records = vec![
            reserve(EID, 1, "pay", "INV-1", 100),
            forwarded(EID, 1),
            outcome(EID, 1, OutcomeKind::Declined),
            reserve(EID, 2, "pay", "INV-1", 100),
            forwarded(EID, 2),
            outcome(EID, 2, OutcomeKind::Refused),
        ];
        let replay = replay(&records).unwrap();
        let pay = ledger_of(&replay, "pay");
        assert_eq!((pay.calls, pay.declined), (2, 1));
        assert!(pay.entity_uses.is_empty(), "a decline gives its use back");
        let line = outcome(EID, 1, OutcomeKind::Declined).to_line().unwrap();
        assert_eq!(
            Record::parse(line.trim_ascii_end()).unwrap(),
            outcome(EID, 1, OutcomeKind::Declined)
        );
    }

    const fn reconciled(eid: u128, rid: u64, evidence: Evidence) -> Record {
        Record::Reconciled { eid, rid, evidence }
    }

    #[test]
    fn replay_applies_each_reconciliation() {
        /// What was reconciled, committed, declined, the uses of INV-1, and the latest result.
        type Case = (&'static [Evidence], u64, u32, Option<u32>, Reconciled);
        let cases: [Case; 3] = [
            (
                &[Evidence::OperatorWord],
                100,
                0,
                Some(1),
                Reconciled::Executed,
            ),
            (
                &[Evidence::ProviderVoided],
                0,
                1,
                None,
                Reconciled::NotExecuted,
            ),
            (
                &[Evidence::NeverDelivered, Evidence::ExecutionRecord],
                100,
                1,
                Some(1),
                Reconciled::Executed,
            ),
        ];
        for unknown in [false, true] {
            for (found, committed, declined, uses, result) in cases {
                let mut records = vec![reserve(EID, 1, "pay", "INV-1", 100), forwarded(EID, 1)];
                if unknown {
                    records.push(outcome(EID, 1, OutcomeKind::Unknown));
                }
                records.extend(found.iter().map(|&kind| reconciled(EID, 1, kind)));
                let replay = replay(&records).unwrap();
                let pay = ledger_of(&replay, "pay");
                assert_eq!(
                    (pay.committed_minor, pay.declined, pay.calls),
                    (committed, declined, 1),
                    "{found:?}"
                );
                assert_eq!(pay.entity_uses.get("INV-1").copied(), uses, "{found:?}");
                assert!(pay.unresolved.is_empty() && replay.unresolved.is_empty());
                let settled = &replay.settled[&(EID, 1)];
                assert_eq!((settled.intent.as_str(), settled.result), ("pay", result));
            }
        }
    }

    #[test]
    fn a_contradictory_reconciliation_stops_the_replay() {
        let paid = [reserve(EID, 1, "pay", "INV-1", 100), forwarded(EID, 1)];
        let cases: [&[Record]; 9] = [
            // No such payment; one never forwarded; ones the broker settled.
            &[reconciled(EID, 2, Evidence::OperatorWord)],
            &[
                reserve(EID, 2, "pay", "INV-2", 1),
                reconciled(EID, 2, Evidence::OperatorWord),
            ],
            &[
                outcome(EID, 1, OutcomeKind::Executed),
                reconciled(EID, 1, Evidence::ProviderVoided),
            ],
            &[
                outcome(EID, 1, OutcomeKind::Declined),
                reconciled(EID, 1, Evidence::ExecutionRecord),
            ],
            &[
                outcome(EID, 1, OutcomeKind::Refused),
                reconciled(EID, 1, Evidence::ExecutionRecord),
            ],
            // `executed` is final, and a repeat is never journaled.
            &[
                reconciled(EID, 1, Evidence::OperatorWord),
                reconciled(EID, 1, Evidence::ProviderVoided),
            ],
            &[
                reconciled(EID, 1, Evidence::OperatorWord),
                reconciled(EID, 1, Evidence::ExecutionRecord),
            ],
            &[
                reconciled(EID, 1, Evidence::ProviderVoided),
                reconciled(EID, 1, Evidence::ProviderDeclined),
            ],
            // An outcome after the operator ended it.
            &[
                reconciled(EID, 1, Evidence::ProviderVoided),
                outcome(EID, 1, OutcomeKind::Executed),
            ],
        ];
        for more in cases {
            let records = [&paid[..], more].concat();
            let line = records.len();
            assert!(
                matches!(replay(&records), Err(JournalError::Inconsistent { line: at }) if at == line),
                "{more:?}"
            );
        }
    }

    #[test]
    fn a_reconciled_line_carries_the_result_its_evidence_supports() {
        for evidence in Evidence::ALL {
            let record = reconciled(EID, 1, evidence);
            let line = record.to_line().unwrap();
            assert_eq!(Record::parse(line.trim_ascii_end()), Some(record));
        }
        let line = |evidence: &str, result: &str| {
            format!(
                r#"{{"eid":"{}","evidence":"{evidence}","result":"{result}","rid":1,"type":"reconciled"}}"#,
                encode_ulid(EID)
            )
        };
        assert!(Record::parse(line("operator_word", "executed").as_bytes()).is_some());
        // The operator's word never frees money, and there is no evidence of absence.
        assert!(Record::parse(line("operator_word", "not_executed").as_bytes()).is_none());
        assert!(Record::parse(line("provider_voided", "executed").as_bytes()).is_none());
        assert!(Record::parse(line("no_record", "not_executed").as_bytes()).is_none());
    }

    #[test]
    fn replay_rebuilds_each_ledger() {
        let records = vec![
            // Executed: committed, a call and a use.
            reserve(EID, 1, "pay", "INV-1", 100),
            forwarded(EID, 1),
            outcome(EID, 1, OutcomeKind::Executed),
            // Refused, released, and never forwarded: a call each, nothing else.
            reserve(EID, 2, "pay", "INV-2", 200),
            forwarded(EID, 2),
            outcome(EID, 2, OutcomeKind::Refused),
            reserve(EID, 3, "pay", "INV-3", 300),
            outcome(EID, 3, OutcomeKind::Released),
            reserve(EID, 4, "pay", "INV-4", 400),
            // Forwarded with no outcome, and unknown: unresolved.
            reserve(EID, 5, "pay", "INV-5", 500),
            forwarded(EID, 5),
            reserve(OTHER, 1, "other", "INV-6", 600),
            forwarded(OTHER, 1),
            outcome(OTHER, 1, OutcomeKind::Unknown),
            // Ratchet rises keep the highest.
            Record::Ratchet {
                intent: "pay".to_owned(),
                conf: Confidentiality::Confidential,
            },
            Record::Ratchet {
                intent: "pay".to_owned(),
                conf: Confidentiality::Internal,
            },
            Record::Quarantine {
                server_id: "a".to_owned(),
                lockfile_digest: "sha-256:lock".to_owned(),
            },
            Record::Taint {
                writer: EID,
                label: SECRET_WRITE,
                indexes: vec![JournaledIndex::from(&location("k1"))],
            },
        ];
        let replay = replay(&records).unwrap();
        let pay = ledger_of(&replay, "pay");
        assert_eq!(pay.committed_minor, 100);
        assert_eq!(pay.calls, 5);
        assert_eq!(
            pay.entity_uses,
            BTreeMap::from([("INV-1".to_owned(), 1), ("INV-5".to_owned(), 1)])
        );
        assert_eq!(
            pay.unresolved,
            BTreeMap::from([(
                (EID, 5),
                RestoredReservation {
                    entity: "INV-5".to_owned(),
                    amount_minor: 500,
                    currency: "USD".to_owned(),
                    idempotency_key: "pep-key".to_owned(),
                }
            )])
        );
        assert_eq!(pay.context_conf, Confidentiality::Confidential);
        let other = ledger_of(&replay, "other");
        assert_eq!(other.calls, 1);
        assert_eq!(other.committed_minor, 0);
        assert_eq!(
            other.unresolved.keys().copied().collect::<Vec<_>>(),
            vec![(OTHER, 1)]
        );
        assert_eq!(other.context_conf, Confidentiality::Public);
        // Unresolved entities block in every intent (RV4 #1).
        assert_eq!(
            replay.unresolved,
            BTreeSet::from(["INV-5".to_owned(), "INV-6".to_owned()])
        );
        assert_eq!(
            replay.quarantined,
            BTreeSet::from([("a".to_owned(), "sha-256:lock".to_owned())])
        );
        assert_eq!(replay.taint.len(), 1);
        assert_eq!(
            replay.taint[0].1,
            LabelEntry {
                label: SECRET_WRITE,
                writer_episode: EID
            }
        );
    }

    #[test]
    fn replay_refuses_inconsistent_histories() {
        let r = || reserve(EID, 1, "pay", "INV-1", 100);
        for (records, line) in [
            (vec![r(), r()], 2),
            (vec![forwarded(EID, 1)], 1),
            (vec![outcome(EID, 1, OutcomeKind::Executed)], 1),
            (vec![r(), forwarded(EID, 1), forwarded(EID, 1)], 3),
            (
                vec![
                    r(),
                    outcome(EID, 1, OutcomeKind::Released),
                    forwarded(EID, 1),
                ],
                3,
            ),
            (
                vec![
                    r(),
                    forwarded(EID, 1),
                    outcome(EID, 1, OutcomeKind::Released),
                ],
                3,
            ),
            (vec![r(), outcome(EID, 1, OutcomeKind::Executed)], 2),
            (vec![r(), outcome(EID, 1, OutcomeKind::Unknown)], 2),
            (
                vec![
                    r(),
                    forwarded(EID, 1),
                    outcome(EID, 1, OutcomeKind::Unknown),
                    outcome(EID, 1, OutcomeKind::Executed),
                ],
                4,
            ),
        ] {
            assert!(
                matches!(replay(&records), Err(JournalError::Inconsistent { line: found }) if found == line),
                "{records:?}"
            );
        }
    }

    #[test]
    fn open_creates_a_private_journal_and_reads_it_back() {
        let dir = TempDir::new();
        let (journal, records) = dir.open().unwrap();
        assert!(records.is_empty());
        let metadata = fs::metadata(dir.journal()).unwrap();
        assert_eq!(metadata.mode() & 0o7777, JOURNAL_MODE);
        let (handle, writer) = spawn_writer(journal).unwrap();
        handle.append(&every_kind()[..3]).unwrap();
        handle.commit(&every_kind()[3..]).unwrap();
        drop(handle);
        writer.join().unwrap();
        let (_journal, records) = dir.open().unwrap();
        assert_eq!(records, every_kind());
    }

    #[test]
    fn a_torn_tail_is_truncated_and_other_bad_lines_stop_boot() {
        let dir = TempDir::new();
        drop(dir.open().unwrap());
        let complete = forwarded(EID, 1).to_line().unwrap();
        let torn = &reserve(EID, 2, "pay", "INV-2", 1).to_line().unwrap()[..20];
        fs::write(dir.journal(), [complete.as_slice(), torn].concat()).unwrap();
        let (journal, records) = dir.open().unwrap();
        assert_eq!(records, vec![forwarded(EID, 1)]);
        assert_eq!(journal_text(&dir), complete);
        drop(journal);
        // A complete line that is not a record, or a blank line, stops the PEP.
        for (bytes, line) in [
            ([complete.as_slice(), b"{\"type\":\"nope\"}\n"].concat(), 2),
            (
                [complete.as_slice(), b"\n", complete.as_slice()].concat(),
                2,
            ),
            (b"\n".to_vec(), 1),
        ] {
            fs::write(dir.journal(), &bytes).unwrap();
            assert!(
                matches!(dir.open(), Err(JournalError::Malformed { line: found }) if found == line),
                "{:?}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }

    #[test]
    fn a_second_instance_is_locked_out() {
        let dir = TempDir::new();
        let first = dir.open().unwrap();
        assert!(matches!(
            dir.open(),
            Err(JournalError::Lock(PeerError::LockHeld))
        ));
        drop(first);
        assert!(dir.open().is_ok());
    }

    #[test]
    fn unsafe_journal_files_are_refused() {
        let dir = TempDir::new();
        // A symlink.
        let target = dir.path.join("elsewhere");
        fs::write(&target, b"").unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, dir.journal()).unwrap();
        assert!(matches!(dir.open(), Err(JournalError::UnsafeFile)));
        fs::remove_file(dir.journal()).unwrap();
        // A second link.
        fs::hard_link(&target, dir.journal()).unwrap();
        assert!(matches!(dir.open(), Err(JournalError::UnsafeFile)));
        fs::remove_file(&target).unwrap();
        // Another mode.
        fs::set_permissions(dir.journal(), Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(dir.open(), Err(JournalError::UnsafeFile)));
        fs::set_permissions(dir.journal(), Permissions::from_mode(0o600)).unwrap();
        assert!(dir.open().is_ok());
    }

    #[test]
    fn appends_from_many_threads_keep_their_order() {
        let dir = TempDir::new();
        let (journal, _) = dir.open().unwrap();
        let (handle, writer) = spawn_writer(journal).unwrap();
        let threads: Vec<_> = (0..8u128)
            .map(|worker| {
                let handle = handle.clone();
                thread::spawn(move || {
                    for rid in 1..=50u64 {
                        let record = reserve(EID + worker, rid, "pay", "INV-1", rid);
                        if rid % 2 == 0 {
                            handle.commit(&[record]).unwrap();
                        } else {
                            handle.append(&[record]).unwrap();
                        }
                    }
                })
            })
            .collect();
        for worker in threads {
            worker.join().unwrap();
        }
        drop(handle);
        writer.join().unwrap();
        let (_journal, records) = dir.open().unwrap();
        assert_eq!(records.len(), 400);
        for worker in 0..8u128 {
            let rids: Vec<u64> = records
                .iter()
                .filter_map(|record| match record {
                    Record::Reserve { eid, rid, .. } if *eid == EID + worker => Some(*rid),
                    _ => None,
                })
                .collect();
            assert_eq!(rids, (1..=50).collect::<Vec<_>>());
        }
    }

    #[test]
    fn a_failed_write_fails_every_later_append() {
        let dir = TempDir::new();
        let (mut journal, _) = dir.open().unwrap();
        // A read-only handle: the next write fails.
        journal.file = File::open(dir.journal()).unwrap();
        let (handle, writer) = spawn_writer(journal).unwrap();
        assert!(matches!(
            handle.commit(&[forwarded(EID, 1)]),
            Err(JournalError::Failed)
        ));
        assert!(matches!(
            handle.append(&[forwarded(EID, 2)]),
            Err(JournalError::Failed)
        ));
        drop(handle);
        writer.join().unwrap();
        assert!(journal_text(&dir).is_empty());
    }

    /// Fails its first batch, then accepts every other.
    struct FailsOnce {
        calls: Arc<Mutex<Vec<(usize, bool)>>>,
    }

    impl Sink for FailsOnce {
        fn write_batch(&mut self, bytes: &[u8], sync: bool) -> io::Result<()> {
            let mut calls = self
                .calls
                .lock()
                .map_err(|_| io::Error::other("poisoned"))?;
            calls.push((bytes.len(), sync));
            if calls.len() == 1 {
                Err(io::Error::other("injected"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn the_writer_never_recovers_from_a_failure() {
        // After a failed fsync the file's state is unknown, so a sink that would accept the
        // next write must not get it.
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (handle, writer) = spawn_sink(
            FailsOnce {
                calls: calls.clone(),
            },
            false,
        )
        .unwrap();
        assert!(matches!(
            handle.commit(&[forwarded(EID, 1)]),
            Err(JournalError::Failed)
        ));
        assert!(matches!(
            handle.commit(&[forwarded(EID, 2)]),
            Err(JournalError::Failed)
        ));
        drop(handle);
        writer.join().unwrap();
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].1, "a commit asks for an fsync");
    }

    fn labels(
        dir: &TempDir,
        capacity: usize,
    ) -> (Arc<JournaledLabels>, JournalHandle, JoinHandle<()>) {
        let (journal, records) = dir.open().unwrap();
        let replayed = replay(&records).unwrap();
        let (handle, writer) = spawn_writer(journal).unwrap();
        let store =
            JournaledLabels::restore(capacity, handle.clone(), &replayed.taint, &stores()).unwrap();
        (store, handle, writer)
    }

    #[test]
    fn journaled_taint_survives_a_restart() {
        let dir = TempDir::new();
        let (store, handle, writer) = labels(&dir, 10);
        let entry = LabelEntry {
            label: SECRET_WRITE,
            writer_episode: EID,
        };
        store
            .record_all(&[location("k1"), content()], entry)
            .unwrap();
        // A call with nothing to taint writes nothing.
        store.record_all(&[], entry).unwrap();
        drop((store, handle));
        writer.join().unwrap();
        assert_eq!(
            journal_text(&dir)
                .split_inclusive(|&byte| byte == b'\n')
                .count(),
            1
        );
        let (store, handle, writer) = labels(&dir, 10);
        assert_eq!(store.lookup(&location("k1")).unwrap(), Some(SECRET_WRITE));
        assert_eq!(store.lookup(&content()).unwrap(), Some(SECRET_WRITE));
        assert_eq!(store.lookup(&location("k2")).unwrap(), None);
        drop((store, handle));
        writer.join().unwrap();
    }

    #[test]
    fn capacity_is_checked_before_the_append() {
        let dir = TempDir::new();
        let (store, handle, writer) = labels(&dir, 1);
        let entry = LabelEntry {
            label: SECRET_WRITE,
            writer_episode: EID,
        };
        assert_eq!(
            store.record_all(&[location("k1"), location("k2")], entry),
            Err(StoreError::CapacityExceeded)
        );
        assert_eq!(store.lookup(&location("k1")).unwrap(), None);
        drop((store, handle));
        writer.join().unwrap();
        assert!(journal_text(&dir).is_empty());
    }

    /// The journal's records as text: everything before the zero-filled space.
    fn journal_text(dir: &TempDir) -> Vec<u8> {
        let bytes = fs::read(dir.journal()).unwrap();
        let used = bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(bytes.len());
        bytes[..used].to_vec()
    }

    #[test]
    fn syncing_behind_the_journal_grows_without_an_fsync_in_the_way() {
        let dir = TempDir::new();
        let (journal, _) = dir.open().unwrap();
        let (handle, writer) = spawn_writer_syncing_behind(journal).unwrap();
        let line_bytes = forwarded(EID, 1).to_line().unwrap().len();
        let count = PREALLOCATED_BYTES / u64::try_from(line_bytes).unwrap() * 2;
        for rid in 1..=count {
            handle
                .enqueue(&[reserve(EID, rid, "pay", "INV-1", 100)])
                .ok();
            handle.write_ahead(&[forwarded(EID, rid)]).unwrap();
        }
        handle.close(&stopped(KERNEL_A)).unwrap();
        drop(handle);
        writer.join().unwrap();
        let (_, records) = dir.open().unwrap();
        // Every forward and the stop are there, in order, past two growths.
        let forwards = records
            .iter()
            .filter(|record| matches!(record, Record::Forwarded { .. }))
            .count();
        assert_eq!(forwards, usize::try_from(count).unwrap());
        assert_eq!(records.last(), Some(&stopped(KERNEL_A)));
    }

    #[test]
    fn a_failed_fsync_leaves_a_private_marker_beside_the_journal() {
        let dir = TempDir::new();
        let marker = unsynced_marker(&dir.journal());
        assert_eq!(marker, dir.path.join("journal.jsonl.unsynced"));
        mark_unsynced(&marker);
        let metadata = fs::symlink_metadata(&marker).unwrap();
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.mode() & 0o7777, JOURNAL_MODE);
        // A second failure leaves it as it is.
        mark_unsynced(&marker);
        assert!(fs::symlink_metadata(&marker).unwrap().file_type().is_file());
    }

    #[test]
    fn the_journal_grows_and_a_new_boot_writes_where_it_ended() {
        let dir = TempDir::new();
        let (journal, _) = dir.open().unwrap();
        let (handle, writer) = spawn_writer(journal).unwrap();
        // Past the space the first boot set aside.
        let line_bytes = reserve(EID, 1, "pay", "INV-1", 100)
            .to_line()
            .unwrap()
            .len();
        let count = PREALLOCATED_BYTES / u64::try_from(line_bytes).unwrap() * 3;
        // `append` waits for the writer. This many `enqueue`s in a row can outrun it, and a full
        // queue refuses them, which is what it is for.
        for rid in 1..=count {
            handle
                .append(&[reserve(EID, rid, "pay", "INV-1", 100)])
                .unwrap();
        }
        handle.commit(&[]).unwrap();
        drop(handle);
        writer.join().unwrap();
        let (journal, records) = dir.open().unwrap();
        assert_eq!(records.len(), usize::try_from(count).unwrap());
        // The next boot goes on from the last record, not from the end of the file.
        let (handle, writer) = spawn_writer(journal).unwrap();
        handle
            .commit(&[reserve(EID, count + 1, "pay", "INV-1", 100)])
            .unwrap();
        drop(handle);
        writer.join().unwrap();
        let (_, records) = dir.open().unwrap();
        assert_eq!(records.len(), usize::try_from(count).unwrap() + 1);
    }

    #[test]
    fn a_tear_in_the_zero_filled_space_is_a_torn_tail() {
        let complete = reserve(EID, 1, "pay", "INV-1", 1).to_line().unwrap();
        let later = reserve(EID, 2, "pay", "INV-2", 1).to_line().unwrap();
        let dir = TempDir::new();
        drop(dir.open().unwrap());
        // Half a line, then only zeros: an append whose write never completed.
        fs::write(
            dir.journal(),
            [complete.as_slice(), &later[..20], &[0; 64]].concat(),
        )
        .unwrap();
        let (journal, records) = dir.open().unwrap();
        assert_eq!(records, [reserve(EID, 1, "pay", "INV-1", 1)]);
        assert_eq!(journal_text(&dir), complete);
        // A torn tail keeps nothing aside and holds nothing.
        assert_eq!(journal.hole(), None);
        assert!(!unsynced_marker(&dir.journal()).exists());
    }

    #[test]
    fn a_hole_is_kept_aside_and_holds_episodes_until_resume() {
        // A page that never reached the disk reads as zeros, and a later one that did follows
        // it: under R1 (c) its `forwarded` record may be of a payment that went on.
        let first = reserve(EID, 1, "pay", "INV-1", 1000).to_line().unwrap();
        let lost = reserve(EID, 2, "pay", "INV-2", 2000).to_line().unwrap();
        let later = forwarded(EID, 2).to_line().unwrap();
        let found = [first.as_slice(), &vec![0u8; lost.len()], later.as_slice()].concat();
        let dir = TempDir::new();
        drop(dir.open().unwrap());
        fs::write(dir.journal(), &found).unwrap();
        let (journal, records) = dir.open().unwrap();
        // Only what precedes the hole replays, so the operator must look before `resume`.
        assert_eq!(records, [reserve(EID, 1, "pay", "INV-1", 1000)]);
        let kept = journal.hole().unwrap().to_path_buf();
        assert_eq!(kept, dir.path.join("journal.jsonl.hole-1"));
        assert_eq!(fs::read(&kept).unwrap(), found);
        let mode = fs::metadata(&kept).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0, "the copy is owner-only: {mode:o}");
        assert!(unsynced_marker(&dir.journal()).exists());
        drop(journal);
        // The live journal is whole again, so the next boot finds no new hole.
        assert_eq!(journal_text(&dir), first);
        let (journal, _) = dir.open().unwrap();
        assert_eq!(journal.hole(), None);
        drop(journal);
        // A second hole on a later boot gets its own copy, and the first is never touched.
        fs::write(dir.journal(), &found).unwrap();
        let (journal, _) = dir.open().unwrap();
        assert_eq!(
            journal.hole(),
            Some(dir.path.join("journal.jsonl.hole-2").as_path())
        );
        assert_eq!(fs::read(&kept).unwrap(), found);
    }

    #[test]
    fn a_hole_that_cannot_be_kept_stops_boot_with_the_journal_untouched() {
        let first = reserve(EID, 1, "pay", "INV-1", 1000).to_line().unwrap();
        let later = forwarded(EID, 1).to_line().unwrap();
        let found = [first.as_slice(), &[0u8; 32], later.as_slice()].concat();
        let dir = TempDir::new();
        drop(dir.open().unwrap());
        fs::write(dir.journal(), &found).unwrap();
        // Every copy name is taken, by a directory, which a copy cannot replace.
        for number in 1..=MAX_HOLE_COPIES {
            fs::create_dir(dir.path.join(format!("journal.jsonl.hole-{number}"))).unwrap();
        }
        assert!(matches!(dir.open(), Err(JournalError::Io(_))));
        assert_eq!(fs::read(dir.journal()).unwrap(), found);
    }

    #[test]
    fn what_is_queued_lands_before_a_later_commit() {
        let dir = TempDir::new();
        let (journal, _) = dir.open().unwrap();
        let (handle, writer) = spawn_writer(journal).unwrap();
        handle
            .enqueue(&[reserve(EID, 1, "pay", "INV-1", 100)])
            .unwrap();
        handle.commit(&[forwarded(EID, 1)]).unwrap();
        handle
            .enqueue(&[outcome(EID, 1, OutcomeKind::Executed)])
            .unwrap();
        drop(handle);
        writer.join().unwrap();
        let (_, records) = dir.open().unwrap();
        assert_eq!(
            records,
            [
                reserve(EID, 1, "pay", "INV-1", 100),
                forwarded(EID, 1),
                outcome(EID, 1, OutcomeKind::Executed)
            ]
        );
    }

    #[test]
    fn a_failed_write_nobody_waited_for_stops_the_next_commit() {
        let dir = TempDir::new();
        let (mut journal, _) = dir.open().unwrap();
        journal.file = File::open(dir.journal()).unwrap();
        let (handle, writer) = spawn_writer(journal).unwrap();
        handle
            .enqueue(&[reserve(EID, 1, "pay", "INV-1", 100)])
            .unwrap();
        assert!(matches!(
            handle.commit(&[forwarded(EID, 1)]),
            Err(JournalError::Failed)
        ));
        drop(handle);
        writer.join().unwrap();
    }

    #[test]
    fn a_journal_that_failed_refuses_taint() {
        let dir = TempDir::new();
        let (mut journal, _) = dir.open().unwrap();
        journal.file = File::open(dir.journal()).unwrap();
        let (handle, writer) = spawn_writer(journal).unwrap();
        let store = JournaledLabels::restore(10, handle.clone(), &[], &stores()).unwrap();
        let entry = LabelEntry {
            label: SECRET_WRITE,
            writer_episode: EID,
        };
        assert_eq!(
            store.record_all(&[location("k1")], entry),
            Err(StoreError::Unavailable)
        );
        // The entry was applied first, so writers can share an fsync. Extra taint fails closed,
        // and the failed journal now refuses everything else.
        assert_eq!(store.lookup(&location("k1")).unwrap(), Some(SECRET_WRITE));
        drop((store, handle));
        writer.join().unwrap();
    }

    #[test]
    fn taint_for_an_unpinned_store_is_skipped_at_replay() {
        let entry = LabelEntry {
            label: SECRET_WRITE,
            writer_episode: EID,
        };
        let gone = JournaledIndex::Location {
            uri: "files://gone".to_owned(),
            key: "k".to_owned(),
        };
        let kept = JournaledIndex::from(&location("k1"));
        assert_eq!(gone.rebuild(&stores()), None);
        let dir = TempDir::new();
        let (journal, _) = dir.open().unwrap();
        let (handle, writer) = spawn_writer(journal).unwrap();
        let store =
            JournaledLabels::restore(1, handle.clone(), &[(vec![gone, kept], entry)], &stores())
                .unwrap();
        assert_eq!(store.lookup(&location("k1")).unwrap(), Some(SECRET_WRITE));
        drop((store, handle));
        writer.join().unwrap();
    }

    #[test]
    fn a_run_is_lost_only_if_its_kernel_went_without_a_clean_stop() {
        let work = || forwarded(EID, 1);
        let unclean = |records: &[Record], now: Option<&str>| unclean_stop(records, now);
        // No runs recorded: a journal from before boot records fsynced every forward.
        assert_eq!(unclean(&[], Some(KERNEL_A)), None);
        assert_eq!(unclean(&[work()], Some(KERNEL_A)), None);
        assert_eq!(unclean(&[work()], None), None);
        // The same kernel: the page cache kept every write.
        assert_eq!(unclean(&[boot(KERNEL_A), work()], Some(KERNEL_A)), None);
        // Another kernel, no clean stop: the last writes may be gone.
        assert_eq!(
            unclean(&[boot(KERNEL_A), work()], Some(KERNEL_B)),
            Some(KERNEL_A.to_owned())
        );
        // A clean stop fsynced everything before it.
        assert_eq!(
            unclean(&[boot(KERNEL_A), work(), stopped(KERNEL_A)], Some(KERNEL_B)),
            None
        );
        // A record after the stop reopens the run; a stop names its own kernel.
        assert_eq!(
            unclean(&[boot(KERNEL_A), stopped(KERNEL_A), work()], Some(KERNEL_B)),
            Some(KERNEL_A.to_owned())
        );
        assert_eq!(
            unclean(&[boot(KERNEL_A), work(), stopped(KERNEL_B)], Some(KERNEL_B)),
            Some(KERNEL_A.to_owned())
        );
        // The hold survives later runs, on any kernel, until a resume.
        let held = [boot(KERNEL_A), work(), boot(KERNEL_B)];
        assert_eq!(unclean(&held, Some(KERNEL_B)), Some(KERNEL_A.to_owned()));
        let stopped_too = [boot(KERNEL_A), work(), boot(KERNEL_B), stopped(KERNEL_B)];
        assert_eq!(
            unclean(&stopped_too, Some(KERNEL_C)),
            Some(KERNEL_A.to_owned())
        );
        let resumed_then = [boot(KERNEL_A), work(), boot(KERNEL_B), resumed(KERNEL_A)];
        assert_eq!(unclean(&resumed_then, Some(KERNEL_B)), None);
        // After the resume the new run is judged on its own end.
        assert_eq!(
            unclean(&resumed_then, Some(KERNEL_C)),
            Some(KERNEL_B.to_owned())
        );
        let mut clean_end = resumed_then.to_vec();
        clean_end.push(stopped(KERNEL_B));
        assert_eq!(unclean(&clean_end, Some(KERNEL_C)), None);
        // Without this kernel's boot id, only a clean stop is safe.
        assert_eq!(
            unclean(&[boot(KERNEL_A), work()], None),
            Some(KERNEL_A.to_owned())
        );
        assert_eq!(unclean(&[boot(KERNEL_A), stopped(KERNEL_A)], None), None);
    }

    #[test]
    fn the_kernel_boot_id_is_a_uuid_when_there_is_one() {
        if let Some(id) = boot_id() {
            assert_eq!(id.len(), 36);
            assert_eq!(boot_id(), Some(id));
        } else {
            assert!(!Path::new(BOOT_ID_PATH).exists());
        }
    }

    /// Records each batch and each fsync of the syncer, which can be made to fail.
    struct Watched {
        batches: Batches,
        syncs: Arc<AtomicUsize>,
        sync_fails: bool,
    }

    impl Sink for Watched {
        fn write_batch(&mut self, bytes: &[u8], sync: bool) -> io::Result<()> {
            self.batches
                .lock()
                .map_err(|_| io::Error::other("poisoned"))?
                .push((bytes.len(), sync));
            Ok(())
        }

        fn syncer(&mut self) -> io::Result<SyncFn> {
            let syncs = Arc::clone(&self.syncs);
            let fails = self.sync_fails;
            Ok(Box::new(move || {
                syncs.fetch_add(1, Ordering::SeqCst);
                if fails {
                    Err(io::Error::other("injected"))
                } else {
                    Ok(())
                }
            }))
        }
    }

    /// Each batch's length and whether it fsynced.
    type Batches = Arc<Mutex<Vec<(usize, bool)>>>;

    fn watched(sync_fails: bool) -> (Watched, Batches, Arc<AtomicUsize>) {
        let batches = Arc::new(Mutex::new(Vec::new()));
        let syncs = Arc::new(AtomicUsize::new(0));
        let sink = Watched {
            batches: Arc::clone(&batches),
            syncs: Arc::clone(&syncs),
            sync_fails,
        };
        (sink, batches, syncs)
    }

    fn eventually(what: &str, done: impl Fn() -> bool) {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !done() {
            assert!(std::time::Instant::now() < until, "{what} never happened");
            thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn a_write_ahead_goes_on_once_written_and_is_fsynced_behind() {
        let (sink, batches, syncs) = watched(false);
        let (handle, writer) = spawn_sink(sink, true).unwrap();
        handle.write_ahead(&[forwarded(EID, 1)]).unwrap();
        // Written without an fsync of its own...
        assert!(!batches.lock().unwrap()[0].1);
        // ...and fsynced right behind.
        eventually("the fsync behind", || syncs.load(Ordering::SeqCst) >= 1);
        // A commit still fsyncs before it returns.
        handle
            .commit(&[Record::Ratchet {
                intent: "i".to_owned(),
                conf: Confidentiality::Confidential,
            }])
            .unwrap();
        assert!(batches.lock().unwrap().last().unwrap().1);
        drop(handle);
        writer.join().unwrap();
    }

    #[test]
    fn without_syncing_behind_a_write_ahead_waits_for_its_fsync() {
        let (sink, batches, syncs) = watched(false);
        let (handle, writer) = spawn_sink(sink, false).unwrap();
        handle.write_ahead(&[forwarded(EID, 1)]).unwrap();
        assert_eq!(
            *batches.lock().unwrap(),
            [(forwarded(EID, 1).to_line().unwrap().len(), true)]
        );
        drop(handle);
        writer.join().unwrap();
        assert_eq!(syncs.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_failed_fsync_behind_fails_every_later_append() {
        let (sink, _batches, syncs) = watched(true);
        let (handle, writer) = spawn_sink(sink, true).unwrap();
        // The record was written, so its call may have gone on; nothing after it is accepted.
        handle.write_ahead(&[forwarded(EID, 1)]).unwrap();
        eventually("the failed fsync", || syncs.load(Ordering::SeqCst) >= 1);
        eventually("the refusal", || {
            matches!(
                handle.append(&[forwarded(EID, 2)]),
                Err(JournalError::Failed)
            )
        });
        assert!(matches!(
            handle.write_ahead(&[forwarded(EID, 3)]),
            Err(JournalError::Failed)
        ));
        drop(handle);
        writer.join().unwrap();
    }

    #[test]
    fn a_sink_that_cannot_sync_behind_is_refused() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        assert!(spawn_sink(FailsOnce { calls }, true).is_err());
    }

    #[test]
    fn a_clean_stop_is_the_last_record_on_disk() {
        let dir = TempDir::new();
        let (journal, _) = dir.open().unwrap();
        let (handle, writer) = spawn_writer_syncing_behind(journal).unwrap();
        handle.commit(&[boot(KERNEL_A)]).unwrap();
        handle
            .enqueue(&[reserve(EID, 1, "pay", "INV-1", 100)])
            .unwrap();
        handle.write_ahead(&[forwarded(EID, 1)]).unwrap();
        handle.close(&stopped(KERNEL_A)).unwrap();
        // After the stop, nothing more is written.
        assert!(matches!(
            handle.write_ahead(&[forwarded(EID, 2)]),
            Err(JournalError::Stopped)
        ));
        assert!(matches!(
            handle.enqueue(&[outcome(EID, 1, OutcomeKind::Executed)]),
            Ok(())
        ));
        drop(handle);
        writer.join().unwrap();
        let (_, records) = dir.open().unwrap();
        assert_eq!(
            records,
            [
                boot(KERNEL_A),
                reserve(EID, 1, "pay", "INV-1", 100),
                forwarded(EID, 1),
                stopped(KERNEL_A)
            ]
        );
        // So a next run on another kernel starts at once.
        assert_eq!(unclean_stop(&records, Some(KERNEL_B)), None);
        assert!(replay(&records).unwrap().unresolved.contains("INV-1"));
    }

    #[test]
    fn appends_in_the_clean_stops_batch_after_it_are_refused() {
        let (sink, batches, _) = watched(false);
        let append = |record: &Record, sync: bool, last: bool| {
            let (done, answer) = mpsc::sync_channel(1);
            let lines = record.to_line().unwrap();
            (
                Append {
                    lines,
                    sync,
                    last,
                    done: Some(done),
                },
                answer,
            )
        };
        // Queued before the writer runs, so all three arrive in one batch.
        let (queue, appends) = mpsc::sync_channel(8);
        let (before, before_answer) = append(&forwarded(EID, 1), false, false);
        let (stop, stop_answer) = append(&stopped(KERNEL_A), true, true);
        let (after, after_answer) = append(&forwarded(EID, 2), false, false);
        for item in [before, stop, after] {
            queue.send(item).unwrap();
        }
        drop(queue);
        run_writer(sink, &appends, None);
        assert!(before_answer.recv().unwrap().is_ok());
        assert!(stop_answer.recv().unwrap().is_ok());
        assert!(matches!(
            after_answer.recv().unwrap(),
            Err(JournalError::Stopped)
        ));
        let stop_bytes =
            forwarded(EID, 1).to_line().unwrap().len() + stopped(KERNEL_A).to_line().unwrap().len();
        assert_eq!(*batches.lock().unwrap(), [(stop_bytes, true)]);
    }
}
