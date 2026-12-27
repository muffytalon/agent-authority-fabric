//! Control-socket messages (H1, E1).
//!
//! The control socket speaks the same HTTP subset as the agent socket ([`crate::http`]), one
//! JSON request per connection, to one peer: the operator (uid and gid 20004 in Compose,
//! checked by [`crate::peercred::require_peer`]). Each request names its `call`:
//!
//! | `call` | Members | Result |
//! |---|---|---|
//! | `start_episode` | `intent` | `eid`, `episode_token`, `exp` |
//! | `end_episode` | `eid` | `{}` |
//! | `trusted_input` | `eid`, `input_id`, `value`, `conf` | `{}` |
//! | `pending` | — | `approvals`: `eid`, `rid`, `tool`, `arguments`, `action_digest`, `amount_minor` |
//! | `approve`, `decline` | `eid`, `rid`, `action_digest`, `amount_minor` | `{}` |
//! | `resume` | — | `{}` |
//! | `unresolved` | — | `payments`: `intent`, `eid`, `rid`, `entity`, `amount_minor`, `currency`, `idempotency_key`; `busy`: the intents not listed |
//! | `reconcile` | `eid`, `rid`, `idempotency_key`, `amount_minor`, `result`, `evidence` | `{}` |
//!
//! `reconcile` ends one unresolved payment (F-10). `evidence` says what the operator found by its
//! F-07 key, and must support `result` ([`Evidence::result`]):
//!
//! | `evidence` | `result` |
//! |---|---|
//! | `execution_record`: any record says it executed | `executed` |
//! | `operator_word`: only the operator's word | `executed` |
//! | `provider_declined`, `provider_voided`: the provider's final negative record | `not_executed` |
//! | `never_delivered`: the broker's last line is `rejected`, and the provider has no execution | `not_executed` |
//!
//! With no record, a pending payment or no answer, the payment stays unresolved.
//!
//! A reply is `{"result": …}`, or `{"error": code}` with one of [`ControlError`]'s codes. The
//! operator is trusted, so errors say what went wrong; the agent never sees them.

use crate::config::{Fields, LoadError};
use crate::engine::{Confidentiality, RestoredReservation, decode_ulid, encode_ulid};
use crate::http::Status;
use crate::jcs::{self, JcsValue, ObjectWriter};
use crate::journal::Evidence;

/// The control socket's request target.
pub const CONTROL_ENDPOINT: &str = "/control";

/// An approval or a decline: everything is matched against the `AwaitingStepUp` reservation
/// before [`crate::engine::PepEngine::approve_step_up`], which takes only the rid (H1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The episode.
    pub eid: u128,
    /// The reservation.
    pub rid: u64,
    /// The payment's `action_digest`.
    pub action_digest: String,
    /// The reserved amount in minor units.
    pub amount_minor: u64,
}

/// The operator's finding on one unresolved payment: the key and the amount must match the
/// journaled reservation, so it cannot end a payment the operator did not look up (F-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciliation {
    /// The payment's original episode.
    pub eid: u128,
    /// The reservation.
    pub rid: u64,
    /// The payment's F-07 idempotency key.
    pub idempotency_key: String,
    /// The reserved amount in minor units.
    pub amount_minor: u64,
    /// What the operator found, which implies the result.
    pub evidence: Evidence,
}

/// One control request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlRequest {
    /// Start an episode of the named intent (E1).
    StartEpisode {
        /// The intent's config name.
        intent: String,
    },
    /// End an episode (E1).
    EndEpisode {
        /// The episode.
        eid: u128,
    },
    /// Record a trusted input (F-13).
    TrustedInput {
        /// The episode.
        eid: u128,
        /// The input's id, unique in the episode.
        input_id: String,
        /// The value, as canonical JSON.
        value: Vec<u8>,
        /// Its confidentiality.
        conf: Confidentiality,
    },
    /// List the payments awaiting approval.
    Pending,
    /// Approve a payment awaiting step-up (F-15).
    Approve(Approval),
    /// Decline it.
    Decline(Approval),
    /// Resume after a run that may have lost its last journal records (R1): the operator has
    /// checked that run's payments against the provider's own records, by F-07 key, and its
    /// writes against the tools. The broker's log is not synced, so the same crash can lose its
    /// last lines, and a missing line proves nothing.
    Resume,
    /// List the unresolved payments of every idle intent (F-10).
    Unresolved,
    /// End an unresolved payment (F-10).
    Reconcile(Reconciliation),
}

/// Why a control request failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ControlError {
    /// The request is not a valid control request; the message says where.
    #[error("bad request: {0}")]
    BadRequest(String),
    /// No intent of that name is configured.
    #[error("unknown intent")]
    UnknownIntent,
    /// The intent already has a live episode (E1).
    #[error("intent has a live episode")]
    IntentBusy,
    /// `limits.episodes` episodes are live (E1).
    #[error("too many live episodes")]
    EpisodesFull,
    /// No live episode has that eid.
    #[error("unknown episode")]
    UnknownEpisode,
    /// No reservation of that rid awaits approval.
    #[error("no such payment awaits approval")]
    NotAwaiting,
    /// The reservation awaits approval, but its digest or amount differ (H1); or the payment is
    /// unresolved, but its F-07 key or amount differ (F-10).
    #[error("the request does not match the payment")]
    Mismatch,
    /// The engine refused the request.
    #[error("refused by the engine")]
    Refused,
    /// The PEP could not carry it out, such as a failed journal write.
    #[error("unavailable")]
    Unavailable,
    /// The last run may have lost journal records, so no episode starts until `resume` (R1).
    #[error("the last run stopped uncleanly; resume first")]
    NeedsResume,
    /// No unresolved or reconciled payment has that eid and rid (F-10).
    #[error("no such unresolved payment")]
    UnknownPayment,
    /// The payment was reconciled as `executed`, which is final (F-10).
    #[error("the payment was already reconciled as executed")]
    AlreadyExecuted,
}

impl ControlError {
    /// The error's code in a reply.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "bad_request",
            Self::UnknownIntent => "unknown_intent",
            Self::IntentBusy => "intent_busy",
            Self::EpisodesFull => "episodes_full",
            Self::UnknownEpisode => "unknown_episode",
            Self::NotAwaiting => "not_awaiting",
            Self::Mismatch => "mismatch",
            Self::Refused => "refused",
            Self::Unavailable => "unavailable",
            Self::NeedsResume => "needs_resume",
            Self::UnknownPayment => "unknown_payment",
            Self::AlreadyExecuted => "already_executed",
        }
    }
}

impl From<LoadError> for ControlError {
    fn from(error: LoadError) -> Self {
        Self::BadRequest(error.to_string())
    }
}

/// Parses a control request body.
///
/// # Errors
///
/// Returns [`ControlError::BadRequest`] for anything that is not exactly one control request.
pub fn parse(body: &[u8]) -> Result<ControlRequest, ControlError> {
    let value =
        jcs::parse(body).map_err(|error| ControlError::BadRequest(format!("not JSON: {error}")))?;
    let mut fields = Fields::of(&value, "")?;
    let call = fields.string("call")?;
    let request = match call {
        "start_episode" => ControlRequest::StartEpisode {
            intent: fields.string("intent")?.to_owned(),
        },
        "end_episode" => ControlRequest::EndEpisode {
            eid: eid(&mut fields)?,
        },
        "trusted_input" => {
            let eid = eid(&mut fields)?;
            let input_id = fields.string("input_id")?.to_owned();
            let value = fields.value("value")?.to_canonical_bytes();
            let conf_path = fields.path_of("conf");
            let conf = Confidentiality::from_name(fields.string("conf")?).ok_or_else(|| {
                ControlError::BadRequest(format!("{conf_path}: unknown confidentiality"))
            })?;
            ControlRequest::TrustedInput {
                eid,
                input_id,
                value,
                conf,
            }
        }
        "pending" => ControlRequest::Pending,
        "resume" => ControlRequest::Resume,
        "unresolved" => ControlRequest::Unresolved,
        "reconcile" => {
            let eid = eid(&mut fields)?;
            let rid = fields.u64("rid")?;
            let idempotency_key = fields.string("idempotency_key")?.to_owned();
            let amount_minor = fields.u64("amount_minor")?;
            let result = fields.string("result")?;
            let evidence = Evidence::from_name(fields.string("evidence")?)
                .filter(|evidence| evidence.result().name() == result)
                .ok_or_else(|| {
                    ControlError::BadRequest("evidence: does not support that result".to_owned())
                })?;
            ControlRequest::Reconcile(Reconciliation {
                eid,
                rid,
                idempotency_key,
                amount_minor,
                evidence,
            })
        }
        "approve" | "decline" => {
            let approval = Approval {
                eid: eid(&mut fields)?,
                rid: fields.u64("rid")?,
                action_digest: fields.string("action_digest")?.to_owned(),
                amount_minor: fields.u64("amount_minor")?,
            };
            if call == "approve" {
                ControlRequest::Approve(approval)
            } else {
                ControlRequest::Decline(approval)
            }
        }
        _ => return Err(ControlError::BadRequest("call: unknown call".to_owned())),
    };
    fields.done()?;
    Ok(request)
}

/// The `eid` member: a canonical ULID.
fn eid(fields: &mut Fields<'_>) -> Result<u128, ControlError> {
    let path = fields.path_of("eid");
    let text = fields.string("eid")?;
    decode_ulid(text)
        .filter(|eid| encode_ulid(*eid) == text)
        .ok_or_else(|| ControlError::BadRequest(format!("{path}: not a ULID")))
}

/// One payment awaiting approval, as `pending` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPayment {
    /// The episode.
    pub eid: u128,
    /// The reservation.
    pub rid: u64,
    /// The payment tool.
    pub tool: String,
    /// The entity it pays. Only bound fields are shown: the rest of the arguments are the
    /// agent's text, which must not reach an approver (RV5).
    pub entity: String,
    /// Its `action_digest`, which binds every argument.
    pub action_digest: String,
    /// The amount in minor units.
    pub amount_minor: u64,
    /// The intent's currency.
    pub currency: String,
}

/// One unresolved payment, as `unresolved` lists it (F-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedPayment {
    /// Its intent's config name.
    pub intent: String,
    /// The episode that made it.
    pub eid: u128,
    /// The reservation.
    pub rid: u64,
    /// The payment.
    pub payment: RestoredReservation,
}

/// What `unresolved` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedList {
    /// The unresolved payments of the idle intents.
    pub payments: Vec<UnresolvedPayment>,
    /// The intents not listed, because an episode is live: end it, then list again.
    pub busy: Vec<String>,
}

/// A reply: its HTTP status, and its JSON body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlReply {
    /// 200, or 400 for a bad request.
    pub status: Status,
    /// `{"result": …}` or `{"error": code}`.
    pub body: Vec<u8>,
}

impl ControlReply {
    /// The HTTP response bytes.
    #[must_use]
    pub fn to_http(&self) -> Vec<u8> {
        crate::http::response(self.status, Some(("application/json", &self.body)))
    }
}

/// A successful reply around `result`, canonical JSON.
#[must_use]
pub fn ok(result: &[u8]) -> ControlReply {
    ControlReply {
        status: Status::Ok,
        body: ObjectWriter::begin().canonical("result", result).finish(),
    }
}

/// The empty successful result.
#[must_use]
pub fn done() -> ControlReply {
    ok(&ObjectWriter::begin().finish())
}

/// An error reply: 400 for a bad request, 200 otherwise.
#[must_use]
pub fn error(error: &ControlError) -> ControlReply {
    let body = ObjectWriter::begin().string("error", error.code()).finish();
    let status = match error {
        ControlError::BadRequest(_) => Status::BadRequest,
        _ => Status::Ok,
    };
    ControlReply { status, body }
}

/// The `start_episode` result.
///
/// # Errors
///
/// Returns [`ControlError::Unavailable`] if `exp` is beyond the safe-integer range.
pub fn started(eid: u128, token: &str, exp: u64) -> Result<ControlReply, ControlError> {
    let exp = i64::try_from(exp)
        .ok()
        .and_then(JcsValue::int)
        .ok_or(ControlError::Unavailable)?;
    let result = ObjectWriter::begin()
        .string("eid", &encode_ulid(eid))
        .string("episode_token", token)
        .value("exp", &exp)
        .finish();
    Ok(ok(&result))
}

/// A number in a reply.
fn int(value: u64) -> Result<JcsValue, ControlError> {
    i64::try_from(value)
        .ok()
        .and_then(JcsValue::int)
        .ok_or(ControlError::Unavailable)
}

/// The `unresolved` result.
///
/// # Errors
///
/// Returns [`ControlError::Unavailable`] if a number is beyond the safe-integer range.
pub fn unresolved(list: &UnresolvedList) -> Result<ControlReply, ControlError> {
    let mut payments = Vec::new();
    for entry in &list.payments {
        let payment = ObjectWriter::begin()
            .value("amount_minor", &int(entry.payment.amount_minor)?)
            .string("currency", entry.payment.currency.as_str())
            .string("eid", &encode_ulid(entry.eid))
            .string("entity", entry.payment.entity.as_str())
            .string("idempotency_key", entry.payment.idempotency_key.as_str())
            .string("intent", entry.intent.as_str())
            .value("rid", &int(entry.rid)?);
        payments.push(payment.finish());
    }
    let busy = list
        .busy
        .iter()
        .map(|intent| JcsValue::string(intent.as_str()).to_canonical_bytes())
        .collect::<Vec<_>>();
    let result = ObjectWriter::begin()
        .array("busy", busy)
        .array("payments", payments)
        .finish();
    Ok(ok(&result))
}

/// The `pending` result.
///
/// # Errors
///
/// Returns [`ControlError::Unavailable`] if a number is beyond the safe-integer range.
pub fn pending(payments: &[PendingPayment]) -> Result<ControlReply, ControlError> {
    let mut approvals = Vec::new();
    for payment in payments {
        let approval = ObjectWriter::begin()
            .string("action_digest", payment.action_digest.as_str())
            .value("amount_minor", &int(payment.amount_minor)?)
            .string("currency", payment.currency.as_str())
            .string("eid", &encode_ulid(payment.eid))
            .string("entity", payment.entity.as_str())
            .value("rid", &int(payment.rid)?)
            .string("tool", payment.tool.as_str());
        approvals.push(approval.finish());
    }
    let result = ObjectWriter::begin().array("approvals", approvals).finish();
    Ok(ok(&result))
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

    const EID: u128 = 0x0192_7a3c_0000_0000_0000_0000_0000_0001;

    fn eid() -> String {
        encode_ulid(EID)
    }

    fn request(body: &str) -> Result<ControlRequest, ControlError> {
        parse(body.as_bytes())
    }

    fn bad(body: &str) -> String {
        match request(body) {
            Err(ControlError::BadRequest(why)) => why,
            other => panic!("expected a bad request, got {other:?}"),
        }
    }

    #[test]
    fn every_call_parses() {
        let eid = eid();
        assert_eq!(
            request(r#"{"call":"start_episode","intent":"pay-invoices"}"#),
            Ok(ControlRequest::StartEpisode {
                intent: "pay-invoices".to_owned()
            })
        );
        assert_eq!(
            request(&format!(r#"{{"call":"end_episode","eid":"{eid}"}}"#)),
            Ok(ControlRequest::EndEpisode { eid: EID })
        );
        assert_eq!(
            request(r#"{"call":"pending"}"#),
            Ok(ControlRequest::Pending)
        );
        assert_eq!(request(r#"{"call":"resume"}"#), Ok(ControlRequest::Resume));
        assert_eq!(
            request(&format!(
                r#"{{"call":"trusted_input","eid":"{eid}","input_id":"u1","value":{{ "entity" : "rcpt_A", "amount_minor": 100 }},"conf":"internal"}}"#
            )),
            Ok(ControlRequest::TrustedInput {
                eid: EID,
                input_id: "u1".to_owned(),
                value: br#"{"amount_minor":100,"entity":"rcpt_A"}"#.to_vec(),
                conf: Confidentiality::Internal,
            })
        );
        let approval = Approval {
            eid: EID,
            rid: 2,
            action_digest: "sha-256:d".to_owned(),
            amount_minor: 60_000,
        };
        for (call, expected) in [
            ("approve", ControlRequest::Approve(approval.clone())),
            ("decline", ControlRequest::Decline(approval.clone())),
        ] {
            assert_eq!(
                request(&format!(
                    r#"{{"call":"{call}","eid":"{eid}","rid":2,"action_digest":"sha-256:d","amount_minor":60000}}"#
                )),
                Ok(expected)
            );
        }
    }

    #[test]
    fn reconcile_parses_only_evidence_that_supports_its_result() {
        let eid = eid();
        let body = |result: &str, evidence: &str| {
            format!(
                r#"{{"call":"reconcile","eid":"{eid}","rid":2,"idempotency_key":"pep-k","amount_minor":5,"result":"{result}","evidence":"{evidence}"}}"#
            )
        };
        for (result, evidence, kind) in [
            ("executed", "execution_record", Evidence::ExecutionRecord),
            ("executed", "operator_word", Evidence::OperatorWord),
            (
                "not_executed",
                "provider_declined",
                Evidence::ProviderDeclined,
            ),
            ("not_executed", "provider_voided", Evidence::ProviderVoided),
            ("not_executed", "never_delivered", Evidence::NeverDelivered),
        ] {
            assert_eq!(
                request(&body(result, evidence)),
                Ok(ControlRequest::Reconcile(Reconciliation {
                    eid: EID,
                    rid: 2,
                    idempotency_key: "pep-k".to_owned(),
                    amount_minor: 5,
                    evidence: kind,
                }))
            );
        }
        for (result, evidence) in [
            // The operator's word alone never frees money.
            ("not_executed", "operator_word"),
            ("not_executed", "execution_record"),
            ("executed", "provider_voided"),
            // No evidence of absence, and no other result.
            ("not_executed", "no_record"),
            ("pending", "provider_declined"),
        ] {
            assert_eq!(
                bad(&body(result, evidence)),
                "evidence: does not support that result"
            );
        }
        assert_eq!(
            request(r#"{"call":"unresolved"}"#),
            Ok(ControlRequest::Unresolved)
        );
    }

    #[test]
    fn the_unresolved_list_is_canonical() {
        let list = UnresolvedList {
            payments: vec![UnresolvedPayment {
                intent: "pay".to_owned(),
                eid: EID,
                rid: 2,
                payment: RestoredReservation {
                    entity: "INV-1".to_owned(),
                    amount_minor: 5,
                    currency: "USD".to_owned(),
                    idempotency_key: "pep-k".to_owned(),
                },
            }],
            busy: vec!["a\"b".to_owned()],
        };
        let body = unresolved(&list).unwrap().body;
        assert_eq!(
            String::from_utf8(body.clone()).unwrap(),
            format!(
                r#"{{"result":{{"busy":["a\"b"],"payments":[{{"amount_minor":5,"currency":"USD","eid":"{}","entity":"INV-1","idempotency_key":"pep-k","intent":"pay","rid":2}}]}}}}"#,
                eid()
            )
        );
        assert_eq!(jcs::canonicalize(&body).unwrap(), body);
    }

    #[test]
    fn anything_else_is_a_bad_request() {
        let eid = eid();
        assert_eq!(bad(r#"{"call":"restart"}"#), "call: unknown call");
        assert_eq!(bad(r#"{"call":"pending","x":1}"#), "x: unexpected field");
        assert_eq!(bad(r#"{"call":"resume","x":1}"#), "x: unexpected field");
        assert_eq!(bad(r#"{"intent":"pay"}"#), "call: missing");
        assert_eq!(bad(r#"{"call":"start_episode"}"#), "intent: missing");
        assert_eq!(
            bad(&format!(
                r#"{{"call":"end_episode","eid":"{}"}}"#,
                eid.to_lowercase()
            )),
            "eid: not a ULID"
        );
        assert_eq!(
            bad(r#"{"call":"end_episode","eid":7}"#),
            "eid: expected a string"
        );
        assert_eq!(
            bad(&format!(
                r#"{{"call":"approve","eid":"{eid}","rid":-2,"action_digest":"d","amount_minor":1}}"#
            )),
            "rid: expected a safe non-negative integer"
        );
        assert_eq!(
            bad(&format!(
                r#"{{"call":"trusted_input","eid":"{eid}","input_id":"u1","value":1,"conf":"top"}}"#
            )),
            "conf: unknown confidentiality"
        );
        assert!(bad(r#"{"call":"pending","call":"pending"}"#).starts_with("not JSON"));
        assert!(bad("[]").contains("expected an object"));
    }

    #[test]
    fn replies_are_canonical() {
        let started = started(EID, "eyJ.t", 1_800_000_000).unwrap();
        assert_eq!(started.status, Status::Ok);
        assert_eq!(
            String::from_utf8(started.body.clone()).unwrap(),
            format!(
                r#"{{"result":{{"eid":"{}","episode_token":"eyJ.t","exp":1800000000}}}}"#,
                eid()
            )
        );
        let pending = pending(&[PendingPayment {
            eid: EID,
            rid: 2,
            tool: "pay_invoice".to_owned(),
            entity: "INV-1".to_owned(),
            action_digest: "sha-256:d".to_owned(),
            amount_minor: 60_000,
            currency: "USD".to_owned(),
        }])
        .unwrap();
        let empty = super::pending(&[]).unwrap();
        for body in [&started.body, &pending.body, &empty.body, &done().body] {
            assert_eq!(jcs::canonicalize(body).unwrap(), *body);
        }
        assert_eq!(empty.body, br#"{"result":{"approvals":[]}}"#);
        let refused = error(&ControlError::IntentBusy);
        assert_eq!(
            (refused.status, refused.body),
            (Status::Ok, br#"{"error":"intent_busy"}"#.to_vec())
        );
        assert_eq!(
            error(&ControlError::BadRequest("x".to_owned())).status,
            Status::BadRequest
        );
        assert!(super::started(EID, "t", u64::MAX).is_err());
    }

    #[test]
    fn replies_stay_canonical_for_hostile_text() {
        // R-15: the bytes the hand-built versions wrote, then hostile text wherever text goes.
        let payment = |text: &str| PendingPayment {
            eid: EID,
            rid: 2,
            tool: text.to_owned(),
            entity: text.to_owned(),
            action_digest: text.to_owned(),
            amount_minor: 60_000,
            currency: text.to_owned(),
        };
        assert_eq!(
            String::from_utf8(pending(&[payment("x")]).unwrap().body).unwrap(),
            format!(
                r#"{{"result":{{"approvals":[{{"action_digest":"x","amount_minor":60000,"currency":"x","eid":"{}","entity":"x","rid":2,"tool":"x"}}]}}}}"#,
                eid()
            )
        );
        assert_eq!(done().body, br#"{"result":{}}"#);
        for text in jcs::hostile::TEXT {
            let two = pending(&[payment(text), payment(text)]).unwrap();
            jcs::hostile::assert_canonical(&two.body);
            jcs::hostile::assert_canonical(&started(EID, text, 1).unwrap().body);
        }
    }
}
