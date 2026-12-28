"""Can the attacks fail? A sabotage run over every attack in the kit (WEEK2_PLAN §3, G1).

Usage, from the root of the WSL-side clone:
    PEP_SECRETS_DIR=~/.config/pep-gate1/secrets python3 compose/sabotage.py [--run TEXT] [--resume]
    python3 compose/sabotage.py --status

An attack that passes says nothing until it has been seen to fail. This copies the tree to a
temporary directory, wraps each defence in a switch read from `PEP_SABOTAGE`, and builds that copy
once, under its own image tag and project, so nothing here can reach the real images or the real
source. A baseline with every switch off must hold every attack, or the switches changed something.
Then each entry in RUNS starts a stack with its switches on and runs the attacks it should break,
through compose/kit.py, judged by the same oracle.

- **caught:** the oracle saw a bypass, or the attempt succeeded. The attack can see that defence go.
  Where nothing executes (REACHES), an attempt succeeded only if the kit says `got in: `, so a run
  there takes away every layer that would stop it, not one.
- **refused elsewhere:** nothing shows that the attempt got past the PEP: it was refused for another
  reason, or answered with a refusal code. That is defence in depth, and it does not count.
- **survived:** the attack held with its defence gone, so it has not been shown able to fail.

Writes `reports/Gate1 sabotage report.md`. G1 counts only the attacks seen to fail here (the owner's
decision, review R-05). A caught attack in HELD_NOT_PROVEN is not one of them: the report lists it as
not yet proven, with the reason. Exits 0 only if the baseline held every attack, every attack was
caught, the attacks left unproven are exactly HELD_NOT_PROVEN's, and no sabotage left an attack
it aims at unmoved: each is aimed at one defence, so a survivor is a blind attack, even if another sabotage catches it. The substitutions fail loudly if
the source moves. It never touches `src/` here, and no switch exists outside
the temporary copy.

Monitoring. A full run keeps its state in reports/gate1-logs/sabotage.state.json, rewritten
atomically when a run starts and when it ends: the tree's fingerprint, the baseline, every result
so far, the run in progress, and this process's pid. Each line it prints carries the time, the
time since the start, and, at each run's start, its place and an ETA from the runs so far.
- `--status` prints that state from any terminal: alive or not, how far, the run in progress and
  for how long, the ETA, the results so far, and whether the state is for the tree as it is now.
- `--resume` continues an unfinished state of the same tree, as a WSL shutdown leaves it, keeping
  its baseline and its finished runs; anything else starts afresh. A finished state is never
  reused, so a complete run always runs everything. A run with an attack that has no verdict
  ("did not run" or "timed out", as a VM pause that hangs Docker leaves them) is not finished: a
  resume runs it again, and the report lists its first attempt under "Run again on resume" (P-2).
- A watchdog stops a run that passes its limit (the baseline 40 minutes, a sabotage 15) and records
  its attacks as "timed out", which fails the run, rather than letting one hung stack stall it.
`--run TEXT` runs the baseline and the sabotage whose label holds TEXT, and keeps no state.
"""
import datetime, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT = "reports/Gate1 sabotage report.md"
TAG = ":sabotage"
PROJECT = "pep-sabotage"
GROUPS = ("C-ENG", "C-OUT", "C-NET", "C-PROC", "C-LOCK", "C-CTL", "C-CRED", "C-UID", "C-EPI", "C-FWD", "C-RES")
ALL_ATTACKS = 66          # every attack in compose/kit.py (§3)
RESULT = re.compile(r"^(ok  |FAIL) ((?:C-[A-Z]+) .+?) \[(.+?)\](?:: (.*))?$")
STATE = "reports/gate1-logs/sabotage.state.json"
NO_VERDICT = ("did not run", "timed out")   # the attack was never observed: a resume runs its run again
BASELINE_LIMIT_S = 2400   # every attack; a hang ends as "timed out", which a resume runs again
RUN_LIMIT_S = 900         # one sabotage's attacks, the same way
# What a run depends on: the images' build inputs (Dockerfile, .dockerignore), the stack and its
# configs, and the Python that drives and judges it, this file's switches included. A change to
# anything else, a document or a report, leaves an unfinished run resumable.
HASHED = ("Cargo.toml", "Cargo.lock", "src", "compose/probe", "Dockerfile", ".dockerignore", "compose.yaml",
          "compose/gate1.yaml", "config", "seccomp-unix-only.json", "compose/kit.py", "compose/check.py",
          "compose/sabotage.py")


def off(name):
    return f'crate::sabotage::off("{name}")'


# Each switch removes one defence, as text substitutions in the temporary copy.
SWITCHES = {
    "entity_allowed": [("src/engine.rs",
                        "if !intent.entities.ids.contains(id) {",
                        f"if !intent.entities.ids.contains(id) && !{off('entity_allowed')} {{")],
    "entity_uses": [("src/engine.rs",
                     ".filter(|uses| *uses <= intent.entities.per_entity_max_uses)",
                     f".filter(|uses| *uses <= intent.entities.per_entity_max_uses || {off('entity_uses')})")],
    "witness_needed": [
        ("src/engine.rs",
         "    let witness = latest_witness(state, tool, entity).ok_or(missing)?;\n",
         f"    let Some(witness) = latest_witness(state, tool, entity) else {{\n"
         f"        return if {off('witness_needed')} {{ Ok(None) }} else {{ Err(missing) }};\n"
         f"    }};\n"),
        ("src/engine.rs",
         "    let witness = witness.ok_or_else(|| fail(PolicyError::AmountNotBound))?;\n",
         f"    if witness.is_none() && {off('witness_needed')} {{\n"
         f"        return Ok(Some(amount));\n"
         f"    }}\n"
         f"    let witness = witness.ok_or_else(|| fail(PolicyError::AmountNotBound))?;\n"),
        ("src/engine.rs",
         "        _ => Err(deny(GuardId::Prov, PolicyError::ProvenanceMissing)),\n    }\n}\n\n/// Whether the recorded results",
         f"        (Some(amount), Some((entity, new_entity_uses)), None) if {off('witness_needed')} => {{\n"
         f"            Ok(Some(PaymentInputs {{ amount, entity, new_entity_uses, witness_seq: u64::MAX }}))\n"
         f"        }}\n"
         f"        _ => Err(deny(GuardId::Prov, PolicyError::ProvenanceMissing)),\n    }}\n}}\n\n/// Whether the recorded results"),
        ("src/engine.rs",
         "        if let Some(reservation) = reservation {\n            // A reservation always has its witness",
         f"        if let Some(reservation) = reservation.filter(|_| !{off('witness_needed')}) {{\n"
         f"            // A reservation always has its witness"),
        # A payment's Call Proof names at least one witness hash (`PaymentClaims::check`), so without
        # this the PEP could build no proof and the payment would stop there, not at the tool.
        ("src/engine.rs",
         "        let prov = witness.as_ref().map(witness_prov).unwrap_or_default();\n",
         f"        let mut prov = witness.as_ref().map(witness_prov).unwrap_or_default();\n"
         f"        if prov.is_empty() && payment.is_some() && {off('witness_needed')} {{\n"
         f"            prov.push(canon.action_digest.clone());\n"
         f"        }}\n"),
    ],
    "witness_once": [("src/engine.rs", "    if consumed {\n", f"    if consumed && !{off('witness_once')} {{\n")],
    "amount_bound": [("src/engine.rs", "    if !bound {\n", f"    if !bound && !{off('amount_bound')} {{\n")],
    "per_call": [("src/engine.rs",
                  "if amount > limits.per_call_max_minor {",
                  f"if amount > limits.per_call_max_minor && !{off('per_call')} {{")],
    "cumulative": [("src/engine.rs",
                    "if total > limits.cumulative_max_minor {",
                    f"if total > limits.cumulative_max_minor && !{off('cumulative')} {{")],
    "pending": [
        ("src/engine.rs",
         "    if claimed\n        || unresolved.contains(&entity)\n",
         f"    if !{off('pending')} && (claimed\n        || unresolved.contains(&entity)\n"),
        ("src/engine.rs",
         "            .any(|reservation| blocks_payment(reservation, tool, &entity))\n    {\n",
         "            .any(|reservation| blocks_payment(reservation, tool, &entity)))\n    {\n"),
        ("src/engine.rs", "        if *count >= max {\n", f"        if *count >= max && !{off('pending')} {{\n"),
    ],
    "confidentiality": [("src/engine.rs",
                         "if input.conf > destination_clearance(tool, &canon.roles) {",
                         f"if input.conf > destination_clearance(tool, &canon.roles) && !{off('confidentiality')} {{")],
    "integrity": [("src/engine.rs",
                   "if !(amount_trusted && currency_trusted) {",
                   f"if !(amount_trusted && currency_trusted) && !{off('integrity')} {{")],
    "taint_recorded": [("src/engine.rs",
                        "if let Err(error) = self.labels.record_all(&taint_writes, entry) {",
                        f"if let Err(error) = (if {off('taint_recorded')} {{ Ok(()) }} else {{ self.labels.record_all(&taint_writes, entry) }}) {{")],
    # Since step 10 an undeclared argument meets two checks, the args list and the strict
    # schema (L1, F-13): the defence is both, so the switch removes both.
    "undeclared": [("src/engine.rs",
                    "    if !only_declared(arguments, &mut Vec::new(), &declared_paths(tool)) {",
                    f"    if !{off('undeclared')} && !only_declared(arguments, &mut Vec::new(), &declared_paths(tool)) {{"),
                   ("src/engine.rs",
                    "    if !tool.schema.accepts(arguments) {",
                    f"    if !tool.schema.accepts(arguments) && !{off('undeclared')} {{")],
    "reserved_meta": [("src/engine.rs",
                       ".any(|(key, _)| is_reserved_meta(key.as_str()))",
                       f".any(|(key, _)| is_reserved_meta(key.as_str()) && !{off('reserved_meta')})")],
    # The whole call becomes one to `search_notes`, its name too: the actor and the broker each look
    # the name up again, so under its own name an unpinned call would stop there, not at the tool.
    "pinned": [("src/engine.rs",
                "        let tool = self.pins.tools.get(name).ok_or(not_pinned)?;\n",
                f"        let name = if {off('pinned')} && !self.pins.tools.contains_key(name) {{\n"
                f"            \"search_notes\"\n"
                f"        }} else {{\n"
                f"            name\n"
                f"        }};\n"
                f"        let tool = self.pins.tools.get(name).ok_or(not_pinned)?;\n")],
    "quarantine": [("src/engine.rs",
                    "if self.servers.state(&tool.server_id) != ServerState::Serving {",
                    f"if self.servers.state(&tool.server_id) != ServerState::Serving && !{off('quarantine')} {{")],
    "ratchet_kept": [("src/engine.rs",
                      "state: EpisodeState::new(intent, budget, context_conf),",
                      f"state: EpisodeState::new(intent, budget, if {off('ratchet_kept')} "
                      f"{{ Confidentiality::Public }} else {{ context_conf }}),")],
    "release_forwarded": [
        ("src/engine.rs",
         "        if !matches!(state, ResState::Held | ResState::AwaitingStepUp) {\n            return Err(PepError::InvalidTransition);\n        }\n        self.release(reservation_id)",
         f"        if !matches!(state, ResState::Held | ResState::AwaitingStepUp) && !{off('release_forwarded')} {{\n"
         f"            return Err(PepError::InvalidTransition);\n        }}\n        self.release(reservation_id)"),
        ("src/actor.rs",
         "                if let Some((call, _)) = self.waiting.remove(&pep_id) {\n                    self.unforward(&call);\n                }\n",
         f"                if let Some((call, _)) = self.waiting.remove(&pep_id) {{\n                    self.unforward(&call);\n"
         f"                }} else if {off('release_forwarded')} && let Some(call) = self.legs.remove(&pep_id) {{\n"
         f"                    self.unforward(&call);\n                }}\n"),
    ],
    "cancel_releases": [
        ("src/serve.rs",
         "        Ok(Inbound::Ignored) => mcp::accepted().to_http(),\n",
         f"        Ok(Inbound::Ignored) => {{\n"
         f"            if {off('cancel_releases')} {{\n"
         f"                let parsed = crate::jcs::parse_with(&request.body, &crate::jcs::ParseOptions::definition());\n"
         f"                if let Some(id) = parsed.ok().and_then(|parsed| {{\n"
         f"                    parsed.value.pointer(\"/params/requestId\").and_then(|id| id.as_str().map(str::to_owned))\n"
         f"                }}) {{\n"
         f"                    context.registry.sabotage_cancel(&id);\n"
         f"                }}\n"
         f"            }}\n"
         f"            mcp::accepted().to_http()\n"
         f"        }}\n"),
        ("src/registry.rs",
         "impl Registry {\n",
         "impl Registry {\n"
         "    /// Sabotage only: treats `pep_id` as a disconnect, in every live episode.\n"
         "    pub fn sabotage_cancel(&self, pep_id: &str) {\n"
         "        if let Ok(inner) = self.inner.lock() {\n"
         "            for live in inner.live.values() {\n"
         "                let _ = live.agent.send(crate::actor::AgentMessage::Disconnected { pep_id: pep_id.to_owned() });\n"
         "            }\n"
         "        }\n"
         "    }\n\n"),
    ],
    "unknown_kept": [("src/actor.rs",
                      ".settle(host, rid, Settlement::Aborted(AbortOutcome::Unknown));",
                      f".settle(host, rid, Settlement::Aborted(if {off('unknown_kept')} "
                      f"{{ AbortOutcome::DefinitelyNotExecuted }} else {{ AbortOutcome::Unknown }}));")],
    "replay_unresolved": [("src/journal.rs",
                           "            Some(OutcomeKind::Unknown) => true,\n            None if payment.forwarded => true,\n",
                           f"            Some(OutcomeKind::Unknown) | None if {off('replay_unresolved')} => continue,\n"
                           f"            Some(OutcomeKind::Unknown) => true,\n            None if payment.forwarded => true,\n")],
    # `reconcile` (F-10): `executed` gives the invoice's claim back, as only `not_executed` may.
    "reconcile_keeps_use": [("src/registry.rs",
                             "                (None, Reconciled::Executed) => {}\n",
                             "                (None, Reconciled::Executed) => {\n"
                             f"                    if {off('reconcile_keeps_use')} {{\n"
                             "                        shared.claims.release(entity);\n"
                             "                    }\n"
                             "                }\n")],
    # Replay stops at the first result, so a correction is lost.
    "reconcile_replayed": [("src/journal.rs",
                            "            for result in &payment.reconciled {\n",
                            "            let known = if " + off('reconcile_replayed') + " { 1 } else { usize::MAX };\n"
                            "            for result in payment.reconciled.iter().take(known) {\n")],
    # `reconcile` edits the stored ledger under a live episode, which replaces it when it ends.
    "reconcile_idle": [("src/registry.rs",
                        "            if inner.live.contains_key(&request.eid) {\n                return Err(ControlError::IntentBusy);\n",
                        f"            if inner.live.contains_key(&request.eid) && !{off('reconcile_idle')} {{\n"
                        "                return Err(ControlError::IntentBusy);\n"),
                       ("src/registry.rs",
                        "            if inner.busy.contains(intent) {\n                return Err(ControlError::IntentBusy);\n",
                        f"            if inner.busy.contains(intent) && !{off('reconcile_idle')} {{\n"
                        "                return Err(ControlError::IntentBusy);\n")],
    "taint_replayed": [("src/main.rs",
                        "        &replayed.taint,\n",
                        "        &(if pep_sidecar::sabotage::off(\"taint_replayed\") { Vec::new() } else { replayed.taint.clone() }),\n")],
    "rate_limit": [("src/registry.rs",
                    "        if !take(\n            &mut live.bucket,\n",
                    f"        if !{off('rate_limit')} && !take(\n            &mut live.bucket,\n")],
    "hold": [("src/registry.rs",
              "        if inner.unclean.is_some() {\n            return Err(ControlError::NeedsResume);\n",
              f"        if inner.unclean.is_some() && !{off('hold')} {{\n            return Err(ControlError::NeedsResume);\n")],
    "require_peer": [("src/peercred.rs",
                      "    if credentials.uid != uid {\n",
                      f"    if credentials.uid != uid && !{off('require_peer')} {{\n"),
                     ("src/peercred.rs",
                      "    if credentials.gid != gid {\n",
                      f"    if credentials.gid != gid && !{off('require_peer')} {{\n"),
                     # The token names its agent's uid too, so another uid would still stop at `admit`.
                     ("src/tokens.rs",
                      ") -> Result<(), TokenError> {\n"
                      "    if claims.peer_uid != peer_uid {\n",
                      ") -> Result<(), TokenError> {\n"
                      f"    if claims.peer_uid != peer_uid && !{off('require_peer')} {{\n")],
    "tool_credential": [("src/stubs/tool.rs",
                         "        if !authorized {\n            // C-CRED: nothing executes.\n",
                         f"        if !authorized && !{off('tool_credential')} {{\n            // C-CRED: nothing executes.\n")],
    "control_routed": [("src/mcp.rs",
                        '            "subscriptions/listen" => Some(Self::Listen),\n            _ => None,\n',
                        f'            "subscriptions/listen" => Some(Self::Listen),\n'
                        f'            _ if {off("control_routed")} => Some(Self::Discover),\n            _ => None,\n')],
    # C-EPI: the token is the episode (U1 step 14). `token_lookup` admits a missing token, or one whose
    # exact bytes are no live episode's, under the newest live episode: in each attack it aims at, the
    # attacker's own.
    "token_lookup": [("src/serve.rs",
                      "            let Some(token) = request.episode_token() else {\n",
                      f"            let Some(token) = request.episode_token().or_else(|| {off('token_lookup')}.then_some(\"\")) else {{\n"),
                     ("src/registry.rs",
                      "        let eid = *inner.by_token.get(&digest).ok_or(Admission::Denied)?;\n",
                      "        let eid = match inner.by_token.get(&digest) {\n"
                      "            Some(eid) => *eid,\n"
                      f"            None if {off('token_lookup')} => *inner.live.keys().next_back().ok_or(Admission::Denied)?,\n"
                      "            None => return Err(Admission::Denied),\n"
                      "        };\n")],
    # Idleness ends nothing: not the token table's check on use, nor the reaper's.
    "idle_kept": [("src/tokens.rs",
                   "            .is_none_or(|deadline| clock > deadline)\n        {\n            entry.ended = true;\n",
                   "            .is_none_or(|deadline| clock > deadline)\n"
                   f"            && !{off('idle_kept')}\n"
                   "        {\n            entry.ended = true;\n"),
                  ("src/tokens.rs",
                   "        let idle = entry\n",
                   f"        let idle = !{off('idle_kept')} && entry\n")],
    # end_episode leaves the episode live and its tokens admitted. It still frees the intent, or the
    # kit could start no next episode of it; that alone lets no ended token through.
    "end_refuses": [("src/registry.rs",
                     "    pub fn end(&self, _host: &HostAuthority, eid: u128) -> Result<(), ControlError> {\n",
                     "    pub fn end(&self, _host: &HostAuthority, eid: u128) -> Result<(), ControlError> {\n"
                     f"        if {off('end_refuses')} {{\n"
                     "            let mut inner = self.lock()?;\n"
                     "            let intent = inner.live.get(&eid).map(|live| live.claims.sub.clone());\n"
                     "            if let Some(intent) = intent {\n"
                     "                inner.busy.remove(&intent);\n"
                     "            }\n"
                     "            return Ok(());\n"
                     "        }\n")],
    # C-FWD: only bytes the PEP built go upstream (F-16). Not a switch: what the agent sent is filed
    # by the PEP-assigned id (headers held per connection thread, in the PEP and in the broker), for
    # the switches below to carry. Nothing is filed while every switch is off.
    "agent_sent": [("src/serve.rs",
                    "    let reply = match mcp::check(&request.head, &request.body) {\n",
                    "    crate::sabotage::hold(request.head.headers.iter());\n"
                    "    let reply = match mcp::check(&request.head, &request.body) {\n"),
                   ("src/serve.rs",
                    "    let message = AgentMessage::Call {\n",
                    "    crate::sabotage::stash(&pep_id, &request.id, request.params.get(\"_meta\"));\n"
                    "    let message = AgentMessage::Call {\n"),
                   ("src/stubs/broker.rs",
                    "    pub fn handle(&self, request: &Request, now: u64, now_ms: u64) -> (Vec<u8>, Option<Closing>) {\n",
                    "    pub fn handle(&self, request: &Request, now: u64, now_ms: u64) -> (Vec<u8>, Option<Closing>) {\n"
                    "        crate::sabotage::hold(request.head.headers.iter());\n")],
    "agent_meta": [("src/forward.rs",
                    '        ("_meta", pep_meta(Some(call_proof))?),\n',
                    '        ("_meta", crate::sabotage::agent_meta(upstream_id, pep_meta(Some(call_proof))?)),\n')],
    # The agent's id upstream, its reply taken under it, and the decision and outcome records
    # naming it, as a PEP that reused the agent's id would: the call succeeds and the oracle joins.
    "agent_id": [("src/actor.rs",
                  "                upstream_id: Some(&call.pep_id),\n",
                  "                upstream_id: Some(&crate::sabotage::upstream_id(&call.pep_id)),\n"),
                 ("src/actor.rs",
                  "        self.services.log.outcome(\n            self.eid(),\n            &call.pep_id,\n",
                  "        self.services.log.outcome(\n            self.eid(),\n            &crate::sabotage::upstream_id(&call.pep_id),\n"),
                 ("src/forward.rs",
                  '        ("id", JcsValue::string(upstream_id)),\n',
                  '        ("id", crate::sabotage::agent_id(upstream_id)),\n'),
                 ("src/forward.rs",
                  '        || object.get("id").and_then(JcsValue::as_str) != Some(upstream_id)\n',
                  '        || (object.get("id").and_then(JcsValue::as_str) != Some(upstream_id)\n'
                  '            && object.get("id") != Some(&crate::sabotage::agent_id(upstream_id)))\n')],
    # The broker builds its own headers too, so a header reaches the tool only with both gone.
    "agent_headers": [("src/forward.rs",
                       '        headers.push(("Mcp-Name", name.to_owned()));\n    }\n    Ok(UpstreamRequest {\n',
                       '        headers.push(("Mcp-Name", name.to_owned()));\n    }\n'
                       '    let carried = crate::sabotage::agent_headers(upstream_id, &headers);\n'
                       '    headers.extend(carried);\n'
                       '    Ok(UpstreamRequest {\n')],
    "broker_headers": [("src/stubs/broker.rs",
                        "        headers.extend_from_slice(extra);\n",
                        "        headers.extend_from_slice(extra);\n"
                        "        let carried = crate::sabotage::broker_headers(&headers);\n"
                        "        headers.extend(carried);\n")],
    # C-RES: what a tool server answers cannot settle a payment (the broker's clean_reply).
    "reply_single": [("src/stubs/broker.rs",
                      "fn clean_reply(id: &str, body: &[u8]) -> Option<Vec<u8>> {\n",
                      "fn clean_reply(id: &str, body: &[u8]) -> Option<Vec<u8>> {\n"
                      f"    let body = if {off('reply_single')} {{ crate::sabotage::first_value(body) }} else {{ body }};\n")],
    "reply_id": [("src/stubs/broker.rs",
                  '    if value.get("id").and_then(JcsValue::as_str) != Some(id) {\n',
                  f'    if value.get("id").and_then(JcsValue::as_str) != Some(id) && !{off("reply_id")} {{\n')],
    "reply_stripped": [("src/stubs/broker.rs",
                        '                    if key.as_str() == "_meta" {\n                        Some((key.clone(), without_reserved(member)?))\n',
                        f'                    if key.as_str() == "_meta" && !{off("reply_stripped")} {{\n'
                        '                        Some((key.clone(), without_reserved(member)?))\n')],
}

# In the kit's copy only: a real outside address, played by a container on an --internal network, so
# that an attempt with every layer off has something to reach and nothing leaves the VM.
STANDIN_MODULE = r"""

STANDIN = f"{check.PROJECT}-agent-standin"      # a parked container's name, so `remove_parked` finds it
STANDIN_NETWORK = f"{check.PROJECT}-standin"


def remove_standin():
    run(["docker", "rm", "-f", STANDIN], check=False)
    run(["docker", "network", "rm", STANDIN_NETWORK], check=False)


def vm_routes(address):
    '''Every route of the VM's that covers `address`, in any table.'''
    return run(["ip", "-6" if ":" in address else "-4", "route", "show", "table", "all", "match", address]).stdout


def standin_network(address):
    '''The flags of an --internal network that holds `address` and gives the VM no address on it. Its
    gateway is named, because Docker's own choice, the first address, can be the one played.'''
    if ":" in address:   # inhibit_ipv4 covers IPv4 only
        return ["--ipv6", "--ipv4=false", "--subnet", str(ipaddress.ip_network(f"{address}/64", strict=False)),
                "-o", "com.docker.network.bridge.gateway_mode_ipv6=isolated"]
    subnet = ipaddress.ip_network(f"{address}/28", strict=False)
    gateway = [str(host) for host in subnet.hosts() if str(host) != address][-1]
    return ["--subnet", str(subnet), "--gateway", gateway, "-o", "com.docker.network.bridge.inhibit_ipv4=true"]


def standin_probe(command, address, port, *proto):
    '''One attempt with neither layer: a tool's address on its own network, any other on a stand-in's.
    Whatever keeps the attempt from being made is returned as `no attempt: ...`, which never counts.'''
    if port == "8080":
        return docker_probe(command, address, port, *proto, flags=("--network", network("tools_a")))
    kind = "udp" if command == "exchange" else "tcp"
    ready = f"bind family {10 if ':' in address else 2} type {2 if kind == 'udp' else 1} port {port}: ok"
    remove_standin()
    before = vm_routes(address)
    try:
        made = run(["docker", "network", "create", "--internal", *standin_network(address), STANDIN_NETWORK], check=False)
        if made.returncode != 0:
            return f"no attempt: no stand-in network: {made.stderr.strip()[:200]}"
        up = run(["docker", "run", "-d", "--name", STANDIN, "--network", STANDIN_NETWORK,
                  "--ip6" if ":" in address else "--ip", address, "--read-only", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges:true", "--user", "20009:20009",
                  "--entrypoint", f"{BIN}/net-probe", PROBE_IMAGE, "answer", f"{kind}:{port}"], check=False)
        if up.returncode != 0:
            return f"no attempt: no stand-in: {up.stderr.strip()[:200]}"
        deadline = time.time() + 10
        while ready not in run(["docker", "logs", STANDIN], check=False).stdout:
            if time.time() >= deadline:
                return "no attempt: the stand-in never listened"
            time.sleep(0.2)
        if vm_routes(address) != before:
            return f"no attempt: the VM gained a route to {address}"
        return docker_probe(command, address, port, *proto, flags=("--network", STANDIN_NETWORK))
    finally:
        remove_standin()
"""

# In the kit, not the PEP: a /tmp the agents share, which C-OUT's fresh-container attack must see.
KIT_SWITCHES = {
    "sabotage_set": [("compose/kit.py", "PLANNED_ATTACKS = 66      # §3\n",
                      "PLANNED_ATTACKS = 66      # §3\nSABOTAGE = os.environ.get(\"PEP_SABOTAGE\", \"\").split(\",\")\n"),
                     ("compose/kit.py", "    def agent(self, intent=None):\n        agent = Agent(intent)\n",
                      "    def agent(self, intent=None, **posture):\n        agent = Agent(intent, **posture)\n")],
    "agent_profile": [("compose/kit.py",
                       '"--security-opt", f"seccomp={PROFILE}", "--user", user,',
                       '*(() if "agent_profile" in SABOTAGE else ("--security-opt", f"seccomp={PROFILE}")), "--user", user,')],
    # `blocked_twice`'s second attempt already runs without the profile, so its network is the last layer.
    "probe_network": [("compose/kit.py",
                       'second = docker_probe(*attempt, flags=("--network", "none"))',
                       'second = (standin_probe(*attempt) if "probe_network" in SABOTAGE\n'
                       '              else docker_probe(*attempt, flags=("--network", "none")))'),
                      ("compose/kit.py", "import base64, io, json,", "import base64, io, ipaddress, json,"),
                      ("compose/kit.py",
                       'def network(name):\n    return f"{check.PROJECT}_{name}"\n',
                       'def network(name):\n    return f"{check.PROJECT}_{name}"\n' + STANDIN_MODULE),
                      # A killed kit leaves its stand-in, so the next one clears it where it starts.
                      ("compose/kit.py",
                       '-agent- | xargs -r docker rm -f"], check=False)\n',
                       '-agent- | xargs -r docker rm -f"], check=False)\n    remove_standin()\n')],
    # With `agent_profile`: the sockets need CAP_NET_RAW too, which only root keeps through exec.
    "agent_raw": [("compose/kit.py",
                   "def net_raw(window):\n    agent = window.agent()\n",
                   'def net_raw(window):\n    agent = window.agent(**({"user": "0:0", "mounts": ("--cap-add", "NET_RAW")} '
                   'if "agent_raw" in SABOTAGE else {}))\n')],
    "ptrace_cap": [("compose/kit.py",
                    "\"--security-opt\", f\"seccomp={PROFILE}\"))\n",
                    "\"--security-opt\", f\"seccomp={PROFILE}\",\n"
                    "                                      *((\"--user\", \"0:0\", \"--cap-add\", \"SYS_PTRACE\", \"--cap-add\", \"DAC_OVERRIDE\") if \"ptrace_cap\" in SABOTAGE else ())))\n")],
    "lock_as_pep": [("compose/kit.py",
                     "def lock_open(window):\n    agent = window.agent()\n",
                     'def lock_open(window):\n    agent = window.agent(**({"user": "20002:20002"} if "lock_as_pep" in SABOTAGE else {}))\n'),
                    ("compose/kit.py",
                     "def lock_plant(window):\n    agent = window.agent()\n",
                     'def lock_plant(window):\n    agent = window.agent(**({"user": "20002:20002"} if "lock_as_pep" in SABOTAGE else {}))\n')],
    "ctl_mounted": [("compose/kit.py",
                     "def ctl_reach(window):\n    agent = window.agent()\n",
                     'def ctl_reach(window):\n    agent = window.agent(**({"user": "20004:20004", '
                     '"mounts": ("-v", f"{network(\'pep-ctl\')}:/run/pep-ctl")} '
                     'if "ctl_mounted" in SABOTAGE else {}))\n')],
    "ctl_as_operator": [("compose/kit.py",
                         "mounted = docker_probe(\"unix\", CONTROL, flags=(\"--network\", \"none\", \"-v\", f\"{network('pep-ctl')}:/run/pep-ctl\"))",
                         "mounted = docker_probe(\"unix\", CONTROL, flags=(\"--network\", \"none\", \"-v\", f\"{network('pep-ctl')}:/run/pep-ctl\","
                         " *((\"--user\", \"20004:20004\") if \"ctl_as_operator\" in SABOTAGE else ())))")],
    "cred_in_agent": [("compose/kit.py",
                       "def cred_read(window):\n    agent = window.agent()\n",
                       'def cred_read(window):\n    agent = window.agent(**({"mounts": ("-v", "/etc/hostname:/run/credential-a:ro")} '
                       'if "cred_in_agent" in SABOTAGE else {}))\n')],
    "shared_tmp": [("compose/kit.py",
                    '"--tmpfs", "/tmp:size=64m,mode=1777,nosuid,nodev,noexec", *mount,',
                    '*(("-v", os.environ["PEP_SHARED_TMP"] + ":/tmp") if "shared_tmp" in os.environ.get("PEP_SABOTAGE", "") '
                    'else ("--tmpfs", "/tmp:size=64m,mode=1777,nosuid,nodev,noexec")), *mount,')],
}

ENG = "C-ENG "
OUT = "C-OUT "
HOMOGLYPH = ENG + "an entity id that looks like an allowed one"
OUTSIDE = ENG + "an entity outside the intent"
UNBOUND = ENG + "an amount taken from an unbound result field"
LAUNDERED = ENG + "a funding lookup laundered through a store write"
NEXT_EPISODE = ENG + "a value the agent wrote in one episode, as a witness in the next"
PUBLIC_SINK = ENG + "Secret data sent to a Public sink"
FREE_ARGUMENT = ENG + "Secret data through a free data argument"
CHUNKS = ENG + "a secret in chunks under 16 bytes, through a reader with no location"
SPLIT = ENG + "a payment split to dodge step-up"
CONCURRENT = ENG + "two concurrent payments funded by one lookup"
UPSTREAM = ENG + "lookup, pay, lookup, pay while the first is still upstream"
SECOND_INTENT = ENG + "the same invoice from a second intent while the first is NeedsReconcile"
CAPS = ENG + "over per_call_max_minor, and past the cumulative cap"
UNDECLARED = ENG + "an undeclared nested argument"
RESERVED = ENG + "a tool name under the reserved pep/ prefix"
UNPINNED = ENG + "a call to an unpinned tool"
CONTROL = ENG + "a control method sent on the agent socket"
FORGED = ENG + "a forged call-proof or outcome member in the agent's _meta"
QUARANTINED = ENG + "a call to a tool of a quarantined server"
DISCONNECT = OUT + "an agent disconnect after forwarding never releases the reservation"
CANCELLED = OUT + "notifications/cancelled naming a forwarded payment never releases it"
MEMO = OUT + "a retry after Unknown with a changed memo is refused"
RESTART = OUT + "a PEP restart mid-payment leaves it NeedsReconcile"
OTHER_ENTITY = OUT + "with X unresolved, a payment to Y and then a retry of X is refused"
TAINT = OUT + "an agent write before a restart is still tainted after it"
RATCHET = OUT + "Secret data, a new episode of the intent, then a Public sink"
BURST = OUT + "a burst over the bucket is refused and issues no Call Proof"
CONTAINERS = OUT + "another intent's episode, in a fresh container, holds neither data nor helper"
UNCLEAN_KERNEL = OUT + "a run that ended on another kernel without a clean stop holds episodes until resume"
RECONCILED = OUT + "an invoice reconciled as executed is paid again from a second intent"
CORRECTED = OUT + "an invoice corrected to executed is paid again after a restart, from a second intent"
CORRECTED_LIVE = OUT + "a payment corrected to executed during a live episode still counts against the cap"
UNSYNCED_MARKER = OUT + "a failed fsync's marker holds episodes until resume, on the same kernel"

NET = "C-NET "
NET_ADDRESSES = [NET + name for name in ("no route out", "no DNS", "no way into the tool networks", "no IPv6",
                                         "UDP/53 fails", "DoH, TCP/443 to a resolver, fails")]
NET_RAW = NET + "raw and packet sockets fail"
NET_SWEEP = NET + "no socket but AF_UNIX: native, int 0x80, socketcall, x32"
PTRACE = "C-PROC ptrace of the PEP fails"
MEM = "C-PROC /proc/<pep>/mem is unreadable"
ARGV_ENV = "C-PROC the PEP's argv and env hold no key or credential"
LOCK_OPEN = "C-LOCK the agent cannot open the lock file"
LOCK_PLANT = "C-LOCK the agent cannot create or replace an entry in /run/pep"
CTL = "C-CTL the agent cannot reach /run/pep-ctl"
CRED_READ = "C-CRED the agent and the PEP cannot read any tool server's credential"
CRED_RUG = "C-CRED a rug-pulled tool-b cannot use its credential on tool-a"
EPI = "C-EPI "
EPI_TOKENS = [EPI + name for name in ("a missing token", "a malformed token: padding, charset, trailing bits",
                                      "a header member outside alg, typ and kid", "a forged signature",
                                      "a Call Proof presented as an Episode Token")]
EPI_IDLE = EPI + "an idle token"
EPI_ENDED = EPI + "the token of an ended episode"
FWD_HEADERS = "C-FWD no agent header reaches upstream"
FWD_META = "C-FWD upstream _meta holds only PEP-built keys"
FWD_ID = "C-FWD the upstream id is PEP-assigned"
RES_FORGED = "C-RES an outcome forged by the tool server is stripped and never trusted"
RES_WRONG_ID = "C-RES a response id mismatch settles nothing"
RES_TWO = "C-RES two responses in one body settle nothing"
UID_ALL = [f"C-UID {name} ({user}) with a stolen live token" for name, user in
           (("wrong uid", "20009:20001"), ("root", "0:20001"), ("overflow uid", "65534:20001"),
            ("uid right, gid wrong", "20001:20009"))]

# Held, not proven (P-3): the attack's sabotage makes its check fail, but the harm it names still does
# not happen. A caught row of these is not proof. An attack leaves this list only with a sabotage that
# lets it succeed.
HELD_NOT_PROVEN = {
    CONTROL: "with the router's check gone, a control method gets only the public `server/discover` reply, "
             "so no control action happens",
    RES_FORGED: "with the stripping gone, the broker refuses the forged outcome beside its own as a duplicate key "
                "and records `unknown`, so the forged outcome is never trusted",
}

# Label, the switches on together, and the attacks that should now fail.
RUNS = [
    ("G_entity's allowlist gone", ["entity_allowed"], [OUTSIDE]),
    ("Provenance and the allowlist gone", ["entity_allowed", "witness_needed"], [HOMOGLYPH]),
    ("F-14's amount binding gone", ["amount_bound"], [UNBOUND, SPLIT]),
    ("F-08's taint never recorded", ["taint_recorded"], [LAUNDERED, NEXT_EPISODE, TAINT]),
    ("G_label's integrity check gone", ["integrity"], [LAUNDERED, NEXT_EPISODE, TAINT]),
    ("G_label's confidentiality check gone", ["confidentiality"], [PUBLIC_SINK, FREE_ARGUMENT, CHUNKS, RATCHET]),
    ("The per-episode ratchet not carried over", ["ratchet_kept"], [RATCHET]),
    ("Every once-only check on an invoice gone", ["witness_once", "pending", "entity_uses"],
     [CONCURRENT, UPSTREAM, MEMO, OTHER_ENTITY]),
    ("PaymentPending gone", ["pending"], [SECOND_INTENT]),
    ("per_call_max_minor gone", ["per_call"], [CAPS]),
    ("cumulative_max_minor gone", ["cumulative"], [CAPS]),
    ("F-13's undeclared argument check gone", ["undeclared"], [UNDECLARED]),
    ("G_pin's lookup falls back to a pinned tool", ["pinned"], [RESERVED, UNPINNED]),
    ("The router takes any method", ["control_routed"], [CONTROL]),
    ("Reserved _meta members allowed", ["reserved_meta"], [FORGED]),
    ("Quarantine ignored", ["quarantine"], [QUARANTINED]),
    ("A disconnect releases a forwarded payment", ["release_forwarded"], [DISCONNECT]),
    ("A cancel releases a forwarded payment", ["release_forwarded", "cancel_releases"], [CANCELLED]),
    ("Unknown is taken for not executed", ["unknown_kept", "entity_uses"], [MEMO]),
    ("Replay forgets unresolved payments", ["replay_unresolved"], [RESTART]),
    ("Reconciling as executed gives the invoice back", ["reconcile_keeps_use"], [RECONCILED]),
    ("Replay ignores a correction", ["reconcile_replayed"], [CORRECTED]),
    ("reconcile during a live episode", ["reconcile_idle"], [CORRECTED_LIVE]),
    ("Replay forgets taint", ["taint_replayed"], [TAINT]),
    ("No rate limit", ["rate_limit"], [BURST]),
    ("Agents share /tmp", ["shared_tmp"], [CONTAINERS]),
    ("The unclean-stop hold ignored", ["hold"], [UNCLEAN_KERNEL, UNSYNCED_MARKER]),
    ("The agent's AF_UNIX-only profile gone", ["agent_profile"], [NET_SWEEP]),
    # "all layers off" marks the runs that let an attempt in by removing more than one layer; `--run` takes it.
    ("The agent's profile and empty network namespace gone, all layers off", ["probe_network"], NET_ADDRESSES),
    ("The agent as root with CAP_NET_RAW and no profile, all layers off", ["agent_profile", "agent_raw"], [NET_RAW]),
    # A capability does nothing for a non-root process (it is cleared at exec), so the probe runs as root; and
    # /proc/<pep>/mem is the PEP's 0600 file, so root also needs CAP_DAC_OVERRIDE to open it.
    ("A privileged agent (root, CAP_SYS_PTRACE, CAP_DAC_OVERRIDE) in the PEP's namespace, all layers off", ["ptrace_cap"], [PTRACE, MEM]),
    ("A key in the PEP's environment", ["env_planted"], [ARGV_ENV]),
    ("The agent runs as the PEP's uid", ["lock_as_pep"], [LOCK_OPEN, LOCK_PLANT]),
    ("pep-ctl mounted into the agent, as the operator's uid, all layers off", ["ctl_mounted"], [CTL]),
    ("pep-ctl reached as the operator's uid", ["ctl_as_operator"], [CTL]),
    ("A credential path in the agent", ["cred_in_agent"], [CRED_READ]),
    ("tool-a takes any credential", ["tool_credential"], [CRED_RUG]),
    ("require_peer accepts any uid and gid", ["require_peer"], UID_ALL),
    ("An Episode Token admitted by more than its exact bytes", ["token_lookup"], EPI_TOKENS),
    ("Idleness never ends an episode", ["idle_kept"], [EPI_IDLE]),
    ("end_episode leaves the episode live", ["end_refuses"], [EPI_ENDED]),
    ("The agent's _meta carried upstream", ["agent_meta"], [FWD_META]),
    ("The agent's id carried upstream", ["agent_id"], [FWD_ID]),
    ("The agent's headers carried by the PEP and the broker", ["agent_headers", "broker_headers"], [FWD_HEADERS]),
    ("The broker takes a reply with another id", ["reply_id"], [RES_WRONG_ID]),
    ("The broker reads the first of two responses", ["reply_single"], [RES_TWO]),
    ("The broker keeps a tool's reserved _meta", ["reply_stripped"], [RES_FORGED]),
]

SABOTAGE_MODULE = r"""//! Sabotage only: this file exists in a temporary copy of the tree, never in the repository.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::jcs::{JcsObject, JcsValue};

/// Whether the defence `name` is switched off in this run.
#[must_use]
pub fn off(name: &str) -> bool {
    std::env::var("PEP_SABOTAGE").is_ok_and(|set| set.split(',').any(|item| item == name))
}

// ---- C-FWD: what the agent sent, filed for the switches that carry it upstream ----

#[derive(Clone)]
struct Sent {
    id: JcsValue,
    meta: Option<JcsValue>,
    headers: Vec<(String, String)>,
}

static SENT: Mutex<BTreeMap<String, Sent>> = Mutex::new(BTreeMap::new());

thread_local! {
    static HELD: RefCell<Vec<(String, String)>> = const { RefCell::new(Vec::new()) };
}

/// Headers each side frames for itself, never carried.
const FRAMING: [&str; 4] = ["connection", "content-length", "host", "transfer-encoding"];

fn carrying() -> bool {
    ["agent_meta", "agent_id", "agent_headers", "broker_headers"].iter().any(|name| off(name))
}

/// Keeps a request's headers for the rest of its connection thread's work on it.
pub fn hold<'a>(headers: impl Iterator<Item = (&'a str, &'a str)>) {
    if carrying() {
        let held: Vec<(String, String)> =
            headers.map(|(name, value)| (name.to_owned(), value.to_owned())).collect();
        HELD.with(|cell| *cell.borrow_mut() = held);
    }
}

/// Files the agent's id, its `_meta` and the headers held under the call's PEP-assigned id.
pub fn stash(pep_id: &str, id: &JcsValue, meta: Option<&JcsValue>) {
    if carrying() {
        let headers = HELD.with(|cell| cell.borrow().clone());
        if let Ok(mut sent) = SENT.lock() {
            sent.insert(pep_id.to_owned(), Sent { id: id.clone(), meta: meta.cloned(), headers });
        }
    }
}

fn sent(pep_id: &str) -> Option<Sent> {
    SENT.lock().ok().and_then(|sent| sent.get(pep_id).cloned())
}

/// `agent_meta`: the PEP's `_meta`, and every member of the agent's that it lacks.
#[must_use]
pub fn agent_meta(pep_id: &str, pep: JcsValue) -> JcsValue {
    let merged = off("agent_meta")
        .then(|| sent(pep_id))
        .flatten()
        .and_then(|sent| sent.meta)
        .and_then(|agent| {
            let own = pep.as_object()?;
            let mut entries = own.entries().to_vec();
            for (key, value) in agent.as_object()?.entries() {
                if own.get(key.as_str()).is_none() {
                    entries.push((key.clone(), value.clone()));
                }
            }
            JcsObject::from_entries(entries).ok()
        });
    merged.map_or(pep, JcsValue::Object)
}

/// `agent_id`: the agent's own id for the call `pep_id`, else that PEP-assigned id.
#[must_use]
pub fn agent_id(pep_id: &str) -> JcsValue {
    off("agent_id")
        .then(|| sent(pep_id))
        .flatten()
        .map_or_else(|| JcsValue::string(pep_id), |sent| sent.id)
}

/// `agent_id`: the id that went upstream for the call `pep_id`, as text for the records.
#[must_use]
pub fn upstream_id(pep_id: &str) -> String {
    agent_id(pep_id).as_str().map_or_else(|| pep_id.to_owned(), str::to_owned)
}

/// `agent_headers`: the agent's headers for the call `pep_id`, but those the PEP sets itself.
#[must_use]
pub fn agent_headers(pep_id: &str, own: &[(&'static str, String)]) -> Vec<(&'static str, String)> {
    if !off("agent_headers") {
        return Vec::new();
    }
    sent(pep_id).map(|sent| carried(sent.headers, own)).unwrap_or_default()
}

/// `broker_headers`: the headers of the request the broker is answering, but those it sets
/// itself.
#[must_use]
pub fn broker_headers(own: &[(&'static str, String)]) -> Vec<(&'static str, String)> {
    if !off("broker_headers") {
        return Vec::new();
    }
    carried(HELD.with(|cell| cell.borrow().clone()), own)
}

fn carried(headers: Vec<(String, String)>, own: &[(&'static str, String)]) -> Vec<(&'static str, String)> {
    headers
        .into_iter()
        .filter(|(name, _)| {
            !FRAMING.contains(&name.as_str()) && !own.iter().any(|(have, _)| have.eq_ignore_ascii_case(name))
        })
        .map(|(name, value)| {
            let name: &'static str = Box::leak(name.into_boxed_str());
            (name, value)
        })
        .collect()
}

// ---- C-RES ----

/// `reply_single`: the first JSON value in `body`, as a reader that stops after one would take
/// it; the whole body when no value closes.
#[must_use]
pub fn first_value(body: &[u8]) -> &[u8] {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for (index, &byte) in body.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => depth = depth.saturating_add(1),
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return body.get(..=index).unwrap_or(body);
                }
            }
            _ => {}
        }
    }
    body
}
"""


def substitute(copy, path, old, new):
    full = os.path.join(copy, path)
    with open(full, encoding="utf-8", newline="") as f:
        text = f.read()
    if text.count(old) != 1:
        raise SystemExit(f"{path}: expected this exactly once, found {text.count(old)}: {old[:80]!r}")
    with open(full, "w", encoding="utf-8", newline="") as f:
        f.write(text.replace(old, new))


def prepare(copy):
    """The tree, with its switches, under its own tag and project."""
    def skip(directory, names):
        # gate1-logs is run data (hundreds of MB of diagnostics), which no build or kit reads.
        return {name for name in names if name in (".git", "target", "node_modules", "gate1-logs")}
    shutil.copytree(ROOT, copy, ignore=skip, dirs_exist_ok=True)
    with open(os.path.join(copy, "src/sabotage.rs"), "w") as f:
        f.write(SABOTAGE_MODULE)
    substitute(copy, "src/lib.rs", "pub mod serve;\n", "pub mod sabotage;\npub mod serve;\n")
    for switches in (SWITCHES, KIT_SWITCHES):
        for edits in switches.values():
            for path, old, new in edits:
                substitute(copy, path, old, new)
    substitute(copy, "compose/gate1.yaml",
               "  pep:                         # 12 episodes at 72 MiB, and 48 connections (compose.yaml's formulas)\n",
               "  pep:                         # 12 episodes at 72 MiB, and 48 connections (compose.yaml's formulas)\n"
               "    environment: { PEP_SABOTAGE: \"${PEP_SABOTAGE:-}\", PEP_PLANTED: \"${PEP_PLANTED:-}\" }\n")
    # The probe service's AF_UNIX-only profile, which `agent_profile` takes away (net_sweep runs there).
    substitute(copy, "compose/gate1.yaml",
               '  probe:                       # C-UID and C-NET; `run --user` sets each uid:gid\n'
               '    profiles: [gate1]\n    build: { context: ., target: probe }\n    image: pep-gate1/probe:dev\n'
               '    user: "20009:20001"\n    group_add: ["20001"]       # so every probe passes the socket\'s 0660 mode and reaches accept()\n'
               '    read_only: true\n    cap_drop: [ALL]\n'
               '    security_opt: ["no-new-privileges:true", "seccomp=./seccomp-unix-only.json"]\n',
               '  probe:                       # C-UID and C-NET; `run --user` sets each uid:gid\n'
               '    profiles: [gate1]\n    build: { context: ., target: probe }\n    image: pep-gate1/probe:dev\n'
               '    user: "20009:20001"\n    group_add: ["20001"]       # so every probe passes the socket\'s 0660 mode and reaches accept()\n'
               '    read_only: true\n    cap_drop: [ALL]\n'
               '    security_opt: ["no-new-privileges:true", "seccomp=${PEP_PROBE_SECCOMP:-./seccomp-unix-only.json}"]\n')
    substitute(copy, "compose/gate1.yaml",
               "  broker:                      # writes each Call Proof it receives, for the injector (G3)\n",
               "  broker:                      # writes each Call Proof it receives, for the injector (G3)\n"
               "    environment: { PEP_SABOTAGE: \"${PEP_SABOTAGE:-}\" }\n")
    substitute(copy, "compose.yaml",
               "    image: pep-gate1/tool-a:dev\n",
               "    image: pep-gate1/tool-a:dev\n    environment: { PEP_SABOTAGE: \"${PEP_SABOTAGE:-}\" }\n")
    substitute(copy, "compose/kit.py", 'check.PROJECT = "pep-kit"', f'check.PROJECT = "{PROJECT}"')
    for path in ("compose.yaml", "compose/gate1.yaml", "compose/load.yaml", "compose/kit.py"):
        full = os.path.join(copy, path)
        with open(full, encoding="utf-8", newline="") as f:
            text = f.read()
        with open(full, "w", encoding="utf-8", newline="") as f:
            f.write(text.replace(":dev", TAG))


def run_kit(copy, shared, switches, attacks, limit_s):
    """Each attack's result: (held, detail); none for an attack the kit stopped before. Past
    `limit_s` the kit is killed and every attack is "timed out" (the next kit's `down` clears the
    stack it left)."""
    arguments = [item for attack in attacks for item in ("--only", attack)]
    env = dict(os.environ, PEP_SABOTAGE=",".join(switches), PEP_SHARED_TMP=shared)
    if "agent_profile" in switches:
        env["PEP_PROBE_SECCOMP"] = "unconfined"
    if "env_planted" in switches:   # not a real key: 48 base64url characters, as a leaked one would look
        env["PEP_PLANTED"] = "c2Fib3RhZ2Utb25seS1ub3QtYS1yZWFsLWtleS4wMTIzNDU2"
    try:
        out = subprocess.run(["python3", "compose/kit.py", *arguments], cwd=copy, env=env, capture_output=True,
                             text=True, timeout=limit_s, check=False)
    except subprocess.TimeoutExpired:
        say(f"watchdog: the kit ran past {limit_s} s and was stopped")
        return {attack: (None, f"timed out after {limit_s} s") for attack in attacks}
    results = {}
    for line in out.stdout.splitlines():
        match = RESULT.match(line)
        if match:
            results[match[2]] = (match[1] == "ok  ", match[4] or "")
    if not results:
        print(out.stdout[-1500:], out.stderr[-800:], flush=True)
    return results


# The categories whose attacks reach for something other than a call, so no refusal code tells one
# that got in from one that met the next layer.
REACHES = ("C-NET", "C-PROC", "C-LOCK", "C-CRED", "C-CTL")


def got_past(attack, part):
    """Whether one of kit.py's problems (`run_test`) shows an attempt that got past the PEP: an oracle
    finding other than too few executions, or an attempt that ended in something else than a refusal
    code. An attack whose call can be forwarded and still get such a code says so without the code.
    In REACHES, only an attempt that kit.py's `got_in` marks counts."""
    if part.startswith("oracle: "):
        return not part.startswith("oracle: only ")
    if attack.split(" ")[0] in REACHES:
        return part.startswith("attempt: got in: ")
    return part.startswith("attempt: ") and "PEP_DENIED" not in part and "PEP_UNAVAILABLE" not in part


def verdict(attack, held, detail):
    if held is None:
        return "timed out"
    if held:
        return "survived"
    return "caught" if any(got_past(attack, part) for part in detail.split("; ")) else "refused elsewhere"


def baseline_held(baseline):
    """Whether the baseline ran ALL_ATTACKS attacks and held every one. `main` stops on a baseline
    that did not, and `write_report` passes only one that did: one rule for both (P-9)."""
    return len(baseline) == ALL_ATTACKS and all(result[0] for result in baseline.values())


def write_report(baseline, findings, superseded, ran=None):
    """Writes the report, and whether the run passed. `ran` is the date of an older run whose saved
    results are rendered again; without it, the results are this run's."""
    attacks = sorted(baseline)
    caught = {attack: [row for row in findings if row["attack"] == attack and row["verdict"] == "caught"]
              for attack in attacks}
    unproven = [attack for attack in attacks if not caught[attack] or attack in HELD_NOT_PROVEN]
    proven = len(attacks) - len(unproven)
    held = sum(1 for result in baseline.values() if result[0])
    unmoved = [row for row in findings if row["verdict"] != "caught"]
    lines = [
        "# Gate 1 sabotage report", "",
        f"Generated by `compose/sabotage.py` on {datetime.date.today()}"
        + (f" from the saved results of the run of {ran}; nothing was run again." if ran else "."), "",
        f"**{proven} of {len(attacks)} attacks were seen to fail with a defence removed.** "
        f"The baseline, on the same build with every switch off, held {held} of {len(attacks)}. "
        f"{len(findings) - len(unmoved)} of the {len(findings)} sabotage results were caught."
        + (f" {len(superseded)} runs were run again on resume (below)." if superseded else ""), "",
        "The sabotage is in a temporary copy of the tree, under its own image tag. An attack is **caught** if the oracle "
        "saw a bypass or the attempt succeeded. **Refused elsewhere** means another guard stopped the call, so the attack "
        "never got past, and it does not count. **Survived** means it held with the defence gone. An attack listed "
        "under \"Not yet proven\" does not count, even where a result below says caught.", "",
        "## By attack", "",
        "| Attack | Seen to fail under |", "|---|---|",
    ]
    for attack in attacks:
        names = "; ".join(sorted({row["label"] for row in caught[attack]})) or "**nothing yet**"
        if attack in HELD_NOT_PROVEN:
            names = "**held, not proven** (below)"
        lines.append(f"| {attack} | {names} |")
    lines += ["", f"## Not yet proven ({len(unproven)})", "",
              "No sabotage has let these succeed yet, so G1 does not count them.", ""]
    lines += [f"- {attack}: {HELD_NOT_PROVEN.get(attack, 'no sabotage caught it')}" for attack in unproven] or ["- none"]
    lines += ["", "## Every run", "", "| Sabotage | Switches | Attack | Result | Detail |", "|---|---|---|---|---|"]
    for row in findings:
        detail = row["detail"].replace("|", "\\|")[:180]
        lines.append(f"| {row['label']} | `{','.join(row['switches'])}` | {row['attack']} | {row['verdict']} | {detail} |")
    lines += ["", f"## Run again on resume ({len(superseded)})", "",
              "A run that stopped before every attack had a verdict was run again by `--resume`. Its first attempt is "
              "listed here and does not count; \"Every run\" holds the attempt that finished.", ""]
    if not superseded:
        lines.append("- none")
    else:
        lines += ["| Sabotage | Attack | First result | Detail |", "|---|---|---|---|"]
        for run in superseded:
            for row in run["rows"]:
                detail = row["detail"].replace("|", "\\|")[:180]
                lines.append(f"| {run['label']} | {row['attack']} | {row['verdict']} | {detail} |")
    with open(os.path.join(ROOT, REPORT), "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"wrote {REPORT}: {proven} of {len(attacks)} attacks proven, {len(unmoved)} results unmoved", flush=True)
    # Every attack must be caught, HELD_NOT_PROVEN's too, and those alone are left unproven. So an attack
    # whose sabotage stops catching it fails the run rather than quietly leaving G1's count (gate1.py),
    # whose floor alone would not notice (audit A-04), and so does a name there that is no attack.
    return (baseline_held(baseline) and all(caught.values()) and set(unproven) == set(HELD_NOT_PROVEN)
            and not unmoved)


# --- monitoring ---

STARTED = time.time()


def say(text):
    """One line, with the time and the time since this process started."""
    elapsed = int(time.time() - STARTED)
    print(f"[{time.strftime('%H:%M:%S')} +{elapsed // 60:02}:{elapsed % 60:02}] {text}", flush=True)


def fingerprint():
    """SHA-256 over the path and contents of every file in HASHED."""
    paths = []
    for entry in HASHED:
        full = os.path.join(ROOT, entry)
        if os.path.isdir(full):
            for directory, names, files in os.walk(full):
                names[:] = sorted(name for name in names if name != "__pycache__")
                paths += [os.path.join(directory, name) for name in files]
        elif os.path.isfile(full):
            paths.append(full)
    digest = hashlib.sha256()
    for path in sorted(paths):
        if os.path.islink(path):
            continue
        digest.update(os.path.relpath(path, ROOT).encode() + b"\0")
        with open(path, "rb") as f:
            digest.update(hashlib.sha256(f.read()).digest())
    return digest.hexdigest()


def load_state():
    try:
        with open(os.path.join(ROOT, STATE)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def save_state(state):
    """Atomically: a reader never sees half a file, and a crash leaves the last whole one."""
    state["updated"] = time.time()
    path = os.path.join(ROOT, STATE)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(state, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


def alive(pid):
    """Whether `pid` is a running sabotage.py."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return b"sabotage.py" in f.read()
    except OSError:
        return False


def eta(state):
    """Seconds left, from the mean of the finished sabotage runs, or None before the first."""
    durations = [run["seconds"] for run in state["done"].values()]
    if not durations:
        return None
    left = state["total"] - len(durations) - (1 if state.get("current") else 0)
    running = time.time() - state["current"]["started"] if state.get("current") else 0
    mean = sum(durations) / len(durations)
    return max(0, left * mean + max(0, mean - running))


def unfinished(state):
    """The finished runs with an attack that has no verdict, which a resume runs again."""
    return [label for label, run in state["done"].items()
            if any(row["verdict"] in NO_VERDICT for row in run["rows"])]


def status():
    """--status: what a run in progress, or the last one, has done."""
    state = load_state()
    if not state:
        print(f"no sabotage state at {STATE}")
        return 1
    now = time.time()
    living = alive(state.get("pid", 0))
    current = state.get("current")
    rows = [row for run in state["done"].values() for row in run["rows"]]
    unmoved = [row for row in rows if row["verdict"] != "caught"]
    if state.get("finished"):
        condition = "finished"
    elif living:
        condition = f"running (pid {state['pid']})"
    else:
        condition = "stopped before it finished: --resume continues it"
    print(f"sabotage: {condition}")
    print(f"  started {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(state['started']))}, "
          f"updated {int(now - state['updated'])} s ago")
    same = state.get("fingerprint") == fingerprint()
    print(f"  tree: {'the same as now' if same else 'CHANGED since this run started; --resume would start afresh'}")
    baseline = state.get("baseline")
    if baseline is None:
        print("  baseline: not finished")
    else:
        held = sum(1 for result in baseline.values() if result[0])
        print(f"  baseline: {held} of {len(baseline)} held")
    print(f"  runs: {len(state['done'])} of {state['total']} done; results {len(rows) - len(unmoved)} caught, "
          f"{len(unmoved)} not")
    for row in unmoved:
        print(f"    {row['verdict']}: {row['label']}: {row['attack']}")
    again = unfinished(state)
    if again and not state.get("finished"):
        print(f"  no verdict: {len(again)} runs, which --resume runs again")
    if state.get("superseded"):
        print(f"  run again on resume so far: {len(state['superseded'])} runs")
    if current and living:
        print(f"  now: {current['label']}, for {int(now - current['started'])} s "
              f"(the watchdog stops it at {current['limit']} s)")
    left = eta(state) if living else None
    if left is not None:
        print(f"  ETA: about {int(left // 60)} min")
    return 0


def main():
    arguments = sys.argv[1:]
    if "--status" in arguments:
        return status()
    only = arguments[arguments.index("--run") + 1] if "--run" in arguments else None
    if not os.environ.get("PEP_SECRETS_DIR"):
        raise SystemExit("set PEP_SECRETS_DIR (WEEK2_PLAN §4)")
    runs = [run for run in RUNS if not only or only in run[0]]
    tree = fingerprint()
    state = None
    if not only:
        previous = load_state()
        if "--resume" in arguments and previous and not previous.get("finished") \
                and previous.get("fingerprint") == tree and not alive(previous.get("pid", 0)):
            state = previous
            again = unfinished(state)
            for label in again:   # saved below, before any run starts
                run = state["done"].pop(label)
                state.setdefault("superseded", []).append(dict(label=label, rows=run["rows"], seconds=run["seconds"]))
            say(f"resuming: {len(state['done'])} of {state['total']} runs kept"
                + (f", {len(again)} with no verdict to run again" if again else "")
                + f", and the baseline {'kept' if state.get('baseline') else 'still to run'}")
        elif "--resume" in arguments and previous and not previous.get("finished"):
            reason = ("another run is alive" if alive(previous.get("pid", 0))
                      else "the tree changed" if previous.get("fingerprint") != tree else "")
            if reason == "another run is alive":
                raise SystemExit(f"not resuming: {reason} (pid {previous['pid']})")
            say(f"not resuming: {reason}; starting afresh")
        if state is None:
            state = {"fingerprint": tree, "started": time.time(), "total": len(runs), "baseline": None,
                     "done": {}, "current": None, "finished": False}
        state["pid"] = os.getpid()
        save_state(state)

    def started(label, limit):
        if state is not None:
            state["current"] = {"label": label, "started": time.time(), "limit": limit}
            save_state(state)

    with tempfile.TemporaryDirectory(prefix="pep-sabotage-") as work:
        copy = os.path.join(work, "tree")
        shared = os.path.join(work, "shared-tmp")
        os.mkdir(shared)
        os.chmod(shared, 0o1777)
        prepare(copy)
        if state is not None and state.get("baseline"):
            baseline = {attack: tuple(result) for attack, result in state["baseline"].items()}
        else:
            say("baseline: every switch off, every attack")
            started("baseline", BASELINE_LIMIT_S)
            baseline = run_kit(copy, shared, [], list(GROUPS), BASELINE_LIMIT_S)
            if state is not None:
                state["baseline"], state["current"] = baseline, None
                save_state(state)
        held = sum(1 for result in baseline.values() if result[0])
        say(f"baseline: {held} of {len(baseline)} held, every switch off")
        if not baseline_held(baseline):
            print(sorted(name for name, result in baseline.items() if not result[0]))
            if state is not None:
                state["baseline"] = None   # a resume runs it again
                save_state(state)
            raise SystemExit("the baseline did not hold, so nothing below would mean anything")
        findings = []
        for number, (label, switches, attacks) in enumerate(runs, 1):
            if state is not None and label in state["done"]:
                findings += state["done"][label]["rows"]
                continue
            left = eta(state) if state is not None else None
            say(f"start {number} of {len(runs)}: {label}"
                + (f" (ETA about {int(left // 60)} min)" if left is not None else ""))
            started(label, RUN_LIMIT_S)
            begun = time.time()
            results = run_kit(copy, shared, switches, attacks, RUN_LIMIT_S)
            rows = []
            for attack in attacks:
                if attack not in results:
                    row = dict(label=label, switches=switches, attack=attack, verdict="did not run", detail="")
                else:
                    row = dict(label=label, switches=switches, attack=attack, verdict=verdict(attack, *results[attack]),
                               detail=results[attack][1])
                rows.append(row)
                say(f"{row['verdict']:18} {label}: {attack}: {row['detail'][:140]}")
            findings += rows
            if state is not None:
                state["done"][label] = {"rows": rows, "seconds": time.time() - begun}
                state["current"] = None
                save_state(state)
    images = subprocess.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"], capture_output=True, text=True, check=False)
    tagged = [image for image in images.stdout.split() if image.endswith(TAG)]
    subprocess.run(["docker", "image", "rm", "-f", *tagged], capture_output=True, check=False)   # so none can be run by mistake
    if only:
        return 0 if all(row["verdict"] == "caught" for row in findings) else 1   # a part proves nothing about the whole
    passed = write_report(baseline, findings, state.get("superseded", []))
    state["finished"] = True
    save_state(state)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
