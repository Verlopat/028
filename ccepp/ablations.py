"""Controlled P1 ablations; NEVER use these verifier settings in a real trust decision.

These tests remove a named verifier guard one at a time. The registrar and
Solidity registry remain unchanged; an off-chain ablation acceptance must not
be reported as a successful on-chain replay or an on-chain security bypass.
"""
from __future__ import annotations

import copy
from .crypto import hash_obj, sign_obj
from .passport import VerificationContext, verify_passport
from .experiments import SnapshotRegistry


def _resign(passport: dict, issuer):
    body = passport["body"]
    passport["passport_digest"] = hash_obj("passport", body)
    passport["issuer_signature"] = sign_obj(issuer, "passport", body)
    return passport


def _context(ctx: VerificationContext, registry: SnapshotRegistry):
    return VerificationContext(
        source_chain=ctx.source_chain,
        dest_chain=ctx.dest_chain,
        authorized_issuers=set(ctx.issuers),
        relayer_keys=set(ctx.relayers),
        committee_keys=set(ctx.committee),
        checkpoint_verify=ctx.checkpoint_verify,
        registry=registry,
        required_source_contract=ctx.source_contract,
        now=ctx.now,
        experimental_mode=True,
    )


def evaluate_p1_ablations(passport: dict, issuer, policy, context: VerificationContext):
    """Return control-versus-guard-omission results without mutating chain state.

    A1, A2, A3, A4, A7 test off-chain controls. A5 measures information
    suppression only, not a usability outcome. A6 compares checkpoint-age
    policies using the genuine callback, when a stale checkpoint is present.
    """
    if passport["body"]["transfer_method"] != "proof_based":
        raise ValueError("ablation suite expects P1 proof-based passport")
    rows = []
    cases = (
        ("A1", "source-chain substitution", ("source_chain",)),
        ("A2", "destination replay", ("replay",)),
        ("A3", "issuer revocation", ("revocation",)),
        ("A4", "finality requirement", ("confirmation",)),
        ("A7", "destination-chain substitution", ("destination_binding",)),
    )
    for ident, attack, disabled in cases:
        mutated=copy.deepcopy(passport)
        registry=SnapshotRegistry()
        body=mutated["body"]
        if ident=="A1":
            body["source"]["chain_id"]=body["source"]["chain_id"]+1
            _resign(mutated,issuer)
        elif ident=="A2":
            registry.used_passports.add(body["passport_id"])
        elif ident=="A3":
            registry.revoked.add(body["issuer_key_id"])
        elif ident=="A4":
            body["observed_confirmations"]=max(0,body["confirmation_requirement"]-1)
            _resign(mutated,issuer)
        elif ident=="A7":
            body["destination_chain_id"]=body["destination_chain_id"]+1
            _resign(mutated,issuer)
        ctx=_context(context,registry)
        control=verify_passport(mutated,policy,ctx)
        ablated=verify_passport(mutated,policy,ctx,experimental_disable=disabled)
        rows.append({"ablation":ident,"scenario":attack,"baseline_decision":control["decision"],
            "ablated_decision":ablated["decision"],"guard_removed":";".join(disabled),
            "regression_observed":ablated["decision"]=="ACCEPT_WITH_ASSUMPTIONS" and
                                  control["decision"]!="ACCEPT_WITH_ASSUMPTIONS",
            "scope":"OFFCHAIN_VERIFIER_TEST_ONLY"})
    good=_context(context,SnapshotRegistry())
    full=verify_passport(passport,policy,good)
    rows.append({"ablation":"A5","scenario":"hide trust explanation",
        "baseline_decision":full["decision"],"ablated_decision":full["decision"],
        "guard_removed":"human-readable reason codes and residual assumptions",
        "regression_observed":False,"scope":"PRESENTATION_ONLY_NO_HUMAN_SUBJECT_RESULTS"})
    strict=policy.model_copy(update={"maximum_checkpoint_age_seconds":1})
    relaxed=policy.model_copy(update={"maximum_checkpoint_age_seconds":86400})
    p1=verify_passport(passport,strict,good)
    p2=verify_passport(passport,relaxed,good)
    rows.append({"ablation":"A6","scenario":"allow old checkpoint under relaxed age threshold",
        "baseline_decision":p1["decision"],"ablated_decision":p2["decision"],
        "guard_removed":"checkpoint age threshold: 1 to 86400 seconds",
        "regression_observed":p1["decision"]!="ACCEPT_WITH_ASSUMPTIONS" and p2["decision"]=="ACCEPT_WITH_ASSUMPTIONS",
        "scope":"POLICY_CHANGE_WITH_GENUINE_PROOF_CALLBACK"})
    return rows
