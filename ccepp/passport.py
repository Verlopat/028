"""Create cryptographically bound passport artifacts and trust-aware decisions."""
from __future__ import annotations
import copy
import time
from typing import Callable

from .crypto import hash_obj, source_locator, key_id, public_hex, sign_obj, verify_obj
from .models import Passport, PassportBody, Policy, SourceRef

ASSUMPTIONS = {
    "centralized": ["One registered relayer must attest honestly", "Destination registrar follows the off-chain verifier"],
    "threshold": ["Fewer than the authorized threshold of committee signers must collude", "Destination registrar follows the off-chain verifier"],
    "proof_based": ["Pinned source checkpoint is honest and current", "Confirmation depth is not consensus finality", "Destination registrar follows the off-chain verifier"],
}


def transfer_statement(source: dict, destination: int, minimum_confirmations: int, committee_epoch: int = 0) -> dict:
    return {"source": source, "destination_chain_id": destination,
            "confirmation_requirement": minimum_confirmations, "committee_epoch": committee_epoch}


def attest(method: str, statement: dict, keys: list) -> dict:
    domain = "relay" if method == "centralized" else "committee"
    if method not in ("centralized", "threshold"):
        raise ValueError("signature attestation requires centralized or threshold")
    return {"kind": method, "statement": copy.deepcopy(statement), "signatures": [
        {"public_key": public_hex(k), "signature": sign_obj(k, domain, statement)} for k in keys]}


def create_passport(source: SourceRef, dest_id: int, method: str, artifact: dict,
                    issuer, *, required=6, confirmed=6, epoch=0, policy_version="1.0",
                    created_at=None, expires_in=86400, nonce=0):
    t = int(time.time()) if created_at is None else created_at
    public = public_hex(issuer)
    body = {"protocol_version": "1.0", "source": source.model_dump(),
            "destination_chain_id": dest_id, "transfer_method": method,
            "proof_commitment": hash_obj("artifact", artifact),
            "confirmation_requirement": required, "observed_confirmations": confirmed,
            "trust_assumptions": ASSUMPTIONS[method], "issuer_public_key": public,
            "issuer_key_id": key_id(public), "committee_epoch": epoch,
            "policy_version": policy_version, "revocation_reference": "destination-revocations-v1",
            "created_at": t, "expires_at": t + expires_in}
    body["passport_id"] = hash_obj("source", [source.model_dump(), dest_id, method, nonce, t])
    validated = PassportBody.model_validate(body).model_dump()
    digest = hash_obj("passport", validated)
    return Passport.model_validate({"body": validated, "passport_digest": digest,
                                    "issuer_signature": sign_obj(issuer, "passport", validated),
                                    "artifact": artifact}).model_dump()


class VerificationContext:
    """Supplied by blockchain adapter or a controlled test fixture.

    No direct access to an attack label; all checks depend on artifacts/state.
    """
    def __init__(self, *, source_chain: int, dest_chain: int, authorized_issuers: set[str],
                 relayer_keys: set[str], committee_keys: set[str], checkpoint_verify: Callable | None = None,
                 registry=None, now: int | None = None, required_source_contract: str | None = None,
                 experimental_mode: bool = False):
        self.source_chain = source_chain
        self.dest_chain = dest_chain
        self.issuers = authorized_issuers
        self.relayers = relayer_keys
        self.committee = committee_keys
        self.checkpoint_verify = checkpoint_verify
        self.registry = registry
        self.now = int(time.time()) if now is None else now
        self.source_contract = required_source_contract
        self.experimental_mode = experimental_mode


def verify_passport(raw: dict, policy: Policy, context: VerificationContext,
                    *, experimental_disable: tuple[str, ...] = ()) -> dict:
    # Feature omission is permitted ONLY in explicitly marked local ablation contexts.
    disabled = set(experimental_disable)
    ablatable = {"source_chain","source_contract","replay","revocation",
                 "confirmation","destination_binding"}
    if disabled and (not context.experimental_mode or not disabled <= ablatable):
        raise ValueError("unsafe ablation controls require an experimental verification context")
    checks = {}
    reasons = []
    residual = []

    def check(name: str, outcome: bool):
        if name in disabled:
            checks[name] = "ablated"
            return
        checks[name] = "pass" if outcome else "fail"
        if not outcome:
            reasons.append(name.upper())

    try:
        passport = Passport.model_validate(raw)
        body = passport.body
        source = body.source
        artifact = passport.artifact
        check("schema", True)
    except Exception as exc:
        return {"passport_id": None, "decision": "UNVERIFIABLE", "assurance_level": "none",
                "checks": {"schema": "fail"}, "reason_codes": ["SCHEMA_ERROR"],
                "residual_assumptions": [], "error": str(exc)}

    b = body.model_dump()
    check("passport_hash", passport.passport_digest == hash_obj("passport", b))
    check("passport_id", isinstance(body.passport_id,str) and body.passport_id.startswith("0x")
          and len(body.passport_id)==66 and all(c in "0123456789abcdef" for c in body.passport_id[2:]))
    check("passport_signature", verify_obj(body.issuer_public_key, "passport", b, passport.issuer_signature))
    check("issuer_key_id", key_id(body.issuer_public_key) == body.issuer_key_id)
    check("issuer_authorization", body.issuer_key_id in context.issuers)
    check("source_chain", source.chain_id == context.source_chain)
    check("destination_binding", body.destination_chain_id == context.dest_chain)
    check("source_contract", context.source_contract is None or source.contract == context.source_contract.lower())
    check("artifact_commitment", body.proof_commitment == hash_obj("artifact", artifact))
    check("policy_version", body.policy_version == policy.policy_version)
    check("method_allowed", body.transfer_method in policy.accepted_methods and
          (body.transfer_method != "centralized" or policy.allow_centralized_relayer))
    check("assumptions_disclosed", body.trust_assumptions == ASSUMPTIONS[body.transfer_method])
    check("freshness", body.created_at <= context.now < body.expires_at and
          context.now - body.created_at <= policy.maximum_passport_age_seconds)
    check("confirmation", body.observed_confirmations >= max(body.confirmation_requirement, policy.minimum_confirmations))
    revoked = False
    replay = False
    conflict = False
    if context.registry is not None:
        status = context.registry.status(body.passport_id, source_locator(source.model_dump()), body.issuer_key_id)
        revoked = status["revoked"]
        replay = status["replay"]
        conflict = status.get("conflict", False)
    check("revocation", not revoked)
    check("replay", not replay)
    check("conflicts", not (policy.reject_conflicts and conflict))

    statement = transfer_statement(source.model_dump(), body.destination_chain_id,
                                   body.confirmation_requirement, body.committee_epoch)
    if body.transfer_method in ("centralized", "threshold"):
        check("statement_binding", artifact.get("statement") == statement and artifact.get("kind") == body.transfer_method)
        allowed = context.relayers if body.transfer_method == "centralized" else context.committee
        valid_signers = set()
        revoked_present = False
        for signature in artifact.get("signatures", []):
            pk = signature.get("public_key", "")
            if pk not in allowed:
                continue
            is_revoked = bool(context.registry is not None and
                              hasattr(context.registry, "is_key_revoked") and
                              context.registry.is_key_revoked(pk))
            revoked_present = revoked_present or is_revoked
            if not is_revoked and verify_obj(pk, "relay" if body.transfer_method == "centralized" else "committee",
                                            statement, signature.get("signature", "")):
                valid_signers.add(pk)
        needed = 1 if body.transfer_method == "centralized" else policy.minimum_threshold
        check("signer_revocation", not revoked_present)
        check("signature_quorum", len(valid_signers) >= needed)
        residual = ASSUMPTIONS[body.transfer_method]
    else:
        if context.checkpoint_verify is None or not policy.allow_trusted_checkpoint:
            check("checkpoint_verified", False)
        else:
            try:
                verdict = context.checkpoint_verify(artifact, source.model_dump(), policy, context.now)
                check("checkpoint_verified", verdict is True)
            except Exception:
                check("checkpoint_verified", False)
        residual = ASSUMPTIONS[body.transfer_method]

    if revoked and "revocation" not in disabled:
        decision = "REVOKED"
    elif not checks["freshness"] == "pass":
        decision = "EXPIRED"
    elif conflict:
        decision = "CONFLICT"
    elif checks["confirmation"] == "fail" and all(v == "pass" for k, v in checks.items() if k != "confirmation"):
        decision = "PENDING_FINALITY"
    elif all(v in ("pass", "ablated") for v in checks.values()):
        decision = "ACCEPT_WITH_ASSUMPTIONS" if residual else "ACCEPT"
    elif checks.get("checkpoint_verified") == "fail":
        decision = "UNVERIFIABLE"
    else:
        decision = "REJECT"
    return {"passport_id": body.passport_id, "decision": decision,
            "assurance_level": "medium" if decision == "ACCEPT_WITH_ASSUMPTIONS" else "none" if decision != "ACCEPT" else "high",
            "checks": checks, "reason_codes": reasons if reasons else ["TRUST_ASSUMPTIONS_ACCEPTED"] if residual else ["ALL_CHECKS_PASSED"],
            "residual_assumptions": residual,
            "ablation_test_only": sorted(disabled) if disabled else []}