"""Schema validation; unexpected fields and invalid hexadecimal data are fatal."""
from __future__ import annotations
from datetime import datetime
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Incident(StrictModel):
    report_id: str = Field(min_length=1, max_length=128)
    issuer_id: str = Field(min_length=1)
    incident_type: str
    severity: Literal["low", "medium", "high", "critical"]
    reported_at_utc: str
    affected_asset: str
    summary_digest: str
    classification: str
    schema_version: Literal["1.0"] = "1.0"

    @field_validator("reported_at_utc")
    @classmethod
    def timestamp_utc(cls, value):
        if not value.endswith("Z") or datetime.fromisoformat(value.replace("Z", "+00:00")).utcoffset().total_seconds() != 0:
            raise ValueError("timestamp must be UTC and terminate in Z")
        return value


class SourceRef(StrictModel):
    chain_id: int = Field(gt=0)
    contract: str
    source_issuer: str
    tx_hash: str
    block_hash: str
    block_number: int = Field(ge=0)
    transaction_index: int = Field(ge=0)
    event_index: int = Field(ge=0)
    evidence_digest: str
    report_id_hash: str

    @field_validator("tx_hash", "block_hash", "evidence_digest", "report_id_hash")
    @classmethod
    def bytes32(cls, value):
        if not isinstance(value, str) or not value.startswith("0x") or len(value) != 66:
            raise ValueError("expected 0x-prefixed bytes32")
        bytes.fromhex(value[2:])
        return value.lower()

    @field_validator("contract", "source_issuer")
    @classmethod
    def address(cls, value):
        if not isinstance(value, str) or not value.startswith("0x") or len(value) != 42:
            raise ValueError("expected 0x-prefixed 20-byte contract address")
        bytes.fromhex(value[2:])
        return value.lower()


class PassportBody(StrictModel):
    protocol_version: Literal["1.0"]
    passport_id: str
    source: SourceRef
    destination_chain_id: int = Field(gt=0)
    transfer_method: Literal["centralized", "threshold", "proof_based"]
    proof_commitment: str
    confirmation_requirement: int = Field(ge=1)
    observed_confirmations: int = Field(ge=0)
    trust_assumptions: list[str]
    issuer_public_key: str
    issuer_key_id: str
    committee_epoch: int = Field(ge=0)
    policy_version: str
    revocation_reference: str
    created_at: int = Field(ge=0)
    expires_at: int = Field(gt=0)

    @model_validator(mode="after")
    def valid_times(self):
        if self.expires_at <= self.created_at:
            raise ValueError("passport expiry cannot precede creation")
        return self


class Passport(StrictModel):
    body: PassportBody
    passport_digest: str
    issuer_signature: str
    artifact: dict


class Policy(StrictModel):
    policy_id: str = "high-assurance-incident-evidence-v1"
    policy_version: str = "1.0"
    accepted_methods: list[Literal["centralized", "threshold", "proof_based"]] = ["threshold", "proof_based"]
    minimum_confirmations: int = Field(default=6, ge=1)
    minimum_threshold: int = Field(default=2, ge=1)
    allow_trusted_checkpoint: bool = True
    maximum_checkpoint_age_seconds: int = Field(default=3600, ge=1)
    maximum_passport_age_seconds: int = Field(default=86400, ge=1)
    reject_conflicts: bool = True
    require_destination_binding: bool = True
    allow_centralized_relayer: bool = False

    @classmethod
    def permissive(cls):
        return cls(policy_id="experimental-all-methods-v1",accepted_methods=["centralized", "threshold", "proof_based"],allow_centralized_relayer=True)