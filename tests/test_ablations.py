"""Check that each unsafe off-chain P1 ablation changes only the intended guard."""
import pytest

from ccepp.crypto import demo_key, key_id, public_hex
from ccepp.models import SourceRef, Policy
from ccepp.passport import VerificationContext, create_passport, verify_passport
from ccepp.experiments import SnapshotRegistry
from ccepp.ablations import evaluate_p1_ablations


def case():
    source=SourceRef(chain_id=31337,contract="0x"+"ab"*20,
        source_issuer="0x"+"10"*20,tx_hash="0x"+"01"*32,
        block_hash="0x"+"02"*32,block_number=10,transaction_index=0,
        event_index=0,evidence_digest="0x"+"cd"*32,report_id_hash="0x"+"ff"*32)
    issuer=demo_key(42,"issuer")
    passport=create_passport(source,31338,"proof_based",{"kind":"proof_based","fixture":True},issuer,
        required=6,confirmed=6,created_at=123456,expires_in=86400)
    context=VerificationContext(source_chain=31337,dest_chain=31338,
        authorized_issuers={key_id(public_hex(issuer))},relayer_keys=set(),committee_keys=set(),
        checkpoint_verify=lambda a,s,p,now: True,registry=SnapshotRegistry(),
        required_source_contract=source.contract,now=123457)
    return passport,issuer,Policy.permissive(),context


def test_guards_required_and_counterfactuals_are_labeled():
    passport,issuer,policy,context=case()
    rows=evaluate_p1_ablations(passport,issuer,policy,context)
    assert {row["ablation"] for row in rows}=={"A1","A2","A3","A4","A5","A6","A7"}
    for row in rows:
        assert row["scope"]
    for row in rows:
        if row["ablation"] in {"A1","A2","A3","A4","A7"}:
            assert row["baseline_decision"]!="ACCEPT_WITH_ASSUMPTIONS"
            assert row["ablated_decision"]=="ACCEPT_WITH_ASSUMPTIONS"
            assert row["regression_observed"] is True


def test_unsafe_disabling_rejected_by_default():
    passport,issuer,policy,context=case()
    with pytest.raises(ValueError):
        verify_passport(passport,policy,context,experimental_disable=("replay",))
