from __future__ import annotations
import copy
import json
import time
import pytest
from ccepp.crypto import canonical, parse_json, hash_obj, demo_key, key_id, public_hex, source_locator
from ccepp.models import Policy, SourceRef
from ccepp.passport import (VerificationContext, transfer_statement, attest, create_passport,
                            verify_passport)
from ccepp.experiments import SnapshotRegistry, mutate, synthetic_incidents


def fixture(method="centralized",t=123456):
    src=SourceRef(chain_id=31337,contract="0x"+"ab"*20,source_issuer="0x"+"01"*20,tx_hash="0x"+"01"*32,
                  block_hash="0x"+"02"*32,block_number=10,transaction_index=0,
                  event_index=0,evidence_digest="0x"+"cd"*32,report_id_hash="0x"+"ff"*32)
    issuer=demo_key(42,"issuer"); relay=demo_key(42,"relay")
    keys=[demo_key(42,"committee",i) for i in range(5)]
    stmt=transfer_statement(src.model_dump(),31338,6,0)
    artifact=(attest(method,stmt,[relay] if method=="centralized" else keys[:2])
              if method!="proof_based" else {"kind":"proof_based","mock_fixture":True})
    passport=create_passport(src,31338,method,artifact,issuer,required=6,confirmed=6,
                              created_at=t,expires_in=86400)
    context=VerificationContext(source_chain=31337,dest_chain=31338,
            authorized_issuers={key_id(public_hex(issuer))},relayer_keys={public_hex(relay)},
            committee_keys={public_hex(k) for k in keys},checkpoint_verify=lambda a,s,p,now: True,
            registry=SnapshotRegistry(),required_source_contract=src.contract,now=t+1)
    policy=Policy.permissive()
    return passport,context,policy


def test_canonical_rejects_duplicate_nan_and_unicode_collision():
    assert canonical({"b":2,"a":1})==canonical({"a":1,"b":2})
    with pytest.raises(ValueError):parse_json('{"a":1,"a":2}')
    with pytest.raises(ValueError):canonical({"a":float("nan")})
    with pytest.raises(ValueError):canonical({"e\u0301":1,"é":2})


@pytest.mark.parametrize("method",["centralized","threshold","proof_based"])
def test_valid_passport_under_test_context(method):
    p,context,policy=fixture(method)
    assert verify_passport(p,policy,context)["decision"]=="ACCEPT_WITH_ASSUMPTIONS"


def test_source_locator_ignores_digest_but_binds_event():
    p,ctx,policy=fixture()
    src=p["body"]["source"]
    modified=copy.deepcopy(src);modified["evidence_digest"]="0x"+"ef"*32
    assert source_locator(src)==source_locator(modified)
    modified["event_index"]+=1
    assert source_locator(src)!=source_locator(modified)


@pytest.mark.parametrize("attack",["AT1","AT2","AT3","AT4","AT5","AT6","AT7","AT9","AT10","AT11","AT13","AT14"])
def test_attack_detection(attack):
    p,ctx,policy=fixture("threshold")
    changed,reg,now,residual=mutate(p,attack)
    c=VerificationContext(source_chain=ctx.source_chain,dest_chain=ctx.dest_chain,
       authorized_issuers=ctx.issuers,relayer_keys=ctx.relayers,committee_keys=ctx.committee,
       checkpoint_verify=ctx.checkpoint_verify,registry=reg,
       required_source_contract=ctx.source_contract,now=ctx.now if now is None else now)
    assert verify_passport(changed,policy,c)["decision"] not in ("ACCEPT","ACCEPT_WITH_ASSUMPTIONS")


def test_committee_subthreshold_is_rejected_with_resigned_artifact():
    p,ctx,policy=fixture("threshold")
    p["artifact"]["signatures"]=p["artifact"]["signatures"][:1]
    assert verify_passport(p,policy,ctx)["decision"]=="REJECT"


def test_replay_revocation_and_expiry():
    p,ctx,policy=fixture()
    ctx.registry.used_passports.add(p["body"]["passport_id"])
    assert verify_passport(p,policy,ctx)["decision"]=="REJECT"
    ctx.registry.used_passports.clear()
    ctx.registry.revoked.add(p["body"]["issuer_key_id"])
    assert verify_passport(p,policy,ctx)["decision"]=="REVOKED"
    ctx.registry.revoked.clear()
    ctx.now=p["body"]["expires_at"]+1
    assert verify_passport(p,policy,ctx)["decision"]=="EXPIRED"


def test_signer_compromise_is_residual_not_magically_detected():
    p,ctx,policy=fixture("threshold")
    changed,reg,now,residual=mutate(p,"AT8")
    assert residual
    ctx.registry=reg
    assert verify_passport(changed,policy,ctx)["decision"]=="ACCEPT_WITH_ASSUMPTIONS"


def test_streamed_reports_are_reproducible():
    assert list(synthetic_incidents(10,4))==list(synthetic_incidents(10,4))
    assert list(synthetic_incidents(10,4))!=list(synthetic_incidents(10,5))
def test_revoked_relayer_and_committee_signer_fail():
    for method in ("centralized", "threshold"):
        passport,ctx,policy=fixture(method)
        signer=passport["artifact"]["signatures"][0]["public_key"]
        ctx.registry.revoked.add(key_id(signer))
        decision=verify_passport(passport,policy,ctx)
        assert decision["decision"]=="REJECT"
        assert decision["checks"]["signer_revocation"]=="fail"
