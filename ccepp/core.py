"""Deterministic, explicitly scoped cross-chain evidence passport prototype."""
from __future__ import annotations
import copy, hashlib, json, time
from dataclasses import dataclass, field
from typing import Any
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
EVIDENCE=b"CCEPP-EVIDENCE-v1\x00"; CLAIM=b"CCEPP-CLAIM-v1\x00"; PASSPORT=b"CCEPP-PASSPORT-v1\x00"; PROOF=b"CCEPP-CHECKPOINT-v1\x00"
def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def digest(domain,value):return hashlib.sha256(domain+canonical(value)).hexdigest()
def key_id(private):return private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
def sign(private,domain,value):return private.sign(domain+canonical(value)).hex()
def valid_sig(public,domain,value,signature):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(bytes.fromhex(signature),domain+canonical(value))
        return True
    except (ValueError,TypeError,InvalidSignature):return False
@dataclass
class Registries:
    source_chain_id:int=31337
    destination_chain_id:int=31338
    source_events:dict=field(default_factory=dict)
    checkpoints:dict=field(default_factory=dict)
    accepted_passports:set=field(default_factory=set)
    accepted_sources:set=field(default_factory=set)
    revoked_issuers:set=field(default_factory=set)
    revoked_passports:set=field(default_factory=set)
    revoked_sources:set=field(default_factory=set)
    @staticmethod
    def source_id(source):return digest(CLAIM,source)
    def source_commit(self,report,block=100):
        d=digest(EVIDENCE,report)
        source={"chain_id":self.source_chain_id,"contract":"0x"+"ab"*20,"tx_hash":"0x"+digest(b"CCEPP-SIMTX-v1\x00",{"evidence":d,"block":block}),"block_number":block,"event_index":0,"evidence_digest":d}
        self.source_events[self.source_id(source)]=copy.deepcopy(source)
        return source
    def pin_checkpoint(self,source,observed_height):
        cp={"source_id":self.source_id(source),"source_block":source["block_number"],"observed_height":observed_height,"event_commitment":digest(CLAIM,source),"checkpoint_trust":"pinned-local-simulator"}
        self.checkpoints[cp["source_id"]]=copy.deepcopy(cp)
        return cp
    def consume(self,passport):
        body=passport["body"];pid=body["passport_id"];sid=self.source_id(body["source"])
        if pid in self.accepted_passports or sid in self.accepted_sources:return False
        self.accepted_passports.add(pid);self.accepted_sources.add(sid);return True
def make_attestation(claim,keys,method):
    return {"method":method,"signatures":[{"signer":key_id(k),"signature":sign(k,CLAIM,claim)} for k in keys]}
def make_checkpoint_proof(source,checkpoint):
    return {"method":"checkpoint","checkpoint":copy.deepcopy(checkpoint),"event_commitment":digest(CLAIM,source)}
def issue_passport(source,dest_chain_id,method,artifact,issuer,observations=6,required=6,expires_at=4102444800):
    body={"protocol_version":"1.0-simulation","source":copy.deepcopy(source),"destination_chain_id":dest_chain_id,"method":method,"artifact_digest":digest(PROOF,artifact),"confirmation_requirement":required,"observed_confirmations":observations,"expires_at":expires_at,"issuer":key_id(issuer),"assumptions":{"centralized":["single-relayer-honesty"],"committee":["committee-threshold-honesty"],"checkpoint":["source-checkpoint-provider-honesty","local-simulation-not-receipt-proof"]}[method]}
    body["passport_id"]=digest(PASSPORT,body)
    return {"body":body,"issuer_signature":sign(issuer,PASSPORT,body),"artifact":copy.deepcopy(artifact)}
def verify(passport,registries,authorized_issuers,authorized_relayers,authorized_committee,threshold=2,min_confirmations=6,now=None,consume=False):
    checks=[]
    def check(name,ok):checks.append({"check":name,"passed":bool(ok)})
    try:
        body=passport["body"];artifact=passport["artifact"];source=body["source"];sid=registries.source_id(source);pid=body["passport_id"]
        check("passport-id",digest(PASSPORT,{k:v for k,v in body.items() if k!="passport_id"})==pid)
        check("passport-signature",valid_sig(body["issuer"],PASSPORT,body,passport["issuer_signature"]))
        check("issuer-authorization",body["issuer"] in authorized_issuers)
        check("destination-binding",body["destination_chain_id"]==registries.destination_chain_id)
        check("source-chain-binding",source["chain_id"]==registries.source_chain_id)
        check("source-reference",registries.source_events.get(sid)==source)
        check("artifact-integrity",body["artifact_digest"]==digest(PROOF,artifact))
        check("replay-protection",pid not in registries.accepted_passports and sid not in registries.accepted_sources)
        check("freshness",(now if now is not None else int(time.time()))<body["expires_at"])
        revoked=body["issuer"] in registries.revoked_issuers or pid in registries.revoked_passports or sid in registries.revoked_sources
        check("revocation",not revoked)
        finality=body["observed_confirmations"]>=max(min_confirmations,body["confirmation_requirement"])
        check("finality-threshold",finality)
        method=body["method"]
        if method in ("centralized","committee"):
            check("method-binding",artifact.get("method")==method)
            eligible=authorized_relayers if method=="centralized" else authorized_committee
            unique={item["signer"] for item in artifact.get("signatures",[]) if item.get("signer") in eligible and valid_sig(item["signer"],CLAIM,source,item.get("signature",""))}
            check("attestation-quorum",len(unique)>=(1 if method=="centralized" else threshold))
        elif method=="checkpoint":
            cp=artifact.get("checkpoint",{})
            check("checkpoint-pinned",registries.checkpoints.get(sid)==cp)
            check("checkpoint-commitment",artifact.get("event_commitment")==digest(CLAIM,source) and cp.get("event_commitment")==digest(CLAIM,source))
            check("checkpoint-height",cp.get("observed_height",-1)>=source["block_number"]+min_confirmations-1)
        else:check("method-allowed",False)
        failed=[c["check"] for c in checks if not c["passed"]]
        if revoked:decision="REVOKED"
        elif "freshness" in failed:decision="EXPIRED"
        elif failed==["finality-threshold"]:decision="PENDING_FINALITY"
        elif failed:decision="REJECT"
        else:
            decision="ACCEPT_WITH_ASSUMPTIONS"
            if consume and not registries.consume(passport):decision="REJECT";failed.append("destination-consumption")
        return {"decision":decision,"failed":failed,"checks":checks,"residual_trust":body.get("assumptions",[]),"scope":"LOCAL_SIMULATION_NO_EVM_RECEIPT_PROOF"}
    except (KeyError,TypeError,ValueError,AttributeError) as err:
        return {"decision":"REJECT","failed":["malformed-passport"],"error":str(err),"checks":checks,"residual_trust":[],"scope":"LOCAL_SIMULATION_NO_EVM_RECEIPT_PROOF"}
