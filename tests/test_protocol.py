import copy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ccepp.core import Registries, issue_passport, make_attestation, key_id, verify

def test_signature_tampering_replay_and_revocation():
    reg=Registries();issuer=Ed25519PrivateKey.generate();relay=Ed25519PrivateKey.generate()
    source=reg.source_commit({"report_id":"IR-001"},100)
    passport=issue_passport(source,reg.destination_chain_id,"centralized",make_attestation(source,[relay],"centralized"),issuer)
    allowed=({key_id(issuer)},{key_id(relay)},set())
    assert verify(passport,reg,*allowed)["decision"]=="ACCEPT_WITH_ASSUMPTIONS"
    modified=copy.deepcopy(passport);modified["body"]["source"]["evidence_digest"]="0"*64
    assert verify(modified,reg,*allowed)["decision"]=="REJECT"
    assert verify(passport,reg,*allowed,consume=True)["decision"]=="ACCEPT_WITH_ASSUMPTIONS"
    assert verify(passport,reg,*allowed)["decision"]=="REJECT"
    reg.revoked_issuers.add(key_id(issuer))
    assert verify(passport,reg,*allowed)["decision"]=="REVOKED"

def test_committee_quorum():
    reg=Registries();issuer=Ed25519PrivateKey.generate()
    members=[Ed25519PrivateKey.generate() for _ in range(3)]
    source=reg.source_commit({"report_id":"IR-002"},100)
    allowed=({key_id(issuer)},set(),{key_id(x) for x in members})
    bad=issue_passport(source,reg.destination_chain_id,"committee",make_attestation(source,members[:1],"committee"),issuer)
    good=issue_passport(source,reg.destination_chain_id,"committee",make_attestation(source,members[:2],"committee"),issuer)
    assert verify(bad,reg,*allowed)["decision"]=="REJECT"
    assert verify(good,reg,*allowed)["decision"]=="ACCEPT_WITH_ASSUMPTIONS"


def test_forged_signature_is_rejected():
    reg=Registries();issuer=Ed25519PrivateKey.generate();relay=Ed25519PrivateKey.generate()
    source=reg.source_commit({"report_id":"IR-003"},100)
    art=make_attestation(source,[relay],"centralized")
    passport=issue_passport(source,reg.destination_chain_id,"centralized",art,issuer)
    passport["issuer_signature"]="00"*64
    assert verify(passport,reg,{key_id(issuer)},{key_id(relay)},set())["decision"]=="REJECT"
