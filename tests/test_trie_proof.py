import pytest


def test_mpt_roundtrip_and_negative():
    pytest.importorskip("trie")
    from ccepp.evm_proofs import trie_and_proof, recover_from_proof, hex0
    values=[bytes([k])*50 for k in range(4)]
    root,proof=trie_and_proof(values,2)
    assert recover_from_proof(hex0(root),2,proof)==values[2]
    with pytest.raises(Exception):
        recover_from_proof(hex0(root),1,proof)


def test_receipt_serialization_bloom_length():
    pytest.importorskip("rlp")
    from ccepp.evm_proofs import rlp_receipt
    receipt={"type":"0x2","status":1,"cumulativeGasUsed":21000,"logsBloom":"0x"+"00"*256,"logs":[]}
    assert rlp_receipt(receipt)[0]==2
    receipt["logsBloom"]="0x00"
    with pytest.raises(ValueError):rlp_receipt(receipt)