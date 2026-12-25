"""Ethereum MPT inclusion proofs for BOTH receipts and raw transactions.

Receipt inclusion alone does not authenticate a transaction hash; the additional
transaction inclusion proof binds the receipt index to a signed transaction.
A locally pinned header root remains a trusted checkpoint, not consensus proof.
"""
from __future__ import annotations


def _imports():
    import rlp
    from trie import HexaryTrie
    from eth_utils import keccak
    return rlp, HexaryTrie, keccak


def raw_bytes(value):
    if isinstance(value, bytes):
        return bytes(value)
    if isinstance(value, str):
        return bytes.fromhex(value.removeprefix("0x"))
    raise TypeError("expected bytes or 0x-prefixed hex")


def hex0(value):
    return "0x" + raw_bytes(value).hex()


def numeric(value):
    if isinstance(value, (bytes, bytearray)):
        return int.from_bytes(value, "big")
    return int(value, 16) if isinstance(value, str) and value.startswith("0x") else int(value)


def rlp_receipt(r):
    """Encode post-Byzantium receipt per EIP-2718 and Ethereum yellow paper.

    Type 0 has no prefix. Type 1/2/3/4 receipts prefix one-byte type.
    """
    rlp, _, _ = _imports()
    status = r.get("status")
    if status is None:
        raise ValueError("unsupported pre-Byzantium root receipt")
    bloom = raw_bytes(r["logsBloom"])
    if len(bloom) != 256:
        raise ValueError("receipt bloom must be 256 bytes")
    logs = []
    for log in r["logs"]:
        addr = raw_bytes(log["address"])
        topics = [raw_bytes(t) for t in log["topics"]]
        if len(addr) != 20 or any(len(t) != 32 for t in topics):
            raise ValueError("invalid receipt log address or topics")
        logs.append([addr, topics, raw_bytes(log["data"])])
    payload = rlp.encode([numeric(status), numeric(r["cumulativeGasUsed"]), bloom, logs])
    tx_type = numeric(r.get("type", 0))
    if tx_type < 0 or tx_type > 0x7f:
        raise ValueError("unsupported receipt type")
    return (bytes([tx_type]) if tx_type != 0 else b"") + payload


def trie_and_proof(encoded_values: list[bytes], index: int):
    rlp, Trie, _ = _imports()
    tree = Trie(db={})
    for i, value in enumerate(encoded_values):
        tree.set(rlp.encode(i), value)
    return tree.root_hash, [hex0(rlp.encode(node)) for node in tree.get_proof(rlp.encode(index))]


def recover_from_proof(root: str, index: int, proof_nodes: list[str]) -> bytes:
    rlp, Trie, _ = _imports()
    nodes = [rlp.decode(raw_bytes(n)) for n in proof_nodes]
    return Trie.get_from_proof(raw_bytes(root), rlp.encode(index), nodes)


def generate(w3, receipt, source: dict):
    """Generate and independently validate both tries against RPC block roots.

    Requires an RPC backend exposing eth_getRawTransactionByHash (Anvil does).
    Fails closed if a node does not provide complete same-block receipts/txs.
    """
    rlp, _, keccak = _imports()
    block = w3.eth.get_block(receipt["blockHash"])
    txhashes = [hex0(h) for h in block["transactions"]]
    pos = numeric(receipt["transactionIndex"])
    if pos >= len(txhashes) or txhashes[pos].lower() != hex0(receipt["transactionHash"]).lower():
        raise ValueError("transaction index not bound to block")
    receipts = [dict(w3.eth.get_transaction_receipt(h)) for h in block["transactions"]]
    encoded_receipts = [rlp_receipt(r) for r in receipts]
    rec_root, rec_nodes = trie_and_proof(encoded_receipts, pos)
    if hex0(rec_root).lower() != hex0(block["receiptsRoot"]).lower():
        raise ValueError("reconstructed receipts root mismatch")
    raw_txs = []
    for tx_hash in block["transactions"]:
        response = w3.provider.make_request("eth_getRawTransactionByHash", [hex0(tx_hash)])
        raw_tx = response.get("result")
        if not raw_tx:
            # Some execution clients expose the index-based variant instead.
            idx = len(raw_txs)
            response = w3.provider.make_request("eth_getRawTransactionByBlockHashAndIndex", [hex0(block["hash"]), hex(idx)])
            raw_tx = response.get("result")
        if not raw_tx:
            raise RuntimeError("RPC does not expose raw transactions needed to prove tx-hash binding")
        raw = raw_bytes(raw_tx)
        if keccak(raw) != raw_bytes(tx_hash):
            raise ValueError("raw transaction hash mismatch")
        raw_txs.append(raw)
    tx_root, tx_nodes = trie_and_proof(raw_txs, pos)
    if hex0(tx_root).lower() != hex0(block["transactionsRoot"]).lower():
        raise ValueError("reconstructed transactions root mismatch")
    logpos = source["event_index"]
    if logpos >= len(receipts[pos]["logs"]):
        raise ValueError("source receipt does not contain indexed event")
    return {
        "kind": "proof_based", "source_block": numeric(block["number"]),
        "block_hash": hex0(block["hash"]),
        "receipt_root": hex0(rec_root), "transaction_root": hex0(tx_root),
        "transaction_index": pos, "receipt": hex0(encoded_receipts[pos]),
        "receipt_proof": rec_nodes, "raw_transaction": hex0(raw_txs[pos]),
        "transaction_proof": tx_nodes, "event_index": logpos,
        "checkpoint_assumption": "trusted destination-pinned source block header roots"
    }


def verify(proof: dict, source: dict, checkpoint: dict, *, expected_topic0: str) -> bool:
    """Validate inclusion and exact log against a separately supplied pinned checkpoint.

    Unknown or missing proof data returns False and NEVER falls back to attestation.
    """
    try:
        rlp, _, keccak = _imports()
        if proof.get("kind") != "proof_based":
            return False
        block = numeric(proof["source_block"])
        index = numeric(proof["transaction_index"])
        event_index = numeric(proof["event_index"])
        if block != source["block_number"] or index != source["transaction_index"] or event_index != source["event_index"]:
            return False
        if hex0(proof["block_hash"]) != hex0(source["block_hash"]) or hex0(proof["block_hash"]) != hex0(checkpoint["block_hash"]):
            return False
        if hex0(proof["receipt_root"]) != hex0(checkpoint["receipts_root"]) or hex0(proof["transaction_root"]) != hex0(checkpoint["transaction_root"]):
            return False
        receipt_raw = raw_bytes(proof["receipt"])
        tx_raw = raw_bytes(proof["raw_transaction"])
        if recover_from_proof(proof["receipt_root"], index, proof["receipt_proof"]) != receipt_raw:
            return False
        if recover_from_proof(proof["transaction_root"], index, proof["transaction_proof"]) != tx_raw:
            return False
        if hex0(keccak(tx_raw)).lower() != source["tx_hash"].lower():
            return False
        prefix = receipt_raw[0] if receipt_raw and receipt_raw[0] in (1, 2, 3, 4) else 0
        receipt = rlp.decode(receipt_raw[1:] if prefix else receipt_raw)
        if len(receipt) != 4 or int.from_bytes(receipt[0], "big") != 1:
            return False
        logs = receipt[3]
        if event_index >= len(logs):
            return False
        address, topics, data = logs[event_index]
        if hex0(address).lower() != source["contract"].lower():
            return False
        if len(topics) != 4:
            return False
        return (hex0(topics[0]).lower() == expected_topic0.lower() and
                hex0(topics[1]).lower() == source["report_id_hash"].lower() and
                hex0(topics[2]).lower() == source["evidence_digest"].lower() and
                hex0(topics[3][-20:]).lower() == source["source_issuer"].lower())
    except (ValueError, KeyError, TypeError, IndexError, AssertionError, RuntimeError):
        return False