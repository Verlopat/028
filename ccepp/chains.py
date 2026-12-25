"""Two real Anvil JSON-RPC chains with deployed Solidity registries."""
from __future__ import annotations

import json
from pathlib import Path
from web3 import Web3
from eth_utils import keccak
from .crypto import hash_obj, source_locator, key_id
from .models import SourceRef
from .evm_proofs import generate, verify, hex0, numeric

EVENT_TOPIC0 = "0x" + keccak(text="EvidenceCommitted(bytes32,bytes32,address,uint256)").hex()


def as_bytes32(value):
    if not value.startswith("0x") or len(value) != 66:
        raise ValueError(f"not a bytes32: {value}")
    return bytes.fromhex(value[2:])


def decoded_artifact(project_dir: Path, contract_name: str):
    fname = project_dir / "out" / f"{contract_name}.sol" / f"{contract_name}.json"
    artifact = json.loads(fname.read_text())
    bytecode = artifact["bytecode"]["object"]
    if not bytecode or not bytecode.removeprefix("0x"):
        raise RuntimeError(f"contract {contract_name} not compiled")
    return artifact["abi"], bytecode


class Chains:
    def __init__(self, source_url: str, dest_url: str, project: Path, *, source_id=31337, dest_id=31338):
        self.source = Web3(Web3.HTTPProvider(source_url, request_kwargs={"timeout": 60}))
        self.dest = Web3(Web3.HTTPProvider(dest_url, request_kwargs={"timeout": 60}))
        import time
        for _ in range(25):
            if self.source.is_connected() and self.dest.is_connected():
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("Both Anvil RPC connections are required; simulation is not an allowed fallback")
        if self.source.eth.chain_id != source_id or self.dest.eth.chain_id != dest_id or source_id == dest_id:
            raise RuntimeError("RPC chain IDs do not match configured independent networks")
        self.source_account = self.source.eth.accounts[0]
        self.dest_account = self.dest.eth.accounts[0]
        self.project = project
        self.source_id = source_id
        self.dest_id = dest_id
        self.contracts = {}
        self.deployments = {}

    def _deploy(self, name, w3, sender, *args):
        abi, bytecode = decoded_artifact(self.project, name)
        construct = w3.eth.contract(abi=abi, bytecode=bytecode)
        txhash = construct.constructor(*args).transact({"from": sender})
        receipt = w3.eth.wait_for_transaction_receipt(txhash, timeout=60)
        if receipt.status != 1:
            raise RuntimeError(f"{name} deployment reverted")
        contract = w3.eth.contract(address=receipt.contractAddress, abi=abi)
        self.deployments[name] = {"address": contract.address,"gas_used": receipt.gasUsed,
            "tx_hash": hex0(txhash),
            "creation_bytecode_keccak":hex0(keccak(bytes.fromhex(bytecode.removeprefix("0x")))),
            "runtime_bytecode_keccak":hex0(keccak(w3.eth.get_code(receipt.contractAddress))),
            "abi_sha256":hash_obj("artifact",abi)}
        return contract

    def deploy(self, issuer_key_id: str):
        self.contracts["evidence"] = self._deploy("EvidenceRegistry", self.source, self.source_account)
        self.contracts["revocations"] = self._deploy("RevocationRegistry", self.dest, self.dest_account)
        self.contracts["checkpoints"] = self._deploy("CheckpointRegistry", self.dest, self.dest_account)
        self.contracts["passports"] = self._deploy("PassportRegistry", self.dest, self.dest_account, self.contracts["revocations"].address)
        self.contracts["baseline"] = self._deploy("DestinationOnlyRegistry", self.dest, self.dest_account)
        self.call_dest(self.contracts["passports"].functions.setIssuer(as_bytes32(issuer_key_id), True))
        return self.deployments

    def call_dest(self, fn):
        tx = fn.transact({"from": self.dest_account})
        rcpt = self.dest.eth.wait_for_transaction_receipt(tx, timeout=60)
        if rcpt.status != 1:
            raise RuntimeError("destination transaction failed")
        return rcpt

    def mine_confirmations(self, block_number: int, required: int):
        current = self.source.eth.block_number
        needed = max(0, block_number + required - 1 - current)
        if needed:
            response = self.source.provider.make_request("anvil_mine", [hex(needed)])
            if response.get("error"):
                raise RuntimeError(f"anvil_mine failed: {response['error']}")
        return self.source.eth.block_number - block_number + 1

    def commit(self, incident: dict, report_nonce: str):
        report_hash = hash_obj("report_id", [incident["report_id"], report_nonce])
        evidence_hash = hash_obj("evidence", incident)
        ev = self.contracts["evidence"]
        txhash = ev.functions.commit(as_bytes32(report_hash), as_bytes32(evidence_hash)).transact({"from": self.source_account})
        receipt = self.source.eth.wait_for_transaction_receipt(txhash, timeout=60)
        if receipt.status != 1:
            raise RuntimeError("source evidence commitment reverted")
        matching = [i for i, log in enumerate(receipt.logs)
                    if log.address.lower() == ev.address.lower() and
                    len(log.topics) == 4 and hex0(log.topics[0]).lower() == EVENT_TOPIC0.lower() and
                    hex0(log.topics[1]).lower() == report_hash.lower() and
                    hex0(log.topics[2]).lower() == evidence_hash.lower()]
        if len(matching) != 1:
            raise RuntimeError("expected one source EvidenceCommitted event")
        ref = SourceRef(chain_id=self.source_id, contract=ev.address,
                        source_issuer=self.source_account,
                        tx_hash=hex0(receipt.transactionHash), block_hash=hex0(receipt.blockHash),
                        block_number=receipt.blockNumber, transaction_index=receipt.transactionIndex,
                        event_index=matching[0], evidence_digest=evidence_hash,
                        report_id_hash=report_hash)
        return ref, receipt

    def pin_checkpoint(self, source: SourceRef):
        block = self.source.eth.get_block(source.block_hash)
        contract = self.contracts["checkpoints"]
        rcpt = self.call_dest(contract.functions.pin(source.block_number, block.hash,
                                                       block.receiptsRoot, block.transactionsRoot))
        return rcpt

    def lookup_checkpoint(self, block_number: int):
        raw = self.contracts["checkpoints"].functions.checkpoints(block_number).call()
        return {"block_hash": hex0(raw[0]), "receipts_root": hex0(raw[1]),
                "transaction_root": hex0(raw[2]), "anchored_at": int(raw[3]), "exists": bool(raw[4])}

    def proof(self, receipt, source: SourceRef):
        return generate(self.source, receipt, source.model_dump())

    def proof_verifier(self, proof: dict, source: dict, policy, now: int):
        cp = self.lookup_checkpoint(source["block_number"])
        # Compare EVM timestamps to the destination chain clock rather than
        # the host clock; rapid Anvil mining can advance block timestamps.
        destination_now = int(self.dest.eth.get_block("latest")["timestamp"])
        if not cp["exists"] or not 0 <= destination_now - cp["anchored_at"] <= policy.maximum_checkpoint_age_seconds:
            return False
        block = self.source.eth.get_block(source["block_number"])
        if hex0(block.hash).lower() != source["block_hash"].lower():
            return False
        return verify(proof, source, cp, expected_topic0=EVENT_TOPIC0)

    def is_key_revoked(self, public_key: str):
        return bool(self.contracts["revocations"].functions.keyRevoked(
            as_bytes32(key_id(public_key))).call())

    def registry_status(self, passport_id: str, source_hash: str, issuer_key: str):
        reg = self.contracts["passports"]
        rev = self.contracts["revocations"]
        raw = reg.functions.records(as_bytes32(passport_id)).call()
        return {"revoked": bool(rev.functions.keyRevoked(as_bytes32(issuer_key)).call() or
                                rev.functions.passportRevoked(as_bytes32(passport_id)).call() or
                                rev.functions.sourceRevoked(as_bytes32(source_hash)).call()),
                "replay": bool(raw[6] or reg.functions.consumedSourceReferences(as_bytes32(source_hash)).call()),
                "conflict": False}

    def status(self, passport_id: str, source_hash: str, issuer_key: str):
        return self.registry_status(passport_id, source_hash, issuer_key)

    def register_unverified_claim(self, claim_id: str, asserted_digest: str):
        """B3 weak baseline deliberately records assertions without provenance checks."""
        return self.call_dest(self.contracts["baseline"].functions.recordUnverifiedClaim(
            as_bytes32(claim_id), as_bytes32(asserted_digest)))

    def register(self, passport: dict):
        from .crypto import hash_obj, source_locator
        b = passport["body"]
        ref_hash = source_locator(b["source"])
        method_ids = {"centralized": 1, "threshold": 2, "proof_based": 3}
        fn = self.contracts["passports"].functions.register(
            as_bytes32(b["passport_id"]), as_bytes32(passport["passport_digest"]), as_bytes32(ref_hash),
            as_bytes32(b["source"]["evidence_digest"]), as_bytes32(b["issuer_key_id"]),
            b["destination_chain_id"], b["expires_at"], method_ids[b["transfer_method"]])
        return self.call_dest(fn)

    def revoke_key(self, key: str):
        return self.call_dest(self.contracts["revocations"].functions.setKeyRevoked(as_bytes32(key), True))

    def revoke_passport(self, passport_id: str):
        return self.call_dest(self.contracts["revocations"].functions.setPassportRevoked(as_bytes32(passport_id), True))

    def revoke_source(self, ref_hash: str):
        return self.call_dest(self.contracts["revocations"].functions.setSourceRevoked(as_bytes32(ref_hash), True))