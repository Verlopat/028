"""Full local Anvil experiment orchestration without simulation fallback."""
from __future__ import annotations

import json
import logging
import os
import random
import time
from pathlib import Path

from .crypto import canonical, demo_key, key_id, public_hex, compact_bytes
from .models import Policy
from .passport import (VerificationContext, transfer_statement, attest, create_passport,
                       verify_passport)
from .experiments import (new_output, synthetic_incidents, emit_corpus, save_csv,
                          save_json, save_parquet, attack_suite, summarize, graphs,
                          machine_metadata)

LOG=logging.getLogger(__name__)


def policies():
    """Load strict, versioned policy JSON instead of hidden hard-coded settings."""
    directory=Path(__file__).resolve().parents[1]/"config"/"policies"
    return {level:Policy.model_validate_json((directory/f"{level}_assurance_v1.json").read_text())
            for level in ("low","medium","high")}


def run_evm(chains, root: Path, *, config: dict):
    """Never return success unless both chains deployed and proof paths verified."""
    from .crypto import source_locator
    out=new_output(root)
    for sub in ("results/raw","results/derived","figures","artifacts/passports","artifacts/proofs",
                "artifacts/attack_cases","manifests","study"):
        (out/sub).mkdir(parents=True,exist_ok=True)
    seed=int(config["seed"])
    reports=int(config["reports"])
    evm_reports=int(config["evm_reports"])
    confirmations=int(config["confirmations"])
    repetitions=int(config["repetitions"])
    if evm_reports<1 or reports<evm_reports:
        raise ValueError("reports must be >= evm_reports >= 1")
    issuer=demo_key(seed,"passport-issuer")
    relayer=demo_key(seed,"relayer")
    committee=[demo_key(seed,"committee",i) for i in range(int(config["committee_n"]))]
    threshold=int(config["committee_t"])
    if not 1<=threshold<=len(committee):
        raise ValueError("invalid committee threshold")
    identity={"issuer":key_id(public_hex(issuer)),"relayer":public_hex(relayer),
              "committee_public_keys":[public_hex(k) for k in committee],"threshold":threshold}
    save_json(out/"manifests/authorities.json",identity)
    emit_corpus(out/"artifacts/incidents.jsonl",reports,seed)
    deployed=chains.deploy(identity["issuer"])
    save_json(out/"manifests/deployments.json",deployed)
    configurations=[]
    measurements=[]
    receipts_path=out/"results/raw/blockchain_receipts.jsonl"
    import psutil
    process=psutil.Process(os.getpid())
    weak_baseline=[]
    attacks=[]
    policy_matrix=[]
    reproducibility=[]
    residual=[]
    now=int(time.time())
    eval_policy=Policy.permissive().model_copy(update={"minimum_confirmations":confirmations,
                                               "minimum_threshold":threshold})
    attack_positions = {}
    rand = random.Random(seed + 10007)
    for rate in (0.001, 0.01, 0.05, 0.10):
        n=max(1,round(evm_reports*rate))
        attack_positions[rate]=set(rand.sample(range(evm_reports),min(n,evm_reports)))
    from .crypto import hash_obj
    for trial,incident in enumerate(synthetic_incidents(evm_reports,seed)):
        # B3 intentionally stores an arbitrary assertion with no authenticated
        # source event. It is an unsafe baseline, not a verification verdict.
        b3_start=time.perf_counter_ns()
        b3_id=hash_obj("report_id",["B3-unverified-claim",seed,trial])
        invented_digest=hash_obj("evidence",["UNVERIFIED",seed,trial])
        b3_receipt=chains.register_unverified_claim(b3_id,invented_digest)
        weak_baseline.append({"trial":trial,"claim_id":b3_id,
            "invented_digest":invented_digest,"gas_used":b3_receipt.gasUsed,
            "registration_ms":(time.perf_counter_ns()-b3_start)/1e6,
            "source_receipt_verified":False,"status":"UNVERIFIED_DESTINATION_ASSERTION"})
        method_order=["centralized","threshold","proof_based"]
        random.Random(seed+8191*trial).shuffle(method_order)
        for method in method_order:
            # Matched underlying incident content; distinct source tx/events for each route
            # because destination registration consumes each source event exactly once.
            started=time.perf_counter_ns()
            cpu_before=process.cpu_times()
            src,receipt=chains.commit(incident, f"{trial}-{method}")
            source_done=time.perf_counter_ns()
            conf=chains.mine_confirmations(src.block_number,confirmations)
            confirm_done=time.perf_counter_ns()
            checkpoint_receipt=None
            if method == "proof_based":
                checkpoint_receipt=chains.pin_checkpoint(src)
            checkpoint_done=time.perf_counter_ns()
            statement=transfer_statement(src.model_dump(),chains.dest_id,confirmations,0)
            issue_start=time.perf_counter_ns()
            if method == "centralized":
                artifact=attest(method,statement,[relayer])
            elif method == "threshold":
                artifact=attest(method,statement,committee[:threshold])
            else:
                artifact=chains.proof(receipt,src)
            artifact_done=time.perf_counter_ns()
            passport=create_passport(src,chains.dest_id,method,artifact,issuer,
                                      required=confirmations,confirmed=conf,created_at=int(time.time()),nonce=trial)
            issue_end=time.perf_counter_ns()
            ctx=VerificationContext(source_chain=chains.source_id,dest_chain=chains.dest_id,
                authorized_issuers={identity["issuer"]},relayer_keys={public_hex(relayer)},
                committee_keys={public_hex(k) for k in committee}, checkpoint_verify=chains.proof_verifier,
                registry=chains,required_source_contract=src.contract)
            verify_start=time.perf_counter_ns()
            decision=verify_passport(passport,eval_policy,ctx)
            verify_end=time.perf_counter_ns()
            if decision["decision"]!="ACCEPT_WITH_ASSUMPTIONS":
                raise RuntimeError(f"valid source failed {method}: {decision}")
            # Verify same artifact twice before registration to test deterministic output.
            repeated_ctx=VerificationContext(source_chain=chains.source_id,dest_chain=chains.dest_id,
                authorized_issuers=set(ctx.issuers),relayer_keys=set(ctx.relayers),
                committee_keys=set(ctx.committee), checkpoint_verify=chains.proof_verifier,
                registry=chains,required_source_contract=src.contract,now=ctx.now)
            repeated=verify_passport(passport,eval_policy,repeated_ctx)
            reproducibility.append({"trial":trial,"method":method,
                "matching_decisions":decision==repeated,
                "first_report_hash":hash_obj("artifact",decision),
                "second_report_hash":hash_obj("artifact",repeated),
                "matching_normalized_report_hash":hash_obj("artifact",decision)==hash_obj("artifact",repeated),
                "decision":decision["decision"]})
            registration_started=time.perf_counter_ns()
            register_receipt=chains.register(passport)
            finished=time.perf_counter_ns()
            cpu_after=process.cpu_times()
            cpu_s=(cpu_after.user+cpu_after.system)-(cpu_before.user+cpu_before.system)
            rss_mib=process.memory_info().rss/(1024**2)
            source_tx=chains.source.eth.get_transaction(receipt.transactionHash)
            dest_tx=chains.dest.eth.get_transaction(register_receipt.transactionHash)
            checkpoint_tx=(chains.dest.eth.get_transaction(checkpoint_receipt.transactionHash)
                           if checkpoint_receipt else None)
            calldata_bytes=(len(source_tx["input"])+len(dest_tx["input"])+
                            (len(checkpoint_tx["input"]) if checkpoint_tx else 0))
            onchain_event_bytes=sum(len(log["data"])+32*len(log["topics"]) for log in receipt["logs"])
            with receipts_path.open("a",encoding="utf-8") as handle:
                handle.write(json.dumps({"trial":trial,"method":method,
                    "source":{"tx_hash":src.tx_hash,"block":int(receipt.blockNumber),
                              "gas":int(receipt.gasUsed),"status":int(receipt.status),
                              "logs":[{"address":log["address"],
                                "topics":["0x"+topic.hex() for topic in log["topics"]],
                                "data":"0x"+bytes(log["data"]).hex()} for log in receipt["logs"]]},
                    "destination":{"tx_hash":"0x"+register_receipt.transactionHash.hex(),
                        "block":int(register_receipt.blockNumber),
                        "gas":int(register_receipt.gasUsed),"status":int(register_receipt.status)},
                    "checkpoint_tx":("0x"+checkpoint_receipt.transactionHash.hex()) if checkpoint_receipt else None
                    },sort_keys=True)+"\n")
            # A second registration is prohibited by destination contract, as is
            # any later independent verification using consumed state.
            replay_verdict=verify_passport(passport,eval_policy,ctx)
            if replay_verdict["decision"]!="REJECT":
                raise RuntimeError("replay check failed after on-chain registration")
            for rate, selected in attack_positions.items():
                if trial in selected:
                    attacks.extend([{"trial":trial,"method":method,
                                     "nominal_attack_rate":rate,
                                     "realized_attack_rate":len(selected)/evm_reports,**row}
                                    for row in attack_suite(passport,ctx,eval_policy,issuer=issuer,
                                                            committee_keys=committee,relayer_key=relayer)])
            if trial==0:
                save_json(out/f"artifacts/passports/{method}.json",passport)
                if method=="proof_based":save_json(out/"artifacts/proofs/receipt_and_transaction_proof.json",artifact)
            # Policy comparisons evaluate from an UNCONSUMED state snapshot.
            if True:
                snapshot=VerificationContext(source_chain=ctx.source_chain,dest_chain=ctx.dest_chain,
                    authorized_issuers=ctx.issuers,relayer_keys=ctx.relayers,committee_keys=ctx.committee,
                    checkpoint_verify=ctx.checkpoint_verify,registry=None,
                    required_source_contract=ctx.source_contract)
                for name,policy in policies().items():
                    result=verify_passport(passport,policy,snapshot)
                    policy_matrix.append({"trial":trial,"method":method,"policy":name,
                        "verdict":result["decision"],"assumptions":len(result["residual_assumptions"])})
            residual.append({"trial":trial,"method":method,"trust_boundary":";".join(decision["residual_assumptions"]),
                "semantic_truth_proven":False,"checkpoint_consensus_verified":False})
            measurements.append({"trial":trial,"method":method,"verdict":decision["decision"],
                "source_submit_ms":(source_done-started)/1e6,
                "confirmation_wait_ms":(confirm_done-source_done)/1e6,
                "checkpoint_ms":(checkpoint_done-confirm_done)/1e6,
                "artifact_creation_ms":(artifact_done-issue_start)/1e6,
                "passport_sign_ms":(issue_end-artifact_done)/1e6,
                "destination_registration_ms":(finished-registration_started)/1e6,
                "issue_ms":(issue_end-issue_start)/1e6,
                "verify_ms":(verify_end-verify_start)/1e6,"transfer_ms":(finished-started)/1e6,
                "source_gas":receipt.gasUsed,"registration_gas":register_receipt.gasUsed,
                "checkpoint_gas":checkpoint_receipt.gasUsed if checkpoint_receipt else 0,
                "passport_bytes":compact_bytes(passport),"observed_confirmations":conf,
                "cpu_s":cpu_s,"rss_mib":rss_mib,
                "tx_count":2+int(checkpoint_receipt is not None),
                "calldata_bytes":calldata_bytes,"source_event_bytes":onchain_event_bytes,
                "source_block":src.block_number,"source_tx":src.tx_hash,
                "destination_tx":"0x"+register_receipt.transactionHash.hex()})
            LOG.info("trial=%s method=%s gas=%s verdict=%s",trial,method,register_receipt.gasUsed,decision["decision"])
    # Full matrix is configurable: when user chooses >=30, all configured repetitions
    # are used for distinct source reports, rather than silently truncating trials.
    save_json(out/"manifests/e1_attack_rates.json",{
        str(k):{"nominal":k,"realized":len(v)/evm_reports,"trial_indices":sorted(v)}
        for k,v in attack_positions.items()})
    save_csv(out/"results/raw/b3_destination_only_baseline.csv",weak_baseline)
    save_parquet(out/"results/raw/b3_destination_only_baseline.parquet",weak_baseline)
    save_csv(out/"results/raw/e2_policies.csv",policy_matrix)
    save_csv(out/"results/raw/e4_reproducibility.csv",reproducibility)
    save_csv(out/"results/raw/e6_residual_boundaries.csv",residual)
    for label, rows in (("e2_policy_comparison",policy_matrix),("e4_reproducibility",reproducibility),
                        ("e6_residual_risk",residual)):
        save_parquet(out/f"results/raw/{label}.parquet",rows)
    # A1–A7: controlled P1 ablations. The on-chain registrar remains secure;
    # these results never claim an on-chain replay bypass or user-study finding.
    from .ablations import evaluate_p1_ablations
    sample_p1=json.loads((out/"artifacts/passports/proof_based.json").read_text())
    source_ref=sample_p1["body"]["source"]
    ablation_context=VerificationContext(source_chain=chains.source_id,dest_chain=chains.dest_id,
        authorized_issuers={identity["issuer"]},relayer_keys={public_hex(relayer)},
        committee_keys={public_hex(k) for k in committee}, checkpoint_verify=chains.proof_verifier,
        registry=None,required_source_contract=source_ref["contract"])
    ablation_results=evaluate_p1_ablations(sample_p1,issuer,eval_policy,ablation_context)
    save_csv(out/"results/raw/e1_ablations.csv",ablation_results)
    save_parquet(out/"results/raw/e1_ablations.parquet",ablation_results)
    # An E5 pilot requires actual human consent, and is never fabricated.
    from .study import prepare_study
    prepare_study(out/"study")
    metadata=machine_metadata()
    summary=summarize(measurements,attacks,out,config=config,metadata=metadata)
    summary["b3_baseline"]={"cases":len(weak_baseline),"all_unauthenticated":True,
        "median_registration_gas":__import__("statistics").median(x["gas_used"] for x in weak_baseline),
        "interpretation":"An arbitrary digest can be stored without source verification; this is intentionally a weak baseline."}
    save_json(out/"results/derived/summary.json",summary)
    graphs(out/"figures",measurements,attacks)
    from .experiments import stability_stats
    stability=stability_stats(measurements)
    save_json(out/"results/derived/e7_stability_summary.json",stability)
    save_json(out/"manifests/run.json", {"config":config,"metadata":metadata,
        "deployments":deployed,"source_chain_id":chains.source_id,"destination_chain_id":chains.dest_id,
        "cryptography":"Ed25519 + SHA-256 + Ethereum Keccak receipt/transaction tries",
        "status":"LIVE_ANVIL_TRIALS_COMPLETED", "repetitions_requested":repetitions,
        "repetitions_measured":evm_reports,
        "attack_rate_positions":{str(k):len(v) for k,v in attack_positions.items()},"human_study":"NOT_CONDUCTED"})
    return out,summary