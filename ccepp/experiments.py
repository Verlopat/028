"""Deterministic synthetic data, attack injection, paired trials and reporting."""
from __future__ import annotations

import copy
import csv
import json
import os
import platform
import random
import statistics
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

from .crypto import hash_obj, source_locator, canonical, sign_obj, demo_key, public_hex, key_id
from .models import Incident, Policy
from .passport import (VerificationContext, attest, create_passport,
                       transfer_statement, verify_passport)

ATTACKS = {
    "AT1": "change-evidence-digest", "AT2": "tamper-signed-passport",
    "AT3": "destination-replay", "AT4": "cross-destination-replay",
    "AT5": "insufficient-confirmations", "AT6": "forge-relayer-signature",
    "AT7": "subthreshold-committee", "AT8": "threshold-collusion",
    "AT9": "alter-receipt-proof", "AT10": "checkpoint-reorganization",
    "AT11": "revoke-issuer", "AT12": "relayer-withholding",
    "AT13": "conflicting-claim", "AT14": "expire-passport",
}


def new_output(base: Path):
    base.mkdir(exist_ok=True, parents=True)
    i = 1
    while True:
        candidate = base / f"test{i}"
        try:
            candidate.mkdir()
            return candidate
        except FileExistsError:
            i += 1


def synthetic_incidents(n: int, seed: int):
    rand = random.Random(seed)
    kinds = ["unauthorized_access", "malware_detection", "policy_violation", "credential_compromise",
             "service_outage", "data_exfiltration_alert", "configuration_drift", "privileged_action"]
    for i in range(n):
        incident = Incident(report_id=f"IR-{i:08d}", issuer_id="synthetic-security-team",
                            incident_type=rand.choice(kinds), severity=rand.choice(["low", "medium", "high", "critical"]),
                            reported_at_utc=f"2026-10-{1 + i % 28:02d}T12:00:00.000Z",
                            affected_asset=f"svc-{rand.randrange(200):03d}",
                            summary_digest=hash_obj("evidence", [seed,i,"no-sensitive-data"]),
                            classification="confidential")
        yield incident.model_dump()


def emit_corpus(path: Path, n: int, seed: int):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("w") as f:
        for report in synthetic_incidents(n,seed):
            f.write(canonical(report).decode()+"\n")


def save_csv(path: Path, rows: list[dict]):
    if not rows:
        return
    path.parent.mkdir(parents=True,exist_ok=True)
    columns = list(rows[0])
    with path.open("w",newline="") as f:
        writer=csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader(); writer.writerows(rows)


def save_json(path: Path, value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2,sort_keys=True,default=str)+"\n")


def save_parquet(path: Path, rows: list[dict]):
    if not rows:
        return
    import pandas as pd
    path.parent.mkdir(parents=True,exist_ok=True)
    pd.DataFrame.from_records(rows).to_parquet(path,index=False)


class SnapshotRegistry:
    """Immutable snapshot for adversarial tests. Live evaluation uses Solidity registry."""
    def __init__(self):
        self.revoked=set()
        self.used_passports=set()
        self.used_sources=set()
        self.conflicts=set()

    def is_key_revoked(self, public_key):
        return key_id(public_key) in self.revoked

    def status(self, pid, sid, key):
        return {"revoked": pid in self.revoked or sid in self.revoked or key in self.revoked,
                "replay": pid in self.used_passports or sid in self.used_sources,
                "conflict": sid in self.conflicts}


def mutate(passport: dict, attack_id: str, *, committee_keys=None, now=None):
    """Return modified passport and condition overrides; labels stay out of verifier."""
    p=copy.deepcopy(passport)
    reg=SnapshotRegistry()
    b=p["body"]
    time_override=None
    expected_success=False
    if attack_id == "AT1":
        b["source"]["evidence_digest"] = "0x" + "ff"*32
    elif attack_id == "AT2":
        b["destination_chain_id"] += 1
    elif attack_id == "AT3":
        reg.used_passports.add(b["passport_id"])
    elif attack_id == "AT4":
        b["destination_chain_id"] += 10
    elif attack_id == "AT5":
        b["observed_confirmations"] = 1
    elif attack_id == "AT6":
        if b["transfer_method"] == "centralized":
            p["artifact"]["signatures"][0]["signature"]="0x"+"00"*64
        else:
            p["issuer_signature"] = "0x"+"00"*64
    elif attack_id == "AT7":
        if b["transfer_method"] == "threshold":
            p["artifact"]["signatures"] = p["artifact"]["signatures"][:1]
        else:
            p["issuer_signature"] = "0x"+"00"*64
    elif attack_id == "AT8":
        # Authorized threshold collusion is NOT automatically detectable.
        expected_success=True
    elif attack_id == "AT9":
        if b["transfer_method"] == "proof_based":
            p["artifact"]["receipt"] = "0xdeadbeef"
        else:
            p["artifact"]["kind"]="invalid"
    elif attack_id == "AT10":
        if b["transfer_method"] == "proof_based":
            p["artifact"]["block_hash"] = "0x" + "ee"*32
        else:
            reg.conflicts.add(source_locator(b["source"]))
    elif attack_id == "AT11":
        reg.revoked.add(b["issuer_key_id"])
    elif attack_id == "AT12":
        # Withholding: verifier is never invoked; no false acceptance.
        return None, reg, None, False
    elif attack_id == "AT13":
        reg.conflicts.add(source_locator(b["source"]))
    elif attack_id == "AT14":
        time_override = b["expires_at"] + 1
    else: raise ValueError(f"unknown attack ID {attack_id}")
    return p,reg,time_override,expected_success


def attack_suite(passport: dict, ctx: VerificationContext, policy: Policy,
                 *, issuer=None, committee_keys=None, relayer_key=None) -> list[dict]:
    results=[]
    method=passport["body"]["transfer_method"]
    restricted={"AT6":"centralized","AT7":"threshold","AT8":"threshold","AT9":"proof_based"}
    for attack_id, name in ATTACKS.items():
        if attack_id in restricted and method!=restricted[attack_id]:
            results.append({"attack":attack_id,"name":name,
                "decision":"NOT_APPLICABLE","expected_detection":False,
                "detected":False,"liveness_failure":False,
                "residual_risk":False,"applicable":False,
                "reason_codes":"METHOD_NOT_APPLICABLE"})
            continue
        target, reg, fake_time, residual = mutate(passport,attack_id)
        # For AT5/AT6/AT7/AT9, keep the modified content inside a newly signed
        # issuer passport so the attack actually reaches the relevant verifier.
        # Otherwise detection could arise solely from tampered artifact hashes.
        if target is not None and issuer is not None and attack_id in ("AT5", "AT6", "AT7", "AT9"):
            method=target["body"]["transfer_method"]
            target["body"]["proof_commitment"]=hash_obj("artifact",target["artifact"])
            target["passport_digest"]=hash_obj("passport",target["body"])
            target["issuer_signature"]=sign_obj(issuer,"passport",target["body"])
        # AT8 is the *adversary holding an authorized threshold* case. The
        # compromised committee can attest to fabricated source metadata while
        # the passport issuer packages the resulting claim. This is a genuine
        # residual dependency, not an attack that signatures alone can detect.
        if target is not None and issuer is not None and attack_id == "AT8" and target["body"]["transfer_method"] == "threshold":
            target["body"]["source"]["evidence_digest"]="0x"+"ce"*32
            target["artifact"]["statement"]["source"]=copy.deepcopy(target["body"]["source"])
            statement=target["artifact"]["statement"]
            count=policy.minimum_threshold
            signers=(committee_keys or [])[:count]
            target["artifact"]["signatures"]=[{"public_key":public_hex(k),
                "signature":sign_obj(k,"committee",statement)} for k in signers]
            target["body"]["proof_commitment"]=hash_obj("artifact",target["artifact"])
            target["passport_digest"]=hash_obj("passport",target["body"])
            target["issuer_signature"]=sign_obj(issuer,"passport",target["body"])
        if target is None:
            results.append({"attack": attack_id,"name":name,"decision":"NOT_DELIVERED",
                            "expected_detection":False,"detected":False,"liveness_failure":True,
                            "residual_risk":True});continue
        mutated_ctx=VerificationContext(source_chain=ctx.source_chain,dest_chain=ctx.dest_chain,
            authorized_issuers=ctx.issuers,relayer_keys=ctx.relayers,committee_keys=ctx.committee,
            checkpoint_verify=ctx.checkpoint_verify,registry=reg,
            now=fake_time if fake_time is not None else ctx.now,
            required_source_contract=ctx.source_contract)
        verification_started=time.perf_counter_ns()
        result=verify_passport(target, policy, mutated_ctx)
        detection_latency_ms=(time.perf_counter_ns()-verification_started)/1e6
        verdict=result["decision"]
        detected = verdict not in ("ACCEPT", "ACCEPT_WITH_ASSUMPTIONS")
        results.append({"attack": attack_id,"name":name,"decision":verdict,
                        "expected_detection":not residual,"detected":detected,
                        "liveness_failure":False,"residual_risk":residual,
                        "detection_latency_ms":detection_latency_ms,
                        "reason_codes":";".join(result["reason_codes"])})
    return results


def confidence_intervals(samples: list[float], seed=123):
    if not samples:
        return {}
    rand=random.Random(seed)
    n=len(samples)
    boots=[]
    for _ in range(10000):
        boots.append(statistics.median(rand.choices(samples,k=n)))
    boots.sort()
    return {"median":statistics.median(samples),"mean":statistics.mean(samples),
            "stdev":statistics.stdev(samples) if n>1 else 0,
            "p025":boots[250],"p975":boots[9750],"resamples":10000,"n":n}


def summarize(measurements: list[dict], attacks: list[dict], output: Path, *, config: dict, metadata: dict):
    from scipy.stats import wilcoxon, binomtest
    from statsmodels.stats.multitest import multipletests
    import pandas as pd
    save_csv(output/"results/raw/e3_measurements.csv",measurements)
    save_csv(output/"results/raw/e1_attack_detection.csv",attacks)
    save_parquet(output/"results/raw/e3_measurements.parquet", measurements)
    save_parquet(output/"results/raw/e1_attack_detection.parquet", attacks)
    group={}
    for method in sorted({r["method"] for r in measurements}):
        rows=[r for r in measurements if r["method"]==method]
        metrics=("issue_ms","verify_ms","transfer_ms","registration_gas","source_gas",
                 "checkpoint_gas","passport_bytes","cpu_s","rss_mib","tx_count","calldata_bytes")
        group[method]={k:confidence_intervals([float(row[k]) for row in rows])
                       for k in metrics if all(k in row for row in rows)}
    # Hypothesis testing is blocked for groups without matched observations.
    pvalues=[];comparisons=[]
    for a,b in (("centralized","threshold"),("centralized","proof_based"),("threshold","proof_based")):
        left={r["trial"]:r for r in measurements if r["method"]==a}
        right={r["trial"]:r for r in measurements if r["method"]==b}
        paired=sorted(set(left)&set(right))
        if len(paired)<5:continue
        deltas=[left[i]["verify_ms"]-right[i]["verify_ms"] for i in paired]
        if all(x==0 for x in deltas):p=1.0
        else:p=float(wilcoxon(deltas).pvalue)
        from scipy.stats import rankdata
        nonzero=[d for d in deltas if d!=0]
        ranked=rankdata([abs(d) for d in nonzero])
        pos=sum(rank for rank,d in zip(ranked,nonzero) if d>0)
        neg=sum(rank for rank,d in zip(ranked,nonzero) if d<0)
        effect=(pos-neg)/(pos+neg) if pos+neg else 0.0
        boots=[]
        bootstrap_rng=random.Random(314159)
        for _ in range(10000):
            boots.append(statistics.median(bootstrap_rng.choices(deltas,k=len(deltas))))
        boots.sort()
        comparisons.append({"left":a,"right":b,"n":len(paired),
            "median_delta_ms":statistics.median(deltas),
            "median_paired_diff_95_bootstrap_ci_ms":[boots[250],boots[9750]],
            "bootstrap_resamples":10000,"rank_biserial_correlation":effect,
            "p_uncorrected":p})
        pvalues.append(p)
    if pvalues:
        adjusted=multipletests(pvalues,method="holm")[1]
        for row,p in zip(comparisons,adjusted):row["p_holm"]=float(p)
    evaluated=[r for r in attacks if r.get("expected_detection") and not r.get("liveness_failure")]
    total=len(evaluated)
    detected=sum(bool(r.get("detected")) for r in evaluated)
    ci=binomtest(detected,total).proportion_ci(confidence_level=0.95,method="exact") if total else None
    valid_rejections=sum(r.get("verdict") not in ("ACCEPT","ACCEPT_WITH_ASSUMPTIONS")
                         for r in measurements if "verdict" in r)
    valid_count=len(measurements)
    summary={"scope":"LOCAL_ANVIL_EVM_WITH_TRUSTED_CHECKPOINT_NOT_CONSENSUS_CLIENT",
             "config":config,"environment":metadata,"methods":group,
             "security":{"valid_cases_tested":valid_count,
                         "valid_false_rejections":valid_rejections,
                         "false_positive_rate":valid_rejections/valid_count if valid_count else None,
                         "evaluated_invalid_cases":total,"detected":detected,
                         "coverage":detected/total if total else None,
                         "exact_binomial_ci_95":[ci.low,ci.high] if ci else None},
             "tests":comparisons,"human_study_status":"NOT_CONDUCTED_NO_PARTICIPANT_DATA"}
    save_json(output/"results/derived/summary.json",summary)
    save_json(output/"results/derived/paired_tests.json",comparisons)
    save_csv(output/"results/derived/e1_detection_summary.csv",[
        {"attack":k,"n":len(v),"detected":sum(x["detected"] for x in v)}
        for k,v in sorted(pd.DataFrame(attacks).groupby("attack").apply(lambda df:df.to_dict('records'),include_groups=False).items())]) if attacks else None
    return summary


def graphs(output: Path, measurements, attacks):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    output.mkdir(parents=True,exist_ok=True)
    methods=sorted({x["method"] for x in measurements})
    fig,ax=plt.subplots(figsize=(7,4))
    ax.boxplot([[x["verify_ms"] for x in measurements if x["method"]==m] for m in methods],tick_labels=methods)
    ax.set_ylabel("Local verification (milliseconds)")
    fig.tight_layout();fig.savefig(output/"verification_latency.png",dpi=160);plt.close(fig)
    counts=[sum(x["detected"] for x in attacks if x["attack"]==atk) for atk in ATTACKS]
    fig,ax=plt.subplots(figsize=(8,4))
    ax.bar(list(ATTACKS),counts)
    ax.set_ylabel("Rejected or unresolved cases")
    fig.tight_layout();fig.savefig(output/"attack_detection.png",dpi=160);plt.close(fig)


def machine_metadata():
    import psutil
    import subprocess
    meta={"timestamp_utc":datetime.now(timezone.utc).isoformat(),"python":platform.python_version(),
          "system":platform.platform(),"cpu":platform.processor(),"logical_cpus":psutil.cpu_count(),
          "ram_bytes":psutil.virtual_memory().total,"pid":os.getpid()}
    try:
        meta["git_commit"]=subprocess.run(["git","rev-parse","HEAD"],capture_output=True,text=True,timeout=5).stdout.strip()
    except (OSError,subprocess.TimeoutExpired):pass
    return meta


def stability_stats(measurements: list[dict]):
    """E7 descriptive two-block stability. Records instability; never hides it."""
    out={}
    for method in sorted({r["method"] for r in measurements}):
        samples=sorted((r for r in measurements if r["method"]==method),key=lambda r:r["trial"])
        mid=len(samples)//2
        blocks={"early":samples[:mid],"late":samples[mid:]}
        out[method]={}
        for label,rows in blocks.items():
            if not rows:continue
            values=[float(r["verify_ms"]) for r in rows]
            mu=statistics.mean(values)
            sd=statistics.stdev(values) if len(values)>1 else 0.0
            out[method][label]={"n":len(values),"mean_ms":mu,"median_ms":statistics.median(values),
                                "std_ms":sd,"cv":sd/mu if mu else None,
                                "p25_ms":sorted(values)[max(0,int(len(values)*0.25)-1)],
                                "p75_ms":sorted(values)[min(len(values)-1,int(len(values)*0.75))],
                                "bootstrap_median_ci_95":confidence_intervals(values)}
    return out