"""One-command local CCEPP experiment. This is a chain-state simulation, not Anvil."""
import copy,csv,json,platform,time
from pathlib import Path
from statistics import median
from datetime import datetime,timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ccepp.core import Registries,key_id,make_attestation,make_checkpoint_proof,issue_passport,verify
from ccepp.reporting import save_figures
def run(root=Path("output"),samples=30):
    root.mkdir(parents=True,exist_ok=True)
    i=1
    while (root/f"test{i}").exists():i+=1
    out=root/f"test{i}";out.mkdir()
    reg=Registries();issuer=Ed25519PrivateKey.generate();relayer=Ed25519PrivateKey.generate();committee=[Ed25519PrivateKey.generate() for _ in range(3)]
    auth=({key_id(issuer)},{key_id(relayer)},{key_id(k) for k in committee})
    measurements=[];attacks=[];sample={}
    for i in range(samples):
        source=reg.source_commit({"report_id":f"IR-{i:06d}","incident_type":"unauthorized_access","severity":"high","schema_version":"1.0","description":"synthetic incident"},100+i)
        cp=reg.pin_checkpoint(source,source["block_number"]+5)
        for method in ("centralized","committee","checkpoint"):
            t0=time.perf_counter_ns()
            artifact=make_attestation(source,[relayer] if method=="centralized" else committee[:2],method) if method!="checkpoint" else make_checkpoint_proof(source,cp)
            passport=issue_passport(source,reg.destination_chain_id,method,artifact,issuer)
            t1=time.perf_counter_ns();result=verify(passport,reg,*auth);t2=time.perf_counter_ns()
            measurements.append({"sample":i,"method":method,"verdict":result["decision"],"issue_us":(t1-t0)/1000,"verify_us":(t2-t1)/1000,"passport_bytes":len(json.dumps(passport,sort_keys=True,separators=(",",":")).encode())})
            if i==0:
                sample[method]=passport
                variants={}
                v=copy.deepcopy(passport);v["body"]["source"]["evidence_digest"]="0"*64;variants["digest_tampering"]=v
                v=copy.deepcopy(passport);v["issuer_signature"]="00"*64;variants["issuer_signature_forgery"]=v
                v=copy.deepcopy(passport);v["body"]["destination_chain_id"]+=1;variants["wrong_destination"]=v
                v=copy.deepcopy(passport);v["body"]["observed_confirmations"]=1;variants["insufficient_finality"]=v
                v=copy.deepcopy(passport);v["body"]["expires_at"]=1;variants["expiry"]=v
                v=copy.deepcopy(passport);v["artifact"]["bogus"]=True;variants["artifact_tampering"]=v
                for name,p in variants.items():
                    r=verify(p,reg,*auth);attacks.append({"method":method,"attack":name,"decision":r["decision"],"detected":r["decision"] not in ("ACCEPT","ACCEPT_WITH_ASSUMPTIONS")})
                replayreg=copy.deepcopy(reg);replayreg.consume(passport)
                r=verify(passport,replayreg,*auth);attacks.append({"method":method,"attack":"destination_replay","decision":r["decision"],"detected":r["decision"]=="REJECT"})
                revreg=copy.deepcopy(reg);revreg.revoked_issuers.add(key_id(issuer))
                r=verify(passport,revreg,*auth);attacks.append({"method":method,"attack":"revoked_issuer","decision":r["decision"],"detected":r["decision"]=="REVOKED"})
    (out/"passports.json").write_text(json.dumps(sample,indent=2))
    (out/"attack_results.json").write_text(json.dumps(attacks,indent=2))
    with (out/"measurements.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=list(measurements[0]));writer.writeheader();writer.writerows(measurements)
    stats={}
    for method in ("centralized","committee","checkpoint"):
        entries=[r for r in measurements if r["method"]==method]
        stats[method]={"trials":len(entries),"median_issue_us":median(r["issue_us"] for r in entries),"median_verify_us":median(r["verify_us"] for r in entries),"median_passport_bytes":median(r["passport_bytes"] for r in entries),"valid_acceptances":sum(r["verdict"]=="ACCEPT_WITH_ASSUMPTIONS" for r in entries)}
    summary={"date_utc":datetime.now(timezone.utc).isoformat(),"python":platform.python_version(),"platform":platform.platform(),"note":"Local Python chain-state simulation; no Anvil nodes, Solidity, EVM receipts-trie, or actual inter-chain confirmation.","samples_per_method":samples,"attack_detection":{"total":len(attacks),"detected":sum(r["detected"] for r in attacks)},"stats":stats}
    save_figures(measurements,attacks,out)
    (out/"summary.json").write_text(json.dumps(summary,indent=2));print(json.dumps({"output":str(out),"stats":stats,"attack_detection":summary["attack_detection"]},indent=2))
    return out
if __name__=="__main__":run()
