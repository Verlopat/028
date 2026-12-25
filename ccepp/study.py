"""Prepare controlled comprehension study materials; never invent participants."""
from __future__ import annotations
import csv
import statistics
from pathlib import Path
import shutil
import random

STUDY = '''# Trust explanation comprehension pilot — E5

Status: NOT CONDUCTED. No participant responses have been collected.

Recruit 20–30 technical volunteers only after obtaining consent and any required
institutional approval. Counterbalance whether the participant sees a standard
bridge status view or a CCEPP passport explanation. Each participant evaluates
matched but distinct scenarios in each condition; do not show identical cases.

## Proposed questions per scenario

1. Is it justified to rely on the claim under the stated policy? (yes/no/unclear)
2. What party could cause acceptance of false evidence? (single relayer /
   threshold committee / source checkpoint / none)
3. Are the stated confirmations sufficient? (yes/no/unclear)
4. Could the issuer have been revoked? (yes/no/unclear)
5. Report confidence on a 1–5 scale and clarity on a 1–5 scale.

Record task duration and pseudonymous participant ID. Store an explicit
consent flag. Do not collect names, email addresses, or raw incident data.

Predeclare exclusions: no consent, or more than 50% missing primary answers.
Use participant-level paired comparison. Do not substitute synthetic responses.
'''


def prepare_study(folder: Path):
    folder.mkdir(parents=True,exist_ok=True)
    (folder/"study_protocol.md").write_text(STUDY)
    (folder/"participant_data_template.csv").write_text(
        "anonymous_id,consent,condition,scenario_id,correct_decision,decision,correct_trust_actor,trust_actor,response_time_seconds,confidence,clarity\n")
    template=Path(__file__).resolve().parents[1]/"assets"/"study_form.html"
    shutil.copyfile(template,folder/"participant_form.html")
    (folder/"status.txt").write_text("NOT_CONDUCTED: human-subject data not provided.\n")


def analyze_real_responses(csv_path: Path):
    """Analyse only genuine, consented, paired E5 participant rows.

    The data template has no names, emails, addresses, or raw incident details.
    Missing/invalid responses are excluded only with an explicit count.
    """
    data=list(csv.DictReader(csv_path.open(encoding="utf-8",newline="")))
    if not data:
        raise ValueError("No participant rows; the pilot cannot be analysed")
    if any(row.get("consent","").lower()!="yes" for row in data):
        raise ValueError("Unconsented responses included")
    if any(row.get("condition") not in ("control","passport") for row in data):
        raise ValueError("Invalid study condition")
    participants={}
    for row in data:
        if not row.get("anonymous_id") or not row.get("scenario_id"):
            raise ValueError("Missing participant/scenario identifiers")
        try:
            duration=float(row["response_time_seconds"])
        except (ValueError,TypeError) as exc:
            raise ValueError("Invalid task duration") from exc
        if not 0 <= duration < 3600:
            raise ValueError("Task duration outside predeclared valid range")
        bucket=participants.setdefault(row["anonymous_id"],{}).setdefault(row["condition"],[])
        if any(other["scenario_id"]==row["scenario_id"] for other in bucket):
            raise ValueError("Duplicate response for same participant/scenario/condition")
        bucket.append({"scenario_id":row["scenario_id"],
                       "decision_correct":int(row.get("correct_decision")==row.get("decision")),
                       "trust_actor_correct":int(row.get("correct_trust_actor")==row.get("trust_actor")),
                       "duration":duration})
    matched=[v for v in participants.values() if
             {"control","passport"}.issubset(v) and
             all(len(v[c])>=2 for c in ("control","passport"))]
    if len(matched)<2:
        raise ValueError("Too few complete paired participants")
    from scipy.stats import wilcoxon
    outcomes={}
    for key in ("decision_correct","trust_actor_correct","duration"):
        deltas=[statistics.mean(row[key] for row in participant["passport"])-
                statistics.mean(row[key] for row in participant["control"])
                for participant in matched]
        rng=random.Random(20261225)
        boot=sorted(statistics.median(rng.choices(deltas,k=len(deltas))) for _ in range(10000))
        outcomes[key]={"median_paired_difference":statistics.median(deltas),
                       "bootstrap_ci_95":[boot[250],boot[9750]],
                       "wilcoxon_p_uncorrected":float(wilcoxon(deltas).pvalue) if any(deltas) else 1.0,
                       "n":len(deltas)}
    from statsmodels.stats.multitest import multipletests
    corrected=multipletests([v["wilcoxon_p_uncorrected"] for v in outcomes.values()],method="holm")[1]
    for metric,adj in zip(outcomes,corrected):
        outcomes[metric]["wilcoxon_p_holm"]=float(adj)
    return {"participants_complete":len(matched),
            "participants_with_missing_pair":len(participants)-len(matched),
            "scenarios_per_condition_min":2,"outcomes":outcomes,
            "evidence_provenance":"REAL_DEIDENTIFIED_CSV_ONLY"}
