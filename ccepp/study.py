"""Prepare controlled comprehension study materials; never invent participants."""
from __future__ import annotations
import csv
import statistics
from pathlib import Path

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
        "anonymous_id,consent,condition,scenario_id,correct_decision,decision,response_time_seconds,confidence,clarity\n")
    (folder/"status.txt").write_text("NOT_CONDUCTED: human-subject data not provided.\n")


def analyze_real_responses(csv_path: Path):
    """Requires genuine de-identified paired observations; never imputes data."""
    data=list(csv.DictReader(csv_path.open()))
    if not data:
        raise ValueError("No participant rows; the pilot cannot be analyzed")
    if any(row["consent"].lower()!="yes" for row in data):
        raise ValueError("Unconsented responses included")
    pairs={}
    for row in data:
        name=row["anonymous_id"]
        condition=row["condition"]
        if condition not in ("control","passport"):
            raise ValueError("invalid study condition")
        pairs.setdefault(name,{}).setdefault(condition,[]).append(
            int(row["correct_decision"]==row["decision"]))
    matched=[v for v in pairs.values() if {"control","passport"}.issubset(v)]
    if len(matched)<2:
        raise ValueError("Too few complete paired participants")
    deltas=[statistics.mean(v["passport"])-statistics.mean(v["control"]) for v in matched]
    from scipy.stats import wilcoxon
    return {"participants":len(matched),"median_accuracy_delta":statistics.median(deltas),
            "wilcoxon_p":float(wilcoxon(deltas).pvalue) if any(deltas) else 1.0}