# Cross-Chain Evidence Passport Protocol (CCEPP)

Executable local cryptographic research fixture for cross-chain incident-report passport decisions.

Three modes are compared: a single Ed25519 relayer, a committee of independent Ed25519 signers (2-of-3), and a checkpoint-bound **simulation**. The project tests passport signatures, destination/source identity, replay controls, issuer revocation, tampered artifacts and stated trust assumptions.

## Setup and run

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 Main.py
python3 -m pytest -q
```

Each run writes a fresh `output/testN/` directory with `summary.json`, `measurements.csv`, `attack_results.json`, `passports.json`, plus `figures/verification_latency.png` and `figures/attack_detection.png`.

## Measurement boundaries

The current prototype is a **Python simulation** of Chain A and Chain B registries, rather than actual EVM networks. It does not launch Anvil or deploy Solidity, build EVM receipt Merkle-Patricia-trie proofs, verify consensus finality, or benchmark public-chain gas. The checkpoint mode pins local data and must not be interpreted as a full proof-based bridge. Timing measurements reflect local Python signing and verification, not end-to-end blockchain latency. Synthetic incidents do not establish factual truth of any security incident.

Keys are randomly generated on each run; absolute artifacts are not deterministic across runs. Verify claims against output data; do not generalize to mainnet or arbitrary heterogeneous chains.
