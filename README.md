# Cross-Chain Evidence Passport Protocol (CCEPP)

CCEPP is a reproducible security experiment for transferring **off-chain incident-report evidence commitments** between two local EVM chains. It distinguishes (i) a single-relayer signature, (ii) an Ed25519 t-of-n committee, and (iii) authenticated Ethereum receipt **and raw-transaction** inclusion paths linked to a source checkpoint pinned on the destination chain.

The P1 route **trusts the checkpoint administrator** and source-chain confirmation observations. All routes trust the destination registrar to submit only claims that passed off-chain verification, because destination contracts validate replay/authorization/revocation but do not perform Ed25519 or Ethereum MPT verification in Solidity. It does **not** implement source consensus validation or a production light client, and it does not prove that an incident happened in the real world.

## Quick start (Ubuntu; Docker and Git already installed)

```bash
python3 --version
docker --version
git --version
# Optional tools (Docker image is used if Forge isn't installed):
forge --version || true
anvil --version || true

git clone https://github.com/Verlopat/028.git
cd 028
python3 Main.py
```

First run creates an isolated `.venv`, installs the requirements, launches two Anvil nodes with Docker Compose, compiles contracts using Foundry, deploys to source chain 31337 and destination chain 31338, runs experiments, then stops the containers. Running the code requires internet for first-time dependency/tool downloads. **No silent simulator fallback exists:** missing tooling, mismatched receipt roots, invalid proof bundles and failed chain transactions cause the run to fail with an explicit error. No public funds are used.

Use `.env.example` as the template for optional `.env` overrides. The default experiment streams 1,000 synthetic incident records and executes 30 paired real-EVM trials per method. Increase `CCEPP_REPORTS` and `CCEPP_EVM_REPORTS` to run a larger matrix; individual blockchain transactions take much longer than offline report generation. Use `CCEPP_COMMITTEE_N=5` and `CCEPP_COMMITTEE_T=3` for the alternative committee size.

```bash
python3 Main.py --self-test      # Python unit tests only
python3 Main.py --keep-chains    # Keep both Docker nodes running
python3 Main.py --no-docker      # Use existing Anvil processes at RPC URLs
forge test -vv                  # Solidity tests if Forge is installed
```

## Per-run output

Every `python3 Main.py` invocation creates a distinct `output/test1`, `output/test2`, etc. with `artifacts/incidents.jsonl`, signed passports, full MPT proof, `results/raw/*.csv` and Parquet tables, `results/derived/summary.json`, confidence intervals, Holm-corrected paired tests, independent figures, configuration and deployment manifests, and de-identified human-study templates. Measurements include local source and destination receipt gas usage, byte sizes and local transfer/verification time.

Security test injections include tampering, destination replay, expired passports, insufficient confirmations, signer revocation, committee sub-threshold signing, checkpoint mismatch and conflicting claims. The residual-risk evaluator explicitly records cases that an authorized compromised committee or checkpoint can still cause. Attacker labels are used by the experiment harness but not passed to the verifier.

## Reproducibility and boundaries

Synthetic keys are deterministically generated for reproducible experiments and must **never** secure real assets or production records. Block confirmation depth on local Anvil is not equivalent to irreversible finality on public networks. The checkpoint admin can pin a dishonest root; root inclusion proofs cannot prevent that trust failure. The proof mode builds receipts and transaction tries from the entire source block and independently confirms both root commitments before validating membership of the named receipt and signed transaction, which binds the transaction hash to the receipt index and event.

E5 human-comprehension study materials and consent-oriented templates are generated, but no participant data or conclusions are invented. The optional analysis routine only accepts real, de-identified paired observations; required institutional approvals remain the researcher's responsibility. Timing data is subject to local hardware and power state, so results must not be interpreted as mainnet performance. Experimental results and manuscripts are not committed to this repository.

## Source layout

- `Main.py`: one-command bootstrap, execution, shutdown.
- `contracts/`: source evidence, destination passport, revocation and checkpoint registries.
- `ccepp/models.py`, `crypto.py`, `passport.py`: strict evidence schemas, signatures, policy decisions.
- `ccepp/evm_proofs.py`: receipts/transactions MPT creation and verification.
- `ccepp/chains.py`, `runner.py`: real local EVM deployment and trials.
- `ccepp/experiments.py`, `study.py`: attacks, statistics, figures and human-study materials.
- `tests/`, `test/`: Python and Solidity unit tests.

Project is research software and has **not** undergone independent security audit.