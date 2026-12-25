#!/usr/bin/env python3
"""One-command live two-Anvil CCEPP trial runner.

First run provisions a local Python .venv, installs dependencies, starts the two
chains using Docker Compose, compiles Solidity contracts, and runs all available
non-human experiments. Missing infrastructure is an error, never a simulation.
"""
from __future__ import annotations

import argparse
import logging
import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

ROOT=Path(__file__).resolve().parent


def run(cmd, **kwargs):
    logging.info("running: %s", " ".join(map(str,cmd)))
    return subprocess.run(cmd,check=True,cwd=ROOT,**kwargs)


def bootstrap_dependencies():
    if os.environ.get("CCEPP_BOOTSTRAPPED") == "1":
        return
    in_virtual = sys.prefix != sys.base_prefix
    try:
        import web3, cryptography, pydantic, trie, rlp, scipy, pandas, pyarrow, matplotlib
        return
    except ImportError:
        if in_virtual:
            run([sys.executable,"-m","pip","install","-r",str(ROOT/"requirements.txt")])
            return
        env=ROOT/".venv"
        if not (env/"bin/python").exists():
            venv.EnvBuilder(with_pip=True).create(env)
        run([str(env/"bin/python"),"-m","pip","install","-r",str(ROOT/"requirements.txt")])
        os.execve(str(env/"bin/python"),[str(env/"bin/python"),str(ROOT/"Main.py"),*sys.argv[1:]],
                  {**os.environ,"CCEPP_BOOTSTRAPPED":"1"})


def load_config():
    from dotenv import load_dotenv
    load_dotenv(ROOT/".env")
    env=os.environ
    return {"seed":int(env.get("CCEPP_SEED","20261225")),
            "reports":int(env.get("CCEPP_REPORTS","1000")),
            "evm_reports":int(env.get("CCEPP_EVM_REPORTS","30")),
            "repetitions":int(env.get("CCEPP_REPETITIONS","30")),
            "confirmations":int(env.get("CCEPP_CONFIRMATIONS","6")),
            "committee_n":int(env.get("CCEPP_COMMITTEE_N","3")),
            "committee_t":int(env.get("CCEPP_COMMITTEE_T","2")),
            "source_rpc":env.get("CCEPP_SOURCE_RPC","http://127.0.0.1:8545"),
            "dest_rpc":env.get("CCEPP_DEST_RPC","http://127.0.0.1:8546"),
            "output":env.get("CCEPP_OUTPUT","output"),
            "autostart_docker":env.get("CCEPP_AUTOSTART_DOCKER","1")=="1"}


def launch_chains(config):
    if not config["autostart_docker"]:
        return False
    if not shutil.which("docker"):
        raise RuntimeError("Docker is required to autostart two Anvil nodes; install Docker or set CCEPP_AUTOSTART_DOCKER=0 and start Anvil manually")
    run(["docker","compose","up","-d","--wait"])
    return True


def compile_contracts():
    if shutil.which("forge"):
        run(["forge","build","--root",str(ROOT)])
    elif shutil.which("docker"):
        run(["docker","run","--rm","--user","0:0",
             "--env","HOME=/tmp","--env","FOUNDRY_DIR=/tmp/foundry",
             "--volume",f"{ROOT}:/work","--workdir","/work",
             "--entrypoint","forge","ghcr.io/foundry-rs/foundry:stable","build","--root","/work"])
    else:
        raise RuntimeError("Neither Forge nor Docker Foundry toolchain available; cannot compile Solidity")


def cli():
    parser=argparse.ArgumentParser(description="CCEPP reproducible local Anvil research")
    parser.add_argument("--self-test",action="store_true",help="Run Python unit tests, without starting chains")
    parser.add_argument("--keep-chains",action="store_true",help="Leave Docker Compose chains running")
    parser.add_argument("--no-docker",action="store_true",help="Use externally started Anvil nodes")
    args=parser.parse_args()
    logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s")
    bootstrap_dependencies()
    if args.self_test:
        run([sys.executable,"-m","pytest","-q","tests"])
        return 0
    config=load_config()
    if args.no_docker:
        config["autostart_docker"]=False
    started=False
    try:
        started=launch_chains(config)
        compile_contracts()
        from ccepp.chains import Chains
        from ccepp.runner import run_evm
        chains=Chains(config["source_rpc"],config["dest_rpc"],ROOT)
        output,summary=run_evm(chains,ROOT/config["output"],config=config)
        logging.info("Research outputs: %s",output)
        print(f"Live two-chain run completed; results: {output}")
        return 0
    finally:
        if started and not args.keep_chains:
            try:
                run(["docker","compose","down"])
            except (subprocess.CalledProcessError,OSError) as exc:
                logging.warning("Docker cleanup failed: %s",exc)


if __name__=="__main__":
    try:
        sys.exit(cli())
    except (RuntimeError,FileNotFoundError,subprocess.CalledProcessError) as error:
        logging.error("CCEPP execution did not complete: %s",error)
        sys.exit(1)