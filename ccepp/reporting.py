"""Publication-ready monochrome plots derived from local simulator measurements."""
from pathlib import Path
from statistics import median
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

def save_figures(measurements, attacks, output_directory):
    folder=Path(output_directory)/"figures"
    folder.mkdir(parents=True,exist_ok=True)
    names=("centralized","committee","checkpoint")
    labels=("Single relayer","2-of-3 committee","Pinned checkpoint")
    values=[median(item["verify_us"] for item in measurements if item["method"]==name) for name in names]
    fig,ax=plt.subplots(figsize=(6,2.4))
    ax.barh(labels,values,color="0.55",edgecolor="black")
    ax.invert_yaxis()
    ax.set_xlabel("Median local verifier time (microseconds)")
    fig.tight_layout()
    fig.savefig(folder/"verification_latency.png",dpi=180)
    plt.close(fig)
    categories=sorted({item["attack"] for item in attacks})
    counts=[sum(1 for item in attacks if item["attack"]==cat and item["detected"]) for cat in categories]
    fig,ax=plt.subplots(figsize=(6,3))
    ax.barh(categories,counts,color="white",edgecolor="black",hatch="///")
    ax.set_xlim(0,len(names)+.4)
    ax.set_xlabel("Invalid samples rejected (out of 3)")
    ax.invert_yaxis()
    fig.tight_layout()
    fig.savefig(folder/"attack_detection.png",dpi=180)
    plt.close(fig)
    return [str(folder/"verification_latency.png"),str(folder/"attack_detection.png")]
