"""Shared matplotlib style: black axis labels, consistent system colours, 300 dpi."""
from __future__ import annotations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

COLORS = {"B1": "#8c8c8c", "B2": "#1f77b4", "B3": "#ff7f0e", "PROPOSED": "#2ca02c", "B3F": "#8c564b"}
MARKERS = {"B1": "s", "B2": "^", "B3": "D", "PROPOSED": "o", "B3F": "v"}
LABELS = {"B1": "B1 Static QR", "B2": "B2 Signed credential", "B3": "B3 Fixed freshness", "PROPOSED": "Proposed (FARE)",
          "B3F": "B3F Fixed freshness + value step-up"}


def setup(cfg: dict) -> None:
    p = cfg.get("plotting", {})
    plt.rcParams.update({
        "font.size": p.get("font_size", 10), "axes.labelcolor": "black", "xtick.color": "black", "ytick.color": "black",
        "axes.edgecolor": "black", "axes.titlesize": 10, "legend.fontsize": 8, "figure.dpi": 100,
        "savefig.dpi": p.get("dpi", 300), "axes.grid": True, "grid.alpha": 0.3,
    })
    COLORS.update(p.get("colors", {}))


def save(fig, base, formats=("png", "pdf")) -> list[str]:
    paths = []
    for f in formats:
        path = f"{base}.{f}"
        fig.savefig(path, bbox_inches="tight", dpi=300)
        paths.append(path)
    plt.close(fig)
    return paths
