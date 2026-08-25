import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Nimbus Roman", "Times New Roman", "DejaVu Serif"]
plt.rcParams["mathtext.fontset"] = "dejavuserif"
plt.rcParams["axes.linewidth"] = 0.8
plt.rcParams["font.size"] = 9.5

# label offsets given in points (dx, dy), ha
panels = [
    {
        "title": "Conforming stratum (matched, $n{=}195$)",
        "points": [
            ("P0", 100.0, 95.5, "#1f3a68", (8, 0), "left"),
            ("Ablation", 94.1, 98.9, "#1f6f4a", (8, 0), "left"),
            ("P1", 88.2, 98.9, "#5b3a8c", (-8, 0), "right"),
        ],
        "xlim": (86, 101),
        "ylim": (94.5, 100.3),
    },
    {
        "title": "Matched headline ($n{=}267$)",
        "points": [
            ("P0", 67.6, 96.6, "#1f3a68", (8, 0), "left"),
            ("Ablation", 79.4, 99.1, "#1f6f4a", (0, 11), "center"),
            ("P1", 73.5, 99.1, "#5b3a8c", (0, -13), "center"),
        ],
        "xlim": (64, 82),
        "ylim": (96.2, 99.8),
    },
]

fig, axes = plt.subplots(1, 2, figsize=(6.9, 3.15))

for ax, panel in zip(axes, panels):
    for label, x, y, color, (dx, dy), ha in panel["points"]:
        ax.scatter([x], [y], s=46, color=color, zorder=3, edgecolor="white", linewidth=0.6)
        ax.annotate(label, (x, y), textcoords="offset points", xytext=(dx, dy),
                    fontsize=8.7, color=color, va="center", ha=ha, fontweight="bold")
    ax.set_xlim(*panel["xlim"])
    ax.set_ylim(*panel["ylim"])
    ax.set_xlabel("Specificity % (legitimate not flagged)", fontsize=8.3)
    ax.set_ylabel("Recall % (malicious caught)", fontsize=8.3)
    ax.set_title(panel["title"], fontsize=9.6)
    ax.grid(True, linewidth=0.4, color="#dddddd", zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.tick_params(labelsize=7.6)
    ax.annotate("better", xy=(0.95, 0.96), xycoords="axes fraction", ha="right", va="top",
                fontsize=7.3, style="italic", color="#999999")
    ax.annotate("", xy=(0.95, 0.95), xytext=(0.78, 0.78), xycoords="axes fraction",
                arrowprops=dict(arrowstyle="->", color="#bbbbbb", lw=0.8))

fig.text(0.01, -0.04,
          "Axes are scaled independently (recall spans ~3 points; specificity ~15-25). "
          "A system that only trades slides along a diagonal; one that dominates moves up and to the right.",
          fontsize=7.3, style="italic", color="#555555")
fig.tight_layout(rect=[0, 0.03, 1, 1])
fig.savefig("recall_specificity_clean.pdf", bbox_inches="tight")
print("done")
