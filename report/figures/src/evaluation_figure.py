"""Draw report Figure 2 (evaluation harness flow) as report/figures/evaluation.png.

Usage (repository root, matplotlib installed): python report/figures/src/evaluation_figure.py
"""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "evaluation.png"
plt.rcParams["font.family"] = ["Arial", "DejaVu Sans"]

GREEN = ("#d5ecd4", "#4a9a4c", "#1b3d1c")
ORACLE = ("#eef0fa", "#7b6cc4", "#2e2a5c")
REPLAY = ("#e4e0f5", "#7b6cc4", "#2e2a5c")
LIVE = ("#0b5cc3", "#0a4a9e", "#ffffff")

W, H = 16.0, 7.6
BW, BH = 2.85, 1.85  # box width/height


def box(ax, x, y, title, body, style, dashed=False, w=BW, h=BH):
    fill, edge, text = style
    ax.add_patch(
        FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0,rounding_size=0.18", fc=fill, ec=edge,
            lw=2.2, ls=(0, (5, 3)) if dashed else "-",
        )
    )
    ax.text(x + w / 2, y + h * 0.70, title, ha="center", va="center", fontsize=12.5,
            fontweight="bold", color=text)
    ax.text(x + w / 2, y + h * 0.33, body, ha="center", va="center", fontsize=10,
            color=text, linespacing=1.35)


def arrow(ax, start, end, color="#333333", dashed=False):
    ax.add_patch(
        FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=14, lw=2, color=color,
                        ls=(0, (4, 3)) if dashed else "-")
    )


fig, ax = plt.subplots(figsize=(W, H), dpi=100)
ax.set_xlim(0, W)
ax.set_ylim(0, H)
ax.axis("off")

top_y, mid_y, bot_y = 5.45, 2.95, 0.25
xs = [0.2 + i * 3.15 for i in range(5)]

top = [
    ("1 · Xây dựng manifest", "23 L + 11 A + 6 M + 9 I\n+ 6 F + 5 C = 60 task"),
    ("2 · Kiểm tra bộ task", "Gold SQL, oracle,\nvalidator, hash manifest"),
    ("3 · Smoke test", "task đại diện, kiểm tra\nrunner, tool, health check"),
    ("4 · Run", "3 cấu hình × 3 lượt × 60 task\n= 540 lượt"),
    ("5 · Adapter", "nối runner với controller;\nfault hook, injection overlay"),
]
for x, (t, b) in zip(xs, top):
    box(ax, x, top_y, t, b, GREEN)
for a, b in zip(xs, xs[1:]):
    arrow(ax, (a + BW + 0.03, top_y + BH / 2), (b - 0.03, top_y + BH / 2))

# Middle row: oracle side, self-test path, live runtime.
box(ax, xs[2], mid_y, "Expected / Gold", "đáp án, status,\ntài nguyên cấm", ORACLE, h=1.55)
box(ax, xs[3], mid_y, "Oracle Replay", "tự kiểm harness,\nkhông tính vào benchmark", REPLAY,
    dashed=True, h=1.55)
box(ax, xs[4], mid_y - 0.1, "AgentController",
    "plan → gate → tool\n→ observe → repair\n(live, Gemini + Financial DB)", LIVE, h=1.85)

arrow(ax, (xs[4] + BW / 2, top_y - 0.03), (xs[4] + BW / 2, mid_y + 1.78))
arrow(ax, (xs[4] + 0.6, top_y - 0.03), (xs[3] + BW / 2, mid_y + 1.6), "#7b6cc4", dashed=True)

# Bottom row, right to left.
bottom = [
    ("6 · Kết quả + trace", "results, trace, usage\n(token, latency, cost)"),
    ("7 · Scorer", "đối chiếu Gold SQL và\nfull / partial / refused"),
    ("8 · Runner lưu kết quả", "passed · failed · inconclusive\n· error · not_run"),
    ("9 · Tổng hợp", "báo cáo, phân tích lỗi,\ncost/latency, ablation"),
]
bxs = [xs[3], xs[2], xs[1], xs[0]]
for x, (t, b) in zip(bxs, bottom):
    box(ax, x, bot_y, t, b, GREEN)
for a, b in zip(bxs, bxs[1:]):
    arrow(ax, (a - 0.03, bot_y + BH / 2), (b + BW + 0.03, bot_y + BH / 2))

arrow(ax, (xs[4] + BW / 2, mid_y - 0.13), (xs[3] + BW - 0.4, bot_y + BH + 0.03))
arrow(ax, (xs[3] + BW / 2, mid_y - 0.03), (xs[3] + BW / 2, bot_y + BH + 0.03), "#7b6cc4",
      dashed=True)
arrow(ax, (xs[2] + BW / 2, mid_y - 0.03), (xs[2] + BW / 2, bot_y + BH + 0.03), "#7b6cc4",
      dashed=True)

# Legend.
lx, ly = 0.25, 4.35
ax.text(lx, ly, "Chú thích", fontsize=12, fontweight="bold", va="center")
for i, (style, label, dashed) in enumerate(
    [
        (GREEN, "bước của harness", False),
        (LIVE, "runtime thật (đối tượng đo)", False),
        (REPLAY, "đường tự kiểm (không phải benchmark)", True),
    ]
):
    y = ly - 0.6 - i * 0.55
    ax.add_patch(
        FancyBboxPatch((lx, y - 0.17), 0.7, 0.34, boxstyle="round,pad=0,rounding_size=0.08",
                       fc=style[0], ec=style[1], lw=2, ls=(0, (4, 3)) if dashed else "-")
    )
    ax.text(lx + 0.85, y, label, fontsize=11, va="center")

fig.savefig(OUT, dpi=128, bbox_inches="tight", facecolor="white")
print(f"written {OUT}")
