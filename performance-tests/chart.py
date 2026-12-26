#!/usr/bin/env python3
"""Draw the columns in the README from results.json and save them as speed.svg.

benchmark.py does this after it has measured. To draw them again without measuring:

    python performance-tests/chart.py
"""

import json
from pathlib import Path
from string import Template

HERE = Path(__file__).resolve().parent
# The classes in the chart, from left to right, and what stands below their columns.
COLUMNS = {
    "ML_KEM_512": "ML-KEM-512",
    "ML_KEM_768": "ML-KEM-768",
    "ML_KEM_1024": "ML-KEM-1024",
    "ML_KEM_768_X25519": "768 + X25519",
    "ML_KEM_768_P256": "768 + P-256",
    "ML_KEM_1024_P384": "1024 + P-384",
}
MS_PER_S = 1_000  # results.json has milliseconds

# All sizes are in pixels. MARGIN is left of the title.
WIDTH, HEIGHT, MARGIN = 760, 384, 24
# The columns stand on BOTTOM, and the highest grid line is at TOP.
LEFT, RIGHT, TOP, BOTTOM = 70, 738, 104, 336
COLUMN_WIDTH = 48
CORNER = 4  # radius of the round corners on top of a column
GRID_LINES = 4  # above the base line
# What the distance between two grid lines may stand for, in key exchanges per second.
GRID_STEPS = (1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000)
# From a grid line to its number, from a column to its number, and from BOTTOM to the name.
TO_GRID_NUMBER, TO_RATE, TO_NAME = 10, 9, 26

DRAWING = Template("""\
<svg xmlns="http://www.w3.org/2000/svg" width="$width" height="$height" viewBox="0 0 $width $height" role="img">
<title>$title</title>
<style>
text { font: 14px system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; fill: #666 }
.title { font-size: 21px }
.rate { font-size: 16px; stroke: #fff; stroke-width: 5px; paint-order: stroke }
.title, .rate, .name { font-weight: 600; fill: #191919 }
.rate, .name { text-anchor: middle }
.number { text-anchor: end; dominant-baseline: central }
.card { fill: #fff; stroke: #e7e7e7 }
.grid { stroke: #e7e7e7 }
.base { stroke: #c2c2c2 }
.column { fill: #1f5bff }
@media (prefers-color-scheme: dark) {
text { fill: #9c9c9c }
.title, .rate, .name { fill: #efefef }
.rate { stroke: #191919 }
.card { fill: #191919; stroke: #303030 }
.grid { stroke: #303030 }
.base { stroke: #474747 }
.column { fill: #5c85ff }
}
</style>
<rect class="card" x=".5" y=".5" width="$card_width" height="$card_height" rx="10"/>
<text class="title" x="$margin" y="40">$title</text>
<text x="$margin" y="64">$subtitle</text>
$plot
</svg>
""")


def two_digits(number):
    """9062 becomes 9,100: the measurement is not more exact than that."""
    return f"{float(f'{number:.2g}'):,.0f}"


def text(kind, x, y, words):
    return f'<text class="{kind}" x="{x:.1f}" y="{y:.1f}">{words}</text>'


def column(x, height):
    return (
        f'<path class="column" d="M{x:.1f} {BOTTOM}v{CORNER - height:.1f}'
        f"q0 -{CORNER} {CORNER} -{CORNER}h{COLUMN_WIDTH - 2 * CORNER}"
        f'q{CORNER} 0 {CORNER} {CORNER}v{height - CORNER:.1f}z"/>'
    )


def draw(results, machine):
    """The drawing as the text of an SVG file."""
    rates = [
        MS_PER_S / sum(operation["median_ms"] for operation in results[name].values())
        for name in COLUMNS
    ]
    step = next(step for step in GRID_STEPS if step * GRID_LINES >= max(rates))
    pixels_per_exchange = (BOTTOM - TOP) / (step * GRID_LINES)
    plot = []
    for line in range(GRID_LINES + 1):
        number = line * step
        y = BOTTOM - number * pixels_per_exchange
        plot.append(f'<path class="{"grid" if number else "base"}" d="M{LEFT} {y:.1f}H{RIGHT}"/>')
        plot.append(text("number", LEFT - TO_GRID_NUMBER, y, f"{number:,}"))
    space = (RIGHT - LEFT) / len(COLUMNS)
    for index, (label, rate) in enumerate(zip(COLUMNS.values(), rates)):
        middle = LEFT + space * (index + 0.5)
        height = max(rate * pixels_per_exchange, CORNER)
        plot += [
            column(middle - COLUMN_WIDTH / 2, height),
            text("rate", middle, BOTTOM - height - TO_RATE, two_digits(rate)),
            text("name", middle, BOTTOM + TO_NAME, label),
        ]
    cpu = machine["cpu"].replace("(R)", "").replace("(TM)", "").split(" CPU")[0]
    return DRAWING.substitute(
        width=WIDTH,
        height=HEIGHT,
        card_width=WIDTH - 1,  # its border is one pixel wide
        card_height=HEIGHT - 1,
        margin=MARGIN,
        title="Key exchanges per second",
        subtitle=f"Key pair, encapsulation and decapsulation from Python, on one core of an {cpu}",
        plot="\n".join(plot),
    )


def main():
    measured = json.loads((HERE / "results.json").read_text(encoding="ascii"))
    drawing = draw(measured["results"], measured["machine"])
    (HERE / "speed.svg").write_text(drawing, encoding="ascii")


if __name__ == "__main__":
    main()
