#!/usr/bin/env python3
"""
gen_bench_chart.py — Regenerates caissa_bench_chart.svg from real CI benchmark output.
Usage: python3 gen_bench_chart.py <file-with-RESULT|-lines> [run_id] [cpu_name]
Zero dependencies (pure SVG). All numbers come verbatim from bench_vs_openssl.c output.
"""
import re
import sys
from html import escape
from pathlib import Path

SELECT = [
    ("OpenSSL AES-256-CTR (1-core, HW)", "OpenSSL AES-256-CTR (AES-NI hardware)", "#64748b"),
    ("OpenSSL ChaCha20 (1-core)", "OpenSSL ChaCha20 (asm)", "#64748b"),
    ("OpenSSL ChaCha20-Poly1305 (1-core)", "OpenSSL ChaCha20-Poly1305 (asm)", "#64748b"),
    ("CAISSA-512 CTR (8r, 1-core)", "CAISSA-512 CTR (8r, AVX-512)", "#10b981"),
    ("CAISSA-512 CTR (12r, 1-core)", "CAISSA-512 CTR (12r, AVX-512)", "#34d399"),
    ("OpenSSL SHA-256 (1-core)", "OpenSSL SHA-256 (SHA-NI hardware)", "#64748b"),
    ("CAISSA-512 Tree-Hash (8r, 1-core)", "CAISSA-512 Tree-Hash (8r)", "#38bdf8"),
    ("CAISSA-512 1-Pass Duplex AEAD (8r, 1-core)", "CAISSA-512 Duplex AEAD (8r)", "#38bdf8"),
    ("CAISSA-512 Tree-Hash (12r, 1-core)", "CAISSA-512 Tree-Hash (12r)", "#7dd3fc"),
    ("CAISSA-512 1-Pass Duplex AEAD (12r, 1-core)", "CAISSA-512 Duplex AEAD (12r)", "#7dd3fc"),
    ("OpenSSL BLAKE2b-512 (1-core)", "OpenSSL BLAKE2b-512", "#64748b"),
    ("CAISSA-4096 CTR (8r, 1-core)", "CAISSA-4096 CTR (8r, AVX2)", "#a78bfa"),
    ("CAISSA-4096 Tree-Hash (12r, 1-core)", "CAISSA-4096 Tree-Hash (12r)", "#a78bfa"),
    ("OpenSSL SHA3-256 (1-core)", "OpenSSL SHA3-256", "#64748b"),
]


def main():
    input_path = Path(sys.argv[1]).resolve(strict=True)
    if not input_path.is_file():
        sys.exit("Expected a regular file path")
    text = input_path.read_text(encoding="utf-8", errors="ignore")  # NOSONAR - local CLI chart generator reads caller-supplied benchmark log
    run_id = sys.argv[2] if len(sys.argv) > 2 else ""
    cpu = sys.argv[3] if len(sys.argv) > 3 else ""
    vals = {}
    for m in re.finditer(r"RESULT\|([^|]+)\|([0-9.]+)", text):
        vals[m.group(1).strip()] = float(m.group(2))

    rows = [(lbl, vals[k], col) for k, lbl, col in SELECT if k in vals]
    if not rows:
        sys.exit("No RESULT| lines found")
    rows.sort(key=lambda r: -r[1])
    vmax = max(v for _, v, _ in rows)

    W, left, bar_w, row_h, top = 980, 330, 520, 34, 96
    H = top + len(rows) * row_h + 70
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
        'font-family="Consolas, Menlo, monospace">',
        f'<rect width="{W}" height="{H}" fill="#0b0d12"/>',
        '<text x="28" y="40" fill="#f4f6fb" font-size="22" font-weight="bold" '
        'font-family="Segoe UI, Arial, sans-serif">CAISSA vs. OpenSSL — Single Core, Same CPU, 128 MB</text>',
        f'<text x="28" y="66" fill="#8b93a7" font-size="13">{escape(cpu)} • GitHub Actions run {escape(run_id)} • '
        'higher is better (MB/s)</text>',
    ]
    for i, (lbl, v, col) in enumerate(rows):
        y = top + i * row_h
        w = max(2, int(bar_w * v / vmax))
        out.append(f'<text x="{left - 12}" y="{y + 20}" fill="#e2e8f0" font-size="13" text-anchor="end">{escape(lbl)}</text>')
        out.append(f'<rect x="{left}" y="{y + 6}" width="{w}" height="20" rx="3" fill="{col}"/>')
        out.append(f'<text x="{left + w + 8}" y="{y + 21}" fill="#f4f6fb" font-size="13">{v:,.1f}</text>')
    fy = top + len(rows) * row_h + 30
    out.append(f'<text x="28" y="{fy}" fill="#8b93a7" font-size="12">Grey = OpenSSL reference (AES-NI / SHA-NI are dedicated '
               'CPU instructions). CAISSA default security = 12 rounds; 8r is the reduced fast preset.</text>')
    out.append(f'<text x="28" y="{fy + 20}" fill="#8b93a7" font-size="12">Experimental research cipher — not '
               'independently cryptanalyzed. Source: bench_vs_openssl.c (public-audit.yml).</text>')
    out.append("</svg>")
    with open("caissa_bench_chart.svg", "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    print(f"[OK] caissa_bench_chart.svg written ({len(rows)} bars)")


if __name__ == "__main__":
    main()
