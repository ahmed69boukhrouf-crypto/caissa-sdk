#!/usr/bin/env python3
"""
phase3_milp_caissa512_bounds.py — Automated Z3/SMT Multi-Round Lower Bounds for CAISSA-512

Computes solver-proven lower bounds on active nonlinear components across R = 1..6 rounds
of the exact CAISSA-512 permutation (caissa512.h):
  1. Column 4x ARX Quarter-Rounds: (0,4,8,12), (1,5,9,13), (2,6,10,14), (3,7,11,15)
  2. Diagonal 4x ARX Quarter-Rounds: (0,5,10,15), (1,6,11,12), (2,7,8,13), (3,4,9,14)
  3. Rotated 3x Bijective chi_5 S-box layers (15/16 words/round, shift +5 mod 16)

Methodological scope (honest truncated-word + exact chi_5 branch-number model):
  - Each active chi_5 5-word group has exact 5-bit DDT max probability 2^-2 (min diff weight >= 2)
    and exact 5-bit LAT max squared correlation 2^-2 (min linear weight >= 2), and is bijective
    so any nonzero input group produces a nonzero output group.
  - Each ARX QR(a, b, c, d) is bijective: any nonzero 4-word input yields a nonzero 4-word output.
  - Therefore, the solver-proven minimum active chi_5 groups across R rounds yields a conservative
    chi_5-only lower bound (-log2(p) >= 2 * min_chi5) that holds BEFORE counting any modular
    addition weight from the 8 ARX Quarter-Rounds per round.
"""
import sys
import time
from z3 import Bool, If, Int, Optimize, Or, Sum, sat

COL_QRS = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)]
DIAG_QRS = [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]


def chi5_groups_for_round(r: int):
    sh = (r * 5) & 15
    return [
        tuple((sh + g * 5 + j) & 15 for j in range(5))
        for g in range(3)
    ]


def solve_caissa512_bounds(rounds: int):
    opt = Optimize()

    # Word activity states:
    #   s_in[r][w]   : before column QRs of round r
    #   s_mid1[r][w] : after column QRs / before diagonal QRs
    #   s_mid2[r][w] : after diagonal QRs / before chi_5
    #   s_in[r+1][w] : after chi_5
    s_in = [[Bool(f"in_{r}_{w}") for w in range(16)] for r in range(rounds + 1)]
    s_m1 = [[Bool(f"m1_{r}_{w}") for w in range(16)] for r in range(rounds)]
    s_m2 = [[Bool(f"m2_{r}_{w}") for w in range(16)] for r in range(rounds)]

    # Non-trivial input difference (at least 1 active word)
    opt.add(Or(*s_in[0]))

    active_qr_terms = []
    active_chi_terms = []

    for r in range(rounds):
        # 1. Column ARX QRs (bijective 4-word map)
        for qi, grp in enumerate(COL_QRS):
            in_act = Or(*[s_in[r][w] for w in grp])
            out_act = Or(*[s_m1[r][w] for w in grp])
            opt.add(in_act == out_act)
            q_act = Bool(f"col_qr_{r}_{qi}")
            opt.add(q_act == in_act)
            active_qr_terms.append(If(q_act, 1, 0))

        # 2. Diagonal ARX QRs (bijective 4-word map)
        for qi, grp in enumerate(DIAG_QRS):
            in_act = Or(*[s_m1[r][w] for w in grp])
            out_act = Or(*[s_m2[r][w] for w in grp])
            opt.add(in_act == out_act)
            q_act = Bool(f"diag_qr_{r}_{qi}")
            opt.add(q_act == in_act)
            active_qr_terms.append(If(q_act, 1, 0))

        # 3. Rotated 3x bijective chi_5 (15 words) + 1 identity word
        covered = set()
        for gi, grp in enumerate(chi5_groups_for_round(r)):
            covered.update(grp)
            in_act = Or(*[s_m2[r][w] for w in grp])
            out_act = Or(*[s_in[r + 1][w] for w in grp])
            opt.add(in_act == out_act)
            c_act = Bool(f"chi5_{r}_{gi}")
            opt.add(c_act == in_act)
            active_chi_terms.append(If(c_act, 1, 0))

        for w in range(16):
            if w not in covered:
                opt.add(s_in[r + 1][w] == s_m2[r][w])

    tot_qrs = Int("tot_qrs")
    tot_chi = Int("tot_chi")
    opt.add(tot_qrs == Sum(active_qr_terms))
    opt.add(tot_chi == Sum(active_chi_terms))

    # Solve 1: Exact minimum active chi_5 groups
    opt.push()
    opt.minimize(tot_chi)
    if opt.check() != sat:
        raise RuntimeError(f"Unexpected UNSAT at R={rounds}")
    min_chi = opt.model()[tot_chi].as_long()
    opt.pop()

    # Solve 2: Exact minimum active ARX Quarter-Rounds
    opt.push()
    opt.minimize(tot_qrs)
    if opt.check() != sat:
        raise RuntimeError(f"Unexpected UNSAT at R={rounds}")
    min_qrs = opt.model()[tot_qrs].as_long()
    opt.pop()

    # Solve 3: Joint lower bound (chi_5 weight >= 2 per active group + >= 1 per active ARX QR)
    joint = Int("joint_lb")
    opt.add(joint == 2 * tot_chi + tot_qrs)
    opt.push()
    opt.minimize(joint)
    if opt.check() != sat:
        raise RuntimeError(f"Unexpected UNSAT at R={rounds}")
    min_joint = opt.model()[joint].as_long()
    opt.pop()

    return min_qrs, min_chi, min_joint


def main():
    print("=== CAISSA-512 Automated Z3/SMT Multi-Round Lower Bounds (R = 1..6) ===")
    print("| Rounds | Min Active ARX QRs | Min Active chi_5 Groups | chi_5-Only Diff/Lin LB (-log2 p) | Joint ARX+chi_5 Conservative LB | Time (s) |")
    print("|---:|---:|---:|---:|---:|---:|")
    for r in range(1, 7):
        t0 = time.perf_counter()
        min_qrs, min_chi, min_joint = solve_caissa512_bounds(r)
        dt = time.perf_counter() - t0
        chi_lb = 2 * min_chi
        print(f"| {r} | {min_qrs} | {min_chi} | >= {chi_lb} bits | >= {min_joint} bits | {dt:.2f} |")
    print("\n[OK] All 6 multi-round Z3/SMT optimization proofs completed cleanly.")


if __name__ == "__main__":
    sys.exit(main())
