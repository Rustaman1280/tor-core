# Security Policy

Because bugs in anonymity and foundational security software carry real-world safety risks, **velocity is not our top priority—correctness, verification, and human accountability are.**

## Reporting a Vulnerability

**Do not open public issues for suspected security vulnerabilities.**

Send all security reports privately to **security@torproject.org**. For key and policy reference, see our RFC 9116 `security.txt`: https://www.torproject.org/.well-known/security.txt.

> **Bounty & Routing Note:** The bug bounty program is currently **off** for C-tor. Do **not** submit C-tor issues to the HackerOne Tor Browser component; doing so will result in a **ban**.

---

## Required Intake Gates

Before a maintainer reads your report, it must pass all three of the following verification requirements:

1. **Runnable Proof of Concept (PoC):** Include a minimal, reproducible PoC (crashing test case, fuzzing input, or Chutney/Shadow repro). Reports without one are closed as **`Needs Reproduction`**.
2. **Threat-Boundary Statement:** State explicitly which Tor threat boundary is crossed (e.g., remote unauthenticated relay crash, consensus manipulation, deanonymization) and under what **default configuration**. State whether the impact affects real users/relays or is hypothetical. Generic output such as *"potential buffer overflow in function X"* is rejected.
3. **Concise Hand-Written Summary:** Open with a short summary at the top—preferably written by hand, explaining the bug and its impact radius.

---

## C-tor Freeze & Security Tiers

**C-tor is frozen for all non-security work** while we transition to Arti. Only the tiers below define actionable security work for C-tor; please classify your report accordingly:

- **Tier 1:** Remote code execution, deanonymization vectors, Directory Authority/consensus attacks, or low-cost network-wide DoS affecting default configurations.
- **Tier 2:** Edge-case crashes, local-only bugs, or issues requiring non-default configurations (addressed via compiler flags, sandboxing, or feature deprecation rather than bespoke patches).
- **Tier 3:** Defense-in-depth findings, theoretical bugs, and low-severity memory issues will be closed and labeled with "Won't Fix (Deferred to Arti)". Please file these issues in the Arti project instead.

---

## Human-in-the-Loop & AI Policy

At Tor, humans are responsible for all submitted work. Contributors and reporters must understand, review, and be able to explain their submissions. We do not accept unreviewed AI-generated work, and reviewers may reject contributions or reports that do not meet Tor's standards for correctness, security, maintainability, or provenance.

- **Disclose material AI assistance:** If AI tools materially assisted your report, PoC, or patch, you must disclose that assistance.
- **No unverified LLM reports:** Offloading unreviewed machine output onto maintainers is an extractive contribution and is explicitly banned.
- **Golden rule:** Your submission should be worth more to the project than the maintainer time required to review it.

---

## Deduplication, Rate Limits & Enforcement

- **One report per root cause:** Do not file multiple reports sharing the same root cause (even for different outcomes). Combine all consequences into one report to receive proper credit rather than negative spam reputation.
- **Rate limit:** Submit no more than **3 reports per rolling 7-day period**. Bulk submissions will be closed without review.
- **Bans:** Repeated false positives, unverified AI-generated submissions, filing C-tor issues under the HackerOne Tor Browser component, or ignoring these intake gates will result in a permanent ban.

---

## Pre-Submission Checklist

- [ ] Concise hand-written summary at the top
- [ ] Minimal, runnable PoC attached (test case / fuzz input / Chutney or Shadow repro)
- [ ] Exact Tor threat boundary and default configuration stated
- [ ] Tier 1 / Tier 2 / Tier 3 classification included
- [ ] Single report covering all outcomes of this root cause
- [ ] Any material AI assistance explicitly disclosed
- [ ] Sent to `security@torproject.org`
