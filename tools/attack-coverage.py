#!/usr/bin/env python3
"""Generates docs/attack-coverage.md from ATT&CK technique identifiers
tagged in source. Static scan, stdlib only, same posture as
tools/check-deps.py: no third-party deps, shells out to nothing, exits non-zero
naming the problem on any error.

What it scans:
- crates/rules/src/*.rs, crates/correlator/src/rules.rs: `technique: "..."`
  string literals (the literal "BAYES" sentinel — correlator's own Bayesian
  case-scoring alert, not an ATT&CK technique — is skipped), plus T-shaped
  `const NAME: &str = "T..."` values for techniques referenced by name.
- rules/sigma/**/*.yml: `- attack.tXXXX[.YYY]` tag lines.
- rules/yara/**/*.yar: `technique = "..."` meta lines.

Every discovered id is validated against T\\d{4}(\\.\\d{3})? — a malformed match
is a hard error naming the file, not a silently-dropped row.

Layer per technique is fixed per source in the `SOURCES` list (the detection
stack's numbering: 1 signatures/hashes, 3 behavioral rules, 6 attack-chain
correlation).

Tactic per technique is the one piece this script cannot derive from our own
source — ATT&CK tactic membership is external MITRE taxonomy. TECHNIQUE_TACTIC
below covers every id this scan currently finds; add an entry when a genuinely
new technique family is tagged. A discovered id missing from the table renders
under an explicit "Unmapped" bucket instead of being silently dropped, so a
stale table is visible in the output.

The generated file only proves positive coverage (what IS tagged) — it does
not attempt the roadmap-style gap analysis (what's planned, what's out of
scope and why) the hand-written predecessor doc carried; that lives in the
issue tracker instead.

The scan spans repos: `crates/` is this one, while `rules/` is a sibling
checkout of synthaea-lab/rules next to this repo, found under $SYNTHAEA_ROOT
when set and the parent of this repo otherwise (the same lookup as
`crates/siblings`). A missing sibling is a hard error, never a partial matrix.
Paths in the output stay relative to their own repo (`crates/...`, `rules/...`).
The output, docs/attack-coverage.md, lives in this repo.

Usage:
    python3 tools/attack-coverage.py          # regenerate docs/attack-coverage.md
    python3 tools/attack-coverage.py --check  # verify it's up to date; exit 1 if stale (CI)
"""

import argparse
import os
import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
# The directory holding this repo's sibling checkouts (`rules/`).
SIBLINGS_ROOT = pathlib.Path(os.environ.get("SYNTHAEA_ROOT") or REPO_ROOT.parent).resolve()
OUTPUT = REPO_ROOT / "docs/attack-coverage.md"

TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
BAYES_SENTINEL = "BAYES"


# A technique named once as a `const` and referenced by name (#474's
# `CLEAR_WINDOWS_EVENT_LOGS`, #499's persistence-path table) never appears as a
# `technique: "..."` literal; scanning only the field let those vanish from the
# doc while `--check` still passed (#467 review). Only T-shaped values, so other
# `&str` consts aren't swept in and then rejected by the id validation.
RUST_TECHNIQUE_CONST_RE = re.compile(
    r"""const\s+\w+\s*:\s*&(?:'static\s+)?str\s*=\s*"(T\d{4}[^"]*)\""""
)


def rust_technique_field(path: pathlib.Path) -> set[str]:
    ids: set[str] = set()
    text = path.read_text(encoding="utf-8")
    for match in re.finditer(r'technique:\s*"([^"]+)"', text):
        raw = match.group(1)
        if raw == BAYES_SENTINEL:
            continue
        ids.update(raw.split("/"))
    for match in RUST_TECHNIQUE_CONST_RE.finditer(text):
        ids.update(match.group(1).split("/"))
    return ids


def sigma_tags(path: pathlib.Path) -> set[str]:
    ids: set[str] = set()
    for match in re.finditer(
        r"-\s*(attack\.t\d{4}(?:\.\d{3})?)", path.read_text(encoding="utf-8"), re.IGNORECASE
    ):
        tag = match.group(1).lower()
        ids.add("T" + tag[len("attack.t") :])
    return ids


def yara_meta(path: pathlib.Path) -> set[str]:
    match = re.search(r'technique\s*=\s*"([^"]+)"', path.read_text(encoding="utf-8"))
    return {match.group(1)} if match else set()


# (source label, root the glob is relative to, glob, extractor, detection layer)
SOURCES = [
    ("rules", REPO_ROOT, "crates/rules/src/*.rs", rust_technique_field, 3),
    # `src/tests/` is left out: its expected-alert literals are not detections.
    ("rules", REPO_ROOT, "crates/rules/src/stateless/*.rs", rust_technique_field, 3),
    ("correlator", REPO_ROOT, "crates/correlator/src/rules.rs", rust_technique_field, 6),
    ("sigma", SIBLINGS_ROOT, "rules/sigma/**/*.yml", sigma_tags, 3),
    ("yara", SIBLINGS_ROOT, "rules/yara/**/*.yar", yara_meta, 1),
]

# Sibling directories the scan and the output need; checked up front.
REQUIRED_SIBLINGS = ["rules/sigma", "rules/yara"]


def require_siblings() -> None:
    missing = [d for d in REQUIRED_SIBLINGS if not (SIBLINGS_ROOT / d).is_dir()]
    if missing:
        print(
            f"error: sibling repo directories missing under {SIBLINGS_ROOT}: "
            f"{', '.join(missing)} — check out synthaea-lab/rules next to this "
            "repo as rules/, or set SYNTHAEA_ROOT to the directory holding it",
            file=sys.stderr,
        )
        sys.exit(2)

TACTIC_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

# The one hand-maintained table (see module docstring). Extend when a genuinely
# new technique family is tagged in source.
TECHNIQUE_TACTIC = {
    "T1003.001": "Credential Access",
    "T1003.002": "Credential Access",
    "T1003.003": "Credential Access",
    "T1003.004": "Credential Access",
    "T1003.008": "Credential Access",
    "T1047": "Execution",
    "T1078": "Initial Access",
    "T1189": "Initial Access",
    "T1190": "Initial Access",
    "T1006": "Defense Evasion",
    "T1027": "Defense Evasion",
    "T1027.002": "Defense Evasion",
    "T1027.004": "Defense Evasion",
    "T1036": "Defense Evasion",
    "T1036.004": "Defense Evasion",
    "T1036.005": "Defense Evasion",
    "T1036.006": "Defense Evasion",
    "T1037": "Persistence",
    "T1037.004": "Persistence",
    "T1041": "Exfiltration",
    "T1048.003": "Exfiltration",
    "T1074.001": "Collection",
    "T1053.002": "Persistence",
    "T1053.003": "Persistence",
    "T1053.005": "Persistence",
    "T1053.006": "Persistence",
    "T1055": "Defense Evasion",
    "T1056.002": "Credential Access",
    "T1059": "Execution",
    "T1059.002": "Execution",
    "T1059.001": "Execution",
    "T1059.004": "Execution",
    "T1070.001": "Defense Evasion",
    "T1070.002": "Defense Evasion",
    "T1070.006": "Defense Evasion",
    "T1071": "Command and Control",
    "T1071.004": "Command and Control",
    "T1098.004": "Persistence",
    "T1105": "Command and Control",
    "T1110": "Credential Access",
    "T1127": "Defense Evasion",
    "T1134.004": "Privilege Escalation",
    "T1136.001": "Persistence",
    "T1197": "Defense Evasion",
    "T1204": "Execution",
    "T1204.002": "Execution",
    "T1566.001": "Initial Access",
    "T1218": "Defense Evasion",
    "T1218.011": "Defense Evasion",
    "T1490": "Impact",
    "T1543.001": "Persistence",
    "T1543.002": "Persistence",
    "T1543.003": "Persistence",
    "T1546.004": "Persistence",
    "T1546.005": "Persistence",
    "T1546.017": "Persistence",
    "T1547.001": "Persistence",
    "T1547.013": "Persistence",
    "T1547.015": "Persistence",
    "T1548": "Privilege Escalation",
    "T1548.001": "Privilege Escalation",
    "T1548.003": "Privilege Escalation",
    "T1552": "Credential Access",
    "T1552.001": "Credential Access",
    "T1552.004": "Credential Access",
    "T1553.005": "Defense Evasion",
    "T1554": "Persistence",
    "T1555.001": "Credential Access",
    "T1556.003": "Credential Access",
    "T1555.003": "Credential Access",
    "T1070.003": "Defense Evasion",
    "T1218.005": "Defense Evasion",
    "T1218.010": "Defense Evasion",
    "T1482": "Discovery",
    "T1562.001": "Defense Evasion",
    "T1562.003": "Defense Evasion",
    "T1562.004": "Defense Evasion",
    "T1562.010": "Defense Evasion",
    "T1567.002": "Exfiltration",
    "T1567.003": "Exfiltration",
    "T1571": "Command and Control",
    "T1574.006": "Defense Evasion",
    "T1610": "Execution",
    "T1611": "Privilege Escalation",
    "T1620": "Defense Evasion",
    "T1021.002": "Lateral Movement",
    "T1563.002": "Lateral Movement",
    "T1021.004": "Lateral Movement",
    "T1518.001": "Discovery",
    "T1489": "Impact",
    "T1529": "Impact",
    "T1016": "Discovery",
    "T1057": "Discovery",
    "T1082": "Discovery",
    "T1087": "Discovery",
    "T1087.001": "Discovery",
    "T1222.002": "Defense Evasion",
    "T1007": "Discovery",
    "T1018": "Discovery",
    "T1069.001": "Discovery",
    "T1083": "Discovery",
    "T1115": "Collection",
    "T1133": "Initial Access",
    "T1485": "Impact",
}

UNMAPPED_TACTIC = "Unmapped — add to TECHNIQUE_TACTIC"


def discover() -> dict[str, dict[str, set]]:
    findings: dict[str, dict[str, set]] = {}
    for label, root, pattern, extractor, layer in SOURCES:
        for path in sorted(root.glob(pattern)):
            for technique_id in extractor(path):
                if not TECHNIQUE_RE.match(technique_id):
                    rel = path.relative_to(root)
                    print(
                        f"error: malformed technique id {technique_id!r} in {rel}",
                        file=sys.stderr,
                    )
                    sys.exit(1)
                entry = findings.setdefault(technique_id, {"layers": set(), "sources": set()})
                entry["layers"].add(layer)
                entry["sources"].add(f"{label}:{path.relative_to(root).as_posix()}")
    return findings


# Coverage a tag does not yet claim, rendered after the matrix so a reader of the
# T1566.001 row does not assume a mail client the rule never saw.
UNVERIFIED_NOTES = [
    "T1566.001 (mail attachment) is tagged only for a mark whose quarantine agent is "
    "`Mail` (Apple Mail). That string is the **expected** one and is **not yet "
    "captured**: no `com.apple.quarantine` value from a saved Mail attachment is in "
    "the repo, and if a Mac shows another string the tag does not fire. Outlook is "
    "**not verified** either. Hypothesis: the opened attachment is copied under the "
    "`Content.Outlook` folder; whether it carries a mark, and which process writes "
    "it, is still to be observed. Thunderbird is not verified. Neither is in the "
    "rule until a lab capture shows the mark and its writer "
    "(https://github.com/synthaea-lab/agent/issues/17).",
    "T1204.002 on Linux joins a browser download through the rename of its partial "
    "file (`.crdownload`, `.opdownload`, `.part`), by the renaming process's `executable_path`; "
    "verified once, on a Fedora 43 lab VM (Chromium 156, Firefox 159, Chrome 157, Edge, "
    "Brave 1.99, Opera, Vivaldi 8.3, headed under Xvfb, profile without a download "
    "dialog; a second run with the download directory on the temp directory's "
    "filesystem, for Chromium, Chrome, Edge and Opera, gives the same final rename and "
    "the same `executable_path`; on a Rocky 9.8 VM, Firefox 140 ESR from the distribution "
    "package has the same `/usr/lib64/firefox/firefox` and a `.part` rename). "
    "The Firefox family is matched by shape (file name `firefox`, `firefox-bin` or "
    "`firefox-esr` under a directory named `firefox` or `firefox-esr`), which covers the "
    "tarball (`firefox-bin`, captured), Debian's `firefox-esr` (captured on a Debian 13 VM, "
    "with the sensor, kernel 6.12, where the `file_rename` event carries that "
    "`executable_path` with comm `BgIOThr~Pool #1` and the main process's pid, and under "
    "strace; an end-to-end run of the shape-match build there, with headless firefox-esr downloading an ELF that was then run, raised T1204.002 `marked by firefox-esr` in 2 of 2 runs, and nothing for a `curl` plus `mv` control) and the Snap path "
    "(`/snap/firefox/<rev>/usr/lib/firefox/firefox`). The Snaps were run on 2026-11-16 "
    "(Ubuntu 26.04.1 lab VM, kernel 7.0.0-43, headed under Xvfb and under weston, ELF "
    "download then exec): Firefox 160 (rev 9181) reports "
    "`/snap/firefox/9181/usr/lib/firefox/firefox` and raises T1204.002; Chromium 157 "
    "(rev 3593) reports `/snap/chromium/3593/usr/lib/chromium-browser/chrome`, which no "
    "entry matched (the file is `chrome`, in a revision directory), so nothing was raised "
    "until that layout was added: `/snap/chromium/<digits>/usr/lib/chromium-browser/chrome` "
    "only (https://github.com/synthaea-lab/agent/issues/267). The Chromium Snap reports its "
    "rename under its own home (`~/snap/chromium/3593/Downloads/<file>`, a symlink to "
    "`~/Downloads`), so an exec from `~/Downloads` did not match the mark either; the mark "
    "is therefore also recorded at `<home>/Downloads/<file>`. A guess about where the "
    "symlink leads, not a resolved path: a Downloads directory with another name or a "
    "symlink pointing elsewhere is **not covered**, and the sensor does not resolve "
    "symlinks in the paths it reports. With both changes the live run raised T1204.002 for "
    "Chromium on X11 and Wayland (exec from `~/Downloads`), and again for Firefox as a "
    "control. Rerun on 2026-11-18 with an agent built from main `8599a816` (which has "
    "the image and alias changes; Ubuntu 26.04.1 lab VM, Chromium 157 rev 3593, one run per "
    "session): the sensor reports the same `executable_path` and the rename under "
    "`~/snap/chromium/3593/Downloads/`, and an exec from `~/Downloads` raised one T1204.002 "
    "(`marked by chrome`) on X11 and on Wayland. Firefox was not rerun, and the same "
    "limits below apply. **Not verified:** the Flatpak's real path is unknown "
    "(a Flatpak-shaped path matches), and Firefox forks under another directory name "
    "(`librewolf`, `firefox-developer-edition`) are not matched, so they raise nothing; "
    "Flatpak, other Chromium-family Snaps (Edge, Brave, Opera) and other distributions' "
    "image paths until captured; a Snap revision other than the two captured; "
    "a non-English desktop locale (the Snap's Downloads link is named after the localized "
    "directory, e.g. `Téléchargements`, so no mark is recorded there: **not covered**); "
    "a download through a Save-as dialog; an executable that is signed (every run so far executed an unsigned file, and the alert says `[signature not verified]`). "
    "**Wayland, captured 2026-11-16** (Fedora 43 lab VM, kernel 7.2.9, "
    "`weston --backend=headless`, no X server, agent built from main `b2648c10`): "
    "Firefox 160 (`MOZ_ENABLE_WAYLAND=1`) and Chromium 156 (`--ozone-platform=wayland`), "
    "headed, report the same `executable_path` as under Xvfb "
    "(`/usr/lib64/firefox/firefox`, `/usr/lib64/chromium-browser/chromium-browser`) on the "
    "same `.part` and `.crdownload` to final renames; downloading an ELF and executing it "
    "raised T1204.002 (`marked by firefox`, `marked by chromium-browser`) in both runs. "
    "**Fork confirmed unmatched:** the Mozilla Firefox Developer Edition 161.0b3 tarball "
    "placed in `/opt/firefox-developer-edition/` renames its `.part` with "
    "`executable_path` `/opt/firefox-developer-edition/firefox-bin`, and the same ELF "
    "download and exec raised no T1204.002, as documented. One run per browser, one "
    "session type, one distribution; raw data in `lab/captures/test-17-20261116/` of the "
    "workspace. Resumed "
    "downloads were captured: Chrome resumes by itself, and after a browser kill and "
    "relaunch a manual Resume ends with the same single `.crdownload` -> final rename "
    "(same `executable_path`); Firefox's manual retry ends with the same `.part` -> "
    "final rename. An empty `executable_path` (the sensor lost the `/proc/<pid>/exe` race) is read from the lineage: "
    "the image of the exec the agent recorded for that pid and incarnation, otherwise its parent's (a process forked without an exec, "
    "such as a Chromium zygote child); a process already running at start-up is read from `/proc/<pid>/exe` by `seed_processes` (an unreadable link, or one ending in \" (deleted)\", is left out); a pid with no recorded image and no known parent marks nothing. The fallback was run on a lab VM on 2026-11-19 (Debian 13, kernel 6.12, agent built from `8d77eab0`) with a synthetic renamer, not a browser: "
    "a small helper bind-mounted over `/usr/lib/firefox-esr/firefox-esr` in a private mount namespace renamed 60 `.part` files and exited at once; "
    "56 of the 60 renames reached the agent with an empty `executable_path`, and 32 execs of the renamed files raised T1204.002 "
    "(`marked by firefox-esr`), 28 of them on a rename with an empty path. The same helper run from a non-browser path raised none (60 renames). "
    "Of the 28 files that raised nothing, 26 were executed within 200 microseconds and their exec was logged before the rename (a sensor ordering effect of the test loop, not of the fallback), "
    "and 2 had the renamer's own exec logged after the rename, which the lineage cannot read. No capture shows a real browser losing the race, "
    "and the seeded `pid_image_path` is read by other rules (impact, network flow, LSASS, set-time) that no test pins one by one "
    "(https://github.com/synthaea-lab/agent/issues/17, https://github.com/synthaea-lab/agent/issues/221).",
]


def render(findings: dict[str, dict[str, set]]) -> str:
    by_tactic: dict[str, list[str]] = {}
    for technique_id in findings:
        tactic = TECHNIQUE_TACTIC.get(technique_id, UNMAPPED_TACTIC)
        by_tactic.setdefault(tactic, []).append(technique_id)

    lines = [
        "<!-- GENERATED by tools/attack-coverage.py — do not hand-edit. -->",
        "<!-- Run `python3 tools/attack-coverage.py` to regenerate. -->",
        "",
        "# ATT&CK Coverage Matrix",
        "",
        "Generated from ATT&CK technique identifiers tagged in source "
        "(`crates/rules`, `crates/correlator`, `rules/sigma/`, `rules/yara/`) — "
        "what has named detection content today, grouped by MITRE tactic and "
        "by detection layer (1 signatures/hashes, 3 behavioral rules, "
        "6 attack-chain correlation). This proves positive coverage "
        "only: a technique absent here may still be planned, tracked, or out "
        "of scope for other reasons — see the issue tracker for that roadmap view.",
        "",
    ]

    order = TACTIC_ORDER + sorted(t for t in by_tactic if t not in TACTIC_ORDER)
    for tactic in order:
        ids = by_tactic.get(tactic)
        if not ids:
            continue
        lines.append(f"## {tactic}")
        lines.append("")
        lines.append("| Technique | Layer(s) | Source(s) |")
        lines.append("| --- | --- | --- |")
        for technique_id in sorted(ids):
            info = findings[technique_id]
            layers = ", ".join(str(layer) for layer in sorted(info["layers"]))
            sources = ", ".join(f"`{s}`" for s in sorted(info["sources"]))
            lines.append(f"| {technique_id} | {layers} | {sources} |")
        lines.append("")

    lines.append("## Not verified")
    lines.append("")
    lines.extend(f"- {note}" for note in UNVERIFIED_NOTES)
    lines.append("")

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the committed doc is up to date; exit 1 if stale (CI)",
    )
    args = parser.parse_args()

    require_siblings()
    findings = discover()
    content = render(findings)

    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != content:
            print(
                f"error: {OUTPUT} is stale — run `python3 tools/attack-coverage.py` to regenerate",
                file=sys.stderr,
            )
            sys.exit(1)
        print(f"ok: {OUTPUT} is up to date ({len(findings)} techniques)")
        return

    OUTPUT.write_text(content, encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT} ({len(findings)} techniques)")


if __name__ == "__main__":
    main()
