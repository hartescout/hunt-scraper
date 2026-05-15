#!/usr/bin/env python3
"""
KQL Threat Hunt Detection Sync
===============================

Pulls hunting/detection queries from open-source GitHub repos, extracts the KQL,
maps each to a MITRE ATT&CK tactic, and writes normalized .kql files into:

    detections/<Tactic>/<source>__<rule-name>.kql

Each output file has a metadata header comment (source, original path, technique
IDs, original URL) so analysts can trace it back.

Run it any time. Existing source clones are fetched and reset to the configured
upstream branch; missing source clones are created with `git clone`.
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import yaml


# --------------------------------------------------------------------------- #
# Terminal presentation
# --------------------------------------------------------------------------- #

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
}

LOG_ICONS = {
    logging.DEBUG: "🔎",
    logging.INFO: "🛡️",
    logging.WARNING: "⚠️",
    logging.ERROR: "❌",
    logging.CRITICAL: "🚨",
}

LOG_COLORS = {
    logging.DEBUG: "dim",
    logging.INFO: "cyan",
    logging.WARNING: "yellow",
    logging.ERROR: "red",
    logging.CRITICAL: "red",
}


def colorize(text: str, style: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{ANSI[style]}{text}{ANSI['reset']}"


def terminal_cell(text: str, width: int, style: str, enabled: bool, align: str = "left") -> str:
    """Pad text by visible width, then apply color so ANSI codes do not break table layout."""
    padding = " " * max(width - len(text), 0)
    if align == "right":
        return padding + colorize(text, style, enabled)
    return colorize(text, style, enabled) + padding


def should_use_color(mode: str) -> bool:
    if mode == "always":
        return True
    if mode == "never" or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty() or sys.stderr.isatty()


class PrettyLogFormatter(logging.Formatter):
    def __init__(self, use_color: bool):
        super().__init__("%(levelname)s %(message)s")
        self.use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        icon = LOG_ICONS.get(record.levelno, "•")
        level = record.levelname.lower().ljust(7)
        level = colorize(level, LOG_COLORS.get(record.levelno, "cyan"), self.use_color)
        message = record.getMessage()
        return f"{icon} {level} {message}"


def configure_logging(verbose: bool, use_color: bool) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(PrettyLogFormatter(use_color))
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(logging.DEBUG if verbose else logging.INFO)


# --------------------------------------------------------------------------- #
# MITRE ATT&CK technique → tactic mapping
# --------------------------------------------------------------------------- #
#
# The script is built to extract MITRE technique IDs (TXXXX or TXXXX.NNN) from
# filenames, file paths, and file content. We then resolve each technique to its
# tactic(s) via this lookup. The lookup is intentionally embedded (not fetched at
# runtime) so the script works fully offline once repos are cloned.
#
# Tactics use the ATT&CK Enterprise short names with spaces converted to hyphens
# in filesystem paths (e.g. "Privilege Escalation" -> "Privilege-Escalation").
#
# This map covers the most common Enterprise techniques. Unknown technique IDs
# (e.g. brand-new ones not in this table) fall into "Unmapped/" and we log them
# so you can extend the table.
# --------------------------------------------------------------------------- #

TACTICS = [
    "Reconnaissance",
    "Resource-Development",
    "Initial-Access",
    "Execution",
    "Persistence",
    "Privilege-Escalation",
    "Defense-Evasion",
    "Credential-Access",
    "Discovery",
    "Lateral-Movement",
    "Collection",
    "Command-and-Control",
    "Exfiltration",
    "Impact",
    "Unmapped",
]

# Subtechniques (e.g. T1078.004) resolve to the same tactic(s) as the parent
# (T1078). The values below are tactic short-names; some techniques have more
# than one tactic, in which case we pick the first as primary and copy the .kql
# into each.
#
# Note: a few techniques (e.g. T1574, T1542) intentionally appear under multiple
# tactic sections below — they really do span multiple tactics. We merge instead
# of clobber so all tactics get recorded.
_TECHNIQUE_TACTIC_PAIRS: list[tuple[str, list[str]]] = [
    # Reconnaissance
    ("T1595", ["Reconnaissance"]), ("T1592", ["Reconnaissance"]), ("T1589", ["Reconnaissance"]),
    ("T1590", ["Reconnaissance"]), ("T1591", ["Reconnaissance"]), ("T1598", ["Reconnaissance"]),
    ("T1597", ["Reconnaissance"]), ("T1596", ["Reconnaissance"]), ("T1593", ["Reconnaissance"]),
    ("T1594", ["Reconnaissance"]),

    # Resource Development
    ("T1583", ["Resource-Development"]), ("T1586", ["Resource-Development"]),
    ("T1584", ["Resource-Development"]), ("T1587", ["Resource-Development"]),
    ("T1585", ["Resource-Development"]), ("T1588", ["Resource-Development"]),
    ("T1608", ["Resource-Development"]), ("T1650", ["Resource-Development"]),

    # Initial Access
    ("T1189", ["Initial-Access"]), ("T1190", ["Initial-Access"]),
    ("T1133", ["Initial-Access", "Persistence"]),
    ("T1200", ["Initial-Access"]), ("T1566", ["Initial-Access"]),
    ("T1091", ["Initial-Access", "Lateral-Movement"]),
    ("T1195", ["Initial-Access"]), ("T1199", ["Initial-Access"]),
    ("T1078", ["Initial-Access", "Defense-Evasion", "Persistence", "Privilege-Escalation"]),

    # Execution
    ("T1059", ["Execution"]), ("T1203", ["Execution"]), ("T1559", ["Execution"]),
    ("T1106", ["Execution"]), ("T1129", ["Execution"]),
    ("T1053", ["Execution", "Persistence", "Privilege-Escalation"]),
    ("T1204", ["Execution"]), ("T1569", ["Execution"]), ("T1047", ["Execution"]),
    ("T1072", ["Execution", "Lateral-Movement"]),
    ("T1610", ["Execution", "Defense-Evasion"]), ("T1648", ["Execution"]),
    ("T1651", ["Execution"]), ("T1675", ["Execution"]),

    # Persistence
    ("T1098", ["Persistence", "Privilege-Escalation"]),
    ("T1197", ["Defense-Evasion", "Persistence"]),
    ("T1547", ["Persistence", "Privilege-Escalation"]),
    ("T1037", ["Persistence", "Privilege-Escalation"]),
    ("T1176", ["Persistence"]), ("T1554", ["Persistence"]), ("T1136", ["Persistence"]),
    ("T1543", ["Persistence", "Privilege-Escalation"]),
    ("T1546", ["Persistence", "Privilege-Escalation"]),
    ("T1525", ["Persistence"]),
    ("T1556", ["Credential-Access", "Defense-Evasion", "Persistence"]),
    ("T1137", ["Persistence"]),
    ("T1542", ["Defense-Evasion", "Persistence"]),
    ("T1505", ["Persistence"]),
    ("T1205", ["Command-and-Control", "Defense-Evasion", "Persistence"]),
    ("T1574", ["Defense-Evasion", "Persistence", "Privilege-Escalation"]),

    # Privilege Escalation (only those not covered above)
    ("T1611", ["Privilege-Escalation"]), ("T1068", ["Privilege-Escalation"]),
    ("T1134", ["Defense-Evasion", "Privilege-Escalation"]),
    ("T1484", ["Defense-Evasion", "Privilege-Escalation"]),

    # Defense Evasion
    ("T1548", ["Defense-Evasion", "Privilege-Escalation"]),
    ("T1140", ["Defense-Evasion"]), ("T1006", ["Defense-Evasion"]),
    ("T1480", ["Defense-Evasion"]), ("T1564", ["Defense-Evasion"]),
    ("T1562", ["Defense-Evasion"]), ("T1070", ["Defense-Evasion"]),
    ("T1202", ["Defense-Evasion"]), ("T1036", ["Defense-Evasion"]),
    ("T1112", ["Defense-Evasion"]), ("T1207", ["Defense-Evasion"]),
    ("T1027", ["Defense-Evasion"]), ("T1014", ["Defense-Evasion"]),
    ("T1218", ["Defense-Evasion"]), ("T1216", ["Defense-Evasion"]),
    ("T1221", ["Defense-Evasion"]),
    ("T1497", ["Defense-Evasion", "Discovery"]),
    ("T1220", ["Defense-Evasion"]), ("T1127", ["Defense-Evasion"]),
    ("T1055", ["Defense-Evasion", "Privilege-Escalation"]),
    ("T1622", ["Defense-Evasion", "Discovery"]),
    ("T1535", ["Defense-Evasion"]), ("T1620", ["Defense-Evasion"]),
    ("T1601", ["Defense-Evasion"]), ("T1599", ["Defense-Evasion"]),
    ("T1656", ["Defense-Evasion"]),

    # Credential Access
    ("T1110", ["Credential-Access"]), ("T1003", ["Credential-Access"]),
    ("T1539", ["Credential-Access"]), ("T1212", ["Credential-Access"]),
    ("T1187", ["Credential-Access"]), ("T1606", ["Credential-Access"]),
    ("T1056", ["Collection", "Credential-Access"]),
    ("T1111", ["Credential-Access"]),
    ("T1040", ["Credential-Access", "Discovery"]),
    ("T1558", ["Credential-Access"]), ("T1552", ["Credential-Access"]),
    ("T1555", ["Credential-Access"]), ("T1649", ["Credential-Access"]),
    ("T1621", ["Credential-Access"]),

    # Discovery
    ("T1087", ["Discovery"]), ("T1010", ["Discovery"]), ("T1217", ["Discovery"]),
    ("T1083", ["Discovery"]), ("T1046", ["Discovery"]), ("T1135", ["Discovery"]),
    ("T1201", ["Discovery"]), ("T1120", ["Discovery"]), ("T1069", ["Discovery"]),
    ("T1057", ["Discovery"]), ("T1012", ["Discovery"]), ("T1018", ["Discovery"]),
    ("T1518", ["Discovery"]), ("T1082", ["Discovery"]), ("T1614", ["Discovery"]),
    ("T1016", ["Discovery"]), ("T1049", ["Discovery"]), ("T1033", ["Discovery"]),
    ("T1007", ["Discovery"]), ("T1124", ["Discovery"]),
    ("T1654", ["Discovery"]), ("T1652", ["Discovery"]), ("T1613", ["Discovery"]),
    ("T1580", ["Discovery"]), ("T1538", ["Discovery"]), ("T1526", ["Discovery"]),
    ("T1619", ["Discovery"]),

    # Lateral Movement
    ("T1210", ["Lateral-Movement"]), ("T1534", ["Lateral-Movement"]),
    ("T1570", ["Lateral-Movement"]), ("T1563", ["Lateral-Movement"]),
    ("T1021", ["Lateral-Movement"]), ("T1080", ["Lateral-Movement"]),
    ("T1550", ["Defense-Evasion", "Lateral-Movement"]),

    # Collection
    ("T1560", ["Collection"]), ("T1119", ["Collection"]), ("T1185", ["Collection"]),
    ("T1115", ["Collection"]), ("T1530", ["Collection"]), ("T1602", ["Collection"]),
    ("T1213", ["Collection"]), ("T1005", ["Collection"]), ("T1039", ["Collection"]),
    ("T1025", ["Collection"]), ("T1074", ["Collection"]), ("T1114", ["Collection"]),
    ("T1125", ["Collection"]), ("T1113", ["Collection"]), ("T1123", ["Collection"]),
    ("T1657", ["Collection", "Impact"]),

    # Command and Control
    ("T1071", ["Command-and-Control"]), ("T1092", ["Command-and-Control"]),
    ("T1132", ["Command-and-Control"]), ("T1001", ["Command-and-Control"]),
    ("T1568", ["Command-and-Control"]), ("T1573", ["Command-and-Control"]),
    ("T1008", ["Command-and-Control"]), ("T1105", ["Command-and-Control"]),
    ("T1104", ["Command-and-Control"]), ("T1095", ["Command-and-Control"]),
    ("T1571", ["Command-and-Control"]), ("T1572", ["Command-and-Control"]),
    ("T1090", ["Command-and-Control"]), ("T1219", ["Command-and-Control"]),
    ("T1102", ["Command-and-Control"]), ("T1665", ["Command-and-Control"]),

    # Exfiltration
    ("T1020", ["Exfiltration"]), ("T1030", ["Exfiltration"]), ("T1048", ["Exfiltration"]),
    ("T1041", ["Exfiltration"]), ("T1011", ["Exfiltration"]), ("T1052", ["Exfiltration"]),
    ("T1567", ["Exfiltration"]), ("T1029", ["Exfiltration"]), ("T1537", ["Exfiltration"]),

    # Impact
    ("T1531", ["Impact"]), ("T1485", ["Impact"]), ("T1486", ["Impact"]),
    ("T1565", ["Impact"]), ("T1491", ["Impact"]), ("T1561", ["Impact"]),
    ("T1499", ["Impact"]), ("T1495", ["Impact"]), ("T1490", ["Impact"]),
    ("T1498", ["Impact"]), ("T1496", ["Impact"]), ("T1489", ["Impact"]),
    ("T1529", ["Impact"]),

    # Discovered during real-world runs — add as you find more
    ("T1482", ["Discovery"]),                                # Domain Trust Discovery
    ("T1211", ["Defense-Evasion"]),                          # Exploitation for Defense Evasion
    ("T1528", ["Credential-Access"]),                        # Steal Application Access Token
    ("T1557", ["Credential-Access", "Collection"]),          # Adversary-in-the-Middle
    ("T1553", ["Defense-Evasion"]),                          # Subvert Trust Controls
    ("T1578", ["Defense-Evasion"]),                          # Modify Cloud Compute Infrastructure
    ("T1615", ["Discovery"]),                                # Group Policy Discovery
    ("T1116", ["Defense-Evasion"]),                          # Code Signing (deprecated, now under T1553)
    # T1076 / T1077 are deprecated ATT&CK techniques (replaced by T1021 / T1078); map for legacy refs
    ("T1076", ["Lateral-Movement"]),                         # Remote Desktop Protocol (deprecated)
    ("T1077", ["Lateral-Movement"]),                         # Windows Admin Shares (deprecated)
    # T0847 is an ICS technique (replication through removable media); map to Lateral-Movement loosely
    ("T0847", ["Lateral-Movement"]),                         # ICS T0847 — Replication Through Removable Media
]


def _build_technique_map() -> dict[str, list[str]]:
    """Merge duplicate technique entries (multi-tactic techniques) into one list each."""
    out: dict[str, list[str]] = {}
    for tid, tactics in _TECHNIQUE_TACTIC_PAIRS:
        bucket = out.setdefault(tid, [])
        for t in tactics:
            if t not in bucket:
                bucket.append(t)
    return out


TECHNIQUE_TO_TACTICS: dict[str, list[str]] = _build_technique_map()

TECHNIQUE_RE = re.compile(r"\bT(\d{4})(?:\.(\d{3}))?\b")


def resolve_tactics(technique_ids: Iterable[str]) -> list[str]:
    """Given technique IDs (possibly subtechniques), return unique tactic short-names."""
    tactics: list[str] = []
    for tid in technique_ids:
        parent = tid.split(".")[0]
        for t in TECHNIQUE_TO_TACTICS.get(parent, []):
            if t not in tactics:
                tactics.append(t)
    return tactics


TACTIC_ALIASES = {
    "reconnaissance": "Reconnaissance",
    "resource development": "Resource-Development",
    "resourcedevelopment": "Resource-Development",
    "initial access": "Initial-Access",
    "initialaccess": "Initial-Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege escalation": "Privilege-Escalation",
    "privilegeescalation": "Privilege-Escalation",
    "defense evasion": "Defense-Evasion",
    "defenseevasion": "Defense-Evasion",
    "credential access": "Credential-Access",
    "credentialaccess": "Credential-Access",
    "discovery": "Discovery",
    "lateral movement": "Lateral-Movement",
    "lateralmovement": "Lateral-Movement",
    "collection": "Collection",
    "command and control": "Command-and-Control",
    "commandandcontrol": "Command-and-Control",
    "command-and-control": "Command-and-Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def normalize_tactics(tactic_names: Iterable[str]) -> list[str]:
    """Normalize ATT&CK tactic strings from YAML/Markdown metadata to local folder names."""
    tactics: list[str] = []
    for tactic in tactic_names:
        key = re.sub(r"[_-]+", " ", str(tactic)).strip().lower()
        normalized = TACTIC_ALIASES.get(key)
        if normalized and normalized not in tactics:
            tactics.append(normalized)
    return tactics


def tactics_from_relpath(repo_relpath: str) -> list[str]:
    """Infer tactic from tactic-named folders when explicit technique metadata is absent."""
    return normalize_tactics(Path(repo_relpath).parts[:-1])


# --------------------------------------------------------------------------- #
# Data classes
# --------------------------------------------------------------------------- #

@dataclass
class SourceConfig:
    """One entry from sources.yaml."""
    name: str            # short id, used in filenames (e.g. "bertjanp")
    url: str             # https git clone url
    branch: str          # main, master, etc.
    parser: str          # which extractor to use: "markdown_kql", "kql_file", "hearth_hypothesis"
    enabled: bool = True
    path: str = ""       # optional subdir within the clone to scan; "" means whole repo


@dataclass
class ExtractedDetection:
    """A single normalized detection ready to be written to disk."""
    source_name: str
    source_url: str            # link back to the original file on GitHub
    relative_path: str         # path within the source repo
    title: str                 # human-friendly title
    description: str           # short description (may be empty)
    technique_ids: list[str]   # extracted MITRE technique IDs
    tactics: list[str]         # resolved tactic short-names (filesystem-safe)
    kql: str                   # the actual query text
    is_hypothesis: bool = False  # True for HEARTH (no real KQL, just a hypothesis stub)
    raw_filename: str = ""     # the original filename, for traceability


# --------------------------------------------------------------------------- #
# Git helpers
# --------------------------------------------------------------------------- #

def run(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=check)


def clone_or_pull(source: SourceConfig, sources_dir: Path) -> Path | None:
    """Clone the repo if missing, otherwise fetch and hard-reset to the configured branch."""
    target = sources_dir / source.name
    try:
        if target.exists() and (target / ".git").exists():
            logging.info("Updating %s …", source.name)
            run(["git", "-C", str(target), "fetch", "--quiet", "origin"])
            run(["git", "-C", str(target), "checkout", "--quiet", source.branch])
            run(["git", "-C", str(target), "reset", "--hard", "--quiet", f"origin/{source.branch}"])
        else:
            logging.info("Cloning %s …", source.name)
            if target.exists():
                shutil.rmtree(target)
            run([
                "git", "clone", "--quiet", "--depth", "1",
                "--branch", source.branch,
                source.url, str(target),
            ])
        return target
    except subprocess.CalledProcessError as e:
        logging.error("git failed for %s: %s", source.name, e.stderr.strip() or e.stdout.strip())
        return None


# --------------------------------------------------------------------------- #
# Parsers
# --------------------------------------------------------------------------- #

CODE_FENCE_RE = re.compile(
    r"```([a-zA-Z#+0-9_-]*)\s*\n(.*?)```",
    re.DOTALL,
)


def _iter_code_blocks(md_text: str) -> Iterable[tuple[str, str]]:
    """Yield (language, body) for every fenced code block in the markdown."""
    for m in CODE_FENCE_RE.finditer(md_text):
        yield (m.group(1) or "").strip().lower(), m.group(2)


def _pick_best_kql_block(md_text: str, start_offset: int = 0) -> str:
    """
    From the fenced code blocks after start_offset, return the one most likely to be
    real KQL. Preference order:
      1. Block whose language tag is a KQL alias AND body looks like KQL.
      2. Block whose body looks like KQL, regardless of language tag (FalconFriday
         tags KQL as `C#`; older repos leave it bare).
      3. Empty string.
    """
    kql_langs = {"kql", "kusto", "kustoql"}
    falconfriday_langs = {"c#", "csharp", "kql", "kusto", ""}  # broad set seen in the wild
    candidates_tagged: list[str] = []
    candidates_untagged: list[str] = []
    for m in CODE_FENCE_RE.finditer(md_text, start_offset):
        lang = (m.group(1) or "").strip().lower()
        body = m.group(2).strip()
        if not _kql_looks_real(body):
            continue
        if lang in kql_langs:
            return body  # perfect match, take it immediately
        if lang in falconfriday_langs:
            candidates_tagged.append(body)
        else:
            candidates_untagged.append(body)
    if candidates_tagged:
        return candidates_tagged[0]
    if candidates_untagged:
        return candidates_untagged[0]
    return ""

DEFENDER_HEADER_RE = re.compile(
    r"^\s*(#{1,6})\s*(Defender(?:\s+(?:XDR|For\s+Endpoint))?|Microsoft\s+Defender(?:\s+XDR)?|MDE)\s*$",
    re.IGNORECASE | re.MULTILINE,
)

MITRE_HEADING_RE = re.compile(
    r"^\s*#{1,6}\s*(?:MITRE(?:\s+ATT&CK)?|ATT&CK|Technique(?:s)?|Tactic(?:s)?)\b",
    re.IGNORECASE,
)

MITRE_INLINE_RE = re.compile(
    r"^\s*(?:MITRE(?:\s+ATT&CK)?|ATT&CK|Technique(?:s)?|Tactic(?:s)?)\s*[:|-]",
    re.IGNORECASE,
)

HEADING_RE = re.compile(r"^\s*(#{1,6})\s+", re.MULTILINE)


def _extract_techniques(*texts: str) -> list[str]:
    """Find all unique MITRE technique IDs across the given strings."""
    found: list[str] = []
    for txt in texts:
        if not txt:
            continue
        for m in TECHNIQUE_RE.finditer(txt):
            tid = f"T{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else "")
            if tid not in found:
                found.append(tid)
    return found


def _markdown_section_after(md_text: str, heading_match: re.Match[str]) -> str:
    """Return the text under a markdown heading, stopping at the next heading of equal or higher level."""
    level = len(heading_match.group(1))
    start = heading_match.end()
    for next_heading in HEADING_RE.finditer(md_text, start):
        if len(next_heading.group(1)) <= level:
            return md_text[start:next_heading.start()]
    return md_text[start:]


def _extract_mitre_metadata_sections(md_text: str) -> list[str]:
    """Pull likely MITRE metadata text so references/examples elsewhere do not dominate classification."""
    lines = md_text.splitlines()
    sections: list[str] = []
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if MITRE_HEADING_RE.match(line):
            chunk = [line]
            idx += 1
            while idx < len(lines) and not HEADING_RE.match(lines[idx]):
                chunk.append(lines[idx])
                idx += 1
            sections.append("\n".join(chunk))
            continue
        if MITRE_INLINE_RE.match(line):
            sections.append(line)
        idx += 1
    return sections


def _extract_markdown_techniques(repo_relpath: str, md_text: str) -> list[str]:
    """
    Prefer explicit MITRE metadata, then filename/path, then whole-body fallback.

    Whole-body extraction is useful for loose community write-ups, but doing it first
    can over-map a detection from references or related-technique prose.
    """
    techniques = _extract_techniques(*_extract_mitre_metadata_sections(md_text))
    if techniques:
        return techniques

    techniques = _extract_techniques(repo_relpath)
    if techniques:
        return techniques

    return _extract_techniques(md_text)


def _kql_looks_real(kql: str) -> bool:
    """Heuristic: a real KQL query references a known Defender/Sentinel table or pipe operator."""
    if not kql or len(kql.strip()) < 20:
        return False
    indicators = [
        "DeviceProcessEvents", "DeviceNetworkEvents", "DeviceFileEvents", "DeviceLogonEvents",
        "DeviceImageLoadEvents", "DeviceRegistryEvents", "DeviceEvents", "DeviceInfo",
        "EmailEvents", "EmailUrlInfo", "EmailAttachmentInfo", "EmailPostDeliveryEvents",
        "IdentityLogonEvents", "IdentityQueryEvents", "IdentityDirectoryEvents",
        "CloudAppEvents", "AlertEvidence", "AlertInfo", "UrlClickEvents",
        "SigninLogs", "AuditLogs", "AADNonInteractiveUserSignInLogs",
        "SecurityEvent", "SecurityAlert", "Heartbeat", "Syslog",
        "| where ", "| project", "| summarize", "| extend ", "| join ",
    ]
    return any(ind in kql for ind in indicators)


def parse_markdown_kql(md_text: str, repo_relpath: str) -> tuple[list[str], str, str, str]:
    """
    Parse Bert-JanP / FalconFriday-style markdown:
      - First H1 (`# Title`) becomes the title.
      - First paragraph under `#### Description` or `## Description` is the description.
      - KQL is the content of fenced code blocks. If a `## Defender …` header exists,
        prefer the code block under it; otherwise take the first block.

    Returns (technique_ids, title, kql, description).
    """
    # Title: first `# heading`
    m_title = re.search(r"^#\s+(.+?)\s*$", md_text, re.MULTILINE)
    title = m_title.group(1).strip() if m_title else Path(repo_relpath).stem

    # Description: text between `#### Description` (or `## Description`) and the next header.
    desc = ""
    m_desc = re.search(
        r"^(?:####|##)\s*Description\s*$\n(.*?)(?=^\s*#{1,6}\s|\Z)",
        md_text,
        re.MULTILINE | re.DOTALL,
    )
    if m_desc:
        desc = m_desc.group(1).strip()

    # Prefer the Defender section's code block if present.
    kql = ""
    defender_match = DEFENDER_HEADER_RE.search(md_text)
    if defender_match:
        kql = _pick_best_kql_block(_markdown_section_after(md_text, defender_match))

    # Fallback: best code fence anywhere in the document.
    if not kql:
        kql = _pick_best_kql_block(md_text)

    techniques = _extract_markdown_techniques(repo_relpath, md_text)
    return techniques, title, kql, desc


def parse_markdown_kql_wrapper(
    file_path: Path, repo_root: Path, source: SourceConfig
) -> ExtractedDetection | None:
    md_text = file_path.read_text(encoding="utf-8", errors="replace")
    repo_relpath = str(file_path.relative_to(repo_root))
    techniques, title, kql, desc = parse_markdown_kql(md_text, repo_relpath)

    if not _kql_looks_real(kql):
        logging.debug("No usable KQL in %s/%s", source.name, repo_relpath)
        return None

    tactics = resolve_tactics(techniques) or tactics_from_relpath(repo_relpath) or ["Unmapped"]
    return ExtractedDetection(
        source_name=source.name,
        source_url=_github_blob_url(source, repo_relpath),
        relative_path=repo_relpath,
        title=title,
        description=desc,
        technique_ids=techniques,
        tactics=tactics,
        kql=kql,
        raw_filename=file_path.name,
    )


def parse_kql_file(
    file_path: Path, repo_root: Path, source: SourceConfig
) -> ExtractedDetection | None:
    """SlimKQL-style: a raw .kql file. MITRE IDs are sometimes in `// T1234` comments or in the filename."""
    kql_text = file_path.read_text(encoding="utf-8", errors="replace")
    repo_relpath = str(file_path.relative_to(repo_root))
    if not _kql_looks_real(kql_text):
        return None

    techniques = _extract_techniques(repo_relpath, kql_text)
    tactics = resolve_tactics(techniques) or tactics_from_relpath(repo_relpath) or ["Unmapped"]

    # Title: filename without extension, with separators tidied
    title = file_path.stem.replace("_", " ").strip()

    # Description: first comment block in the file (consecutive `//` lines at the top)
    desc_lines: list[str] = []
    for line in kql_text.splitlines():
        s = line.strip()
        if s.startswith("//"):
            desc_lines.append(s.lstrip("/").strip())
        elif s == "":
            if desc_lines:
                break
        else:
            break
    desc = " ".join(desc_lines).strip()

    return ExtractedDetection(
        source_name=source.name,
        source_url=_github_blob_url(source, repo_relpath),
        relative_path=repo_relpath,
        title=title,
        description=desc,
        technique_ids=techniques,
        tactics=tactics,
        kql=kql_text,
        raw_filename=file_path.name,
    )


def parse_hearth_hypothesis(
    file_path: Path, repo_root: Path, source: SourceConfig
) -> ExtractedDetection | None:
    """
    HEARTH: hunt hypotheses, not necessarily KQL. We produce a .kql STUB with the
    hypothesis as a comment header — the analyst writes the actual query.
    Only takes files under Flames/, Embers/, Alchemy/.
    """
    md_text = file_path.read_text(encoding="utf-8", errors="replace")
    relpath = file_path.relative_to(repo_root)
    repo_relpath = str(relpath)
    if not relpath.parts or relpath.parts[0].lower() not in HEARTH_HUNT_DIRS:
        return None

    # Skip template and resource files
    name_lc = file_path.name.lower()
    if name_lc.startswith("readme") or "template" in name_lc or "resources" in name_lc:
        return None

    # Title: first H1; if none, use H-number / filename
    m_title = re.search(r"^#\s+(.+?)\s*$", md_text, re.MULTILINE)
    title = m_title.group(1).strip() if m_title else file_path.stem

    # Hypothesis: try common HEARTH headings
    hypothesis = ""
    for hdr in ("Hunt Idea / Hypothesis", "Hypothesis", "Hunt Hypothesis", "Hunt"):
        m = re.search(
            rf"^#+\s*{re.escape(hdr)}\s*$\n(.*?)(?=^\s*#{{1,6}}\s|\Z)",
            md_text, re.MULTILINE | re.DOTALL | re.IGNORECASE,
        )
        if m:
            hypothesis = m.group(1).strip()
            break
    if not hypothesis:
        # Fallback: first paragraph after the title
        body = md_text[m_title.end():] if m_title else md_text
        para = re.search(r"\n\n([^\n#].+?)(?=\n\n|\Z)", body, re.DOTALL)
        if para:
            hypothesis = para.group(1).strip()

    techniques = _extract_techniques(md_text)
    tactics = resolve_tactics(techniques) or ["Unmapped"]

    # If the HEARTH page contains a KQL fence, capture it as a starting point.
    embedded_kql = _pick_best_kql_block(md_text)

    if embedded_kql:
        kql_body = embedded_kql
        is_hyp = False
    else:
        # Build a stub the analyst can fill in.
        kql_body = (
            "// HEARTH hypothesis — KQL not yet written. Fill in below.\n"
            "// Hypothesis:\n"
            + "\n".join(f"//   {line}" for line in (hypothesis or "(see source link)").splitlines())
            + "\n//\n"
            "// Start here — replace with your query:\n"
            "DeviceProcessEvents\n"
            "| where Timestamp > ago(7d)\n"
            "| take 100\n"
        )
        is_hyp = True

    return ExtractedDetection(
        source_name=source.name,
        source_url=_github_blob_url(source, repo_relpath),
        relative_path=repo_relpath,
        title=title,
        description=hypothesis[:500],
        technique_ids=techniques,
        tactics=tactics,
        kql=kql_body,
        is_hypothesis=is_hyp,
        raw_filename=file_path.name,
    )


def parse_sentinel_yaml(
    file_path: Path, repo_root: Path, source: SourceConfig
) -> ExtractedDetection | None:
    """Azure-Sentinel-style hunting YAML with metadata fields and a `query` body."""
    raw_text = file_path.read_text(encoding="utf-8", errors="replace")
    repo_relpath = str(file_path.relative_to(repo_root))

    try:
        data = yaml.safe_load(raw_text) or {}
    except yaml.YAMLError as exc:
        logging.debug("Invalid YAML in %s/%s: %s", source.name, repo_relpath, exc)
        return None

    if not isinstance(data, dict):
        return None

    query = data.get("query")
    if not isinstance(query, str) or not _kql_looks_real(query):
        return None

    title = str(data.get("name") or data.get("displayName") or file_path.stem).strip()
    description = str(data.get("description") or "").strip()

    metadata_techniques: list[str] = []
    for key in ("relevantTechniques", "techniques", "Technique"):
        value = data.get(key)
        if isinstance(value, list):
            metadata_techniques.extend(str(item) for item in value)
        elif isinstance(value, str):
            metadata_techniques.append(value)

    technique_ids = _extract_techniques(*metadata_techniques) or _extract_techniques(repo_relpath, raw_text)

    metadata_tactics: list[str] = []
    value = data.get("tactics") or data.get("Tactics") or data.get("tactic")
    if isinstance(value, list):
        metadata_tactics.extend(str(item) for item in value)
    elif isinstance(value, str):
        metadata_tactics.append(value)

    tactics = resolve_tactics(technique_ids) or normalize_tactics(metadata_tactics) or ["Unmapped"]

    return ExtractedDetection(
        source_name=source.name,
        source_url=_github_blob_url(source, repo_relpath),
        relative_path=repo_relpath,
        title=title,
        description=description,
        technique_ids=technique_ids,
        tactics=tactics,
        kql=query,
        raw_filename=file_path.name,
    )


PARSERS = {
    "markdown_kql": parse_markdown_kql_wrapper,
    "kql_file": parse_kql_file,
    "hearth_hypothesis": parse_hearth_hypothesis,
    "sentinel_yaml": parse_sentinel_yaml,
}

HEARTH_HUNT_DIRS = {"flames", "embers", "alchemy"}


# --------------------------------------------------------------------------- #
# Walker — find candidate files for each source
# --------------------------------------------------------------------------- #

SKIP_DIR_NAMES = {".git", ".github", "node_modules", "__pycache__", ".venv", "venv"}
SKIP_FILE_NAMES = {"readme.md", "license", "license.md", "license.txt",
                   "contributing.md", "code_of_conduct.md", "changelog.md"}


def iter_candidate_files(repo_root: Path, parser: str) -> Iterable[Path]:
    if parser in ("markdown_kql", "hearth_hypothesis"):
        wanted = {".md"}
    elif parser == "kql_file":
        wanted = {".kql", ".kusto"}
    elif parser == "sentinel_yaml":
        wanted = {".yaml", ".yml"}
    else:
        wanted = set()

    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
        for fname in filenames:
            if fname.lower() in SKIP_FILE_NAMES:
                continue
            ext = Path(fname).suffix.lower()
            if ext in wanted:
                yield Path(dirpath) / fname


# --------------------------------------------------------------------------- #
# Output writer
# --------------------------------------------------------------------------- #

_INVALID_CHARS = re.compile(r"[^A-Za-z0-9._-]+")
GENERATED_MARKER = ".sync-detections-generated"


def slugify(s: str, max_len: int = 80) -> str:
    s = s.strip()
    s = _INVALID_CHARS.sub("_", s)
    s = re.sub(r"_+", "_", s).strip("._-")
    return (s or "untitled")[:max_len]


def _github_blob_url(source: SourceConfig, relpath: str) -> str:
    # e.g. https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules/blob/main/<relpath>
    url = source.url
    if url.endswith(".git"):
        url = url[:-4]
    return f"{url}/blob/{source.branch}/{relpath.replace(os.sep, '/')}"


def render_kql_file(d: ExtractedDetection, primary_tactic: str) -> str:
    """Build the final .kql file content with a metadata header."""
    header = [
        "// =====================================================================",
        f"// Title:        {d.title}",
        f"// Source:       {d.source_name}",
        f"// Source URL:   {d.source_url}",
        f"// Original:     {d.relative_path}",
        f"// Tactic:       {primary_tactic.replace('-', ' ')}"
        + (f"  (also: {', '.join(t.replace('-', ' ') for t in d.tactics if t != primary_tactic)})"
           if len(d.tactics) > 1 else ""),
        f"// Techniques:   {', '.join(d.technique_ids) if d.technique_ids else '(none extracted)'}",
    ]
    if d.is_hypothesis:
        header.append("// NOTE:         HEARTH hypothesis stub — fill in the query below.")
    if d.description:
        # Strip markdown noise and wrap to ~100 chars
        flat = re.sub(r"\s+", " ", d.description).strip()
        for chunk in [flat[i:i + 100] for i in range(0, min(len(flat), 400), 100)]:
            header.append(f"// Description: {chunk}" if chunk == flat[:100] else f"//              {chunk}")
    header.append("// =====================================================================")
    header.append("")
    return "\n".join(header) + d.kql.rstrip() + "\n"


def output_filename(d: ExtractedDetection) -> str:
    base = d.raw_filename or d.title
    base = Path(base).stem  # drop extension if any
    return f"{d.source_name}__{slugify(base)}.kql"


def _is_known_generated_output_dir(path: Path) -> bool:
    """Return True when an existing output dir looks like one this script owns."""
    if (path / GENERATED_MARKER).exists():
        return True
    try:
        children = {p.name for p in path.iterdir()}
    except OSError:
        return False
    if not children:
        return True
    allowed_children = set(TACTICS) | {"INDEX.md", GENERATED_MARKER, ".DS_Store"}
    if path.name != "detections" or not children <= allowed_children:
        return False

    for child in path.iterdir():
        if child.name not in TACTICS:
            continue
        if not child.is_dir():
            return False
        for generated_file in child.iterdir():
            if generated_file.name == ".DS_Store":
                continue
            if not generated_file.is_file() or generated_file.suffix.lower() != ".kql":
                return False
    return True


def prepare_output_dir(path: Path) -> None:
    """Create a clean generated output tree without deleting unrelated user data."""
    if path.exists():
        if not path.is_dir():
            raise RuntimeError(f"Output path exists and is not a directory: {path}")
        if not _is_known_generated_output_dir(path):
            raise RuntimeError(
                f"Refusing to delete output directory with unexpected contents: {path}. "
                f"Use an empty directory or a generated detections tree."
            )
        shutil.rmtree(path)

    for tactic in TACTICS:
        (path / tactic).mkdir(parents=True, exist_ok=True)
    (path / GENERATED_MARKER).write_text(
        "Generated by sync_detections.py. This directory may be rebuilt on each run.\n",
        encoding="utf-8",
    )


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def load_sources(path: Path) -> list[SourceConfig]:
    with path.open() as f:
        data = yaml.safe_load(f) or {}
    out: list[SourceConfig] = []
    for entry in data.get("sources", []):
        out.append(SourceConfig(
            name=entry["name"],
            url=entry["url"],
            branch=entry.get("branch", "main"),
            parser=entry["parser"],
            enabled=entry.get("enabled", True),
            path=entry.get("path", "") or "",
        ))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else "")
    parser.add_argument("--config", default="sources.yaml", type=Path,
                        help="Path to sources.yaml (default: ./sources.yaml)")
    parser.add_argument("--sources-dir", default="sources", type=Path,
                        help="Where to clone upstream repos (default: ./sources)")
    parser.add_argument("--out", default="detections", type=Path,
                        help="Output directory (default: ./detections)")
    parser.add_argument("--no-pull", action="store_true",
                        help="Don't clone or pull — use whatever is already in --sources-dir.")
    parser.add_argument("--source", action="append",
                        help="Only process this source name (repeatable). Default: all enabled.")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                        help="Colorize terminal output: auto, always, or never. Default: auto.")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    use_color = should_use_color(args.color)
    configure_logging(args.verbose, use_color)

    if not args.config.exists():
        logging.error("Config not found: %s", args.config)
        return 2

    sources = load_sources(args.config)
    if args.source:
        sources = [s for s in sources if s.name in set(args.source)]
    sources = [s for s in sources if s.enabled]
    if not sources:
        logging.error("No enabled sources to process.")
        return 2

    args.sources_dir.mkdir(parents=True, exist_ok=True)

    # Clear and recreate the generated output dir so removed upstream detections also disappear.
    try:
        prepare_output_dir(args.out)
    except RuntimeError as exc:
        logging.error("%s", exc)
        return 2

    summary: dict[str, dict[str, int]] = {}
    unmapped_techniques: set[str] = set()
    all_detections: list[ExtractedDetection] = []

    for source in sources:
        logging.info("%s %s", colorize(source.name, "bold", use_color), colorize(source.url, "dim", use_color))
        if args.no_pull:
            repo_root = args.sources_dir / source.name
            if not repo_root.exists():
                logging.warning("--no-pull set and %s not cloned; skipping.", source.name)
                continue
        else:
            repo_root = clone_or_pull(source, args.sources_dir)
            if repo_root is None:
                continue

        parse_fn = PARSERS.get(source.parser)
        if parse_fn is None:
            logging.error("Unknown parser %r for %s", source.parser, source.name)
            continue

        scan_root = repo_root
        if source.path:
            subdir = source.path.strip().strip("/").strip("\\")
            candidate = repo_root / subdir
            try:
                candidate.relative_to(repo_root)
            except ValueError:
                logging.error("Path %r escapes repo root for %s; skipping.", source.path, source.name)
                continue
            if not candidate.is_dir():
                logging.warning("Configured path %r not found in %s; skipping.", source.path, source.name)
                continue
            scan_root = candidate

        counts = {"considered": 0, "extracted": 0, "skipped": 0}
        for fpath in iter_candidate_files(scan_root, source.parser):
            counts["considered"] += 1
            try:
                detection = parse_fn(fpath, repo_root, source)
            except Exception as exc:  # noqa: BLE001 — keep one bad file from killing the run
                logging.warning("Parse error in %s: %s", fpath, exc)
                detection = None

            if detection is None:
                counts["skipped"] += 1
                continue
            counts["extracted"] += 1
            all_detections.append(detection)

            # Track techniques we couldn't resolve so users can extend the table.
            for tid in detection.technique_ids:
                parent = tid.split(".")[0]
                if parent not in TECHNIQUE_TO_TACTICS:
                    unmapped_techniques.add(parent)

        summary[source.name] = counts
        logging.info(
            "%s considered=%d  extracted=%d  skipped=%d",
            colorize(source.name, "bold", use_color), counts["considered"], counts["extracted"], counts["skipped"],
        )

    # Write detections. A detection mapped to multiple tactics is written to each
    # tactic folder; we use a deterministic suffix so duplicates don't collide.
    written = 0
    for d in all_detections:
        fname = output_filename(d)
        # Disambiguate within a tactic folder by hashing the source URL if needed
        for tactic in d.tactics:
            target_dir = args.out / tactic
            target = target_dir / fname
            if target.exists():
                suffix = hashlib.sha1(d.source_url.encode()).hexdigest()[:6]
                target = target_dir / f"{Path(fname).stem}__{suffix}.kql"
            target.write_text(render_kql_file(d, tactic), encoding="utf-8")
            written += 1

    # INDEX.md — quick browsable inventory
    index_lines = ["# Detection Index\n",
                   f"_Generated by `sync_detections.py`. {len(all_detections)} unique detections, "
                   f"{written} files (a detection mapped to N tactics is written N times)._\n"]
    for tactic in TACTICS:
        tactic_dir = args.out / tactic
        files = sorted(tactic_dir.glob("*.kql"))
        if not files:
            continue
        index_lines.append(f"\n## {tactic.replace('-', ' ')}  ({len(files)})\n")
        for f in files:
            index_lines.append(f"- [{f.name}]({tactic}/{f.name})")
    (args.out / "INDEX.md").write_text("\n".join(index_lines) + "\n", encoding="utf-8")

    # Summary to stdout
    print()
    print(colorize("🛡️  Detection Sync Summary", "bold", use_color))
    print(colorize("─" * 72, "dim", use_color))
    print(
        f"{terminal_cell('Source', 20, 'bold', use_color)}  "
        f"{terminal_cell('Considered', 10, 'bold', use_color, 'right')}  "
        f"{terminal_cell('Extracted', 9, 'bold', use_color, 'right')}  "
        f"{terminal_cell('Skipped', 7, 'bold', use_color, 'right')}"
    )
    print(colorize("─" * 72, "dim", use_color))
    for name, c in summary.items():
        extracted_style = "green" if c["extracted"] else "yellow"
        skipped_style = "yellow" if c["skipped"] else "dim"
        print(
            f"{terminal_cell(name, 20, 'cyan', use_color)}  "
            f"{c['considered']:10d}  "
            f"{terminal_cell(str(c['extracted']), 9, extracted_style, use_color, 'right')}  "
            f"{terminal_cell(str(c['skipped']), 7, skipped_style, use_color, 'right')}"
        )
    print(colorize("─" * 72, "dim", use_color))
    print(f"✅ {colorize('Files written:', 'bold', use_color)} {written}")
    print(f"📁 {colorize('Output:', 'bold', use_color)} {args.out.resolve()}")
    if unmapped_techniques:
        print(
            f"⚠️  {colorize('Unmapped technique IDs:', 'yellow', use_color)} "
            f"{', '.join(sorted(unmapped_techniques))}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
