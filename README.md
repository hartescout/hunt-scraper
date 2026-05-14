# KQL Threat Hunt Detection Sync

Pulls hunting and detection queries from open-source GitHub repos, extracts the KQL, maps each rule to its MITRE ATT&CK tactic, and writes normalized `.kql` files into `detections/<Tactic>/`. Re-runs are idempotent — existing source clones are reset to the configured upstream branch and the generated `detections/` tree is rebuilt from scratch each time, so removed upstream rules disappear from your tree too.

## Download

Download the ready-to-share package from this repository: [hunt_scraper.zip](hunt_scraper.zip).

## What gets synced (default)

| Source | Repo | Parser |
|---|---|---|
| [Bert-JanP](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules) | KQL queries for MDE and Sentinel | `markdown_kql` |
| [SlimKQL](https://github.com/SlimKQL/Hunting-Queries-Detection-Rules) | `.kql` files with inline MITRE refs | `kql_file` |
| [FalconForceTeam/FalconFriday](https://github.com/FalconForceTeam/FalconFriday) | Detailed hunt write-ups | `markdown_kql` |
| [THORCollective/HEARTH](https://github.com/THORCollective/HEARTH) | Community hunt **hypotheses** (PEAK framework) | `hearth_hypothesis` |
| [Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) | Microsoft Sentinel and Microsoft Defender XDR hunting YAML | `sentinel_yaml` |
| [HybridBrothers](https://github.com/HybridBrothers/Hunting-Queries-Detection-Rules) | Defender/Sentinel hunting and detection rules | `markdown_kql` |
| [lawndoc](https://github.com/lawndoc/AdvancedHuntingQueries) | Advanced Hunting `.kusto` files | `kql_file` |
| [benscha](https://github.com/benscha/KQLAdvancedHunting) | Defender/Sentinel KQL hunting write-ups | `markdown_kql` |
| [cyb3rmik3](https://github.com/cyb3rmik3/KQL-threat-hunting-queries) | KQL threat hunting query collection | `markdown_kql` |
| [Cyb3r-Monk](https://github.com/Cyb3r-Monk/Threat-Hunting-and-Detection) | Defender/Sentinel threat hunting and detection queries | `markdown_kql` |
| [LearningKijo](https://github.com/LearningKijo/KQL) | Microsoft 365 Defender/XDR KQL learning and hunts | `markdown_kql` |

The first three contain ready-to-run KQL. HEARTH is mostly hypotheses without queries — those become `.kql` stubs with the hypothesis as a comment header, ready for an analyst to fill in.

Recent additions: this package now also includes the Microsoft Azure-Sentinel hunting corpus plus HybridBrothers, lawndoc, benscha, cyb3rmik3, Cyb3r-Monk, and LearningKijo as enabled sources. Azure-Sentinel uses the `sentinel_yaml` parser because its hunting content is stored as YAML with embedded KQL; the others use the existing Markdown or raw KQL/Kusto parsers. `cyb3rmik3` and `Cyb3r-Monk` are separate repositories from different owners, so both are included.

Empirical extraction rates against the original four live upstreams were ~99% as of initial testing. Newer sources should be validated with `python sync_detections.py --source <name> -v` after cloning because community repo layouts can drift.

## Setup

Requirements: Python 3.10+ and `git`.

```bash
git clone <this-repo>
cd kql-threat-hunt-sync
pip install -r requirements.txt
```

## Run it

```bash
python sync_detections.py
```

Output lands in `./detections/<Tactic>/<source>__<rule>.kql`, plus an `INDEX.md` at the root. Source clones live in `./sources/` and are reused on subsequent runs.

The output directory is treated as generated content. The script adds a `.sync-detections-generated` marker and refuses to delete an existing custom output directory if it contains unexpected files.

A rule that maps to multiple ATT&CK tactics is written into each of those tactic folders, so a `Defense-Evasion / Persistence` rule shows up under both. Rules with no extracted technique IDs land in `Unmapped/`.

### Useful flags

```bash
python sync_detections.py --source bertjanp           # one source only
python sync_detections.py --source bertjanp --source slimkql  # subset
python sync_detections.py --no-pull                   # skip git, parse what's on disk
python sync_detections.py -v                          # debug logs
python sync_detections.py --color always              # force colors/icons in supported terminals
python sync_detections.py --out ./out                 # custom output dir
```

Terminal output uses colors and status icons by default when run interactively. Use `--color never` or set `NO_COLOR=1` for plain log output.

## Output file format

Each `.kql` starts with a metadata header so you can trace it back to the upstream:

```kql
// =====================================================================
// Title:        Process Injection Initiated By MMC
// Source:       falconfriday
// Source URL:   https://github.com/FalconForceTeam/FalconFriday/blob/master/Defense%20Evasion/0xFF-0546-Process_Injection_Initiated_By_MMC-Win.md
// Original:     Defense Evasion/0xFF-0546-Process_Injection_Initiated_By_MMC-Win.md
// Tactic:       Defense Evasion  (also: Privilege Escalation)
// Techniques:   T1218, T1055
// =====================================================================
let timeframe = 2*1h;
DeviceEvents
| where ingestion_time() >= ago(timeframe)
...
```

The header is `//` comments so the file is a syntactically valid KQL query — copy-paste straight into the Defender XDR advanced hunting console or Sentinel.

## Adding more sources

Edit `sources.yaml`. Most community repos that follow Bert-JanP's "detection template" (alexverboon, KustoKing, SecurityAura, m4nbat — pre-listed but commented out) work with `parser: markdown_kql`. Raw-`.kql` or `.kusto` repos work with `parser: kql_file`. Microsoft Sentinel hunting YAML files work with `parser: sentinel_yaml`.

If a repo doesn't fit either format, add a new parser function to `sync_detections.py` and register it in the `PARSERS` dict.

## Scheduling

### Windows (Task Scheduler)

Create a basic task running daily/weekly:

```
Program:   C:\Python311\python.exe
Arguments: C:\path\to\sync_detections.py
Start in:  C:\path\to\kql-threat-hunt-sync
```

### Linux/macOS (cron)

```cron
# Daily at 06:00
0 6 * * * cd /opt/kql-threat-hunt-sync && /usr/bin/python3 sync_detections.py >> sync.log 2>&1
```

### GitHub Actions (graduate to this once you're comfortable with the local flow)

```yaml
name: sync-detections
on:
  schedule: [{ cron: "0 6 * * *" }]
  workflow_dispatch:

jobs:
  sync:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.11" }
      - run: pip install -r requirements.txt
      - run: python sync_detections.py
      - name: Commit changes
        run: |
          git config user.name "detection-sync-bot"
          git config user.email "bot@example.com"
          git add detections/
          git diff --cached --quiet || git commit -m "Sync detections $(date -u +%F)"
          git push
```

## Tests

```bash
python test_sync.py
```

Runs parser, safety, and end-to-end tests against synthetic fixtures covering Markdown, raw KQL/Kusto, Sentinel YAML, HEARTH hypotheses, and the MITRE technique map.

## Known limitations

- **MITRE technique → tactic map is embedded.** Brand-new techniques added to ATT&CK after this script was written will land in `Unmapped/` and get logged at the end of the run. Add them to `_TECHNIQUE_TACTIC_PAIRS` in `sync_detections.py`.
- **The "is this really KQL" heuristic** looks for known Defender/Sentinel table names or KQL pipe operators (`| where`, `| project`, etc.). A query referencing only an obscure table won't pass; tune `_kql_looks_real` if you hit that.
- **FalconFriday tags its KQL fences as `C#`.** The parser handles that, but if a new repo invents another tag, broaden the language allow-list in `_pick_best_kql_block`.
- **The script wipes and rebuilds generated output each run.** Don't edit those files in place; if you need to customize a rule, copy it elsewhere. For safety, existing custom output directories must be empty or already marked as generated.
