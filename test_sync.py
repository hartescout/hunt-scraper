"""End-to-end test of all three parsers with realistic synthetic fixtures."""

import sys
import tempfile
from pathlib import Path

# Make the script importable
sys.path.insert(0, str(Path(__file__).parent))

from sync_detections import (  # noqa: E402
    GENERATED_MARKER,
    SourceConfig,
    load_sources,
    parse_markdown_kql,
    parse_kql_file,
    parse_markdown_kql_wrapper,
    parse_hearth_hypothesis,
    parse_sentinel_yaml,
    prepare_output_dir,
    _build_technique_map,
    resolve_tactics,
    tactics_from_relpath,
    main as sync_main,
)


def test_technique_map_no_duplicates_lost():
    """The merge function should preserve every tactic from every appearance."""
    m = _build_technique_map()
    # T1574 should have all three tactics (Defense-Evasion, Persistence, Privilege-Escalation)
    assert set(m["T1574"]) == {"Defense-Evasion", "Persistence", "Privilege-Escalation"}, m["T1574"]
    # T1542 should have both Defense-Evasion and Persistence
    assert set(m["T1542"]) == {"Defense-Evasion", "Persistence"}, m["T1542"]
    # T1622 should have both Defense-Evasion and Discovery
    assert set(m["T1622"]) == {"Defense-Evasion", "Discovery"}, m["T1622"]
    # T1040 should have both Credential-Access and Discovery
    assert set(m["T1040"]) == {"Credential-Access", "Discovery"}, m["T1040"]
    # T1497 should have both Defense-Evasion and Discovery
    assert set(m["T1497"]) == {"Defense-Evasion", "Discovery"}, m["T1497"]
    # T1657 should have both Collection and Impact
    assert set(m["T1657"]) == {"Collection", "Impact"}, m["T1657"]
    print("✓ technique map merges multi-tactic techniques correctly")


def test_subtechnique_resolves_to_parent_tactics():
    # T1078.004 should resolve to T1078's tactics
    tactics = resolve_tactics(["T1078.004"])
    assert "Initial-Access" in tactics
    assert "Defense-Evasion" in tactics
    print("✓ subtechniques resolve via parent technique")


def test_bertjanp_style_markdown(tmp_path: Path):
    """Bert-JanP files: # Title, optional #### Description, then ## Defender XDR + ```kql block```."""
    repo = tmp_path / "bertjanp"
    (repo / "Defender For Endpoint").mkdir(parents=True)
    f = repo / "Defender For Endpoint" / "HTTPExecutableFilesDownloaded.md"
    f.write_text(
        "# Executable File Extensions downloaded via HTTP GET\n"
        "## Query Information\n"
        "#### Description\n"
        "List Executable File Extensions downloaded via HTTP GET. Relates to T1105.\n"
        "## Defender XDR\n"
        "```\n"
        "let ExecutableFileExtensions = dynamic(['exe','dll']);\n"
        "DeviceNetworkEvents\n"
        "| where ActionType == 'NetworkSignatureInspected'\n"
        "| project Timestamp, DeviceName\n"
        "```\n"
        "## Sentinel\n"
        "```\n"
        "DeviceNetworkEvents | project TimeGenerated\n"
        "```\n"
    )
    src = SourceConfig(name="bertjanp",
                       url="https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules",
                       branch="main", parser="markdown_kql")
    d = parse_markdown_kql_wrapper(f, repo, src)
    assert d is not None, "Should have extracted a detection"
    assert d.title.startswith("Executable File Extensions")
    assert "let ExecutableFileExtensions" in d.kql
    assert "TimeGenerated" not in d.kql, "Should pick the Defender block, not Sentinel"
    assert d.technique_ids == ["T1105"]
    assert "Command-and-Control" in d.tactics
    assert "List Executable File Extensions" in d.description
    print("✓ bertjanp-style markdown parsed correctly (preferred Defender block)")


def test_defender_section_does_not_leak_into_sentinel_block():
    """A later Sentinel ```kql block should not outrank an untagged Defender block."""
    techniques, title, kql, desc = parse_markdown_kql(
        "# Cross-platform hunt\n"
        "## Defender XDR\n"
        "```\n"
        "DeviceProcessEvents\n"
        "| where FileName =~ 'cmd.exe'\n"
        "```\n"
        "## Sentinel\n"
        "```kql\n"
        "SecurityEvent\n"
        "| where EventID == 4688\n"
        "```\n",
        "Execution/T1059-CrossPlatform.md",
    )
    assert title == "Cross-platform hunt"
    assert "DeviceProcessEvents" in kql
    assert "SecurityEvent" not in kql
    assert techniques == ["T1059"]
    assert desc == ""
    print("✓ Defender section parsing stops before Sentinel section")


def test_markdown_technique_extraction_prefers_metadata_over_references():
    techniques, _, _, _ = parse_markdown_kql(
        "# Suspicious PowerShell\n"
        "## MITRE ATT&CK\n"
        "- T1059.001\n"
        "## References\n"
        "Related reading mentions T1003 and T1105.\n"
        "## Defender XDR\n"
        "```kql\n"
        "DeviceProcessEvents\n"
        "| where FileName =~ 'powershell.exe'\n"
        "```\n",
        "misc/SuspiciousPowerShell.md",
    )
    assert techniques == ["T1059.001"]
    print("✓ markdown MITRE extraction prefers explicit metadata")


def test_tactic_inferred_from_markdown_folder_when_technique_missing(tmp_path: Path):
    repo = tmp_path / "cyb3rmonk"
    (repo / "Command and Control").mkdir(parents=True)
    f = repo / "Command and Control" / "Suspicious Network Beacons.md"
    f.write_text(
        "# Suspicious Network Beacons\n"
        "## Description\n"
        "Detects suspicious beaconing activity.\n"
        "```C#\n"
        "DeviceNetworkEvents\n"
        "| where RemoteIPType !in ('Private', 'Loopback')\n"
        "| summarize count() by DeviceName, RemoteIP\n"
        "```\n"
    )
    src = SourceConfig(name="cyb3rmonk",
                       url="https://github.com/Cyb3r-Monk/Threat-Hunting-and-Detection",
                       branch="main", parser="markdown_kql")

    d = parse_markdown_kql_wrapper(f, repo, src)

    assert d is not None
    assert d.technique_ids == []
    assert d.tactics == ["Command-and-Control"]
    assert "DeviceNetworkEvents" in d.kql
    print("✓ markdown parser infers tactic from folder when technique is missing")


def test_tactics_from_relpath_normalizes_folder_names():
    assert tactics_from_relpath("Credential Access/Password Spray.md") == ["Credential-Access"]
    assert tactics_from_relpath("Command and Control/Beacon.md") == ["Command-and-Control"]
    print("✓ tactic folder names normalize correctly")


def test_falconfriday_style_filename_technique(tmp_path: Path):
    """FalconFriday: technique ID lives in the filename like T1053.005-WIN-001.md."""
    repo = tmp_path / "ff"
    (repo / "Persistence").mkdir(parents=True)
    f = repo / "Persistence" / "T1053.005-WIN-001.md"
    f.write_text(
        "# Scheduled Task hunt\n"
        "## Description\n"
        "Looks for suspicious scheduled task creation.\n"
        "## Hunt\n"
        "```kql\n"
        "DeviceProcessEvents\n"
        "| where FileName =~ 'schtasks.exe'\n"
        "| where ProcessCommandLine has '/create'\n"
        "```\n"
    )
    src = SourceConfig(name="falconfriday",
                       url="https://github.com/FalconForceTeam/FalconFriday",
                       branch="master", parser="markdown_kql")
    d = parse_markdown_kql_wrapper(f, repo, src)
    assert d is not None
    assert "T1053.005" in d.technique_ids
    # T1053 parent has Execution, Persistence, Privilege-Escalation
    assert "Persistence" in d.tactics
    assert "schtasks" in d.kql
    print("✓ falconfriday-style filename technique ID extracted")


def test_slimkql_style_raw_kql(tmp_path: Path):
    """SlimKQL: raw .kql files with // MITRE refs in comments."""
    repo = tmp_path / "slimkql"
    (repo / "DefenderXDR").mkdir(parents=True)
    f = repo / "DefenderXDR" / "Chromium extension install detection.kql"
    f.write_text(
        "// Detects suspicious chromium extension installation\n"
        "// T1176 - Browser Extensions\n"
        "// T1036.005 - Masquerading\n"
        "\n"
        "DeviceFileEvents\n"
        "| where FileName endswith '.crx'\n"
        "| where FolderPath has 'Webstore Downloads'\n"
        "| project Timestamp, DeviceName, FileName, FolderPath\n"
    )
    src = SourceConfig(name="slimkql",
                       url="https://github.com/SlimKQL/Hunting-Queries-Detection-Rules",
                       branch="main", parser="kql_file")
    d = parse_kql_file(f, repo, src)
    assert d is not None
    assert set(d.technique_ids) == {"T1176", "T1036.005"}
    # T1176 → Persistence, T1036 → Defense-Evasion
    assert "Persistence" in d.tactics
    assert "Defense-Evasion" in d.tactics
    assert "Detects suspicious chromium" in d.description
    print("✓ slimkql-style .kql file with comment-based MITRE refs parsed")


def test_slimkql_rejects_non_kql_files(tmp_path: Path):
    """A .kql file with no real Defender table reference and no pipe operators should be rejected."""
    repo = tmp_path / "slimkql"
    repo.mkdir()
    f = repo / "notes.kql"
    f.write_text("// just some notes\n// nothing here\n")
    src = SourceConfig(name="slimkql", url="https://github.com/SlimKQL/x",
                       branch="main", parser="kql_file")
    d = parse_kql_file(f, repo, src)
    assert d is None, "Should reject files that don't look like real KQL"
    print("✓ non-KQL files correctly rejected")


def test_hearth_hypothesis_creates_stub(tmp_path: Path):
    """HEARTH file without embedded KQL produces a stub."""
    repo = tmp_path / "hearth"
    (repo / "Flames").mkdir(parents=True)
    f = repo / "Flames" / "H048.md"
    f.write_text(
        "# Hunt H048: Suspicious mshta.exe usage\n"
        "## Hunt Idea / Hypothesis\n"
        "Attackers may exploit mshta.exe (T1218.005) to execute remote scripts.\n"
        "## Tactic\n"
        "Defense Evasion\n"
        "## References\n"
        "- some url\n"
    )
    src = SourceConfig(name="hearth", url="https://github.com/THORCollective/HEARTH",
                       branch="main", parser="hearth_hypothesis")
    d = parse_hearth_hypothesis(f, repo, src)
    assert d is not None
    assert d.is_hypothesis is True
    assert "T1218.005" in d.technique_ids
    assert "Defense-Evasion" in d.tactics
    assert "HEARTH hypothesis" in d.kql
    assert "Attackers may exploit mshta.exe" in d.kql  # hypothesis embedded as comment
    print("✓ HEARTH hypothesis without embedded query produces a stub")


def test_hearth_with_embedded_kql_uses_it(tmp_path: Path):
    """If HEARTH has a real KQL fence, use it instead of stubbing."""
    repo = tmp_path / "hearth"
    (repo / "Flames").mkdir(parents=True)
    f = repo / "Flames" / "H099.md"
    f.write_text(
        "# Hunt H099\n"
        "## Hypothesis\n"
        "Adversary uses T1059.001 PowerShell encoded commands.\n"
        "## Query\n"
        "```kql\n"
        "DeviceProcessEvents\n"
        "| where FileName =~ 'powershell.exe'\n"
        "| where ProcessCommandLine has '-enc'\n"
        "```\n"
    )
    src = SourceConfig(name="hearth", url="https://github.com/THORCollective/HEARTH",
                       branch="main", parser="hearth_hypothesis")
    d = parse_hearth_hypothesis(f, repo, src)
    assert d is not None
    assert d.is_hypothesis is False
    assert "powershell.exe" in d.kql
    assert "HEARTH hypothesis" not in d.kql
    print("✓ HEARTH with embedded KQL uses the embedded query")


def test_hearth_skips_templates(tmp_path: Path):
    repo = tmp_path / "hearth"
    (repo / "Kindling").mkdir(parents=True)
    f = repo / "Kindling" / "PEAK-Template.md"
    f.write_text("# PEAK Template\n## Hypothesis\nplaceholder\n")
    src = SourceConfig(name="hearth", url="https://x", branch="main", parser="hearth_hypothesis")
    d = parse_hearth_hypothesis(f, repo, src)
    assert d is None, "Templates should be skipped"
    print("✓ HEARTH templates skipped")


def test_hearth_skips_non_hunt_directories(tmp_path: Path):
    repo = tmp_path / "hearth"
    (repo / "docs").mkdir(parents=True)
    f = repo / "docs" / "overview.md"
    f.write_text(
        "# Docs\n"
        "## Hypothesis\n"
        "This is documentation that mentions T1059.\n"
    )
    src = SourceConfig(name="hearth", url="https://x", branch="main", parser="hearth_hypothesis")
    d = parse_hearth_hypothesis(f, repo, src)
    assert d is None, "Non-hunt HEARTH directories should be skipped"
    print("✓ HEARTH non-hunt directories skipped")


def test_sentinel_yaml_hunting_rule(tmp_path: Path):
    repo = tmp_path / "azure-sentinel"
    (repo / "Hunting Queries" / "Microsoft 365 Defender").mkdir(parents=True)
    f = repo / "Hunting Queries" / "Microsoft 365 Defender" / "SuspiciousPowerShell.yaml"
    f.write_text(
        "id: 11111111-1111-1111-1111-111111111111\n"
        "name: Suspicious PowerShell Encoded Command\n"
        "description: Detects encoded PowerShell command lines.\n"
        "tactics:\n"
        "  - Execution\n"
        "relevantTechniques:\n"
        "  - T1059.001\n"
        "query: |\n"
        "  DeviceProcessEvents\n"
        "  | where FileName =~ 'powershell.exe'\n"
        "  | where ProcessCommandLine has '-enc'\n"
    )
    src = SourceConfig(name="azure-sentinel", url="https://github.com/Azure/Azure-Sentinel",
                       branch="master", parser="sentinel_yaml")

    d = parse_sentinel_yaml(f, repo, src)

    assert d is not None
    assert d.title == "Suspicious PowerShell Encoded Command"
    assert d.technique_ids == ["T1059.001"]
    assert d.tactics == ["Execution"]
    assert "DeviceProcessEvents" in d.kql
    assert "Detects encoded PowerShell" in d.description
    print("✓ Sentinel YAML hunting rule parsed correctly")


def test_sentinel_yaml_uses_tactic_when_technique_missing(tmp_path: Path):
    repo = tmp_path / "azure-sentinel"
    repo.mkdir()
    f = repo / "NoTechnique.yaml"
    f.write_text(
        "name: Impossible Travel Follow-up\n"
        "tactics:\n"
        "  - CredentialAccess\n"
        "query: |\n"
        "  SigninLogs\n"
        "  | where ResultType == 0\n"
        "  | summarize count() by UserPrincipalName\n"
    )
    src = SourceConfig(name="azure-sentinel", url="https://github.com/Azure/Azure-Sentinel",
                       branch="master", parser="sentinel_yaml")

    d = parse_sentinel_yaml(f, repo, src)

    assert d is not None
    assert d.technique_ids == []
    assert d.tactics == ["Credential-Access"]
    print("✓ Sentinel YAML falls back to tactic metadata")


def test_prepare_output_dir_refuses_unexpected_contents(tmp_path: Path):
    out = tmp_path / "important"
    out.mkdir()
    (out / "notes.txt").write_text("keep me\n")

    try:
        prepare_output_dir(out)
    except RuntimeError:
        pass
    else:
        raise AssertionError("Expected prepare_output_dir to refuse unexpected contents")

    assert (out / "notes.txt").exists()
    print("✓ output preparation refuses to delete unexpected contents")


def test_prepare_output_dir_refuses_unexpected_nested_contents(tmp_path: Path):
    out = tmp_path / "detections"
    nested = out / "Execution"
    nested.mkdir(parents=True)
    (nested / "notes.txt").write_text("keep me\n")

    try:
        prepare_output_dir(out)
    except RuntimeError:
        pass
    else:
        raise AssertionError("Expected prepare_output_dir to refuse unexpected nested contents")

    assert (nested / "notes.txt").exists()
    print("✓ output preparation refuses unexpected nested contents")


def test_prepare_output_dir_allows_marked_generated_tree(tmp_path: Path):
    out = tmp_path / "custom-output"
    out.mkdir()
    (out / GENERATED_MARKER).write_text("generated\n")
    (out / "old.kql").write_text("stale\n")

    prepare_output_dir(out)

    assert not (out / "old.kql").exists()
    assert (out / GENERATED_MARKER).exists()
    assert (out / "Execution").is_dir()
    print("✓ output preparation rebuilds marked generated trees")


def test_full_end_to_end_run(tmp_path: Path):
    """Build a fake source dir, run the script with --no-pull, verify the output tree."""
    work = tmp_path / "work"
    work.mkdir()
    sources_dir = work / "sources"

    # Fake bertjanp clone
    bj = sources_dir / "bertjanp"
    (bj / "Defender For Endpoint").mkdir(parents=True)
    (bj / "Defender For Endpoint" / "Sample.md").write_text(
        "# Sample T1059 Hunt\n"
        "#### Description\nA test rule.\n"
        "## Defender XDR\n```\nDeviceProcessEvents | where FileName == 'cmd.exe'\n```\n"
    )

    # Fake slimkql clone
    sk = sources_dir / "slimkql"
    (sk / "DefenderXDR").mkdir(parents=True)
    (sk / "DefenderXDR" / "test.kql").write_text(
        "// Test query for T1003.001\nDeviceEvents | where ActionType == 'LsassAccess'\n"
    )

    # Fake Azure-Sentinel clone
    az = sources_dir / "azure-sentinel"
    (az / "Hunting Queries" / "Microsoft 365 Defender").mkdir(parents=True)
    (az / "Hunting Queries" / "Microsoft 365 Defender" / "test.yaml").write_text(
        "name: Suspicious PowerShell\n"
        "relevantTechniques: [T1059.001]\n"
        "query: |\n"
        "  DeviceProcessEvents\n"
        "  | where FileName =~ 'powershell.exe'\n"
    )

    # Write a minimal sources.yaml
    cfg = work / "sources.yaml"
    cfg.write_text(
        "sources:\n"
        "  - name: bertjanp\n"
        "    url: https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules\n"
        "    branch: main\n"
        "    parser: markdown_kql\n"
        "  - name: slimkql\n"
        "    url: https://github.com/SlimKQL/Hunting-Queries-Detection-Rules\n"
        "    branch: main\n"
        "    parser: kql_file\n"
        "  - name: azure-sentinel\n"
        "    url: https://github.com/Azure/Azure-Sentinel\n"
        "    branch: master\n"
        "    parser: sentinel_yaml\n"
    )

    out_dir = work / "detections"
    rc = sync_main([
        "--config", str(cfg),
        "--sources-dir", str(sources_dir),
        "--out", str(out_dir),
        "--no-pull",
    ])
    assert rc == 0, f"exit code {rc}"

    # T1059 → Execution
    exec_files = list((out_dir / "Execution").glob("bertjanp__*.kql"))
    assert exec_files, f"expected execution file, found: {list((out_dir / 'Execution').glob('*'))}"
    content = exec_files[0].read_text()
    assert "DeviceProcessEvents" in content
    assert "// Title:" in content
    assert "Source URL:" in content
    assert "/blob/main/" in content

    # T1003 → Credential-Access
    ca_files = list((out_dir / "Credential-Access").glob("slimkql__*.kql"))
    assert ca_files, "expected credential-access file"

    # Azure Sentinel YAML should also map into Execution
    az_files = list((out_dir / "Execution").glob("azure-sentinel__*.kql"))
    assert az_files, "expected azure-sentinel execution file"

    # INDEX should exist
    idx = (out_dir / "INDEX.md").read_text()
    assert "Execution" in idx
    assert "Credential Access" in idx

    print("✓ end-to-end run on fake clones produces correct tactic-organized output")


def test_load_sources_parses_path_field(tmp_path: Path):
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(
        "sources:\n"
        "  - name: with_path\n"
        "    url: https://example.com/x.git\n"
        "    branch: main\n"
        "    parser: kql_file\n"
        "    path: KQL-QueryPack\n"
        "  - name: no_path\n"
        "    url: https://example.com/y.git\n"
        "    branch: main\n"
        "    parser: markdown_kql\n"
    )
    loaded = {s.name: s for s in load_sources(cfg)}
    assert loaded["with_path"].path == "KQL-QueryPack"
    assert loaded["no_path"].path == ""
    print("✓ load_sources picks up optional path field with empty default")


def test_path_scopes_scan_to_subdir(tmp_path: Path):
    """`path:` narrows scanning to a subdir but source URLs stay rooted at the repo."""
    work = tmp_path / "work"
    work.mkdir()
    sources_dir = work / "sources"

    # Fake clone with KQL in two folders; only one should be scanned.
    repo = sources_dir / "invictus"
    (repo / "KQL-QueryPack" / "Persistence").mkdir(parents=True)
    (repo / "Training-Slides").mkdir(parents=True)
    (repo / "KQL-QueryPack" / "Persistence" / "good.kql").write_text(
        "// T1547 — autorun persistence\n"
        "DeviceRegistryEvents | where RegistryKey has 'Run' | take 50\n"
    )
    (repo / "Training-Slides" / "should_be_skipped.kql").write_text(
        "// T1547 — should NOT be picked up\n"
        "DeviceRegistryEvents | take 1\n"
    )

    cfg = work / "sources.yaml"
    cfg.write_text(
        "sources:\n"
        "  - name: invictus\n"
        "    url: https://github.com/invictus-ir/Invictus-training\n"
        "    branch: main\n"
        "    parser: kql_file\n"
        "    path: KQL-QueryPack\n"
    )

    out_dir = work / "detections"
    rc = sync_main([
        "--config", str(cfg),
        "--sources-dir", str(sources_dir),
        "--out", str(out_dir),
        "--no-pull",
    ])
    assert rc == 0, f"exit code {rc}"

    # T1547 → Persistence
    persistence_files = list((out_dir / "Persistence").glob("invictus__*.kql"))
    assert len(persistence_files) == 1, (
        f"expected exactly 1 file from KQL-QueryPack, got {[p.name for p in persistence_files]}"
    )

    content = persistence_files[0].read_text()
    # Source URL must include the full repo-relative path (path: is a scan
    # scope, not a URL prefix shift).
    assert "/blob/main/KQL-QueryPack/Persistence/good.kql" in content, content
    assert "should NOT be picked up" not in content
    print("✓ path: scopes scan to subdir while preserving repo-rooted source URLs")


def test_path_missing_subdir_skips_source(tmp_path: Path, capsys=None):
    """A path: pointing at a non-existent subdir warns and skips, doesn't crash."""
    work = tmp_path / "work"
    work.mkdir()
    sources_dir = work / "sources"
    repo = sources_dir / "fakesrc"
    repo.mkdir(parents=True)
    (repo / "actual.kql").write_text(
        "// T1059\nDeviceProcessEvents | take 1\n"
    )

    cfg = work / "sources.yaml"
    cfg.write_text(
        "sources:\n"
        "  - name: fakesrc\n"
        "    url: https://example.com/x.git\n"
        "    branch: main\n"
        "    parser: kql_file\n"
        "    path: does/not/exist\n"
    )

    out_dir = work / "detections"
    rc = sync_main([
        "--config", str(cfg),
        "--sources-dir", str(sources_dir),
        "--out", str(out_dir),
        "--no-pull",
    ])
    # Source skipped, but the run itself should still succeed.
    assert rc == 0, f"exit code {rc}"
    assert not list((out_dir / "Execution").glob("fakesrc__*.kql"))
    print("✓ missing path: subdir warns and skips without aborting the run")


def main():
    print("Running parser tests…\n")
    test_technique_map_no_duplicates_lost()
    test_subtechnique_resolves_to_parent_tactics()

    with tempfile.TemporaryDirectory() as td:
        test_bertjanp_style_markdown(Path(td))
    test_defender_section_does_not_leak_into_sentinel_block()
    test_markdown_technique_extraction_prefers_metadata_over_references()
    with tempfile.TemporaryDirectory() as td:
        test_tactic_inferred_from_markdown_folder_when_technique_missing(Path(td))
    test_tactics_from_relpath_normalizes_folder_names()
    with tempfile.TemporaryDirectory() as td:
        test_falconfriday_style_filename_technique(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_slimkql_style_raw_kql(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_slimkql_rejects_non_kql_files(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_hearth_hypothesis_creates_stub(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_hearth_with_embedded_kql_uses_it(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_hearth_skips_templates(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_hearth_skips_non_hunt_directories(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_sentinel_yaml_hunting_rule(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_sentinel_yaml_uses_tactic_when_technique_missing(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_prepare_output_dir_refuses_unexpected_contents(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_prepare_output_dir_refuses_unexpected_nested_contents(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_prepare_output_dir_allows_marked_generated_tree(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_full_end_to_end_run(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_load_sources_parses_path_field(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_path_scopes_scan_to_subdir(Path(td))
    with tempfile.TemporaryDirectory() as td:
        test_path_missing_subdir_skips_source(Path(td))

    print("\nAll tests passed.")


if __name__ == "__main__":
    main()
