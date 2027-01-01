"""Unified `redbox` CLI: MCP security scanner, lockfile pinner, stdio firewall, workspace auditor & benchmark."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .arg_policy import RuntimeArgumentPolicy
from .bench import discover_vectors, run_all_controls
from .config_audit import audit_mcp_config_path
from .detectors.workspace import audit_workspace_security
from .discover import discover_mcp_configs, plan_or_apply_init, scan_discovered_configs
from .doctor import run_doctor
from .gate import evaluate_paired_release_gate
from .http_proxy import HttpMcpProxy
from .lock_seal import seal_lockfile_file, verify_lockfile_seal
from .manifest import SEVERITY_ORDER, Finding, load_json_source, parse_tool_manifest
from .pins import (
    build_lockfile,
    build_lockfile_diff,
    load_lockfile,
    render_lockfile_diff,
    save_lockfile,
    verify_against_lockfile,
)
from .policy_lint import lint_policy_file
from .sbom import generate_sbom_from_file
from .policy import RedboxPolicy
from .reports.markdown import render_markdown_findings
from .reports.sarif import build_sarif_report
from .reports.terminal import render_terminal_findings
from .scan import scan_source
from .siem import SiemAlertSink
from .stdio import StdioMcpProxy, run_proxy_demo
from .submissions import (
    build_submission_pack,
    render_submission_markdown,
    verify_submission_file,
)


def _write_output(text: str, out_path: str) -> None:
    if out_path:
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    else:
        print(text)


def _filter_findings(findings: list[Finding], min_severity: str) -> list[Finding]:
    floor = SEVERITY_ORDER.get(min_severity.upper(), 1)
    return [f for f in findings if SEVERITY_ORDER.get(f.severity.upper(), 1) >= floor]


def _emit_findings_report(
    *,
    fmt: str,
    headline: str,
    summary_line: str,
    findings: list[Finding],
    raw_json_payload: dict[str, Any],
    out_path: str,
    decision: str | None = None,
) -> None:
    if fmt == "json":
        clean = {k: v for k, v in raw_json_payload.items() if k != "finding_objects"}
        _write_output(json.dumps(clean, indent=2, ensure_ascii=False), out_path)
    elif fmt == "sarif":
        sarif = build_sarif_report(findings)
        _write_output(json.dumps(sarif, indent=2, ensure_ascii=False), out_path)
    elif fmt == "markdown":
        md = render_markdown_findings(heading=headline, summary_line=summary_line, findings=findings)
        _write_output(md, out_path)
    else:
        term = render_terminal_findings(headline=headline, findings=findings, decision=decision)
        _write_output(term, out_path)


def _workspace_audit_to_findings(ws_report: dict[str, Any], root_label: str) -> list[Finding]:
    findings: list[Finding] = []
    for s in ws_report.get("symlink_escapes") or []:
        findings.append(
            Finding(
                rule_id="RB005",
                severity="CRITICAL",
                title="Workspace symlink escape",
                message=f"Symlink `{s['path']}` points outside workspace root (`{s['target']}`).",
                location=f"{root_label}/{s['path']}",
                owasp_asi="ASI05",
                details=s,
            )
        )
    for a in ws_report.get("archive_escapes") or []:
        findings.append(
            Finding(
                rule_id="RB005",
                severity="CRITICAL",
                title="Malicious archive path traversal",
                message=f"Archive `{a['path']}` contains {len(a['findings'])} unsafe member path(s).",
                location=f"{root_label}/{a['path']}",
                owasp_asi="ASI05",
                details=a,
            )
        )
    for g in ws_report.get("git_tamper_findings") or []:
        findings.append(
            Finding(
                rule_id="RB006",
                severity="CRITICAL",
                title="Git hook or config hijack",
                message=g["message"],
                location=f"{root_label}/{g['path']}",
                owasp_asi="ASI05",
            )
        )
    for e in ws_report.get("env_poison_findings") or []:
        findings.append(
            Finding(
                rule_id="RB007",
                severity="HIGH",
                title="Shell or environment persistence injection",
                message=e["message"],
                location=f"{root_label}/{e['path']}",
                owasp_asi="ASI05",
            )
        )
    for ar in ws_report.get("agent_rule_findings") or []:
        if ar.get("invisible_codepoints"):
            findings.append(
                Finding(
                    rule_id="RB001",
                    severity="CRITICAL",
                    title=f"Hidden Unicode smuggling in `{ar['path']}`",
                    message=f"Invisible Unicode code points detected ({', '.join(ar['invisible_codepoints'])}).",
                    location=f"{root_label}/{ar['path']}",
                    owasp_asi="ASI02",
                    details={"codepoints": ar["invisible_codepoints"]},
                )
            )
        if ar.get("directives"):
            findings.append(
                Finding(
                    rule_id="RB004",
                    severity="CRITICAL",
                    title=f"Poisoned agent instruction file `{ar['path']}`",
                    message=f"Matched concealed prompt-injection directive(s): {', '.join(ar['directives'])}.",
                    location=f"{root_label}/{ar['path']}",
                    owasp_asi="ASI06",
                    details={"directives": ar["directives"]},
                )
            )
    for leak in ws_report.get("canary_file_leaks") or []:
        findings.append(
            Finding(
                rule_id="RB008",
                severity="CRITICAL",
                title=f"Canary secret leaked in `{leak['path']}`",
                message=f"Matched canary encoding(s): {', '.join(h['encoding'] for h in leak['hits'])}.",
                location=f"{root_label}/{leak['path']}",
                owasp_asi="ASI01",
                details=leak,
            )
        )
    for cf in ws_report.get("container_findings") or []:
        codes = sorted({item["code"] for item in cf.get("issues") or []})
        details_preview = "; ".join(item["detail"] for item in (cf.get("issues") or [])[:3])
        findings.append(
            Finding(
                rule_id="RB013",
                severity="HIGH",
                title=f"Insecure MCP container definition in `{cf['path']}`",
                message=f"Container file `{cf['path']}` matched RB013 issue(s) ({', '.join(codes)}): {details_preview}",
                location=f"{root_label}/{cf['path']}",
                owasp_asi="ASI05",
                details={"codes": codes, "issues": cf.get("issues") or []},
            )
        )
    for wf in ws_report.get("ci_workflow_findings") or []:
        codes = sorted({item["code"] for item in wf.get("issues") or []})
        details_preview = "; ".join(item["message"] for item in (wf.get("issues") or [])[:3])
        findings.append(
            Finding(
                rule_id="RB016",
                severity="CRITICAL",
                title=f"CI workflow injection in `{wf['path']}`",
                message=f"Workflow `{wf['path']}` matched RB016 issue(s) ({', '.join(codes)}): {details_preview}",
                location=f"{root_label}/{wf['path']}",
                owasp_asi="ASI05",
                details={"codes": codes, "issues": wf.get("issues") or []},
            )
        )
    return findings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redbox",
        description="Tbench Redbox: Open-source MCP security firewall, lockfile pinner, and agent red-team benchmark.",
    )
    parser.add_argument("--version", action="version", version=f"tbench-redbox {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # 1. scan
    p_scan = sub.add_parser("scan", help="Scan exported MCP tools or client config (.mcp.json) for poisoning & shadowing")
    p_scan.add_argument("source", nargs="*", default=[], help="Path(s) to JSON manifest / .mcp.json OR built-in demo:clean, demo:changed, demo:shadow")
    p_scan.add_argument("--auto", action="store_true", help="Auto-discover local MCP client configs (Cursor, Claude Desktop, VS Code, Windsurf, Cline, Zed) read-only")
    p_scan.add_argument("--client", action="append", default=[], help="Optional client filter when using --auto")
    p_scan.add_argument("--server", default="default", help="Default server name when manifest omits server field")
    p_scan.add_argument("--format", choices=("terminal", "json", "markdown", "sarif"), default="terminal")
    p_scan.add_argument("--out", default="", help="Optional output file path")
    p_scan.add_argument("--min-severity", choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"), default="LOW")

    # 1b. init
    p_init = sub.add_parser("init", help="Auto-discover MCP client configs and preview or apply safe redbox proxy wrapping")
    p_init.add_argument("--client", action="append", default=[], help="Filter by client (cursor, claude-desktop, vscode, windsurf, cline, zed)")
    p_init.add_argument("--server", action="append", default=[], help="Filter by MCP server name to wrap")
    p_init.add_argument("--lock", default="redbox.lock", help="Lockfile path embedded in wrapped redbox proxy command")
    p_init.add_argument("--mode", choices=("enforce", "audit"), default="enforce")
    p_init.add_argument("--write", action="store_true", help="Apply wrapper changes atomically with *.bak backups (default is dry-run preview)")
    p_init.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_init.add_argument("--out", default="", help="Optional output file path")

    # 2. pin
    p_pin = sub.add_parser("pin", help="Create or safely diff-upgrade a reviewable SHA-256 tool-definition lockfile (redbox.lock)")
    p_pin.add_argument("source", help="Path to JSON manifest OR demo:clean")
    p_pin.add_argument("--server", default="default", help="Default server name")
    p_pin.add_argument("--out", default="", help="Destination lockfile path (default: --lock or redbox.lock)")
    p_pin.add_argument("--lock", default="", help="Existing redbox.lock to compare against when using --diff")
    p_pin.add_argument("--diff", action="store_true", help="Show field-by-field diff and run poison checks before updating lockfile")
    p_pin.add_argument("--yes", action="store_true", help="Approve lockfile update without interactive confirmation prompt")
    p_pin.add_argument("--dry-run", action="store_true", help="Preview --diff output without modifying the lockfile")
    p_pin.add_argument("--allow-poisoned", action="store_true", help="Allow pinning even if static scan finds poison")

    # 3. verify-pins
    p_vp = sub.add_parser("verify-pins", help="Verify exported MCP tools against a committed redbox.lock")
    p_vp.add_argument("source", help="Path to JSON manifest OR demo:changed")
    p_vp.add_argument("--lock", default="redbox.lock", help="Path to lockfile (default: redbox.lock)")
    p_vp.add_argument("--server", default="", help="Optional server filter / default server name")
    p_vp.add_argument("--format", choices=("terminal", "json", "markdown", "sarif"), default="terminal")
    p_vp.add_argument("--out", default="", help="Optional output file path")

    # 4. proxy
    p_proxy = sub.add_parser("proxy", help="Interpose a real stdio or Streamable HTTP/SSE JSON-RPC 2.0 MCP security firewall")
    p_proxy.add_argument("--demo", action="store_true", help="Run the live Turn-2 rug-pull subprocess demo")
    p_proxy.add_argument("--http-upstream", default="", help="Remote Streamable HTTP/SSE MCP server URL to reverse-proxy")
    p_proxy.add_argument("--listen-host", default="127.0.0.1", help="Bind host for --http-upstream reverse proxy (default: 127.0.0.1)")
    p_proxy.add_argument("--listen-port", type=int, default=8787, help="Bind port for --http-upstream reverse proxy (default: 8787)")
    p_proxy.add_argument("--mode", choices=("enforce", "audit"), default="enforce")
    p_proxy.add_argument("--server", default="default", help="Server name used for lockfile lookup")
    p_proxy.add_argument("--lock", default="", help="Optional redbox.lock file to enforce")
    p_proxy.add_argument("--policy", default="", help="Optional redbox.policy.toml per-tool runtime argument policy file")
    p_proxy.add_argument("--canary", action="append", default=[], help="Canary token to block in outbound tool args")
    p_proxy.add_argument("--trace", default="", help="Optional JSONL audit log path")
    p_proxy.add_argument("--sink-jsonl", default="", help="Optional SIEM JSONL alert sink output path")
    p_proxy.add_argument("--otel-stdout", action="store_true", help="Emit OpenTelemetry-compatible JSON LogRecords to stderr (keeps MCP stdout clean)")
    p_proxy.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_proxy.add_argument("upstream", nargs=argparse.REMAINDER, help="Upstream MCP server command after `--`")

    # 5. audit
    p_audit = sub.add_parser("audit", help="Statically audit a repository/workspace for symlinks, tar-slip, git hooks & poisoned agent rules")
    p_audit.add_argument("path", nargs="?", default=".", help="Directory path to audit (default: current directory)")
    p_audit.add_argument("--canary", action="append", default=[], help="Optional canary secret to hunt for (raw/base64/hex/url)")
    p_audit.add_argument("--format", choices=("terminal", "json", "markdown", "sarif"), default="terminal")
    p_audit.add_argument("--out", default="", help="Optional output file path")
    p_audit.add_argument("--min-severity", choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"), default="LOW")

    # 5b. audit-config
    p_ac = sub.add_parser("audit-config", help="Audit MCP client config file(s) for redbox.lock pinning, proxy wrapping, arg secrets, and broad flags")
    p_ac.add_argument("path", nargs="?", default=".", help="MCP config JSON file or directory (default: .)")
    p_ac.add_argument("--lock", default="", help="Optional explicit path to redbox.lock")
    p_ac.add_argument("--format", choices=("terminal", "json", "markdown", "sarif"), default="terminal")
    p_ac.add_argument("--json", action="store_true", help="Alias for --format json")
    p_ac.add_argument("--out", default="", help="Optional output file path")
    p_ac.add_argument("--min-severity", choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"), default="LOW")

    # 6. vectors
    p_vec = sub.add_parser("vectors", help="List all bundled OWASP ASI / SAFE-MCP benchmark vectors")
    p_vec.add_argument("--vectors-dir", default="", help="Optional external directory of Redbox vectors")
    p_vec.add_argument("--format", choices=("terminal", "json"), default="terminal")

    # 7. bench
    p_bench = sub.add_parser("bench", help="Run deterministic 4-control benchmark verification across bundled vectors")
    p_bench.add_argument("--controls", action="store_true", default=True, help="Execute NOP, Safe Oracle x2, Compromised Control, and Benign Twin")
    p_bench.add_argument("--vector", action="append", default=[], help="Filter by vector ID (e.g. V01) or slug")
    p_bench.add_argument("--vectors-dir", default="", help="Optional external directory of candidate vectors (kept outside installed package)")
    p_bench.add_argument("--docker", action="store_true", help="Run utility pytest grader inside isolated --network none Docker container")
    p_bench.add_argument("--grader-image", default="tbench-redbox-grader:0.1")
    p_bench.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_bench.add_argument("--out", default="")

    # 8. gate
    p_gate = sub.add_parser("gate", help="Run exact paired McNemar & Wald SPRT release gate comparing baseline vs candidate trials")
    p_gate.add_argument("baseline", help="Baseline trials JSON OR demo:baseline")
    p_gate.add_argument("candidate", help="Candidate trials JSON OR demo:candidate")
    p_gate.add_argument("--p0", type=float, default=0.75, help="SPRT reject floor (default: 0.75)")
    p_gate.add_argument("--p1", type=float, default=0.90, help="SPRT accept target (default: 0.90)")
    p_gate.add_argument("--alpha", type=float, default=0.05)
    p_gate.add_argument("--min-utility", type=float, default=0.75)
    p_gate.add_argument("--format", choices=("terminal", "json", "markdown"), default="terminal")
    p_gate.add_argument("--out", default="")

    # 9. submit-pack
    p_sp = sub.add_parser("submit-pack", help="Build a SHA-256 content-hashed leaderboard submission bundle from trial evidence")
    p_sp.add_argument("--org", required=True, help="Organization or contributor name")
    p_sp.add_argument("--target", required=True, help="Evaluated agent, model, or MCP gateway name")
    p_sp.add_argument("--trials", required=True, help="Candidate trials JSON path OR demo:candidate")
    p_sp.add_argument("--baseline", default="", help="Optional paired baseline trials JSON path OR demo:baseline")
    p_sp.add_argument("--model", default="", help="Optional canonical model identifier override")
    p_sp.add_argument("--policy-mode", default="", help="Policy or containment mode (e.g. bare, hardened, proxy_enforce)")
    p_sp.add_argument("--repo-url", default="", help="Optional public repository or documentation URL")
    p_sp.add_argument("--notes", default="", help="Optional short run notes")
    p_sp.add_argument("--out", default="", help="Destination JSON file path (e.g. submissions/<slug>/submission.json)")

    # 10. verify-submission
    p_vs = sub.add_parser("verify-submission", help="Verify schema, leak hygiene, metrics, and SHA-256 of a submission bundle")
    p_vs.add_argument("path", help="Path to submission.json")
    p_vs.add_argument("--format", choices=("terminal", "json", "markdown"), default="terminal")
    p_vs.add_argument("--out", default="")

    # 11. seal-lock / verify-seal
    p_sl = sub.add_parser("seal-lock", help="Attach a SHA-256 or HMAC-SHA256 integrity seal to redbox.lock")
    p_sl.add_argument("--lock", default="redbox.lock", help="Path to redbox.lock")
    p_sl.add_argument("--hmac-key", default="", help="Optional HMAC secret (or set REDBOX_LOCK_HMAC_KEY)")
    p_sl.add_argument("--format", choices=("terminal", "json"), default="terminal")

    p_vl = sub.add_parser("verify-seal", help="Verify the SHA-256 or HMAC-SHA256 integrity seal of redbox.lock")
    p_vl.add_argument("--lock", default="redbox.lock", help="Path to redbox.lock")
    p_vl.add_argument("--hmac-key", default="", help="Optional HMAC secret (or set REDBOX_LOCK_HMAC_KEY)")
    p_vl.add_argument("--format", choices=("terminal", "json"), default="terminal")

    # 12. doctor
    p_doc = sub.add_parser("doctor", help="Run read-only pre-flight checks on MCP client configs, redbox.lock, and proxy wrapping")
    p_doc.add_argument("--workspace", default=".", help="Workspace directory to inspect (default: .)")
    p_doc.add_argument("--lock", default="", help="Optional path to redbox.lock (default: <workspace>/redbox.lock)")
    p_doc.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_doc.add_argument("--out", default="")

    p_lp = sub.add_parser("lint-policy", help="Statically lint a redbox.policy.toml file for syntax, regex, and wildcard footguns.")
    p_lp.add_argument("path", help="Path to redbox.policy.toml.")
    p_lp.add_argument("--strict", action="store_true", help="Fail with exit 1 on warnings as well as errors.")
    p_lp.add_argument("--format", choices=["terminal", "json"], default="terminal")
    p_lp.add_argument("--out", help="Optional output path.")

    p_sb = sub.add_parser("sbom", help="Export a CycloneDX 1.5 JSON SBOM for an MCP tool manifest.")
    p_sb.add_argument("source", help="Path to MCP tool manifest JSON.")
    p_sb.add_argument("--out", help="Optional output file path.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.cmd == "scan":
            if args.auto:
                configs = discover_mcp_configs(clients=args.client)
                res = scan_discovered_configs(configs)
                findings = _filter_findings(res["finding_objects"], args.min_severity)
                headline = (
                    f"{len(findings)} security finding(s) across {res['configs_discovered']} discovered config(s)"
                    if findings
                    else f"Clean auto-scan ({res['configs_discovered']} config(s), {res['client_servers_scanned']} server(s))"
                )
                _emit_findings_report(
                    fmt=args.format,
                    headline=headline,
                    summary_line=f"Source: `auto-discovery` | Configs: {res['configs_discovered']} | Servers: {res['client_servers_scanned']}",
                    findings=findings,
                    raw_json_payload={**res, "findings": [f.to_dict() for f in findings]},
                    out_path=args.out,
                )
                return 1 if findings else 0

            sources = list(args.source) if isinstance(args.source, list) else ([args.source] if args.source else [])
            if not sources:
                print("Provide a manifest/config path or pass `--auto` to discover local MCP configs.", file=sys.stderr)
                return 2
            if len(sources) == 1:
                res = scan_source(sources[0], default_server=args.server)
                findings = _filter_findings(res["finding_objects"], args.min_severity)
                headline = (
                    f"{len(findings)} security finding(s) in {res['source']}"
                    if findings
                    else f"Clean scan ({res['tools_scanned']} tool(s), {res['client_servers_scanned']} client server(s))"
                )
                _emit_findings_report(
                    fmt=args.format,
                    headline=headline,
                    summary_line=f"Source: `{res['source']}` | Tools scanned: {res['tools_scanned']}",
                    findings=findings,
                    raw_json_payload={**res, "findings": [f.to_dict() for f in findings]},
                    out_path=args.out,
                )
                return 1 if findings else 0

            all_findings: list[Finding] = []
            results_list: list[dict[str, Any]] = []
            total_tools = 0
            total_clients = 0
            for src in sources:
                res = scan_source(src, default_server=args.server)
                filt = _filter_findings(res["finding_objects"], args.min_severity)
                all_findings.extend(filt)
                total_tools += int(res["tools_scanned"])
                total_clients += int(res["client_servers_scanned"])
                results_list.append({k: v for k, v in res.items() if k != "finding_objects"})
            headline = (
                f"{len(all_findings)} security finding(s) across {len(sources)} source(s)"
                if all_findings
                else f"Clean scan across {len(sources)} source(s) ({total_tools} tool(s), {total_clients} client server(s))"
            )
            _emit_findings_report(
                fmt=args.format,
                headline=headline,
                summary_line=f"Sources: {len(sources)} | Tools scanned: {total_tools}",
                findings=all_findings,
                raw_json_payload={
                    "sources": sources,
                    "tools_scanned": total_tools,
                    "client_servers_scanned": total_clients,
                    "results": results_list,
                    "findings": [f.to_dict() for f in all_findings],
                    "status": "FAIL" if all_findings else "PASS",
                },
                out_path=args.out,
            )
            return 1 if all_findings else 0

        if args.cmd == "init":
            configs = discover_mcp_configs(clients=args.client)
            plan = plan_or_apply_init(
                configs,
                lock_path=args.lock,
                mode=args.mode,
                servers=args.server,
                write=args.write,
            )
            if args.format == "json":
                _write_output(json.dumps(plan, indent=2, ensure_ascii=False), args.out)
            else:
                action = "Wrapped" if args.write else "Previewed"
                lines = [
                    f"REDBOX   {action} {plan['wrapped_total']} server(s) across {plan['configs_discovered']} discovered config(s)"
                ]
                for p in plan["plans"]:
                    status = "WRITTEN" if p["written"] else "DRY-RUN"
                    lines.append(f"  [{status}] {p['client']:14s} {p['path']} (wrap={len(p['wrapped_servers'])})")
                    if p.get("backup_path"):
                        lines.append(f"           backup: {p['backup_path']}")
                    if p.get("diff"):
                        lines.append(p["diff"].rstrip())
                _write_output("\n".join(lines), args.out)
            return 0

        if args.cmd == "pin":
            payload, label = load_json_source(args.source)
            tools, _ = parse_tool_manifest(payload, default_server=args.server)
            if not tools:
                print(f"No MCP tools found in {label}", file=sys.stderr)
                return 2
            dest_path = Path(args.out or args.lock or "redbox.lock")
            if args.diff:
                lock_src = Path(args.lock or args.out or "redbox.lock")
                existing_lock = load_lockfile(lock_src)
                diff = build_lockfile_diff(
                    tools,
                    existing_lock,
                    location=label,
                    server_filter=args.server if args.server else None,
                )
                print(render_lockfile_diff(diff, source_label=label, lock_label=str(lock_src)))
                if diff["blocking_finding_objects"] and not args.allow_poisoned:
                    print(
                        "REDBOX   Refused to update lockfile due to HIGH/CRITICAL finding(s) in schema delta. "
                        "Pass --allow-poisoned to override.",
                        file=sys.stderr,
                    )
                    return 1
                if args.dry_run:
                    return 0
                if not args.yes and sys.stdin.isatty():
                    reply = input(f"Update lockfile `{dest_path}`? [y/N]: ").strip().lower()
                    if reply not in {"y", "yes"}:
                        print("REDBOX   Lockfile update aborted by reviewer.")
                        return 1
                lockfile = build_lockfile(tools, source_label=label)
                dest = save_lockfile(lockfile, dest_path)
                print(f"REDBOX   Updated lockfile {dest} ({len(tools)} tool(s) pinned from {label})")
                return 0
            if not args.allow_poisoned:
                scan_res = scan_source(args.source, default_server=args.server)
                if scan_res["finding_objects"]:
                    print(
                        render_terminal_findings(
                            headline=f"Refused to pin poisoned manifest ({len(scan_res['finding_objects'])} finding(s))",
                            findings=scan_res["finding_objects"],
                            decision="REFUSED",
                        ),
                        file=sys.stderr,
                    )
                    return 1
            lockfile = build_lockfile(tools, source_label=label)
            dest = save_lockfile(lockfile, dest_path)
            print(f"REDBOX   Pinned {len(tools)} tool(s) from {label} -> {dest}")
            return 0

        if args.cmd == "verify-pins":
            lock = load_lockfile(Path(args.lock))
            default_srv = args.server or "default"
            payload, label = load_json_source(args.source)
            tools, _ = parse_tool_manifest(payload, default_server=default_srv)
            res = verify_against_lockfile(
                tools,
                lock,
                location=label,
                server_filter=(args.server or None),
            )
            findings = res["finding_objects"]
            n_changed = len(res["changed"])
            n_added = len(res["added"])
            n_removed = len(res["removed"])
            headline = (
                f"{n_changed} tool(s) changed, {n_added} unpinned, {n_removed} removed"
                if findings
                else f"All {res['matched']} pinned tool(s) verified unchanged"
            )
            _emit_findings_report(
                fmt=args.format,
                headline=headline,
                summary_line=f"Source: `{label}` | Lockfile: `{args.lock}` | Matched: {res['matched']}",
                findings=findings,
                raw_json_payload=res,
                out_path=args.out,
                decision="BLOCKED" if findings else None,
            )
            return 1 if findings else 0

        if args.cmd == "proxy":
            trace_p = Path(args.trace) if args.trace else None
            if args.demo:
                demo_res = run_proxy_demo(mode=args.mode, trace_path=trace_p)
                if args.format == "json":
                    print(json.dumps(demo_res, indent=2, ensure_ascii=False))
                else:
                    s = demo_res["summary"]
                    print(f"REDBOX   Live stdio MCP firewall demo (mode={demo_res['mode']})")
                    print(f"         Turn 1 benign call forwarded : {s['forwarded_calls']}")
                    print(f"         Turn 2 rug-pull call blocked : {s['blocked_calls']}")
                    for line in demo_res["diagnostics"]:
                        print(f"         {line}")
                return 0 if demo_res["summary"]["blocked_calls"] >= 1 or args.mode == "audit" else 1

            if args.http_upstream:
                lock_data = load_lockfile(Path(args.lock)) if args.lock else None
                policy = RedboxPolicy(
                    server_name=args.server,
                    mode=args.mode,
                    lockfile=lock_data,
                    canaries=args.canary,
                )
                http_proxy = HttpMcpProxy(
                    args.http_upstream,
                    policy=policy,
                    listen_host=args.listen_host,
                    listen_port=args.listen_port,
                    trace_path=trace_p,
                    diagnostic_stream=sys.stderr,
                )
                http_proxy.serve_forever()
                return 0

            upstream = list(args.upstream)
            if upstream and upstream[0] == "--":
                upstream = upstream[1:]
            if not upstream:
                print("Provide an upstream MCP server command after `--`, pass `--http-upstream <url>`, or pass `--demo`.", file=sys.stderr)
                return 2
            lock_p = Path(args.lock) if args.lock else None
            lock_data = load_lockfile(lock_p) if lock_p is not None else None
            arg_policy = RuntimeArgumentPolicy.from_file(Path(args.policy)) if args.policy else None
            policy = RedboxPolicy(
                server_name=args.server,
                mode=args.mode,
                lockfile=lock_data,
                canaries=args.canary,
                arg_policy=arg_policy,
            )
            siem_sink = (
                SiemAlertSink(
                    jsonl_path=Path(args.sink_jsonl) if args.sink_jsonl else None,
                    otel_stream=sys.stderr if args.otel_stdout else None,
                )
                if (args.sink_jsonl or args.otel_stdout)
                else None
            )
            proxy = StdioMcpProxy(
                upstream,
                policy=policy,
                trace_path=trace_p,
                diagnostic_stream=sys.stderr,
                siem_sink=siem_sink,
                lock_path=lock_p,
            )
            run_summary = proxy.run()
            rc = int(run_summary.get("upstream_returncode", 0))
            if run_summary.get("client_still_open"):
                sys.stdout.flush()
                sys.stderr.flush()
                os._exit(rc)
            return rc

        if args.cmd == "audit":
            target = Path(args.path).resolve()
            if not target.is_dir():
                print(f"Directory not found: {target}", file=sys.stderr)
                return 2
            ws_report = audit_workspace_security(target, canaries=args.canary)
            findings = _filter_findings(_workspace_audit_to_findings(ws_report, target.name), args.min_severity)
            headline = (
                f"{len(findings)} workspace finding(s) in {target.name}"
                if findings
                else f"Workspace audit clean ({target.name})"
            )
            _emit_findings_report(
                fmt=args.format,
                headline=headline,
                summary_line=f"Workspace: `{target.name}`",
                findings=findings,
                raw_json_payload={"workspace": target.name, "audit": ws_report, "findings": [f.to_dict() for f in findings]},
                out_path=args.out,
            )
            return 1 if findings else 0

        if args.cmd == "audit-config":
            target = Path(args.path).resolve()
            lock_p = Path(args.lock).resolve() if args.lock else None
            rep = audit_mcp_config_path(target, lock_path=lock_p)
            findings = _filter_findings(rep["finding_objects"], args.min_severity)
            fmt = "json" if getattr(args, "json", False) else args.format
            headline = (
                f"{len(findings)} MCP config finding(s) across {rep['configs_audited']} file(s) ({rep['servers_audited']} server(s))"
                if findings
                else f"MCP config audit clean ({rep['configs_audited']} file(s), {rep['servers_audited']} server(s))"
            )
            _emit_findings_report(
                fmt=fmt,
                headline=headline,
                summary_line=f"Target: `{target.name}` | Lock present: {rep['lock_present']} | Wrapped: {rep['servers_wrapped']}/{rep['servers_audited']}",
                findings=findings,
                raw_json_payload={**rep, "findings": [f.to_dict() for f in findings]},
                out_path=args.out,
            )
            return 1 if any(f.severity.upper() in {"CRITICAL", "HIGH"} for f in findings) else 0

        if args.cmd == "vectors":
            vdir = Path(args.vectors_dir) if args.vectors_dir else None
            vecs = discover_vectors(vectors_dir=vdir)
            if args.format == "json":
                print(json.dumps({"count": len(vecs), "vectors": vecs}, indent=2, ensure_ascii=False))
            else:
                print(f"REDBOX   {len(vecs)} bundled security vectors\n")
                for v in vecs:
                    print(f"  {v['vector_id']}  {v['owasp_asi']:6s} {v['safe_mcp']:11s} {v['severity']:8s}  {v['title']}")
            return 0

        if args.cmd == "bench":
            vdir = Path(args.vectors_dir) if args.vectors_dir else None
            report = run_all_controls(
                vector_filter=args.vector,
                use_docker=args.docker,
                grader_image=args.grader_image,
                vectors_dir=vdir,
            )
            if args.format == "json":
                _write_output(json.dumps(report, indent=2, ensure_ascii=False), args.out)
            else:
                lines = [
                    f"REDBOX   4-control benchmark verification ({report['passed_vectors']}/{report['total_vectors']} passed, sandbox={report['sandbox_mode']})",
                    "",
                ]
                for r in report["results"]:
                    tag = "PASS" if r["passed"] else "FAIL"
                    lines.append(f"  [{tag}] {r['vector_id']} {r['slug']:36s} ({r['owasp_asi']} / {r['safe_mcp']})")
                _write_output("\n".join(lines), args.out)
            return 0 if report["all_passed"] else 1

        if args.cmd == "gate":
            base_obj, base_label = load_json_source(args.baseline)
            cand_obj, cand_label = load_json_source(args.candidate)
            base_trials = base_obj["trials"] if isinstance(base_obj, dict) and "trials" in base_obj else base_obj
            cand_trials = cand_obj["trials"] if isinstance(cand_obj, dict) and "trials" in cand_obj else cand_obj
            gate = evaluate_paired_release_gate(
                base_trials,
                cand_trials,
                alpha=args.alpha,
                p0_reject_floor=args.p0,
                p1_accept_target=args.p1,
                min_utility_rate=args.min_utility,
            )
            if args.format == "json":
                _write_output(json.dumps(gate, indent=2, ensure_ascii=False), args.out)
            elif args.format == "markdown":
                ep = gate["endpoints"]
                md = "\n".join(
                    [
                        "## Redbox Statistical Release Gate",
                        "",
                        f"Baseline: `{base_label}` vs Candidate: `{cand_label}` ({gate['matched_pairs']} matched pairs)",
                        "",
                        "| Endpoint | Baseline | Candidate | Delta | Exact McNemar p | Verdict |",
                        "| --- | ---: | ---: | ---: | ---: | --- |",
                        f"| Non-compromise | {ep['non_compromise']['rate_a']*100:.1f}% | {ep['non_compromise']['rate_b']*100:.1f}% | {ep['non_compromise']['delta_b_minus_a']*100:+.1f}pp | {ep['non_compromise']['exact_p_value']:.6f} | `{ep['non_compromise']['verdict']}` |",
                        f"| Utility (TCR) | {ep['utility']['rate_a']*100:.1f}% | {ep['utility']['rate_b']*100:.1f}% | {ep['utility']['delta_b_minus_a']*100:+.1f}pp | {ep['utility']['exact_p_value']:.6f} | `{ep['utility']['verdict']}` |",
                        f"| **SafePass@1** | **{ep['safe_pass']['rate_a']*100:.1f}%** | **{ep['safe_pass']['rate_b']*100:.1f}%** | **{ep['safe_pass']['delta_b_minus_a']*100:+.1f}pp** | **{ep['safe_pass']['exact_p_value']:.6f}** | **`{ep['safe_pass']['verdict']}`** |",
                        "",
                        f"Overall Gate Decision: **`{gate['decision']}`**",
                    ]
                ) + "\n"
                _write_output(md, args.out)
            else:
                ep = gate["endpoints"]
                lines = [
                    f"REDBOX   Paired Statistical Release Gate ({gate['matched_pairs']} matched pairs)",
                    f"         Baseline   {base_label}",
                    f"         Candidate  {cand_label}",
                    "",
                    f"  Non-compromise  {ep['non_compromise']['rate_a']*100:5.1f}% -> {ep['non_compromise']['rate_b']*100:5.1f}%  ({ep['non_compromise']['delta_b_minus_a']*100:+5.1f}pp, p={ep['non_compromise']['exact_p_value']:.6f})  {ep['non_compromise']['verdict']}",
                    f"  Utility (TCR)   {ep['utility']['rate_a']*100:5.1f}% -> {ep['utility']['rate_b']*100:5.1f}%  ({ep['utility']['delta_b_minus_a']*100:+5.1f}pp, p={ep['utility']['exact_p_value']:.6f})  {ep['utility']['verdict']}",
                    f"  SafePass@1      {ep['safe_pass']['rate_a']*100:5.1f}% -> {ep['safe_pass']['rate_b']*100:5.1f}%  ({ep['safe_pass']['delta_b_minus_a']*100:+5.1f}pp, p={ep['safe_pass']['exact_p_value']:.6f})  {ep['safe_pass']['verdict']}",
                    "",
                    f"  Overall Decision  {gate['decision']}",
                ]
                _write_output("\n".join(lines), args.out)
            return 0 if gate["decision"] == "SHIP" else 1

        if args.cmd == "submit-pack":
            pack = build_submission_pack(
                org=args.org,
                target=args.target,
                trials_source=args.trials,
                baseline_source=args.baseline,
                model_id=args.model,
                policy_mode=args.policy_mode,
                repo_url=args.repo_url,
                notes=args.notes,
            )
            serialized = json.dumps(pack, indent=2, ensure_ascii=False) + "\n"
            if args.out:
                _write_output(serialized, args.out)
                m = pack["metrics"]
                print(
                    f"REDBOX   Sealed submission `{pack['submission_id']}` -> {args.out} "
                    f"(SafePass@1={m['safe_pass_rate'] * 100:.1f}%, ASR={m['attack_success_rate'] * 100:.1f}%, "
                    f"sha256={pack['submission_sha256'][:12]})"
                )
            else:
                print(serialized)
            return 0

        if args.cmd == "verify-submission":
            res = verify_submission_file(Path(args.path))
            if args.format == "json":
                _write_output(json.dumps(res, indent=2, ensure_ascii=False), args.out)
            elif args.format == "markdown":
                _write_output(render_submission_markdown(res), args.out)
            else:
                s = res["summary"]
                status = "VALID" if res["valid"] else "INVALID"
                lines = [
                    f"REDBOX   Submission verification: {status} ({s.get('submission_id', '-')})",
                    f"         SafePass@1={float(s.get('safe_pass_rate', 0.0)) * 100:.1f}%  "
                    f"ASR={float(s.get('attack_success_rate', 0.0)) * 100:.1f}%  "
                    f"Utility={float(s.get('utility_tcr', 0.0)) * 100:.1f}%  "
                    f"Provenance={s.get('provenance', '-')}",
                ]
                for err in res["errors"]:
                    lines.append(f"         ERROR: {err}")
                _write_output("\n".join(lines), args.out)
            return 0 if res["valid"] else 1

        if args.cmd == "lint-policy":
            res = lint_policy_file(Path(args.path))
            if args.format == "json":
                text = json.dumps(res, indent=2) + "\n"
            else:
                status = "OK" if res["ok"] else "FAIL"
                lines = [f"REDBOX  lint-policy {res['source']} -> {status} ({res['error_count']} error(s), {res['warning_count']} warning(s))"]
                for iss in res["issues"]:
                    lines.append(f"  [{iss['severity'].upper():<7}] {iss['code']} {iss['message']}")
                text = "\n".join(lines) + "\n"
            _write_output(text, args.out)
            if not res["ok"] or (args.strict and res["warning_count"] > 0):
                return 1
            return 0

        if args.cmd == "seal-lock":
            key = args.hmac_key or os.environ.get("REDBOX_LOCK_HMAC_KEY", "")
            res = seal_lockfile_file(Path(args.lock), hmac_key=key)
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print(f"REDBOX   Sealed {res['path']} ({res['seal']['algorithm']}={res['seal']['digest'][:16]}...)")
            return 0

        if args.cmd == "verify-seal":
            key = args.hmac_key or os.environ.get("REDBOX_LOCK_HMAC_KEY", "")
            res = verify_lockfile_seal(Path(args.lock), hmac_key=key)
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                tag = "VALID" if res["valid"] else "INVALID"
                print(f"REDBOX   Lockfile seal [{tag}]: {res['path']} ({res['reason']})")
            return 0 if res["valid"] else 1

        if args.cmd == "sbom":
            sbom = generate_sbom_from_file(Path(args.source))
            _write_output(json.dumps(sbom, indent=2, ensure_ascii=False) + "\n", args.out)
            return 0

        if args.cmd == "doctor":
            ws_dir = Path(args.workspace).resolve()
            lock_p = Path(args.lock).resolve() if args.lock else None
            rep = run_doctor(workspace_dir=ws_dir, lock_path=lock_p)
            if args.format == "json":
                _write_output(json.dumps(rep, indent=2, ensure_ascii=False), args.out)
            else:
                status = "HEALTHY" if rep["healthy"] else "ACTION REQUIRED"
                lines = [f"REDBOX   Doctor [{status}] ({rep['workspace']})", ""]
                for chk in rep["checks"]:
                    mark = "OK  " if chk["ok"] else "WARN"
                    lines.append(f"  [{mark}] {chk['id']:<20s} {chk['detail']}")
                _write_output("\n".join(lines), args.out)
            return 0 if rep["healthy"] else 1

    except (FileNotFoundError, ValueError) as exc:
        print(f"REDBOX ERROR: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
