#!/usr/bin/env python3
"""
Git Repository Activity & Velocity Analyzer
===========================================
Deep Git analytics, developer velocity, commit categories, active streak, and churn hotspots:
- Works on standalone repos, subdirectories, and Git worktrees (`--show-toplevel`)
- Tracks active days, streak metrics, and commit intent categories (feat/fix/security/docs)
- Identifies churn hotspots with bounded timeouts & `--since-days` filtering
- Enforces [REDACTED-IP] protection across commit messages and clean `--json` / `--out` exports

Keywords: git analytics, git velocity, developer productivity, code churn, repository metrics
"""

import argparse
import ipaddress
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _redact_public_ips(text: str) -> str:
    if not text:
        return text

    def _sub(match: re.Match[str]) -> str:
        tok = match.group(0)
        try:
            addr = ipaddress.IPv4Address(tok)
        except ValueError:
            return tok
        if any(addr in net for net in _PRIVATE_NETS):
            return tok
        return "[REDACTED-IP]"

    return _IPV4_RE.sub(_sub, text)


def run_git_command(args: List[str], repo_path: str, timeout: float = 15.0) -> str:
    """Execute git command with bounded timeout and return stdout."""
    res = subprocess.run(
        ["git"] + args,
        cwd=repo_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Git command failed: {_redact_public_ips(res.stderr.strip())}")
    return res.stdout


def resolve_repo_root(path_str: str) -> Path:
    """Resolve the enclosing Git top-level root (handles worktrees and subdirectories)."""
    p = Path(path_str).resolve()
    if not p.exists():
        raise FileNotFoundError(f"Not a git repository: {path_str}")
    if (p / ".git").exists():
        return p
    try:
        top = run_git_command(["rev-parse", "--show-toplevel"], str(p)).strip()
        if top:
            return Path(top).resolve()
    except Exception:
        pass
    raise FileNotFoundError(f"Not a git repository: {path_str}")


def classify_commit_subject(subject: str) -> str:
    """Classify commit intent into feat, fix, security, refactor, docs, test, or chore."""
    low = (subject or "").strip().lower()
    if re.match(r"^(feat|feature)\b", low) or "add " in low:
        return "feat"
    if re.match(r"^(fix|bugfix|hotfix)\b", low) or "fix " in low or "bug" in low:
        return "fix"
    if re.match(r"^(sec|security|harden)\b", low) or any(k in low for k in ("xss", "cve", "redact", "sanitize", "security")):
        return "security"
    if re.match(r"^(refactor|perf|clean)\b", low):
        return "refactor"
    if re.match(r"^(docs|readme)\b", low):
        return "docs"
    if re.match(r"^(test|qa|ci)\b", low):
        return "test"
    return "other"


def analyze_git_repo(
    repo_path: str,
    max_commits: int = 1000,
    since_days: Optional[int] = None,
) -> Dict[str, Any]:
    """Parse git commit log to extract velocity, streak, categories, and churn hotspots."""
    root = resolve_repo_root(repo_path)
    safe_limit = max(1, min(int(max_commits), 10000))

    git_args = [
        "log",
        f"-n{safe_limit}",
        "--format=%H%x1f%an%x1f%ad%x1f%s",
        "--date=iso-strict",
    ]
    if since_days is not None and since_days > 0:
        git_args.append(f"--since={int(since_days)} days ago")

    log_raw = run_git_command(git_args, str(root))
    if not log_raw.strip():
        return {"repo": str(root), "error": "Repository has no commits matching filters."}

    lines = log_raw.strip().splitlines()
    total_commits = len(lines)

    authors_counter: Counter[str] = Counter()
    weekday_counter: Counter[str] = Counter()
    hour_counter: Counter[int] = Counter()
    type_counter: Counter[str] = Counter()
    commit_dates_utc = set()
    timestamps: List[datetime] = []

    for line in lines:
        parts = line.split("\x1f")
        if len(parts) < 4:
            continue
        author = _redact_public_ips(parts[1].strip())
        date_str = parts[2].strip()
        subject = _redact_public_ips(parts[3].strip())
        authors_counter[author] += 1
        type_counter[classify_commit_subject(subject)] += 1
        try:
            iso_val = f"{date_str[:-1]}+00:00" if date_str.endswith("Z") else date_str
            dt = datetime.fromisoformat(iso_val)
            weekday_counter[dt.strftime("%a")] += 1
            hour_counter[dt.hour] += 1
            timestamps.append(dt)
            dt_utc = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            commit_dates_utc.add(dt_utc.date())
        except Exception:
            pass

    # Active commit streak (ending today or yesterday in UTC)
    streak = 0
    if commit_dates_utc:
        latest_day = max(commit_dates_utc)
        today_utc = datetime.now(timezone.utc).date()
        if (today_utc - latest_day).days <= 1:
            cursor = latest_day
            while cursor in commit_dates_utc:
                streak += 1
                cursor -= timedelta(days=1)

    churn_args = [
        "log",
        f"-n{min(safe_limit, 200)}",
        "--name-only",
        "--format=",
    ]
    if since_days is not None and since_days > 0:
        churn_args.append(f"--since={int(since_days)} days ago")
    churn_raw = run_git_command(churn_args, str(root))

    churn_counter: Counter[str] = Counter()
    for f in churn_raw.splitlines():
        f = f.strip()
        if f:
            churn_counter[f] += 1

    top_authors = [
        {"author": a, "commits": c, "share_pct": round((c / total_commits) * 100, 1)}
        for a, c in authors_counter.most_common(10)
    ]

    hotspots = [
        {"file": f, "modifications": c}
        for f, c in churn_counter.most_common(10)
    ]

    days_order = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    weekday_stats = {d: weekday_counter[d] for d in days_order}

    return {
        "repo": str(root),
        "analyzed_commits": total_commits,
        "unique_authors": len(authors_counter),
        "active_days": len(commit_dates_utc),
        "commit_streak_days": streak,
        "commit_types": dict(type_counter),
        "first_commit": min(timestamps).isoformat() if timestamps else None,
        "latest_commit": max(timestamps).isoformat() if timestamps else None,
        "top_authors": top_authors,
        "hotspots": hotspots,
        "by_weekday": weekday_stats,
        "by_hour": dict(sorted(hour_counter.items())),
    }


def render_ascii_bar(val: int, max_val: int, width: int = 30) -> str:
    """Render an ASCII/Unicode progress bar safely."""
    if max_val <= 0:
        return ""
    length = int((val / max_val) * width)
    return "#" * length + "-" * (width - length)


def main():
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="Git Repository Activity & Velocity Analyzer"
    )
    parser.add_argument("repo", nargs="?", default=".",
                        help="Path to Git repository (default: current directory)")
    parser.add_argument("--limit", "-n", type=int, default=1000,
                        help="Maximum number of commits to analyze (default: 1000)")
    parser.add_argument("--since-days", type=int, default=None,
                        help="Limit analysis to the last N days")
    parser.add_argument("--out", type=str, default=None,
                        help="Write JSON output to file path")
    parser.add_argument("--json", action="store_true",
                        help="Output analysis in JSON format")

    args = parser.parse_args()

    try:
        report = analyze_git_repo(args.repo, max_commits=args.limit, since_days=args.since_days)
    except Exception as e:
        print(f"[!] Error: {e}", file=sys.stderr)
        sys.exit(1)

    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return

    if "error" in report:
        print(f"[!] {report['error']}")
        return

    print("\n" + "=" * 70)
    print(f"Git Velocity & Intelligence Report: {Path(report['repo']).name}")
    print("=" * 70)
    print(
        f"  Commits: {report['analyzed_commits']:,} | Contributors: {report['unique_authors']} | "
        f"Active Days: {report['active_days']} | Streak: {report['commit_streak_days']}d"
    )
    span = (
        f"{report['first_commit'][:10]} -> {report['latest_commit'][:10]}"
        if report.get("first_commit") and report.get("latest_commit")
        else "Initial release"
    )
    print(f"  Activity Span: {span}")
    print(f"  Categories   : {report['commit_types']}")

    print("\n--- Top Contributors ---")
    print(f"{'Author':<28} | {'Commits':<8} | {'Impact'}")
    print("-" * 55)
    for a in report["top_authors"]:
        print(f"{a['author']:<28} | {a['commits']:<8} | {a['share_pct']}%")

    print("\n--- Code Churn Hotspots (Most Frequently Modified) ---")
    for h in report["hotspots"][:7]:
        print(f"  [{h['modifications']:>3} edits]  {h['file']}")

    print("\n--- Day-of-Week Commit Distribution ---")
    max_day = max(report["by_weekday"].values(), default=1) or 1
    for day, count in report["by_weekday"].items():
        bar = render_ascii_bar(count, max_day, width=25)
        print(f"  {day:<4} | {bar} {count:>3}")


if __name__ == "__main__":
    main()
