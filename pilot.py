"""Read-only PyTorch provenance pilot. Never import or execute downstream PR files."""
import functools
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote

UP = "pytorch/pytorch"
BASELINE = "0d62256a2b23365f8e1604297eb23a6545102aa8"
RULE = "COPYRIGHT.NEW_SOURCE_HEADER_REVIEW"
SHA = re.compile(r"[0-9a-f]{40}")
REGULAR = {"100644", "100755"}


class Unverified(Exception):
    pass


def pr_numbers(body):
    # Explicit declaration only; arbitrary URLs in PR text are never fetched.
    return list(dict.fromkeys(re.findall(
        r"(?m)^Upstream-PR:[ \t]*https://github\.com/pytorch/pytorch/pull/([1-9][0-9]{0,8})/?[ \t]*\r?$",
        body or "")))[:12]


class Upstream:
    def __init__(self):
        self.remaining = 250

    @functools.lru_cache(maxsize=1024)
    def api(self, endpoint):
        if self.remaining <= 0:
            raise Unverified("API request budget exhausted")
        self.remaining -= 1
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "pytorch-provenance-pilot"}
        if os.environ.get("GH_TOKEN"):
            headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
        req = urllib.request.Request(f"https://api.github.com/repos/{UP}/{endpoint}", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                return json.load(response)
        except (OSError, ValueError) as error:
            raise Unverified(f"upstream request failed: {type(error).__name__}") from error

    def source(self, number):
        pr = self.api(f"pulls/{number}")
        commit = pr.get("merge_commit_sha", "")
        count = pr.get("changed_files")
        if (not pr.get("merged_at") or pr["base"]["repo"]["full_name"] != UP
                or not SHA.fullmatch(commit or "") or not isinstance(count, int) or not 1 <= count <= 3000):
            raise Unverified(f"PR #{number}: no verifiable merged file list")
        files = []
        for page in range(1, (count + 99) // 100 + 1):
            files.extend(self.api(f"pulls/{number}/files?per_page=100&page={page}"))
        if len({f["filename"] for f in files}) != count:
            raise Unverified(f"PR #{number}: incomplete pagination")
        return commit, {f["filename"]: f["sha"] for f in files if f["status"] in ("added", "modified", "renamed", "changed")}, f"PR #{number}"

    @functools.lru_cache(maxsize=256)
    def listing(self, sha):
        result = self.api(f"git/trees/{sha}")
        if result.get("truncated") or result.get("sha") != sha:
            raise Unverified("incomplete upstream tree")
        return {x["path"]: x for x in result["tree"]}

    def entry(self, commit, path):
        tree = self.api("git/commits/" + commit)["tree"]["sha"]
        parts = path.split("/")
        for i, part in enumerate(parts):
            item = self.listing(tree).get(part)
            if not item:
                return None
            if i == len(parts) - 1:
                return (item["mode"], item["sha"]) if item["type"] == "blob" else None
            if item["type"] != "tree":
                return None
            tree = item["sha"]


def evaluate(findings, added, sources, entry):
    kept, proved, warnings = [], [], set()
    for f in findings:
        path = f["path"]
        local = added.get(path)
        if f["rule_id"] == RULE and f["level"] == "advisory" and local and local[0] in REGULAR:
            for commit, touched, label in sources:
                if touched is not None and touched.get(path) != local[1]:
                    continue
                try:
                    match = entry(commit, path) == local
                except Unverified as e:
                    warnings.add(str(e))
                    continue
                if match:
                    proved.append(dict(path=path, source=label, blob=local[1],
                                       url=f"https://github.com/{UP}/blob/{commit}/{quote(path)}"))
                    break
            else:
                kept.append(f)
        else:
            kept.append(f)
    return kept, proved, warnings


def main():
    from hygon_pr_gate.git_scope import collect_scope
    from hygon_pr_gate.native_checks import scan_compliance
    from hygon_pr_gate.policy import load_policy
    repo, base, head, body, policy = sys.argv[1:]
    repo = Path(repo).resolve()
    scope = collect_scope(repo, base, head)
    original, _ = scan_compliance(repo, scope, load_policy(Path(policy), "HYGON-AI/pytorch-das"))
    candidates = {f["path"] for f in original if f["rule_id"] == RULE}
    added = {}
    for c in scope["changes"]:
        p = c["path"]
        if c["kind"] == "A" and p in candidates:
            raw = subprocess.check_output(["git", "--literal-pathspecs", "-C", str(repo), "ls-tree", "-z", head, "--", p])
            if raw:
                meta, name = raw.rstrip(b"\0").split(b"\t", 1)
                mode, kind, oid = meta.decode("ascii").split()
                if name.decode("utf-8") == p and kind == "blob":
                    added[p] = (mode, oid)
    up = Upstream()
    sources, notes = [(BASELINE, None, "v2.12.0 baseline")], set()
    for number in pr_numbers(body):
        try:
            sources.append(up.source(number))
        except Unverified as e:
            notes.add(str(e))
    kept, proved, warnings = evaluate(original, added, sources, up.entry)
    from amd_review import apply
    sensitive, sensitive_status = apply(repo, scope, load_policy(Path(policy), "HYGON-AI/pytorch-das"),
                                        up, sources, bool(notes))
    kept += sensitive
    report = {"base": base, "head": head, "original_count": len(original), "sensitive_scan": sensitive_status,
              "verified_upstream": proved, "remaining_findings": kept, "warnings": sorted(notes | warnings)}
    output = json.dumps(report, ensure_ascii=False, indent=2)
    print(output)
    Path("pilot-report.json").write_text(output, encoding="utf-8")
    return int(sensitive_status["state"] == "failed" or any(f["level"] == "blocker" for f in kept))


if __name__ == "__main__":
    sys.exit(main())
