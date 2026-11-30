"""Replay frozen public downstream PR diffs without checking out their trees."""
import json
import os
import subprocess
import sys
from pathlib import Path

from hygon_pr_gate.git_scope import collect_scope
from hygon_pr_gate.native_checks import scan_compliance
from hygon_pr_gate.policy import load_policy
import pilot

CASES = {
    38: ("1399e9d4de36150eb8f8a9c44a0a1f62bdf01231", "9c5240cb5bd99f51a0b5bfe5ea98b87b6e13e34f", 13, "2.13.0"),
    41: ("77308996fe490444c5dca0137b9675f5c49319cb", "edabcff677f1f5d64450fcc58ce1cde8b9c51971", 13, "2.14.1"),
    48: ("c4670b2fcba350817fa196200f17ebff8a5c39ae", "1f9a7da19d254640c39fcd7f324f764ff1e31680", 21, "2.14.1"),
    54: ("dd8709e1c2ebe4e3e51a7e03d2fef0873ccbd481", "8612051ca50ae98536d585d845f6549793829443", 2, None),
    55: ("5112a3fdf86ddbfe6b77abfc4346bb18b9563586", "dc282591cdc9f60b6a1420634e0d779d1b73110a", 1, "2.13.0"),
}
BASES = {"2.13.0": "cf30153c4c131c8164ee7798e5022d810682e2cb",
         "2.14.1": "5c4886908584029761b579af026dcfb627c84070"}
UPSTREAM_PRS = [202454, 192579, 196546, 198306]


def run(n):
    base, head, file_count, version = CASES[n]
    repo = Path("subject").resolve()
    repo.mkdir()
    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args])
    git("init", "-q")
    git("remote", "add", "origin", "https://github.com/HYGON-AI/pytorch-das.git")
    git("-c", "protocol.version=2", "fetch", "--no-tags", "--depth=16", "--filter=blob:none", "origin", head, base)
    scope = collect_scope(repo, base, head)
    assert scope["merge_base"] == base and len(scope["changes"]) == file_count, "unexpected historical diff"
    original, _ = scan_compliance(repo, scope, load_policy(Path("engine/policies"), "HYGON-AI/pytorch-das"))
    added = {}
    for change in scope["changes"]:
        if change["kind"] == "A":
            p = change["path"]
            record = git("--literal-pathspecs", "ls-tree", "-z", head, "--", p)
            meta, path = record.rstrip(b"\0").split(b"\t", 1)
            mode, kind, blob = meta.decode("ascii").split()
            assert path.decode() == p
            if kind == "blob":
                added[p] = (mode, blob)
    up = pilot.Upstream()
    def check(sources):
        k, v, w = pilot.evaluate(original, added, sources, up.entry)
        return dict(verified=v, kept=[(f["rule_id"], f["path"], f["level"]) for f in k], warnings=sorted(w))
    old = [(pilot.BASELINE, None, "v2.12.0")]
    out = dict(pr=n, changed=file_count, added=sorted(added), as_is=check(old))
    # A separate comparison, not a change in live pilot configuration.
    if version:
        new = [(BASES[version], None, version)]
        notes = []
        if n == 48:
            for num in UPSTREAM_PRS:
                try:
                    new.append(up.source(num))
                except pilot.Unverified as e:
                    notes.append(str(e))
        out["version_with_disclosed_prs"] = check(new)
        out["ineligible_prs"] = notes
    if n == 48:
        # Independent positive control. Never use downstream trailers alone as proof.
        landed = "2149f51cf4f80d0a2d98d250610d2bcf175102f7"
        main = "2541e0b1d4eee9043be5cc51be4b1d3e134f7452"
        cmp = up.api(f"compare/{landed}...{main}?per_page=1")
        assert cmp["merge_base_commit"]["sha"] == landed
        co = up.api(f"commits/{landed}")
        assert "#192579" in co["commit"]["message"]
        touched = {f["filename"]: f["sha"] for f in co["files"] if f["status"] in ("added", "modified")}
        out["independent_landed_commit_control"] = check([(landed, touched, "landed commit on official main")])
    print("REPLAY_JSON " + json.dumps(out, ensure_ascii=True), flush=True)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as stream:
        stream.write("Historical PR #"+str(n)+"\n\n```json\n"+json.dumps(out, indent=2)+"\n```\n")


if __name__ == "__main__":
    run(int(sys.argv[1]))
