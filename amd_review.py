"""Conservative direct-literal AMD provenance overlay; upstream inputs are data only."""
import ast
import base64
import hashlib
import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import quote

from pilot import REGULAR, UP, Unverified

AMD = re.compile(r"(?<![A-Za-z0-9_])amd(?![A-Za-z0-9_])", re.I)
MAX = 800_000
FN = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass
class Site:
    scope: tuple
    sink: str
    value: str
    guards: tuple
    owner: str
    line: int
    simple: bool

    def key(self):
        return self.scope, self.sink, self.value, self.guards


@lru_cache(maxsize=12)
def sites(blob):
    if len(blob) > MAX:
        raise Unverified("Python AST size limit")
    try:
        tree = ast.parse(blob)
        result = []
        def walk(n, scope, guards, owner, simple):
            if isinstance(n, (*FN, ast.ClassDef)):
                scope = scope + (n.name,)
                owner = ast.dump(n) if isinstance(n, FN) else ""
            if isinstance(n, ast.If):
                for label, children in (("then", n.body), ("else", n.orelse)):
                    for c in children:
                        walk(c, scope, guards + ((label, ast.unparse(n.test)),), owner, simple)
                return
            if isinstance(n, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith,
                              ast.Try, ast.Match, ast.IfExp, ast.BoolOp, ast.Lambda)):
                simple = False
            call = n.exc if isinstance(n, ast.Raise) else n.value if isinstance(n, ast.Expr) else None
            if isinstance(call, ast.Call):
                name = ast.unparse(call.func)
                if isinstance(n, ast.Raise) or name.split(".")[-1] in {
                    "print", "warn", "warning", "info", "debug", "error", "critical", "exception"}:
                    value = call.args[0] if call.args else None
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        result.append(Site(scope, name, value.value, guards, owner, value.lineno, simple))
                    else:
                        result.append(Site(scope, name, None, guards, owner, n.lineno, False))
            for c in ast.iter_child_nodes(n):
                walk(c, scope, guards, owner, simple)
        walk(tree, (), (), "", True)
        return result
    except (SyntaxError, UnicodeError, ValueError, RecursionError) as e:
        raise Unverified("AST unavailable") from e


def classify(head, source, line):
    if head == source:
        return "inherited", "identical Git content"
    current, old = sites(head), sites(source)
    hit = [x for x in current if x.line == line and x.value and AMD.search(x.value)]
    if len(hit) != 1:
        return "review", "not a unique direct Python literal"
    h = hit[0]
    same = [x for x in old if x.key() == h.key()]
    now = [x for x in current if x.key() == h.key()]
    if same and h.owner and any(x.owner == h.owner for x in same) and len(same) == len(now):
        return "inherited", "same enclosing function, literal, sink and guard"
    if not h.simple:
        return "review", "complex control flow"
    if len(now) > len(same) > 0:
        if now.index(h) >= len(same):
            return "introduced", "extra copy of upstream output in this scope"
        return "review", "same output also duplicated in edited function"
    if same:
        return "review", "enclosing function changed"
    peers = [x for x in old if x.scope == h.scope]
    equal = [x for x in peers if x.value == h.value and x.sink == h.sink]
    if equal:
        amd = (("then", "is_amd"), ("then", "is_amd()"))
        hcu = (("then", "is_hcu"), ("then", "is_hcu()"))
        if all(x.simple and x.guards and x.guards[-1] in amd and
               (h.guards == x.guards[:-1] or
                (h.guards and h.guards[:-1] == x.guards[:-1] and h.guards[-1] in hcu))
               for x in equal):
            return "introduced", "AMD-only guard removed or replaced by HCU guard"
        return "review", "output exists under different control flow"
    if any(x.value is None or (x.value and AMD.search(x.value)) for x in peers):
        return "review", "other AMD/dynamic output in same scope; origin ambiguous"
    if any(x.value == h.value for x in old):
        return "review", "same message in another scope"
    return "introduced", "new direct AMD output relative to trusted upstream file"


def apply(repo, scope, policy, up, sources, incomplete):
    from hygon_pr_gate.git_scope import mode, read_blob
    from hygon_pr_gate.sensitive_diff_check import scan_sensitive_diff
    # Native matcher normally inspects added lines. Include an unchanged literal
    # when its enclosing guard changed in THIS downstream diff.
    lines = {p: set(v) for p, v in scope["changed_lines"].items()}
    def get(rev, path):
        return read_blob(repo, rev, path, MAX)
    for change in scope["changes"]:
        p = change["path"]
        if change["kind"] != "M" or not p.endswith(".py"):
            continue
        before, after = get(scope["merge_base"], p), get(scope["head"], p)
        if not before or not after or b"amd" not in after.lower():
            continue
        try:
            keys = {x.key() for x in sites(before)}
            for x in sites(after):
                if x.value and AMD.search(x.value) and x.key() not in keys:
                    lines.setdefault(p, set()).add(x.line)
        except Unverified:
            pass
    normal, status = scan_sensitive_diff(repo, scope, policy)
    if lines != scope["changed_lines"]:
        expanded, status2 = scan_sensitive_diff(repo, dict(scope, changed_lines=lines), policy)
        seen = {x["fingerprint"] for x in normal}
        normal.extend(x for x in expanded if x["fingerprint"] not in seen and is_amd(x))
        if status2["state"] == "failed":
            status = status2
    for f in normal:
        if not is_amd(f):
            continue
        p = f["path"]
        f["amd_origin"] = "review"
        try:
            head = get(scope["head"], p)
            m = mode(repo, scope["head"], p)
            if head is None or m not in REGULAR:
                raise Unverified("unsupported size or mode")
            refs = [s for s in sources if s[1] is not None and p in s[1]] or sources[:1]
            results = []
            for commit, touched, label in refs:
                ent = up.entry(commit, p)
                if not ent or ent[0] != m or (touched is not None and touched[p] != ent[1]):
                    raise Unverified("no comparable upstream file or mode")
                oid = hashlib.sha1(b"blob " + str(len(head)).encode() + b"\0" + head).hexdigest()
                if oid == ent[1]:
                    verdict, why = "inherited", "identical upstream blob"
                elif p.endswith(".py"):
                    data = up.api("git/blobs/" + ent[1])
                    if data.get("size", MAX+1) > MAX or data.get("encoding") != "base64":
                        raise Unverified("upstream blob unavailable")
                    source = base64.b64decode(data["content"])
                    verdict, why = classify(head, source, f["line"])
                else:
                    verdict, why = "review", "non-Python partial comparison unsupported"
                results.append((verdict, why, f"https://github.com/{UP}/blob/{commit}/{quote(p)}"))
            f["amd_evidence"] = results
            verdicts = {r[0] for r in results}
            # An unverified PR link must never downgrade a proved finding. The
            # registered baseline remains applicable unless a verified PR touches p.
            if incomplete:
                f["amd_note"] = "unverified PR references excluded from comparison"
            if len(verdicts) == 1:
                f["amd_origin"] = results[0][0]
                if results[0][0] == "introduced":
                    f["level"] = "blocker"
        except Unverified as e:
            f["amd_note"] = str(e)
    return normal, status


def is_amd(f):
    return (f["rule_id"] == "SENSITIVE_DIFF.HCU_RUNTIME_WORDING"
            and " contains token 'amd':" in f["evidence"].lower())
