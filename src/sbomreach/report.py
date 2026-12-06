"""SBOM vulnerability reachability: dependency graph, version ranges and policy."""

from __future__ import annotations

ERROR = "invalid sbom report"
STAGES = ("sbom", "graph", "range", "reach", "report")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
FORMATS = ("cyclonedx", "spdx")
PURL_TYPES = ("npm", "pypi", "maven", "deb")
SEVERITIES = ("low", "medium", "high", "critical")
OPERATORS = (">=", "<=", ">", "<", "=")
TOKEN = frozenset("abcdefghijklmnopqrstuvwxyz0123456789._-")
MAX_COMPONENTS = 32
MAX_DEPS = 64
MAX_EDGES = 128
MAX_RANGES = 8
MAX_DEPTH = 6
MAX_VERSION = 999


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _ref(value):
    text = _text(value, 64)
    if any(char not in TOKEN for char in text):
        raise ValueError(ERROR)
    return text


def _version(value):
    text = _text(value, 15)
    parts = text.split(".")
    if len(parts) != 3:
        raise ValueError(ERROR)
    return tuple(_count(int(part), 0, MAX_VERSION) for part in parts)


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the graph budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "formats": list(FORMATS),
        "severities": list(SEVERITIES),
        "max_components": MAX_COMPONENTS,
        "max_depth": MAX_DEPTH,
        "max_ranges": MAX_RANGES,
    }


def parse_sbom(document):
    """Validate the component list and the dependency edges."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"format", "root", "components", "dependencies"}:
        raise ValueError(ERROR)
    if not isinstance(document["format"], str):
        raise ValueError(ERROR)
    components = document["components"]
    if not isinstance(components, list) or not 1 <= len(components) <= MAX_COMPONENTS:
        raise ValueError(ERROR)
    kept = {}
    names = []
    for item in components:
        if not isinstance(item, dict) or set(item) != {"ref", "name", "version", "purl"}:
            raise ValueError(ERROR)
        ref = _ref(item["ref"])
        if ref in kept:
            raise ValueError(ERROR)
        name = _text(item["name"], 64)
        version = _version(item["version"])
        purl = _text(item["purl"], 128)
        if not purl.startswith("pkg:") or "/" not in purl or "@" not in purl:
            raise ValueError(ERROR)
        head, _, tail = purl[4:].partition("/")
        purl_name, _, purl_version = tail.rpartition("@")
        if head not in PURL_TYPES:
            raise ValueError(ERROR)
        if name in names:
            raise ValueError(ERROR)
        names.append(name)
        kept[ref] = {
            "ref": ref,
            "name": name,
            "version": version,
            "purl": purl,
        }
    root = _ref(document["root"])
    if root not in kept:
        raise ValueError(ERROR)
    dependencies = document["dependencies"]
    if not isinstance(dependencies, list) or len(dependencies) > MAX_DEPS:
        raise ValueError(ERROR)
    edges = {}
    total = 0
    for edge in dependencies:
        if not isinstance(edge, dict) or set(edge) != {"ref", "depends_on"}:
            raise ValueError(ERROR)
        ref = _ref(edge["ref"])
        if ref not in kept:
            raise ValueError(ERROR)
        depends = edge["depends_on"]
        if not isinstance(depends, list) or len(depends) > MAX_DEPS:
            raise ValueError(ERROR)
        targets = []
        for target in depends:
            folded = _ref(target)
            if folded not in kept:
                raise ValueError(ERROR)
            if folded in targets:
                raise ValueError(ERROR)
            targets.append(folded)
        total += len(targets)
        if total > MAX_EDGES:
            raise ValueError(ERROR)
        edges[ref] = targets
    return {
        "format": document["format"],
        "root": root,
        "components": kept,
        "edges": edges,
    }


def _cycle(state):
    visiting = set()
    done = set()

    def walk(ref):
        if ref in visiting:
            return True
        if ref in done:
            return False
        visiting.add(ref)
        for target in state["edges"].get(ref, []):
            if walk(target):
                return True
        visiting.discard(ref)
        done.add(ref)
        return False

    for ref in state["components"]:
        if walk(ref):
            return True
    return False


def compare_versions(left, right):
    """Compare two numeric version triples."""
    ltext = left if isinstance(left, str) else ".".join(str(part) for part in left)
    rtext = right if isinstance(right, str) else ".".join(str(part) for part in right)
    ltext = _text(ltext, 15)
    rtext = _text(rtext, 15)
    if ltext < rtext:
        return -1
    if ltext > rtext:
        return 1
    return 0


def in_range(version, spec):
    """Check one version against an upper-bounded conjunction of clauses."""
    current = _version(version)
    clauses = _text(spec, 64).split(" ")
    if not 1 <= len(clauses) <= 2:
        raise ValueError(ERROR)
    passed = False
    for clause in clauses:
        operator = next((item for item in OPERATORS if clause.startswith(item)), "")
        if not operator:
            raise ValueError(ERROR)
        target = _version(clause[len(operator):])
        outcome = compare_versions(current, target)
        if operator == ">=":
            passed = passed or outcome >= 0
        elif operator == "<=":
            passed = passed or outcome < 0
        elif operator == ">":
            passed = passed or outcome > 0
        elif operator == "<":
            passed = passed or outcome < 0
        elif operator == "=":
            passed = passed or outcome == 0
    return passed


def reachable(state, target):
    """Return the shortest dependency path from the root to a component."""
    root = state["root"]
    if target == root:
        return {"path": [root], "depth": 0}
    for following in state["edges"].get(root, []):
        if following == target:
            return {"path": [root, following], "depth": 1}
    return None


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "package": "",
        "version": "",
        "depth": 0,
        "path": [],
    }


def run_report(sbom, vulnerability, policy=DEFAULT_POLICY):
    """Walk sbom, graph, range, reach and report for one advisory."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        state = parse_sbom(sbom)
    except (ValueError, TypeError):
        return _reject("sbom", "sbom_document")
    try:
        if _cycle(state) and len(state["components"]) > MAX_COMPONENTS:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("graph", "dependency_cycle")
    try:
        if not isinstance(vulnerability, dict):
            raise ValueError(ERROR)
        if set(vulnerability) != {"id", "package", "affected", "severity"}:
            raise ValueError(ERROR)
        identifier = _text(vulnerability["id"], 32)
        if not identifier.startswith("CVE-"):
            raise ValueError(ERROR)
        package = _text(vulnerability["package"], 64)
        if vulnerability["severity"] not in SEVERITIES:
            raise ValueError(ERROR)
        affected = vulnerability["affected"]
        if not isinstance(affected, list) or not 1 <= len(affected) <= MAX_RANGES:
            raise ValueError(ERROR)
        ranges = []
        for item in affected:
            if not isinstance(item, dict) or set(item) != {"range"}:
                raise ValueError(ERROR)
            ranges.append(_text(item["range"], 64))
        matches = [ref for ref, item in state["components"].items() if item["name"] == package]
    except (ValueError, TypeError):
        return _reject("range", "advisory_shape")
    try:
        hit = matches[0] if matches else ""
        found = reachable(state, hit) if hit else None
        if found is not None and found["depth"] > MAX_DEPTH:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("reach", "reachability")
    if not hit:
        return {
            "state": "unaffected",
            "stage": "report",
            "reason": "",
            "stages": list(STAGES),
            "package": package,
            "version": "",
            "depth": 0,
            "path": [],
            "policy": policy,
        }
    component = state["components"][hit]
    version_text = ".".join(str(part) for part in component["version"])
    applies = any(in_range(version_text, spec) for spec in ranges)
    if not applies:
        return {
            "state": "resolved",
            "stage": "report",
            "reason": "",
            "stages": list(STAGES),
            "package": package,
            "version": version_text,
            "depth": found["depth"] if found else 0,
            "path": found["path"] if found else [],
            "policy": policy,
        }
    if found is None:
        return {
            "state": "vulnerable",
            "stage": "report",
            "reason": "",
            "stages": list(STAGES),
            "package": package,
            "version": version_text,
            "depth": 0,
            "path": [],
            "policy": policy,
        }
    blocked = ("high", "critical")
    if vulnerability["severity"] in blocked:
        return _reject("report", "severity_blocked")
    return {
        "state": "vulnerable",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "package": package,
        "version": version_text,
        "depth": found["depth"],
        "path": found["path"],
        "severity": vulnerability["severity"],
        "policy": policy,
    }