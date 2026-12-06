"""SBOM vulnerability reachability: dependency graph, version ranges and policy."""

from __future__ import annotations

from collections import deque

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
    """Validate an X.Y.Z version and return the three numeric segments."""
    text = _text(value, 15)
    parts = text.split(".")
    if len(parts) != 3:
        raise ValueError(ERROR)
    segments = []
    for part in parts:
        if not part.isdigit():
            raise ValueError(ERROR)
        segments.append(_count(int(part), 0, MAX_VERSION))
    return tuple(segments)


def _as_version(value):
    """Accept either a version string or an already parsed numeric triple."""
    if isinstance(value, str):
        return _version(value)
    if isinstance(value, (tuple, list)) and len(value) == 3:
        return tuple(_count(part, 0, MAX_VERSION) for part in value)
    raise ValueError(ERROR)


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
    fmt = document["format"]
    if not isinstance(fmt, str) or fmt not in FORMATS:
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
        version_text = _text(item["version"], 15)
        version = _version(version_text)
        purl = _text(item["purl"], 128)
        if not purl.startswith("pkg:") or "/" not in purl or "@" not in purl:
            raise ValueError(ERROR)
        head, _, tail = purl[4:].partition("/")
        purl_name, _, purl_version = tail.rpartition("@")
        if head not in PURL_TYPES:
            raise ValueError(ERROR)
        # The package URL must agree with type, name and version all together.
        if purl_name != name or purl_version != version_text:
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
            if folded == ref:
                raise ValueError(ERROR)
            if folded in targets:
                raise ValueError(ERROR)
            targets.append(folded)
        total += len(targets)
        if total > MAX_EDGES:
            raise ValueError(ERROR)
        edges[ref] = targets
    return {
        "format": fmt,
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
    """Compare two numeric version triples, segment by segment."""
    lver = _as_version(left)
    rver = _as_version(right)
    if lver < rver:
        return -1
    if lver > rver:
        return 1
    return 0


def _parse_range(spec):
    """Turn a one- or two-clause range string into (operator, version) pairs."""
    text = _text(spec, 64)
    clauses = text.split(" ")
    if not 1 <= len(clauses) <= 2:
        raise ValueError(ERROR)
    parsed = []
    for clause in clauses:
        operator = next((item for item in OPERATORS if clause.startswith(item)), "")
        if not operator:
            raise ValueError(ERROR)
        parsed.append((operator, _version(clause[len(operator):])))
    return parsed


def _clause_holds(current, operator, target):
    outcome = compare_versions(current, target)
    if operator == ">=":
        return outcome >= 0
    if operator == "<=":
        return outcome <= 0
    if operator == ">":
        return outcome > 0
    if operator == "<":
        return outcome < 0
    return outcome == 0


def in_range(version, spec):
    """Check one version against a conjunction of one or two clauses."""
    current = _as_version(version)
    return all(
        _clause_holds(current, operator, target)
        for operator, target in _parse_range(spec)
    )


def reachable(state, target):
    """Breadth-first search from the root; return the shortest path up to six hops."""
    root = state["root"]
    if target == root:
        return {"path": [root], "depth": 0}
    seen = {root}
    queue = deque([(root, [root], 0)])
    while queue:
        ref, path, depth = queue.popleft()
        if depth >= MAX_DEPTH:
            continue
        for following in state["edges"].get(ref, []):
            if following in seen:
                continue
            next_path = path + [following]
            if following == target:
                return {"path": next_path, "depth": depth + 1}
            seen.add(following)
            queue.append((following, next_path, depth + 1))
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


def _terminal(state_name, package, version_text, found, policy):
    return {
        "state": state_name,
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "package": package,
        "version": version_text,
        "depth": found["depth"] if found else 0,
        "path": found["path"] if found else [],
        "policy": policy,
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
        if _cycle(state):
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
            ranges.append(_parse_range(_text(item["range"], 64)))
        matches = [ref for ref, item in state["components"].items() if item["name"] == package]
    except (ValueError, TypeError):
        return _reject("range", "advisory_shape")
    try:
        hit = matches[0] if matches else ""
        found = reachable(state, hit) if hit else None
    except (ValueError, TypeError):
        return _reject("reach", "reachability")
    if not hit:
        return _terminal("unaffected", package, "", None, policy)
    component = state["components"][hit]
    version_text = ".".join(str(part) for part in component["version"])
    applies = any(
        all(_clause_holds(component["version"], operator, target) for operator, target in clauses)
        for clauses in ranges
    )
    if not applies:
        return _terminal("resolved", package, version_text, found, policy)
    if found is None:
        return _terminal("unreachable", package, version_text, None, policy)
    severity = vulnerability["severity"]
    if severity == "critical" or (policy == "strict" and severity == "high"):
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
        "severity": severity,
        "policy": policy,
    }
