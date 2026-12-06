"""Public smoke tests for the SBOM vulnerability reachability exercise."""

from __future__ import annotations

import pytest

from sbomreach import (
    STAGES,
    compare_versions,
    in_range,
    parse_sbom,
    profile,
    reachable,
    run_report,
)

COMPONENTS = [
    {"ref": "app", "name": "app", "version": "1.0.0", "purl": "pkg:npm/app@1.0.0"},
    {"ref": "lib", "name": "left-pad", "version": "1.4.1", "purl": "pkg:npm/left-pad@1.4.1"},
    {"ref": "util", "name": "util-core", "version": "2.0.0", "purl": "pkg:npm/util-core@2.0.0"},
    {"ref": "deep", "name": "deep-lib", "version": "3.1.0", "purl": "pkg:npm/deep-lib@3.1.0"},
    {"ref": "spare", "name": "spare", "version": "0.1.0", "purl": "pkg:npm/spare@0.1.0"},
]
EDGES = [
    {"ref": "app", "depends_on": ["lib"]},
    {"ref": "lib", "depends_on": ["util"]},
    {"ref": "util", "depends_on": ["deep"]},
]


def sbom(components=None, dependencies=None, fmt="cyclonedx", root="app"):
    return {
        "format": fmt,
        "root": root,
        "components": [dict(item) for item in (components or COMPONENTS)],
        "dependencies": [dict(edge) for edge in (dependencies or EDGES)],
    }


def advisory(package="left-pad", spec=">=1.0.0 <1.4.2", severity="medium", ident="CVE-2026-1001"):
    return {
        "id": ident,
        "package": package,
        "affected": [{"range": spec}],
        "severity": severity,
    }


def test_sbom_shape_and_purl_binding():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["formats"] == ["cyclonedx", "spdx"]
    assert prof["max_components"] == 32 and prof["max_depth"] == 6
    assert parse_sbom(sbom())["root"] == "app"
    with pytest.raises(ValueError):
        parse_sbom(sbom(fmt="swid"))
    with pytest.raises(ValueError):
        parse_sbom(sbom(components=COMPONENTS + [dict(COMPONENTS[0])]))
    with pytest.raises(ValueError):
        parse_sbom(
            sbom(
                components=[
                    {"ref": "app", "name": "app", "version": "1.0.0", "purl": "pkg:npm/app@9.9.9"}
                ]
            )
        )
    with pytest.raises(ValueError):
        parse_sbom(sbom(components=[{"ref": "app", "name": "app", "version": "1.0", "purl": "pkg:npm/app@1.0"}]))
    with pytest.raises(ValueError):
        parse_sbom(sbom(root="ghost"))
    with pytest.raises(ValueError):
        parse_sbom(sbom(dependencies=[{"ref": "app", "depends_on": ["ghost"]}]))
    with pytest.raises(ValueError):
        parse_sbom(sbom(dependencies=[{"ref": "app", "depends_on": ["app"]}]))
    with pytest.raises(ValueError):
        profile("loose")


def test_version_compare_and_range_clauses():
    assert compare_versions("1.9.0", "1.10.0") == -1
    assert compare_versions("1.10.0", "1.9.0") == 1
    assert compare_versions("2.0.0", "2.0.0") == 0
    assert in_range("1.4.1", ">=1.0.0 <1.4.2") is True
    assert in_range("1.4.2", ">=1.0.0 <1.4.2") is False
    assert in_range("1.4.2", ">=1.0.0 <=1.4.2") is True
    assert in_range("0.9.0", ">=1.0.0 <1.4.2") is False
    assert in_range("1.10.0", ">=1.9.0 <1.11.0") is True
    assert in_range("3.1.0", "=3.1.0") is True
    with pytest.raises(ValueError):
        in_range("1.0.0", ">=1.0.0 <3.0.0 <4.0.0")
    with pytest.raises(ValueError):
        in_range("1.0.0", "~1.2.0")


def test_cycles_are_rejected():
    cyclic = sbom(
        dependencies=[
            {"ref": "app", "depends_on": ["lib"]},
            {"ref": "lib", "depends_on": ["util"]},
            {"ref": "util", "depends_on": ["lib"]},
        ]
    )
    out = run_report(cyclic, advisory(), )
    assert out["state"] == "rejected" and out["stage"] == "graph"
    assert out["stages"] == list(STAGES[:2]) and out["path"] == []
    acyclic = run_report(sbom(), advisory())
    assert acyclic["state"] == "vulnerable" and acyclic["path"] == ["app", "lib"]


def test_reachability_walks_the_whole_graph():
    state = parse_sbom(sbom())
    assert reachable(state, "app") == {"path": ["app"], "depth": 0}
    assert reachable(state, "lib") == {"path": ["app", "lib"], "depth": 1}
    assert reachable(state, "deep") == {"path": ["app", "lib", "util", "deep"], "depth": 3}
    assert reachable(state, "spare") is None
    deep = run_report(sbom(), advisory(package="deep-lib", spec=">=3.0.0 <3.2.0"))
    assert deep["state"] == "vulnerable" and deep["depth"] == 3
    assert deep["path"] == ["app", "lib", "util", "deep"]


def test_report_states_and_policy():
    direct = run_report(sbom(), advisory())
    assert direct["state"] == "vulnerable" and direct["version"] == "1.4.1"
    assert direct["stage"] == "report" and direct["stages"] == list(STAGES)
    assert run_report(sbom(), advisory(spec=">=2.0.0"))["state"] == "resolved"
    assert run_report(sbom(), advisory(package="spare", spec=">=0.1.0"))["state"] == (
        "unreachable"
    )
    assert run_report(sbom(), advisory(package="absent", spec=">=1.0.0"))["state"] == (
        "unaffected"
    )
    high = run_report(sbom(), advisory(severity="high"))
    assert high["state"] == "rejected" and high["stage"] == "report"
    assert run_report(sbom(), advisory(severity="high"), policy="relaxed")["state"] == (
        "vulnerable"
    )
    assert run_report(sbom(), advisory(severity="critical"), policy="relaxed")["stage"] == (
        "report"
    )
    with pytest.raises(ValueError):
        run_report(sbom(), advisory(), policy="loose")