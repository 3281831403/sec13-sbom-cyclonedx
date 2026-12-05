"""Public smoke tests for the CycloneDX SBOM admission pipeline."""

from __future__ import annotations

import hashlib
import json

import pytest

from cdxsbom import (
    STAGES,
    check_coverage,
    judge_policy,
    normalize_ref,
    parse_components,
    parse_document,
    profile,
    resolve_graph,
    run_bom,
)

S1 = "a" * 64
S2 = "b" * 64
S3 = "c" * 64
S512 = "d" * 128
APP = "pkg:generic/app@1.0"
JSON = "pkg:generic/json@2.4"
SSL = "pkg:generic/libssl@3.0"
ZLIB = "pkg:generic/zlib@1.3"
GPL = "pkg:generic/openssl@3.0"


def component(ref, name, version, licenses=("Apache-2.0",), s256=S1, s512=S512):
    return {
        "ref": ref,
        "name": name,
        "version": version,
        "licenses": list(licenses),
        "hashes": {"sha256": s256, "sha512": s512},
    }


def deps(mapping):
    return [{"ref": ref, "dependsOn": list(children)} for ref, children in mapping.items()]


def doc(components, dependencies, valid_until=1000, version=7, spec="1.5"):
    return {
        "specVersion": spec,
        "version": version,
        "validUntil": valid_until,
        "components": list(components),
        "dependencies": list(dependencies),
    }


def expected_digest(item):
    body = json.dumps(item, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(body).hexdigest()


def verdict_digest(order, components):
    by_ref = {item["ref"]: item for item in components}
    joined = "".join(expected_digest(by_ref[ref]) for ref in order)
    return hashlib.sha256(joined.encode("ascii")).hexdigest()


def graph_of(document, roots, depth=None):
    state = parse_components(parse_document(document))
    if depth is None:
        return resolve_graph(state, roots)
    return resolve_graph(state, roots, depth)


def test_profile_and_reference_normalization():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["policies"] == ["strict", "relaxed"]
    assert front["max_components"] == 32 and front["max_depth"] == 8
    assert front["spec_versions"] == ["1.5", "1.6"]
    assert front["hash_algs"] == ["sha256", "sha512"]

    assert normalize_ref("PKG:generic/app@1.0") == APP
    assert normalize_ref("LIB:acme.core") == "lib:acme.core"
    assert normalize_ref("generic/tool") == "generic/tool"
    assert normalize_ref("urn:acme") == "urn:acme"
    for bad in (
        "pkg:",
        "pkg:/abs",
        "pkg:a//b",
        "pkg:a..b",
        "npm:left-pad",
        "pkg:a b",
        "pkg:" + "x" * 100,
        "pkg:acme\u00e9",
    ):
        with pytest.raises(ValueError):
            normalize_ref(bad)

    twin = component("PKG:generic/app@1.0", "app", "1.0")
    same = component(APP, "app", "1.0")
    with pytest.raises(ValueError):
        parse_components(parse_document(doc([twin, same], deps({APP: []}))))


def test_component_shape_and_license_sets():
    good = component(APP, "app", "1.0", ("MIT", "Apache-2.0"))
    parsed = parse_document(doc([good], deps({APP: []})))
    assert parsed["state"] == "document" and parsed["stages"] == list(STAGES[:1])
    state = parse_components(parsed)
    assert state["state"] == "components" and state["stages"] == list(STAGES[:2])
    assert state["refs"] == [APP]
    assert state["components"][0]["licenses"] == ["MIT", "Apache-2.0"]
    assert state["components"][0]["hashes"]["sha512"] == S512

    for bad in (
        component(APP, "app", "1.0", ("MIT", "MIT")),
        component(APP, "app", "1.0", ("MIT",), s512="D" * 128),
        component(APP, "app", "1.0", ("MIT",), s512="d" * 63),
        component(APP, "app", "1.0", ("MIT",), s256="A" * 64),
        component(APP, "app", "1.0", ("BSD-2-Clause",)),
        component(APP, "app", "1.0", ("MIT", "MIT", "MIT", "MIT")),
        component(APP, "app", "1.0", ("MIT",), s256="g" * 64),
    ):
        with pytest.raises(ValueError):
            parse_components(parse_document(doc([bad], deps({APP: []}))))

    with pytest.raises(ValueError):
        parse_document(dict(doc([good], deps({APP: []})), version=0))
    with pytest.raises(ValueError):
        parse_document(dict(doc([good], deps({APP: []})), specVersion="1.4"))


def test_graph_order_and_cycle_rejection():
    comps = [component(ref, "pkg", "1.0") for ref in (ZLIB, JSON, APP, SSL)]
    mapping = {APP: [JSON, SSL], JSON: [ZLIB], SSL: [ZLIB], ZLIB: []}
    graph = graph_of(doc(comps, deps(mapping)), [APP])
    assert graph["state"] == "dependencies" and graph["stages"] == list(STAGES[:3])
    assert graph["refs"] == [APP, JSON, SSL, ZLIB]
    assert graph["order"] == [APP, JSON, SSL, ZLIB]
    assert graph["levels"] == {APP: 0, JSON: 1, SSL: 1, ZLIB: 2}
    assert graph["edges"][APP] == [JSON, SSL]
    with pytest.raises(ValueError):
        graph_of(doc(comps, deps(mapping)), [APP], depth=1)

    comps4 = [component(ref, "pkg", "1.0") for ref in (APP, JSON, SSL, ZLIB)]
    cyclic = {APP: [JSON], JSON: [SSL], SSL: [APP], ZLIB: [APP]}
    with pytest.raises(ValueError):
        graph_of(doc(comps4, deps(cyclic)), [ZLIB])

    for broken in (
        {APP: [APP], JSON: [], SSL: [], ZLIB: [APP]},
        {APP: [JSON, JSON], JSON: [], SSL: [], ZLIB: [APP]},
        {APP: [JSON], JSON: [], SSL: [], ZLIB: ["pkg:generic/ghost@9"]},
        {APP: [JSON], JSON: []},
        {APP: [], JSON: [], SSL: [], ZLIB: []},
    ):
        with pytest.raises(ValueError):
            graph_of(doc(comps4, deps(broken)), [APP])


def test_digest_pins_are_exact_and_complete():
    comps = [component(APP, "app", "1.0", ("MIT",)), component(JSON, "json", "2.4", ("MIT",))]
    document = doc(comps, deps({APP: [JSON], JSON: []}))
    state = parse_components(parse_document(document))
    graph = resolve_graph(state, [APP])
    pins = {item["ref"]: expected_digest(item) for item in state["components"]}

    covered = check_coverage(graph, pins)
    assert covered["state"] == "licensed" and covered["stages"] == list(STAGES[:4])
    assert covered["digests"] == pins

    tail = dict(pins)
    tail[APP] = pins[APP][:-1] + ("0" if pins[APP][-1] != "0" else "1")
    with pytest.raises(ValueError):
        check_coverage(graph, tail)

    extra = dict(pins)
    extra["pkg:generic/ghost@9.9"] = pins[APP]
    with pytest.raises(ValueError):
        check_coverage(graph, extra)

    short = dict(pins)
    short[JSON] = pins[JSON][:56]
    with pytest.raises(ValueError):
        check_coverage(graph, short)

    with pytest.raises(ValueError):
        check_coverage(graph, {APP: pins[APP]})


def test_policy_and_run_verdict():
    comps = [
        component(APP, "app", "1.0", ("MIT",)),
        component(JSON, "json", "2.4", ("Apache-2.0",)),
        component(GPL, "openssl", "3.0", ("GPL-2.0-only",)),
    ]
    document = doc(comps, deps({APP: [JSON, GPL], JSON: [], GPL: []}), valid_until=1000, version=7)
    state = parse_components(parse_document(document))
    graph = resolve_graph(state, [APP])
    pins = {item["ref"]: expected_digest(item) for item in state["components"]}
    covered = check_coverage(graph, pins)
    assert covered["state"] == "licensed"

    judged = judge_policy(covered, "relaxed", now=0)
    assert judged["state"] == "judged" and judged["stages"] == list(STAGES[:5])
    assert judged["weak"] == [GPL]
    with pytest.raises(ValueError):
        judge_policy(covered, "strict", now=0)
    with pytest.raises(ValueError):
        judge_policy(covered, "relaxed", now=1000)
    assert judge_policy(covered, "relaxed", now=999)["weak"] == [GPL]
    with pytest.raises(ValueError):
        judge_policy(covered, "relaxed", now=0, floor=8)
    with pytest.raises(ValueError):
        judge_policy(covered, "loose")

    out = run_bom(document, pins, [APP], "relaxed", now=0)
    assert out["state"] == "accepted" and out["stages"] == list(STAGES)
    assert out["order"] == [APP, JSON, GPL]
    assert out["weak"] == [GPL]
    assert out["digest"] == verdict_digest(out["order"], state["components"])

    refused = run_bom(document, pins, [APP], "strict", now=0)
    assert refused["state"] == "rejected" and refused["stage"] == "policy"
    assert refused["stages"] == list(STAGES[:5])
    assert refused["order"] == [] and refused["weak"] == [] and refused["digest"] == ""

    broken = doc([component(APP, "app", "1.0")], deps({APP: []}), version=0)
    stopped = run_bom(broken, pins, [APP])
    assert stopped["stage"] == "document" and stopped["stages"] == ["document"]
    assert stopped["order"] == [] and stopped["digest"] == ""