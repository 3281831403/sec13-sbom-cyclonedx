"""CycloneDX SBOM admission: references, component graph, digest pins, policy."""

from __future__ import annotations

import hashlib
import heapq
import json

ERROR = "invalid cyclonedx document"
STAGES = ("document", "components", "dependencies", "licenses", "policy", "verdict")
POLICIES = ("strict", "relaxed")
SPEC_VERSIONS = ("1.5", "1.6")
SCHEMES = ("pkg", "urn", "lib")
LICENSE_IDS = ("MIT", "Apache-2.0", "BSD-3-Clause", "GPL-2.0-only")
STRONG_LICENSES = ("MIT", "Apache-2.0", "BSD-3-Clause")
HASH_ALGS = ("sha256", "sha512")
HASH_WIDTHS = {"sha256": 64, "sha512": 128}
REF_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/@"
)
DEFAULT_POLICY = "strict"
MAX_REF = 96
MAX_NAME = 64
MAX_VERSION = 32
MAX_COMPONENTS = 32
MAX_LICENSES = 3
MAX_EDGES = 64
MAX_DEPTH = 8
MAX_DOC_VERSION = 10**6
MAX_CLOCK = 10**10
COMPONENT_FIELDS = ("ref", "name", "version", "licenses", "hashes")
DOCUMENT_FIELDS = ("specVersion", "version", "components", "dependencies", "validUntil")


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hexid(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in value):
        raise ValueError(ERROR)
    return value


def profile():
    """Report the accepted specifications, licenses and budgets."""
    return {
        "policy": DEFAULT_POLICY,
        "policies": list(POLICIES),
        "spec_versions": list(SPEC_VERSIONS),
        "license_ids": list(LICENSE_IDS),
        "strong_licenses": list(STRONG_LICENSES),
        "hash_algs": list(HASH_ALGS),
        "max_components": MAX_COMPONENTS,
        "max_depth": MAX_DEPTH,
        "stages": list(STAGES),
    }


def normalize_ref(value):
    """Normalize one bom-ref: scheme lowercased, body kept verbatim."""
    text = _text(value, MAX_REF)
    if ":" in text:
        scheme, body = text.split(":", 1)
        if scheme.lower() not in SCHEMES or not body:
            raise ValueError(ERROR)
        prefix = scheme.lower() + ":"
    else:
        prefix, body = "", text
    if any(char not in REF_CHARS for char in body):
        raise ValueError(ERROR)
    if body[0] in "._-/@" or body[-1] in "._-/@":
        raise ValueError(ERROR)
    if ".." in body or "//" in body or "@@" in body:
        raise ValueError(ERROR)
    return prefix + body


def parse_document(document):
    """Validate the envelope of one SBOM and keep its raw lists."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != set(DOCUMENT_FIELDS):
        raise ValueError(ERROR)
    spec = document["specVersion"]
    if not isinstance(spec, str) or spec not in SPEC_VERSIONS:
        raise ValueError(ERROR)
    version = _count(document["version"], 1, MAX_DOC_VERSION)
    valid_until = _count(document["validUntil"], 0, MAX_CLOCK)
    components = document["components"]
    if not isinstance(components, list) or not 1 <= len(components) <= MAX_COMPONENTS:
        raise ValueError(ERROR)
    dependencies = document["dependencies"]
    if not isinstance(dependencies, list) or not 1 <= len(dependencies) <= MAX_COMPONENTS:
        raise ValueError(ERROR)
    return {
        "state": "document",
        "stage": "document",
        "stages": list(STAGES[:1]),
        "spec": spec,
        "version": version,
        "validUntil": valid_until,
        "raw_components": list(components),
        "raw_dependencies": list(dependencies),
    }


def _component(entry):
    if not isinstance(entry, dict) or set(entry) != set(COMPONENT_FIELDS):
        raise ValueError(ERROR)
    ref = normalize_ref(entry["ref"])
    name = _text(entry["name"], MAX_NAME)
    version = _text(entry["version"], MAX_VERSION)
    raw_licenses = entry["licenses"]
    if not isinstance(raw_licenses, list) or not 1 <= len(raw_licenses) <= MAX_LICENSES:
        raise ValueError(ERROR)
    licenses = []
    for item in raw_licenses:
        if not isinstance(item, str) or item not in LICENSE_IDS:
            raise ValueError(ERROR)
        if item in licenses:
            raise ValueError(ERROR)
        licenses.append(item)
    raw_hashes = entry["hashes"]
    if not isinstance(raw_hashes, dict) or set(raw_hashes) != set(HASH_ALGS):
        raise ValueError(ERROR)
    hashes = {}
    for alg in HASH_ALGS:
        hashes[alg] = _hexid(raw_hashes[alg], HASH_WIDTHS[alg])
    return {
        "ref": ref,
        "name": name,
        "version": version,
        "licenses": licenses,
        "hashes": hashes,
    }


def parse_components(state):
    """Normalize every component and reject references that collide."""
    if state.get("state") != "document":
        return state
    components = []
    refs = []
    seen = set()
    for entry in state["raw_components"]:
        component = _component(entry)
        ref = component["ref"]
        if ref in seen:
            raise ValueError(ERROR)
        seen.add(ref)
        refs.append(ref)
        components.append(component)
    return {
        "state": "components",
        "stage": "components",
        "stages": list(STAGES[:2]),
        "spec": state["spec"],
        "version": state["version"],
        "validUntil": state["validUntil"],
        "components": components,
        "refs": sorted(refs),
        "raw_dependencies": state["raw_dependencies"],
    }


def component_digest(component):
    """Digest one normalized component over its canonical bytes."""
    if not isinstance(component, dict) or set(component) != set(COMPONENT_FIELDS):
        raise ValueError(ERROR)
    body = json.dumps(
        component, sort_keys=True, separators=(",", ":")
    ).encode("ascii")
    return hashlib.sha256(body).hexdigest()


def _topological(edges):
    incoming = {ref: 0 for ref in edges}
    for children in edges.values():
        for child in children:
            incoming[child] += 1
    ready = [ref for ref, count in incoming.items() if count == 0]
    heapq.heapify(ready)
    order = []
    while ready:
        ref = heapq.heappop(ready)
        order.append(ref)
        for child in edges[ref]:
            incoming[child] -= 1
            if incoming[child] == 0:
                heapq.heappush(ready, child)
    if len(order) != len(edges):
        raise ValueError(ERROR)
    return order


def resolve_graph(state, roots, depth=MAX_DEPTH):
    """Validate the dependency edge set and derive a stable topological order."""
    if state.get("state") != "components":
        return state
    if not isinstance(roots, list) or not roots:
        raise ValueError(ERROR)
    known = list(state["refs"])
    known_set = set(known)
    starts = []
    for item in roots:
        ref = normalize_ref(item)
        if ref not in known_set or ref in starts:
            raise ValueError(ERROR)
        starts.append(ref)
    depth = _count(depth, 1, MAX_DEPTH)
    edges = {}
    for entry in state["raw_dependencies"]:
        if not isinstance(entry, dict) or set(entry) != {"ref", "dependsOn"}:
            raise ValueError(ERROR)
        ref = normalize_ref(entry["ref"])
        if ref in edges:
            raise ValueError(ERROR)
        children = entry["dependsOn"]
        if not isinstance(children, list) or len(children) > MAX_EDGES:
            raise ValueError(ERROR)
        out = []
        for child in children:
            target = normalize_ref(child)
            if target == ref or target in out or target not in known_set:
                raise ValueError(ERROR)
            out.append(target)
        edges[ref] = out
    if set(edges) != known_set:
        raise ValueError(ERROR)
    order = _topological(edges)
    levels = {ref: None for ref in known}
    queue = list(starts)
    for ref in starts:
        levels[ref] = 0
    index = 0
    while index < len(queue):
        current = queue[index]
        index += 1
        for child in edges[current]:
            if levels[child] is None:
                levels[child] = levels[current] + 1
                queue.append(child)
    if any(levels[ref] is None for ref in known):
        raise ValueError(ERROR)
    if max(levels.values()) > depth:
        raise ValueError(ERROR)
    return {
        "state": "dependencies",
        "stage": "dependencies",
        "stages": list(STAGES[:3]),
        "spec": state["spec"],
        "version": state["version"],
        "validUntil": state["validUntil"],
        "components": state["components"],
        "refs": list(known),
        "order": order,
        "edges": {ref: list(edges[ref]) for ref in order},
        "levels": {ref: levels[ref] for ref in order},
    }


def check_coverage(state, pinned, allowed=None):
    """Require a complete pin set, exact digests and permitted licenses."""
    if state.get("state") != "dependencies":
        return state
    allow = tuple(LICENSE_IDS) if allowed is None else tuple(allowed)
    if not allow:
        raise ValueError(ERROR)
    for item in allow:
        if not isinstance(item, str) or item not in LICENSE_IDS:
            raise ValueError(ERROR)
    if not isinstance(pinned, dict) or not pinned:
        raise ValueError(ERROR)
    components = state["components"]
    refs = [component["ref"] for component in components]
    if set(refs) != set(pinned):
        raise ValueError(ERROR)
    digests = {}
    for component in components:
        ref = component["ref"]
        expected = _hexid(pinned[ref], 64)
        actual = component_digest(component)
        if actual != expected:
            raise ValueError(ERROR)
        digests[ref] = actual
    for component in components:
        for license_id in component["licenses"]:
            if license_id not in allow:
                raise ValueError(ERROR)
    return {
        "state": "licensed",
        "stage": "licenses",
        "stages": list(STAGES[:4]),
        "spec": state["spec"],
        "version": state["version"],
        "validUntil": state["validUntil"],
        "components": components,
        "order": list(state["order"]),
        "levels": dict(state["levels"]),
        "digests": {ref: digests[ref] for ref in sorted(digests)},
    }


def judge_policy(state, policy=DEFAULT_POLICY, now=0, floor=1):
    """Judge freshness, anti rollback and copyleft tolerance."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "licensed":
        return state
    now = _count(now, 0, MAX_CLOCK)
    floor = _count(floor, 1, MAX_DOC_VERSION)
    if state["validUntil"] <= now:
        raise ValueError(ERROR)
    if state["version"] < floor:
        raise ValueError(ERROR)
    weak = sorted(
        component["ref"]
        for component in state["components"]
        if any(item not in STRONG_LICENSES for item in component["licenses"])
    )
    if policy == "strict" and weak:
        raise ValueError(ERROR)
    return {
        "state": "judged",
        "stage": "policy",
        "stages": list(STAGES[:5]),
        "policy": policy,
        "version": state["version"],
        "validUntil": state["validUntil"],
        "order": list(state["order"]),
        "weak": weak,
        "digests": dict(state["digests"]),
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "order": [],
        "weak": [],
        "digest": "",
    }


def run_bom(document, pinned, roots, policy=DEFAULT_POLICY, now=0, floor=1, allowed=None):
    """Walk document, components, dependencies, licenses, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_document(document)
    except ValueError:
        return _reject("document", "malformed_document")
    try:
        components = parse_components(parsed)
    except ValueError:
        return _reject("components", "malformed_components")
    try:
        graph = resolve_graph(components, list(roots))
    except ValueError:
        return _reject("dependencies", "broken_dependencies")
    try:
        covered = check_coverage(graph, pinned, allowed)
    except ValueError:
        return _reject("licenses", "coverage_denied")
    try:
        judged = judge_policy(covered, policy, now, floor)
    except ValueError:
        return _reject("policy", "policy_denied")
    joined = "".join(judged["digests"][ref] for ref in judged["order"])
    return {
        "state": "accepted",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "policy": policy,
        "order": list(judged["order"]),
        "weak": list(judged["weak"]),
        "digest": hashlib.sha256(joined.encode("ascii")).hexdigest(),
    }