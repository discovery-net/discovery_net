"""Trusted module views, including policy-relevant extension payloads and sidecars.

Every root is specified before looking at candidate bytes. The order of fields
follows Lean.ModuleData. Name order differs between private and exported views.
"""

from discovery_net.verification_v2.coverage_gate import ARRAY, Node

from .terms import DECLARATIONS, NAT, SUPPORT, assumption, const, name, pair

MODULES = ("Claims", "Sealed", "Witnesses")
FULL = {
    "Claims": ("nonzero", "succ_nonzero", "answer_nonzero", "all_ne_zero"),
    "Sealed": ("nonzero", "succ_nonzero"),
    "Witnesses": ("direct", SUPPORT, "dataOnly", "via_succ", "proofDef", "zero_refutes"),
}
EXPORTED = {
    "Claims": ("nonzero", "all_ne_zero", "succ_nonzero", "answer_nonzero"),
    "Sealed": FULL["Sealed"],
    "Witnesses": ("via_succ", "direct", "dataOnly", "proofDef", "zero_refutes"),
}

# Start line, full width, and first character of the declaration name.
_RANGES = {
    "Claims": ((1, 37, 4), (6, 35, 6), (2, 69, 8), (7, 37, 6)),
    "Sealed": ((2, 37, 4), (3, 45, 6)),
    "Witnesses": ((4, 44, 8), (5, 54, 8), (7, 24, 4), (9, 33, 4), (3, 59, 16), (6, 69, 8)),
}
_USES = "_private.Lean.ExtraModUses.0.Lean.extraModUses"
_PACKAGE = "_private.Lean.Compiler.ModPkgExt.0.Lean.modPkgExt"
_SUMMARY = "_private.Lean.Util.CollectAxioms.0.Lean.exportedAxiomsExt"
_ORIGINAL = "_private.Lean.OriginalConstKind.0.Lean.privateConstKindsExt"
_IR = "Lean.IR.declMapExt"
_LCNF = "Lean.Compiler.LCNF."


def array(*items: Node | int) -> Node:
    return Node(ARRAY, items)


def _span(line: int, start: int, stop: int) -> Node:
    return Node(0, (pair(line, start), start, pair(line, stop), stop))


def _ranges(module: str, multipart: bool) -> Node:
    entries = []
    keys = list(EXPORTED[module])
    if module == "Witnesses":
        keys.insert(4, SUPPORT)
    for key, (line, width, start) in zip(keys, _RANGES[module], strict=True):
        line += 2 if multipart else 0
        end = start + len(key.split(".")[-1])
        entries.append(pair(name(key), pair(_span(line, 0, width), _span(line, start, end))))
    return array(*entries)


def _summaries(module: str, multipart: bool) -> Node:
    # Compiler summaries are covered exactly but confer no trust.
    assumed = "succ_nonzero"
    uses = {
        "all_ne_zero": "all_ne_zero",
        "answer_nonzero": "answer_nonzero",
        assumed: "propext" if module == "Claims" else assumed,
        SUPPORT: assumed,
        "via_succ": assumed,
    }
    keys = list(EXPORTED[module])
    if module == "Witnesses" and not multipart:
        keys.insert(4, SUPPORT)
    return array(*(pair(name(k), array(name(uses[k])) if k in uses else array()) for k in keys))


def _ir_entries(module: str, *, signature: bool) -> Node:
    if module != "Witnesses":
        return array()
    key = name("dataOnly")
    if signature:
        return array(Node(1, (key, array(), 8, Node(1, (3, 0)))))
    body = Node(0, (1, 12, Node(11, (Node(0, (42,)),)), Node(10, (Node(0, (1,)),))))
    return array(Node(0, (key, array(), 8, body, Node(0, (0, 0, 1)))))


def _compiler(full: bool) -> dict[str, Node]:
    key = name("dataOnly")
    sig = Node(0, (key, 0, NAT, array()), (1,))
    impure = Node(0, (key, 0, const("tobj", 1946111359), array()), (1,))
    var = name("_uniq.1")
    binding = Node(0, (var, name("_x.1"), NAT, Node(0, (Node(0, (42,)),))))
    body = Node(0, (pair(binding, Node(5, (var,))),))
    decl = array(Node(0, (sig, body, 0), (0,)))
    groups = {
        _LCNF + "baseExt": decl,
        _LCNF + "monoExt": decl,
        _LCNF + "impureSigExt": array(impure),
    }
    if full:
        groups[_LCNF + "UnreachableBranches.functionSummariesExt"] = array(pair(key, 1))
    return groups


def _extra_uses(module: str, multipart: bool) -> Node:
    core = Node(0, (name("Init.Core"),), (0,))
    public = Node(0, (name("Init.Core"),), (1,))
    tactics = Node(0, (name("Init.Tactics"),), (0,))
    if module == "Witnesses":
        return array(core, public, tactics) if multipart else array(core, tactics)
    return array(public, core) if multipart else array(core)


def _extensions(module: str, part: str, multipart: bool) -> dict[str, Node]:
    if part == "ir":
        return {
            _IR: _ir_entries(module, signature=False),
            "Lean.regularInitAttr": array(),
            _PACKAGE: array(0),
        }
    full = not multipart or part == "olean.private"
    groups: dict[str, Node] = {}
    if not multipart and module == "Witnesses":
        groups["_private.Lean.Namespace.0.Lean.namespacesExt"] = array(0)
    if not multipart or part != "olean":
        groups["Lean.declRangeExt"] = _ranges(module, multipart)
    groups[_SUMMARY] = _summaries(module, multipart)
    if multipart and module != "Sealed":
        proofs = [key for key in EXPORTED[module] if DECLARATIONS[key].tag == 2]
        groups[_ORIGINAL] = array(*(pair(name(key), 1) for key in proofs))
    groups[_PACKAGE] = array(0)
    if module == "Witnesses":
        groups[_IR] = _ir_entries(module, signature=multipart)
    if full:
        groups[_USES] = _extra_uses(module, multipart)
    if module == "Witnesses":
        groups.update(_compiler(full))
    groups["Lean.deprecatedModuleExt"] = array(0)
    return groups


def _imports(module: str) -> Node:
    # importAll, isExported, isMeta bytes in the scalar word.
    imports = [Node(0, (name("Init"),), (flags,)) for flags in (0x100, 0x10100)]
    if module == "Witnesses":
        imports.append(Node(0, (name("Sealed"),), (0x100,)))
    return array(*imports)


def module_data(module: str, part: str, *, multipart: bool) -> Node:
    """Build all five arrays and the layout bit of a fixed module view."""
    if part == "ir.sig":
        return Node(0, (array(),) * 5, (0,))
    groups = _extensions(module, part, multipart)
    entries = array(*(pair(name(key), values) for key, values in groups.items()))
    if part == "ir":
        extra = array(name("dataOnly")) if module == "Witnesses" else array()
        return Node(0, (_imports(module), array(), array(), extra, entries), (1,))
    exported = multipart and part != "olean.private"
    keys = EXPORTED[module] if exported else FULL[module]
    declarations = []
    for key in keys:
        decl = DECLARATIONS[key]
        if decl.tag == 2 and (exported or module == "Sealed"):
            decl = assumption(key)
        declarations.append(decl)
    fields = _imports(module), array(*map(name, keys)), array(*declarations), array(), entries
    return Node(0, fields, (int(multipart),))
