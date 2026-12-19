"""Fixed declaration DAG, monomorphic except for references to Init.

The final words are Lean's native cache fields, including the binder flags.
These are data to be reproduced exactly. No name comparison uses a cache.
"""

from functools import cache

from discovery_net.verification_v2.coverage_gate import Node

SUPPORT = "_private.Witnesses.0.support"
_NAME_CACHE = {
    "Eq": 0xDFBFF609F865258F,
    "Eq.casesOn": 0x519DF532AFB8F0FA,
    "Eq.refl": 0xBB157D00B56B0648,
    "False": 0x0C98AF32B1B07AE3,
    "False.elim": 0x2F3E9C2832367233,
    "HEq": 0xBC98C44ABFA9B443,
    "HEq.refl": 0x297FDFCC2DE3CAB4,
    "Init": 0x1A1EDCC8B30C6698,
    "Init.Core": 0xFB7949DA8FB5A8B4,
    "Init.Tactics": 0x2EDB56AE36DD98EA,
    "Lean": 0xA5D043E97E53C146,
    "Lean.Compiler": 0x768F886D0B48C344,
    "Lean.Compiler.LCNF": 0xB82C080539F54CE5,
    "Lean.Compiler.LCNF.UnreachableBranches": 0x83600E9B458782C6,
    "Lean.Compiler.LCNF.UnreachableBranches.functionSummariesExt": 0x59D498C311F9D9D2,
    "Lean.Compiler.LCNF.baseExt": 0x26B7B1077EA5DF91,
    "Lean.Compiler.LCNF.impureSigExt": 0xED93CCC1389A96F5,
    "Lean.Compiler.LCNF.monoExt": 0xBB674B3514C347A1,
    "Lean.IR": 0x0C6F8BF09673DCE1,
    "Lean.IR.declMapExt": 0x6A7C921D2D96ECB0,
    "Lean.declRangeExt": 0x12786E29E9DC7306,
    "Lean.deprecatedModuleExt": 0xC591FDA6E40BA770,
    "Lean.regularInitAttr": 0xA747EC63DBC5593C,
    "Nat": 0x9ECC0D3A68DFDD9B,
    "Nat.ctorIdx": 0xB4AA3E1EB3EADA7A,
    "Nat.succ": 0xDF9C287DF649A55D,
    "Nat.succ_ne_zero": 0x8E68FC1BB7728A57,
    "Ne": 0x5CEB91764646F7A1,
    "OfNat": 0xF4C1D8F36CA6F187,
    "OfNat.ofNat": 0xD8323164223A6C02,
    "Sealed": 0xA1D5DC3E1FF3B481,
    "True": 0xA4BB0D768367154E,
    "True.intro": 0xFABDB6DCDB7B98B1,
    "_private": 0x99C1C622504BD667,
    "_private.Lean": 0x8FACD612827E125A,
    "_private.Lean.Compiler": 0x14D766AC1CE3F548,
    "_private.Lean.Compiler.ModPkgExt": 0xE69BABE51E1BCC4B,
    "_private.Lean.Compiler.ModPkgExt.0": 0x46674C546F5D1836,
    "_private.Lean.Compiler.ModPkgExt.0.Lean": 0x6E14D670B775675F,
    "_private.Lean.Compiler.ModPkgExt.0.Lean.modPkgExt": 0x53F90BD1A70E87B3,
    "_private.Lean.ExtraModUses": 0x6725C8758F7D45C2,
    "_private.Lean.ExtraModUses.0": 0xAD8BF21B91627DA3,
    "_private.Lean.ExtraModUses.0.Lean": 0x754FEC55502D50EE,
    "_private.Lean.ExtraModUses.0.Lean.extraModUses": 0x94053EA304D4F142,
    "_private.Lean.Namespace": 0x273FD6A0ABB45039,
    "_private.Lean.Namespace.0": 0x0C1566D83A9E9D1C,
    "_private.Lean.Namespace.0.Lean": 0xB3D7CEC15D94173D,
    "_private.Lean.Namespace.0.Lean.namespacesExt": 0xFAB52CFE4D85A9D2,
    "_private.Lean.OriginalConstKind": 0x13447C031A1E2326,
    "_private.Lean.OriginalConstKind.0": 0x5018D8578A90E52F,
    "_private.Lean.OriginalConstKind.0.Lean": 0x67C9F9E95749B4C2,
    "_private.Lean.OriginalConstKind.0.Lean.privateConstKindsExt": 0xD44B3BD39321A472,
    "_private.Lean.Util": 0x9C131EA03E9B142C,
    "_private.Lean.Util.CollectAxioms": 0xDE27CC2F23FD37A3,
    "_private.Lean.Util.CollectAxioms.0": 0x3A7320B364727B6E,
    "_private.Lean.Util.CollectAxioms.0.Lean": 0xC77B6ABADAA95197,
    "_private.Lean.Util.CollectAxioms.0.Lean.exportedAxiomsExt": 0xC43DE074BBC8A5C0,
    "_private.Witnesses": 0x816D3DF6151D8AFC,
    "_private.Witnesses.0": 0xCF0FA22D5F296D1D,
    "_private.Witnesses.0.support": 0xB4F83D62CC619FEC,
    "_uniq": 0x37374ACAAAA28DED,
    "_uniq.1": 0x227297BD7E58A374,
    "_x": 0x6AD9090BFB1C01B5,
    "_x.1": 0x10FA0878BB406AAC,
    "a": 0x6CCB214A796350F7,
    "a._@": 0xFFFE7F8E42A20F32,
    "a._@._internal": 0x4B6EE013BBDFDAFA,
    "a._@._internal.0": 0x8A7CD38CC7B2F69B,
    "a._@._internal.0.Witnesses": 0xD2A0AD933E6BF3B0,
    "a._@._internal.0.Witnesses.1077537311": 0xD65B82F75BCDE41B,
    "a._@._internal.0.Witnesses.1077537311._hygCtx": 0x39D0A09300514F20,
    "a._@._internal.0.Witnesses.1077537311._hygCtx._hyg": 0xBBC284AC87C3BD84,
    "a._@._internal.0.Witnesses.1077537311._hygCtx._hyg.17": 0x9061CF2467F3D572,
    "a._@._internal._hyg": 0x8B142CFDCE0ABA46,
    "a._@._internal._hyg.0": 0x1101E3C64835D4CF,
    "all_ne_zero": 0x8F51E540F000CC4D,
    "answer_nonzero": 0xDF0464D52EF68D07,
    "dataOnly": 0xA67D4B4C212F1070,
    "direct": 0xA4A9C7D01AF5DD67,
    "h": 0x794457C54DCFB5B0,
    "h._@": 0xC99B37CF25F085B1,
    "h._@.Witnesses": 0xB37C565085332FE2,
    "h._@.Witnesses.1077537311": 0x014E8CE96B290101,
    "h._@.Witnesses.1077537311._hygCtx": 0xB94F905EE3745142,
    "h._@.Witnesses.1077537311._hygCtx._hyg": 0xCA4B80BC32CC22CE,
    "h._@.Witnesses.1077537311._hygCtx._hyg.19": 0xD757A57D2BF8CDF4,
    "instOfNatNat": 0x5F93FEB32CAC08D9,
    "n": 0x8A82F3AC4FBC4355,
    "noConfusion_of_Nat": 0x40CF451C8D0DD697,
    "nonzero": 0x096BFB7A0C6F61E4,
    "proofDef": 0xB21D557034916934,
    "propext": 0xAC27037D1E319635,
    "rfl": 0xF0AD843D47FD2A4D,
    "succ_nonzero": 0xC2C18ED3C7BA9147,
    "t": 0x355B7E92732BE47B,
    "t._@": 0xA785817EAAD7C25E,
    "t._@.Witnesses": 0xD61C956E134CF7D9,
    "t._@.Witnesses.1077537311": 0xEAB3708D76A469FE,
    "t._@.Witnesses.1077537311._hygCtx": 0x783A715BA6DF0829,
    "t._@.Witnesses.1077537311._hygCtx._hyg": 0x420607A433D5CAC1,
    "t._@.Witnesses.1077537311._hygCtx._hyg.18": 0x92437C914B31563D,
    "tobj": 0x0CE98DCB148AA819,
    "via_succ": 0x54DB148B608914B2,
    "zero_refutes": 0xC91D76BC2D92ED19,
}


@cache
def name(text: str) -> Node:
    """Every decimal component in these examples is a Lean Name.num."""
    prefix, _, last = text.rpartition(".")
    parent = name(prefix) if prefix else 0
    fields = (parent, int(last) if last.isdecimal() else last)
    return Node(2 if last.isdecimal() else 1, fields, (_NAME_CACHE[text],))


def pair(left: Node | int, right: Node | int) -> Node:
    return Node(0, (left, right))


def _cons(head: Node | int, tail: Node | int = 0) -> Node:
    return Node(1, (head, tail))


_ZERO = _cons(0)
_ONE = _cons(Node(1, (0,), (1101033050548,)))


def const(key: str, word: int, levels: Node | int = 0) -> Node:
    return Node(4, (name(key), levels), (word,))


def _app(fn: Node, arg: Node, word: int) -> Node:
    return Node(5, (fn, arg), (word,))


def _lam(key: str, domain: Node, body: Node, word: int) -> Node:
    return Node(6, (name(key), domain, body), (word, 0))


def _forall(key: str, domain: Node, body: Node, word: int) -> Node:
    return Node(7, (name(key), domain, body), (word, 0))


NAT = const("Nat", 421340980)
_FALSE = const("False", 128226459)
_VAR = Node(0, (0,), (17592537633786,))
_NE = _app(const("Ne", 729817625, _ONE), NAT, 6103477372)
_OF_NAT = _app(const("OfNat.ofNat", 414665008, _ZERO), NAT, 5854364937)


def _numeral(n: int, literal: int, partial: int, instance: int, result: int) -> Node:
    arg = Node(9, (Node(0, (n,)),), (literal,))
    inst = _app(const("instOfNatNat", 302049544), arg, instance)
    return _app(_app(_OF_NAT, arg, partial), inst, result)


_ZERO_NAT = _numeral(0, 2218555982, 8980239688, 7978558173, 15242108174)
_PREV = _numeral(41, 2436409902, 10462560881, 7420103900, 16466320791)
_ANSWER = _numeral(42, 3764645514, 9507209617, 7817458684, 15051495495)
_TARGET = _app(_app(_NE, _ANSWER, 17766860358), _ZERO_NAT, 25404597751)
_BODY = _app(_app(_NE, _VAR, 17604574799921), _ZERO_NAT, 17612669029788)
_UNIVERSAL = _forall("n", NAT, _BODY, 23411700478)
_SUCC = _app(const("Nat.succ", 1268112261), _VAR, 17599657630052)
_STATEMENT = _forall(
    "n", NAT, _app(const("nonzero", 903024884), _SUCC, 17604786007323), 16987757037
)


def _cases_motive(eq_answer: Node, eq_zero: Node, heq: Node, one: Node) -> Node:
    """Dependent motive for Eq.casesOn in the direct proof."""
    two = Node(0, (2,), (52779101057650,))
    three = Node(0, (3,), (70369649708846,))
    relation = _app(
        _app(heq, three, 70402156915959), _app(eq_answer, two, 52800751470111), 70403719619269
    )
    motive = _forall("h", _app(relation, one, 70408278673060), _FALSE, 70414459098991)
    motive = _forall("h", _app(eq_zero, one, 35209260037405), motive, 52825345758400)
    motive = _lam(
        "t._@.Witnesses.1077537311._hygCtx._hyg.18",
        _app(eq_answer, _VAR, 17615718992410),
        motive,
        35237631926512,
    )
    return _lam(
        "a._@._internal.0.Witnesses.1077537311._hygCtx._hyg.17", NAT, motive, 17652205164138
    )


def _direct() -> Node:
    """Elaboration of the direct proof by cases, including generated binder names."""
    one = Node(0, (1,), (35186539576422,))
    eq = _app(const("Eq", 2480181988, _ONE), NAT, 7114234309)
    eq_answer = _app(eq, _ANSWER, 17909360227)
    premise = _app(eq_answer, _ZERO_NAT, 23673435478)
    eq_zero = _app(eq, _ZERO_NAT, 20184122040)
    heq = _app(const("HEq", 1200062168, _ZERO), premise, 28287562521)
    cases = _app(const("Eq.casesOn", 1859340734, _cons(0, _ONE)), NAT, 5615465479)
    cases = _app(cases, _ANSWER, 18164691961)
    motive = _cases_motive(eq_answer, eq_zero, heq, one)
    cases = _app(
        _app(_app(cases, motive, 17656236078131), _ZERO_NAT, 17660669451462), _VAR, 17661029740515
    )
    refl = _app(const("Eq.refl", 3610972417, _ONE), NAT, 7466207780)
    result = _app(
        _app(heq, one, 35217598152296), _app(eq_answer, _ANSWER, 24604213509), 35222923267637
    )
    result = _app(result, _app(refl, _ANSWER, 17514895918), 35226634146214)
    result = _forall("h", result, _FALSE, 35228040576120)
    absurd = _app(const("False.elim", 2368668641, _ZERO), result, 35234941768753)
    discr = _app(const("noConfusion_of_Nat", 3806206679, _ONE), NAT, 5573238634)
    discr = _app(discr, const("Nat.ctorIdx", 1216645209), 10166157923)
    discr = _app(
        _app(_app(discr, _ZERO_NAT, 19156795734), _ANSWER, 24628204244), _VAR, 17618529173865
    )
    branch = _lam(
        "h._@.Witnesses.1077537311._hygCtx._hyg.19",
        _app(eq_zero, _ANSWER, 22808429746),
        _app(absurd, discr, 35237043116030),
        17648909818128,
    )
    cases = _app(
        _app(cases, branch, 17669391140566), _app(refl, _ZERO_NAT, 19181089837), 17671157537476
    )
    hrefl = _app(
        _app(const("HEq.refl", 303563118, _ZERO), premise, 28454397311), _VAR, 17626289562822
    )
    return _lam("h", premise, _app(cases, hrefl, 17676077913581), 88249133342)


def _refutation() -> Node:
    refl = _app(_app(const("rfl", 1212124763, _ONE), NAT, 7717241062), _ZERO_NAT, 17269974295)
    return _lam(
        "h",
        _UNIVERSAL,
        _app(_app(_VAR, _ZERO_NAT, 17610829444211), refl, 17615933007401),
        27500417207,
    )


def _definition(key: str, ty: Node, value: Node, height: int) -> Node:
    info = Node(0, (name(key), 0, ty))
    hints = Node(2, (), (height,))
    return Node(1, (Node(0, (info, value, hints, _cons(name(key))), (1,)),))


def _theorem(key: str, ty: Node, value: Node) -> Node:
    info = Node(0, (name(key), 0, ty))
    return Node(2, (Node(0, (info, value, _cons(name(key)))),))


def assumption(key: str) -> Node:
    """Replace only the proof. The name and closed type come from the fixed targets."""
    return Node(0, (Node(0, (Node(0, (name(key), 0, _TYPES[key])),), (0,)),))


_TYPES = {
    "succ_nonzero": _STATEMENT,
    "all_ne_zero": _UNIVERSAL,
    "answer_nonzero": _TARGET,
    "via_succ": _TARGET,
    "direct": _TARGET,
    "zero_refutes": _forall("a._@._internal._hyg.0", _UNIVERSAL, _FALSE, 27508603548),
}
DECLARATIONS = {
    "nonzero": _definition(
        "nonzero",
        _forall("n", NAT, Node(3, (0,), (3944470172,)), 5674422848),
        _lam("n", NAT, _BODY, 23411700478),
        3,
    ),
    "succ_nonzero": _theorem(
        "succ_nonzero",
        _STATEMENT,
        _lam(
            "n", NAT, _app(const("Nat.succ_ne_zero", 3862008292), _VAR, 17600364170841), 10638728899
        ),
    ),
    "answer_nonzero": assumption("answer_nonzero"),
    "all_ne_zero": assumption("all_ne_zero"),
    "direct": _theorem("direct", _TARGET, _direct()),
    SUPPORT: _theorem(
        SUPPORT, _TARGET, _app(const("succ_nonzero", 3178731824), _PREV, 19875203235)
    ),
    "dataOnly": _definition("dataOnly", NAT, _ANSWER, 2),
    "via_succ": _theorem("via_succ", _TARGET, const(SUPPORT, 1721616930)),
    "proofDef": _definition(
        "proofDef", const("True", 3270818714), const("True.intro", 1984799654), 1
    ),
    "zero_refutes": _theorem("zero_refutes", _TYPES["zero_refutes"], _refutation()),
}
