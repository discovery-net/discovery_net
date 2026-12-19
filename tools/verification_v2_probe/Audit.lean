import Lean.Replay
import Lean.Util.FoldConsts

/- Observations on fixed examples only. The Python coverage comparison has already finished.
   This program has no verdict authority and must never be used on submissions. -/
open Lean

abbrev Decls := Std.HashMap Name ConstantInfo

def inspectParts (layout name : String) : IO Decls := do
  let multipart := layout == "multipart"
  let suffixes := if multipart then #["", ".server", ".private"] else #[""]
  let files := suffixes.map fun ext => System.FilePath.mk (layout ++ "/" ++ name ++ ".olean" ++ ext)
  let parts ← readModuleDataParts files
  for (data, _) in parts do
    unless data.isModule == multipart && data.constNames == data.constants.map (·.name) do
      throw <| IO.userError "unexpected fixture layout"
  let sizes := parts.map fun p => p.1.constants.size
  let extensions := parts.map fun p => p.1.entries.size
  IO.println s!"{layout}/{name} declarations={sizes} extension groups={extensions}"
  let some (full, _) := parts.back? | throw <| IO.userError "no parts"
  if multipart && name == "Witnesses" then
    let privateNames := full.constNames.filter isPrivateName
    unless sizes == #[5, 5, 6] && privateNames.size == 1 &&
        !(parts.take 2).any (fun p => p.1.constNames.any isPrivateName) do
      throw <| IO.userError "expected the private helper only in the last part"
  let mut declarations : Decls := {}
  for c in full.constants do
    if c.isUnsafe || c.isPartial || declarations.contains c.name then
      throw <| IO.userError s!"unexpected fixture declaration {c.name}"
    declarations := declarations.insert c.name c
  return declarations

def lookup (env : Kernel.Environment) (name : Name) : IO ConstantInfo := do
  let some c := env.find? name | throw <| IO.userError s!"missing declaration {name}"
  return c

-- Walk replayed types and values directly, without the compiler's exported axiom summaries.
def checkAxioms (env : Kernel.Environment) (name : Name) (expected : Array Name) : IO Unit := do
  let mut pending := [name]
  let mut seen : NameSet := {}
  let mut axioms : NameSet := {}
  for _ in [:10000] do
    let next :: rest := pending | break
    pending := rest
    if seen.contains next then continue
    seen := seen.insert next
    let c ← lookup env next
    if c.isAxiom then axioms := axioms.insert next
    pending := c.getUsedConstantsAsSet.toList ++ pending
  unless pending.isEmpty && axioms.toArray == expected do
    throw <| IO.userError s!"unexpected or unfinished audit for {name}: {axioms.toArray}"
  IO.println s!"{name} reaches {axioms.toArray}"

def sameType (env : Kernel.Environment) (a b : Expr) : IO Bool := do
  let e := Environment.ofKernelEnv env
  let .ok forward := Kernel.isDefEq e {} a b | throw <| IO.userError "comparison interrupted"
  let .ok reverse := Kernel.isDefEq e {} b a | throw <| IO.userError "comparison interrupted"
  unless forward == reverse do throw <| IO.userError "asymmetric comparison"
  return forward

def isProposition (env : Kernel.Environment) (type : Expr) : IO Bool := do
  if type.hasMVar || type.hasFVar || type.hasLooseBVars then
    throw <| IO.userError "open type"
  let .ok sort := Kernel.check (.ofKernelEnv env) {} type | throw <| IO.userError "ill-typed"
  return ← sameType env sort (.sort .zero)

-- A valid proof can survive deleting the private helper and the rest of the module.
-- This deliberately incomplete reconstruction is a counterexample to using replay for coverage.
def checkOmission (env : Kernel.Environment) (witnesses : Decls) : IO Unit := do
  let some direct := witnesses[`direct]? | throw <| IO.userError "missing direct proof"
  let subset ← env.replay (({} : Decls).insert `direct direct)
  unless (← lookup subset `direct) == direct && (subset.find? `via_succ).isNone do
    throw <| IO.userError "unexpected result from partial replay"
  IO.println "One declaration replayed with all module extensions and five declarations omitted."

def checkSeal (targets : Kernel.Environment) (sealedDecls : Decls) : IO Unit := do
  let original ← lookup targets `succ_nonzero
  let .defnInfo helper ← lookup targets `nonzero | throw <| IO.userError "expected definition"
  let replacement := ConstantInfo.axiomInfo { original.toConstantVal with isUnsafe := false }
  let matchesSeal := fun (ds : Decls) =>
    ds.size == 2 && ds[`succ_nonzero]? == some replacement && ds[`nonzero]? == some (.defnInfo helper)
  unless original.isTheorem && (← isProposition targets original.type) && matchesSeal sealedDecls do
    throw <| IO.userError "the sealed fixture changed the statement or its helper"
  let wrong := mkLambda `n .default (mkConst `Nat) (mkConst `True)
  if matchesSeal (sealedDecls.insert `nonzero (.defnInfo { helper with value := wrong })) ||
      matchesSeal (sealedDecls.insert `succ_nonzero original) then
    throw <| IO.userError "failed seal control"

-- Replay only fresh names. Targets and proofs extend the same immutable Init separately.
def replayFresh (env : Kernel.Environment) (decls : Decls) : IO Kernel.Environment := do
  for (key, _) in decls do
    if (env.find? key).isSome then throw <| IO.userError s!"conflicting owner of {key}"
  env.replay decls

-- The only comparison targets in these examples are defined entirely in the common base.
-- A target-local helper would acquire a different meaning in the proof environment.
def commonTarget (base : Kernel.Environment) (target : Expr) : Bool :=
  target.getUsedConstants.all fun key => (base.find? key).isSome

def checkLayout (base : Kernel.Environment) (layout : String) : IO Unit := do
  let targets ← replayFresh base (← inspectParts layout "Claims")
  let sealedDecls ← inspectParts layout "Sealed"
  checkSeal targets sealedDecls
  let sealedEnv ← replayFresh base sealedDecls
  let witnesses ← inspectParts layout "Witnesses"
  unless witnesses.size == 6 do throw <| IO.userError "expected six witness declarations"
  checkOmission sealedEnv witnesses
  let proofs ← replayFresh sealedEnv witnesses
  let answer := (← lookup targets `answer_nonzero).type
  let universal := (← lookup targets `all_ne_zero).type
  if commonTarget base (← lookup targets `succ_nonzero).type then
    throw <| IO.userError "failed target-local helper control"
  IO.println "Target-local name excluded from comparison."
  unless (← isProposition targets answer) && (← isProposition targets universal) do
    throw <| IO.userError "expected independent proposition targets"
  for (name, target) in [(`via_succ, answer), (`direct, answer),
                         (`zero_refutes, mkApp (mkConst `Not) universal), (`proofDef, mkConst `True)] do
    unless commonTarget base target && (← isProposition base target) do
      throw <| IO.userError "target requires declarations outside the common base"
    let c ← lookup proofs name
    unless (c.isTheorem || c.isDefinition) && c.levelParams.isEmpty &&
        (← isProposition proofs c.type) && (← sameType proofs c.type target) do
      throw <| IO.userError s!"type mismatch for {name}"
  if (← isProposition proofs (← lookup proofs `dataOnly).type) ||
      (← sameType proofs (← lookup proofs `via_succ).type universal) then
    throw <| IO.userError "failed negative control"
  checkAxioms targets `succ_nonzero #[`propext]
  checkAxioms proofs `succ_nonzero #[`succ_nonzero]
  checkAxioms proofs `via_succ #[`succ_nonzero]
  for name in [`direct, `zero_refutes, `proofDef] do checkAxioms proofs name #[]

def main : IO Unit := do
  initSearchPath (← findSysroot)
  let base ← importModules #[{ module := `Init }] {} (trustLevel := 0) (loadExts := false)
  for layout in ["ordinary", "multipart"] do checkLayout base.toKernelEnv layout
  IO.println "Fixed examples complete. General module coverage remains unsupported."
