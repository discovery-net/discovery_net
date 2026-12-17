import Lean

set_option linter.deprecated false

open Lean

namespace DiscoveryVerify

-- Each checker process handles exactly one request.
initialize budget : IO.Ref Nat ← IO.mkRef 200000000
initialize incomplete : IO.Ref Bool ← IO.mkRef false

private def exhaust : IO Unit := do
  incomplete.set true
  throw (IO.userError "kernel budget exhausted")

private def classify : Kernel.Exception → IO Unit
  | .deterministicTimeout | .excessiveMemory | .deepRecursion | .interrupted => exhaust
  | .other _ => throw (IO.userError "indeterminate kernel exception")
  | _ => pure ()

private def accepts (env : Environment) (d : Declaration) : IO Bool := do
  match env.addDeclCore (← budget.get).toUSize 1024 d none with
  | .ok _ => return true
  | .error ex =>
    classify ex
    return false

/-
Copyright (c) 2023 Kim Morrison. All rights reserved.
Released under Apache 2.0 license as described in the file LICENSE.
Authors: Kim Morrison
-/
-- Adapted from Lean v4.36.0, Lean/Replay.lean (see Lean-LICENSE).
-- Preserve constructor/recursor checks, bound kernel calls and recursive traversal.
namespace Bounded
namespace Replay

structure Context where
  newConstants : Std.HashMap Name ConstantInfo

structure State where
  env : Kernel.Environment
  remaining : NameSet := {}
  pending : NameSet := {}
  postponedConstructors : NameSet := {}
  postponedRecursors : NameSet := {}

abbrev M := ReaderT Context <| StateRefT State IO

/-- Check if a `Name` still needs processing. If so, move it from `remaining` to `pending`. -/
def isTodo (name : Name) : M Bool := do
  let r := (← get).remaining
  if r.contains name then
    modify fun s => { s with remaining := s.remaining.erase name, pending := s.pending.insert name }
    return true
  else
    return false

/-- Use the current `Environment` to throw a `Kernel.Exception`. -/
def throwKernelException (ex : Kernel.Exception) : M Unit := do
  throw <| .userError <| (← ex.toMessageData {} |>.toString)

/-- Add a declaration, possibly throwing a `Kernel.Exception`. -/
def addDecl (d : Declaration) : M Unit := do
  match (← get).env.addDeclCore (← budget.get).toUSize 1024 d (cancelTk? := none) with
  | .ok env => modify fun s => { s with env := env }
  | .error ex =>
    classify ex
    throwKernelException ex

mutual
/--
Check if a `Name` still needs to be processed (i.e. is in `remaining`).

If so, recursively replay any constants it refers to,
to ensure we add declarations in the right order.

The construct the `Declaration` from its stored `ConstantInfo`,
and add it to the environment.
-/
partial def replayConstant (name : Name) : M Unit := do
  if (← get).pending.size > 1024 then exhaust
  if ← isTodo name then
    let some ci := (← read).newConstants[name]? | unreachable!
    replayConstants ci.getUsedConstantsAsSet
    -- Check that this name is still pending: a mutual block may have taken care of it.
    if (← get).pending.contains name then
      try
        match ci with
        | .defnInfo   info =>
          addDecl (Declaration.defnDecl   info)
        | .thmInfo    info =>
          -- Ignore duplicate theorems. This code is identical to that in `finalizeImport` before it
          -- added extended duplicates support for the module system, which is not relevant for us
          -- here as we always load all .olean information. We need this case *because* of the module
          -- system -- as we have more data loaded than it, we might encounter duplicate private
          -- theorems where elaboration under the module system would have only one of them in scope.
          if let some (.thmInfo info') := (← get).env.find? ci.name then
            if info.name == info'.name &&
              info.type == info'.type &&
              info.levelParams == info'.levelParams &&
              info.all == info'.all
            then
              return
          addDecl (Declaration.thmDecl    info)
        | .axiomInfo  info =>
          addDecl (Declaration.axiomDecl  info)
        | .opaqueInfo info =>
          addDecl (Declaration.opaqueDecl info)
        | .inductInfo info =>
          let lparams := info.levelParams
          let nparams := info.numParams
          let all ← info.all.mapM fun n => do pure <| ((← read).newConstants[n]!)
          for o in all do
            modify fun s =>
              { s with remaining := s.remaining.erase o.name, pending := s.pending.erase o.name }
          let ctorInfo ← all.mapM fun ci => do
            pure (ci, ← ci.inductiveVal!.ctors.mapM fun n => do
              pure ((← read).newConstants[n]!))
          -- Make sure we are really finished with the constructors.
          for (_, ctors) in ctorInfo do
            for ctor in ctors do
              replayConstants ctor.getUsedConstantsAsSet
          let types : List InductiveType := ctorInfo.map fun ⟨ci, ctors⟩ =>
            { name := ci.name
              type := ci.type
              ctors := ctors.map fun ci => { name := ci.name, type := ci.type } }
          addDecl (Declaration.inductDecl lparams nparams types false)
        -- We postpone checking constructors,
        -- and at the end make sure they are identical
        -- to the constructors generated when we replay the inductives.
        | .ctorInfo info =>
          modify fun s => { s with postponedConstructors := s.postponedConstructors.insert info.name }
        -- Similarly we postpone checking recursors.
        | .recInfo info =>
          modify fun s => { s with postponedRecursors := s.postponedRecursors.insert info.name }
        | .quotInfo _ =>
          -- `Quot.lift` and `Quot.ind` have types that reference `Eq`,
          -- so we need to ensure `Eq` is replayed before adding the quotient declaration.
          replayConstant `Eq
          addDecl (Declaration.quotDecl)
        modify fun s => { s with pending := s.pending.erase name }
      catch ex =>
        throw <| .userError s!"while replaying declaration '{name}':\n{ex}"

/-- Replay a set of constants one at a time. -/
partial def replayConstants (names : NameSet) : M Unit := do
  for n in names do replayConstant n

end

/--
Check that all postponed constructors are identical to those generated
when we replayed the inductives.
-/
def checkPostponedConstructors : M Unit := do
  for ctor in (← get).postponedConstructors do
    match (← get).env.find? ctor, (← read).newConstants[ctor]? with
    | some (.ctorInfo info), some (.ctorInfo info') =>
      if ! (info == info') then throw <| IO.userError s!"Invalid constructor {ctor}"
    | _, _ => throw <| IO.userError s!"No such constructor {ctor}"

/--
Check that all postponed recursors are identical to those generated
when we replayed the inductives.
-/
def checkPostponedRecursors : M Unit := do
  for ctor in (← get).postponedRecursors do
    match (← get).env.find? ctor, (← read).newConstants[ctor]? with
    | some (.recInfo info), some (.recInfo info') =>
      if ! (info == info') then throw <| IO.userError s!"Invalid recursor {ctor}"
    | _, _ => throw <| IO.userError s!"No such recursor {ctor}"

end Replay

open Replay

/--
"Replay" some constants into a `Kernel.Environment`, sending them to the kernel for checking.

Throws a `IO.userError` if the kernel rejects a constant,
or if there are malformed recursors or constructors for inductive types.
-/
def replay (newConstants : Std.HashMap Name ConstantInfo) (env : Kernel.Environment) :
    IO Kernel.Environment := do
  let mut remaining : NameSet := ∅
  for (n, ci) in newConstants.toList do
    -- We skip unsafe constants, and also partial constants.
    -- Later we may want to handle partial constants.
    if !ci.isUnsafe && !ci.isPartial then
      remaining := remaining.insert n
  let (_, s) ← StateRefT'.run (s := { env, remaining }) do
    ReaderT.run (r := { newConstants }) do
      for n in remaining do
        replayConstant n
      checkPostponedConstructors
      checkPostponedRecursors
  return s.env


end Bounded

private def replayChecked (env : Environment) (cs : Std.HashMap Name ConstantInfo) :
    IO Environment := do
  return .ofKernelEnv (← Bounded.replay cs env.toKernelEnv)

private def standardAxioms : Std.HashSet Name :=
  Std.HashSet.ofList [``propext, ``Classical.choice, ``Quot.sound]

private def forbiddenExtensions : Std.HashSet Name :=
  Std.HashSet.ofList [
    `Lean.externAttr,
    `Lean.Compiler.implementedByAttr,
    `Lean.Compiler.CSimp.ext,
    `Lean.regularInitAttr,
    `Lean.builtinInitAttr
  ]

-- Import names come from untrusted module headers. Each component must be a single
-- path segment before Lean resolves it in a trusted library directory.
private def safeModuleName : Name → Bool
  | .anonymous => true
  | .num .. => false
  | .str parent part =>
    !part.isEmpty && part != "." && part != ".." &&
      !part.contains '/' && !part.contains '\\' && !part.contains '\x00' && safeModuleName parent

private def parseName (s : String) : Name :=
  s.toName

private def isAllowedPartialHelper (safeDefnNames : Std.HashSet Name) (c : ConstantInfo) : Bool :=
  match c with
  | .defnInfo v =>
    match v.name with
    | .str base "_unsafe_rec" => v.safety == .partial && safeDefnNames.contains base
    | _ => false
  | _ => false

private structure OleanEntry where
  moduleName : Name
  path : String
  deriving Inhabited

private def parseOleanEntry (j : Json) : Except String OleanEntry := do
  let modStr ← j.getObjValAs? String "module"
  let pathStr ← j.getObjValAs? String "path"
  return { moduleName := parseName modStr, path := pathStr }

private def parseOleanEntries (j : Json) (field : String) : Except String (Array OleanEntry) := do
  let arr ← j.getObjValAs? (Array Json) field
  arr.mapM parseOleanEntry

private def parseNameArray (j : Json) (field : String) : Except String (Array Name) := do
  let arr ← j.getObjValAs? (Array String) field
  return arr.map parseName

private def emitJson (responsePath? : Option String) (payload : Json) : IO Unit := do
  let text := payload.compress ++ "\n"
  match responsePath? with
  | some path => IO.FS.writeFile path text
  | none => IO.print text

private def failJson (responsePath? : Option String) (reason : String) : IO Unit := do
  do
    let kind := if ← incomplete.get then "budget" else "rejected"
    emitJson responsePath? <| Json.mkObj [
      ("ok", Json.bool false), ("kind", Json.str kind), ("reason", Json.str reason)]

private def okJson (responsePath? : Option String) (fields : List (String × Json)) : IO Unit := do
  emitJson responsePath? <| Json.mkObj (("ok", Json.bool true) :: fields)

private def checkForbiddenExtensions (md : ModuleData) (modName : Name) : Except String Unit := do
  for (extName, entries) in md.entries do
    if forbiddenExtensions.contains extName && !entries.isEmpty then
      throw s!"module '{modName}' uses forbidden attribute/extension '{extName}'"

private def readFullModuleData (path : String) :
    IO (Except String (ModuleData × Array ModuleData)) := do
  let mFile := System.FilePath.mk path
  let (main, _) ← readModuleData mFile
  if !main.isModule then
    return .ok (main, #[main])
  let sFile := OLeanLevel.server.adjustFileName mFile
  let pFile := OLeanLevel.private.adjustFileName mFile
  if !(← sFile.pathExists) || !(← pFile.pathExists) then
    return .error s!"module '{path}' is missing .olean.server or .olean.private companion files"
  let parts ← readModuleDataParts #[mFile, sFile, pFile]
  let allMds := parts.map (·.1)
  match parts[2]? with
  | some (priv, _) => return .ok (priv, allMds)
  | none => return .error s!"module '{path}' failed to load .olean.private companion data"

private def loadTrustedImports (req : Json) (oleans : Array OleanEntry) :
    IO (Except String (Environment × Std.HashSet Name)) := do
  let mathlib := (req.getObjValAs? Bool "mathlib").toOption.getD false
  let mut seen : Std.HashSet Name := Std.HashSet.ofList [`Init]
  let mut imports : Array Import := #[{ module := `Init }]
  for entry in oleans do
    match ← readFullModuleData entry.path with
    | .error err => return .error err
    | .ok (_, allMds) =>
      for md in allMds do
        for imp in md.imports do
          let root := imp.module.getRoot
          let trusted := root == `Init || root == `Std || (mathlib && root == `Mathlib)
          if trusted && !seen.contains imp.module then
            unless safeModuleName imp.module do
              return .error s!"invalid library module name '{imp.module}'"
            seen := seen.insert imp.module
            imports := imports.push { module := imp.module }
  -- Do not extend the direct import allowlist with transitive dependencies of Mathlib.
  let env ← importModules imports {} 0 (loadExts := false)
  return .ok (env, seen)

private def replayOleanIntoEnv
    (env : Environment)
    (entry : OleanEntry)
    (allowedImports : Std.HashSet Name)
    (enforceUserRules : Bool)
    (skipDecl? : Option Name := none) :
    IO (Except String (Environment × Array ConstantInfo × Option ConstantInfo)) := do
  let (md, allMds) ←
    match ← readFullModuleData entry.path with
    | .error err => return .error err
    | .ok res => pure res
  for partMd in allMds do
    if let .error err := checkForbiddenExtensions partMd entry.moduleName then
      return .error err
    for imp in partMd.imports do
      unless allowedImports.contains imp.module do
        return .error s!"module '{entry.moduleName}' imports disallowed module '{imp.module}'"
  let mut safeDefnNames : Std.HashSet Name := {}
  for c in md.constants do
    match c with
    | .defnInfo v =>
      if v.safety == .safe then
        safeDefnNames := safeDefnNames.insert v.name
    | _ => pure ()
  let mut newConsts : Std.HashMap Name ConstantInfo := {}
  let mut added : Array ConstantInfo := #[]
  let mut skipped? : Option ConstantInfo := none
  for c in md.constants do
    if skipDecl? == some c.name then
      skipped? := some c
    else if c.isUnsafe then
      return .error s!"constant '{c.name}' in '{entry.moduleName}' is unsafe"
    else if c.isPartial then
      if isAllowedPartialHelper safeDefnNames c then
        -- Terminating recursive definitions emit a compiler-only `._unsafe_rec` auxiliary
        -- skipped by `Environment.replay`. Skip it only when its safe base def exists here.
        pure ()
      else
        return .error s!"constant '{c.name}' in '{entry.moduleName}' is partial"
    else
      if enforceUserRules then
        match c with
        | .opaqueInfo _ =>
          return .error s!"constant '{c.name}' in '{entry.moduleName}' is opaque/partial"
        | .quotInfo _ =>
          return .error s!"constant '{c.name}' in '{entry.moduleName}' is a quotient primitive"
        | _ => pure ()
      if env.contains c.name || newConsts.contains c.name then
        return .error s!"duplicate constant '{c.name}' when replaying '{entry.moduleName}'"
      newConsts := newConsts.insert c.name c
      added := added.push c
  try
    let env' ← replayChecked env newConsts
    return .ok (env', added, skipped?)
  catch e =>
    return .error s!"kernel replay failed for '{entry.moduleName}': {e.toString}"

private partial def collectKernelAxiomsAux
    (env : Environment)
    (worklist : List Name)
    (visited : Std.HashSet Name)
    (axioms : Std.HashSet Name) :
    Except String (Std.HashSet Name × Std.HashSet Name) :=
  match worklist with
  | [] => return (visited, axioms)
  | n :: rest =>
    if visited.contains n then
      collectKernelAxiomsAux env rest visited axioms
    else
      let visited' := visited.insert n
      match env.find? n with
      | none =>
        throw s!"unknown constant '{n}' referenced during kernel axiom check"
      | some ci =>
        if ci.isUnsafe then
          throw s!"unsafe constant '{n}' referenced in dependency closure"
        else
          let (axioms', nextNames) :=
            match ci with
            | .axiomInfo v =>
              (axioms.insert n, v.type.getUsedConstants.toList)
            | .thmInfo v =>
              (axioms, v.type.getUsedConstants.toList ++ v.value.getUsedConstants.toList)
            | .defnInfo v =>
              (axioms, v.type.getUsedConstants.toList ++ v.value.getUsedConstants.toList)
            | .opaqueInfo v =>
              (axioms, v.type.getUsedConstants.toList ++ v.value.getUsedConstants.toList)
            | .inductInfo v =>
              (axioms, v.type.getUsedConstants.toList ++ v.ctors)
            | .ctorInfo v =>
              (axioms, v.type.getUsedConstants.toList)
            | .recInfo v =>
              (axioms, v.type.getUsedConstants.toList)
            | .quotInfo v =>
              (axioms, v.type.getUsedConstants.toList)
          collectKernelAxiomsAux env (nextNames ++ rest) visited' axioms'

private def collectKernelAxioms (env : Environment) (roots : List Name) :
    Except String (Array Name) := do
  let (_, axioms) ← collectKernelAxiomsAux env roots {} {}
  return axioms.toArray.qsort (fun a b => a.toString < b.toString)

private def collectKernelAxiomsOnExpr (env : Environment) (e : Expr) :
    Except String (Array Name) :=
  collectKernelAxioms env e.getUsedConstants.toList

private def checkAxiomsAllowed
    (axioms : Array Name)
    (allowed : Std.HashSet Name)
    (contextLabel : String) : Except String Unit := do
  for ax in axioms do
    if !allowed.contains ax then
      throw s!"{contextLabel} uses disallowed axiom '{ax}'"

private partial def freshKernelCheckNameAux (env : Environment) (base : Name) (idx : Nat) : Name :=
  let candidate := Name.mkNum base idx
  if env.contains candidate then
    freshKernelCheckNameAux env base (idx + 1)
  else
    candidate

private def freshKernelCheckName (env : Environment) (base : String) : Name :=
  freshKernelCheckNameAux env (Name.mkSimple base) 0

private def runMetaCheck {α : Type} (env : Environment) (action : MetaM α) : IO (Except String α) := do
  let ctx : Core.Context := {
    fileName := "<DiscoveryVerify>"
    fileMap := FileMap.ofString ""
    options := Options.empty.setBool `smartUnfolding false
    maxHeartbeats := ← budget.get
    maxRecDepth := 1024
  }
  let state : Core.State := { env := env }
  match ← (action.run'.toIO ctx state).toBaseIO with
  | .ok (val, _) => return .ok val
  | .error _ => throw (IO.userError "inconclusive meta check")

private def checkIsProp (env : Environment) (levelParams : List Name) (e : Expr) :
    IO (Except String Bool) := do
  if e.hasMVar || e.hasLevelMVar then
    return .error "type expression contains unresolved metavariables"
  else
    let checkDecl := Declaration.defnDecl {
      name := freshKernelCheckName env "_DiscoveryVerify_IsProp"
      levelParams := levelParams
      type := Expr.sort Level.zero
      value := e
      hints := .opaque
      safety := .safe
    }
    return .ok (← accepts env checkDecl)

private partial def permutations {α : Type} : List α → List (List α)
  | [] => [[]]
  | xs =>
    let rec pick (pref : List α) : List α → List (List α)
      | [] => []
      | y :: ys =>
        let rest := pref.reverse ++ ys
        (permutations rest).map (y :: ·) ++ pick (y :: pref) ys
    pick [] xs

private partial def replaceLevelMVarsWithZero : Level → Level
  | .zero => .zero
  | .succ l => .succ (replaceLevelMVarsWithZero l)
  | .max l1 l2 => .max (replaceLevelMVarsWithZero l1) (replaceLevelMVarsWithZero l2)
  | .imax l1 l2 => .imax (replaceLevelMVarsWithZero l1) (replaceLevelMVarsWithZero l2)
  | .param n => .param n
  | .mvar _ => .zero

private def kernelVerifyProves
    (envCheck : Environment)
    (targetLevelParams : List Name)
    (targetType : Expr)
    (renamedProofType : Expr) : IO Bool := do
  let fwdDecl := Declaration.thmDecl {
    name := freshKernelCheckName envCheck "_DiscoveryVerify_ProvesFwd"
    levelParams := targetLevelParams
    type := Expr.forallE `p renamedProofType targetType .default
    value := Expr.lam `p renamedProofType (Expr.bvar 0) .default
  }
  let bwdDecl := Declaration.thmDecl {
    name := freshKernelCheckName envCheck "_DiscoveryVerify_ProvesBwd"
    levelParams := targetLevelParams
    type := Expr.forallE `p targetType renamedProofType .default
    value := Expr.lam `p targetType (Expr.bvar 0) .default
  }
  unless ← accepts envCheck fwdDecl do return false
  accepts envCheck bwdDecl

private def kernelVerifyRefutes
    (envCheck : Environment)
    (proofLevelParams : List Name)
    (proofType : Expr)
    (concreteTarget : Expr) : IO Bool := do
  if concreteTarget.hasMVar || concreteTarget.hasLevelMVar then
    return false
  else if proofType.hasMVar || proofType.hasLevelMVar then
    return false
  else
    let checkType :=
      Expr.forallE `p proofType
        (Expr.forallE `h concreteTarget (mkConst ``False) .default)
        .default
    let checkVal :=
      Expr.lam `p proofType
        (Expr.lam `h concreteTarget (mkApp (Expr.bvar 1) (Expr.bvar 0)) .default)
        .default
    let checkDecl := Declaration.thmDecl {
      name := freshKernelCheckName envCheck "_DiscoveryVerify_RefuteKernelCheck"
      levelParams := proofLevelParams
      type := checkType
      value := checkVal
    }
    accepts envCheck checkDecl

private def checkProvesDefEq
    (envCheck : Environment)
    (targetInfo : ConstantInfo)
    (proofInfo : ConstantInfo) : IO (Except String Bool) := do
  if targetInfo.type.hasMVar || targetInfo.type.hasLevelMVar then
    return .error "target statement type contains metavariables"
  if proofInfo.type.hasMVar || proofInfo.type.hasLevelMVar then
    return .error "proof statement type contains metavariables"
  if targetInfo.levelParams.length != proofInfo.levelParams.length then
    return .error
      s!"universe parameter count mismatch: target has {targetInfo.levelParams.length}, proof has {proofInfo.levelParams.length}"
  let candidates : List (List Name) :=
    if targetInfo.levelParams.length <= 4 then
      permutations targetInfo.levelParams
    else
      [targetInfo.levelParams]
  for perm in candidates do
    let levels := perm.map Level.param
    let renamedProofType := proofInfo.type.instantiateLevelParams proofInfo.levelParams levels
    if ← kernelVerifyProves envCheck targetInfo.levelParams targetInfo.type renamedProofType then
      return .ok true
  return .ok false

private def checkRefutesDefEq
    (envCheck : Environment)
    (targetInfo : ConstantInfo)
    (proofInfo : ConstantInfo) : IO (Except String Bool) := do
  if targetInfo.type.hasMVar || targetInfo.type.hasLevelMVar then
    return .error "target statement type contains metavariables"
  if proofInfo.type.hasMVar || proofInfo.type.hasLevelMVar then
    return .error "refutation type contains metavariables"
  if targetInfo.levelParams.isEmpty then
    return .ok (← kernelVerifyRefutes envCheck proofInfo.levelParams proofInfo.type targetInfo.type)
  -- Try direct kernel checks for common universe instantiations before invoking MetaM.
  let zeroLevels := targetInfo.levelParams.map (fun _ => Level.zero)
  let zeroTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams zeroLevels
  if ← kernelVerifyRefutes envCheck proofInfo.levelParams proofInfo.type zeroTarget then
    return .ok true
  if proofInfo.levelParams.length == 1 then
    let p0 := proofInfo.levelParams.head!
    let uniformLevels := targetInfo.levelParams.map (fun _ => Level.param p0)
    let uniformTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams uniformLevels
    if ← kernelVerifyRefutes envCheck proofInfo.levelParams proofInfo.type uniformTarget then
      return .ok true
  if proofInfo.levelParams.length == targetInfo.levelParams.length &&
      proofInfo.levelParams.length <= 4 then
    for perm in permutations proofInfo.levelParams do
      let permLevels := perm.map Level.param
      let permTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams permLevels
      if ← kernelVerifyRefutes envCheck proofInfo.levelParams proofInfo.type permTarget then
        return .ok true
  let metaRes ← runMetaCheck envCheck do
    Meta.withTransparency .all do
      let lmvars ← targetInfo.levelParams.mapM (fun _ => Meta.mkFreshLevelMVar)
      let instTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams lmvars
      let negTarget := Expr.forallE `_ instTarget (mkConst ``False) .default
      let ok ← Meta.isDefEq negTarget proofInfo.type
      if !ok then
        return none
      let resolvedLevels ← lmvars.mapM (fun lvl => do
        let instantiated ← instantiateLevelMVars lvl
        return replaceLevelMVarsWithZero instantiated)
      return some resolvedLevels
  match metaRes with
  | .error err => return .error err
  | .ok none => return .ok false
  | .ok (some concreteLevels) =>
    let concreteTarget :=
      targetInfo.type.instantiateLevelParams targetInfo.levelParams concreteLevels
    return .ok (← kernelVerifyRefutes envCheck proofInfo.levelParams proofInfo.type concreteTarget)

private def constantRefs (ci : ConstantInfo) : List Name :=
  match ci with
  | .axiomInfo v => v.type.getUsedConstants.toList
  | .thmInfo v => v.type.getUsedConstants.toList ++ v.value.getUsedConstants.toList
  | .defnInfo v => v.type.getUsedConstants.toList ++ v.value.getUsedConstants.toList
  | .opaqueInfo v => v.type.getUsedConstants.toList ++ v.value.getUsedConstants.toList
  | .inductInfo v => v.type.getUsedConstants.toList ++ v.all ++ v.ctors
  | .ctorInfo v => v.type.getUsedConstants.toList ++ [v.induct]
  | .recInfo v => v.type.getUsedConstants.toList ++ v.all
  | .quotInfo v => v.type.getUsedConstants.toList

private partial def collectLocalNeededAux
    (localMap : Std.HashMap Name ConstantInfo)
    (worklist : List Name)
    (visited : Std.HashSet Name)
    (acc : Std.HashMap Name ConstantInfo) :
    Std.HashMap Name ConstantInfo :=
  match worklist with
  | [] => acc
  | n :: rest =>
    if visited.contains n then
      collectLocalNeededAux localMap rest visited acc
    else
      let visited' := visited.insert n
      match localMap[n]? with
      | none => collectLocalNeededAux localMap rest visited' acc
      | some ci =>
        let acc' := acc.insert n ci
        let extra :=
          match ci with
          | .inductInfo v =>
            -- Include the full mutual inductive family + constructors + recursors if present
            let recName := mkRecName v.name
            v.all ++ v.ctors ++ [recName]
          | .ctorInfo v => [v.induct]
          | .recInfo v => v.all
          | _ => []
        collectLocalNeededAux localMap (constantRefs ci ++ extra ++ rest) visited' acc'

private def collectSelfLocalConstants (oleans : Array OleanEntry) :
    IO (Except String (Std.HashMap Name ConstantInfo)) := do
  let mut localMap : Std.HashMap Name ConstantInfo := {}
  for entry in oleans do
    match ← readFullModuleData entry.path with
    | .error err => return .error err
    | .ok (md, _) =>
      for c in md.constants do
        if !c.isUnsafe && !c.isPartial then
          localMap := localMap.insert c.name c
  return .ok localMap

private def constantsCompatible (a : ConstantInfo) (b : ConstantInfo) : Bool :=
  if a == b then
    true
  else
    match a, b with
    | .thmInfo va, .thmInfo vb =>
      va.name == vb.name && va.levelParams == vb.levelParams && va.type == vb.type && va.all == vb.all
    | _, _ => false

private def replaySequence
    (baseEnv : Environment)
    (entries : Array OleanEntry)
    (initialAllowed : Std.HashSet Name)
    (enforceUserRules : Bool) :
    IO (Except String (Environment × Std.HashSet Name × Array ConstantInfo)) := do
  let mut env := baseEnv
  let mut allowed := initialAllowed
  let mut allAdded : Array ConstantInfo := #[]
  for entry in entries do
    match ← replayOleanIntoEnv env entry allowed enforceUserRules with
    | .error err => return .error err
    | .ok (env', added, _) =>
      env := env'
      allowed := allowed.insert entry.moduleName
      allAdded := allAdded ++ added
  return .ok (env, allowed, allAdded)

private def handleVerifyContext (req : Json) (resp? : Option String) : IO Unit := do
  let .ok sysroot := req.getObjValAs? String "sysroot" | failJson resp? "missing sysroot"
  let .ok depOleans := parseOleanEntries req "dep_oleans" | failJson resp? "invalid dep_oleans"
  let .ok selfOleans := parseOleanEntries req "self_oleans" | failJson resp? "invalid self_oleans"
  let .ok allowedAssumptions := parseNameArray req "allowed_assumptions"
    | failJson resp? "invalid allowed_assumptions"

  initSearchPath (System.FilePath.mk sysroot)
  let (baseEnv, trusted) ←
    match ← loadTrustedImports req (depOleans ++ selfOleans) with
    | .error err =>
      failJson resp? err
      return
    | .ok imps => pure imps
  match ← replaySequence baseEnv depOleans trusted false with
  | .error err => failJson resp? err
  | .ok (depEnv, allowedMods, _) =>
    match ← replaySequence depEnv selfOleans allowedMods true with
    | .error err => failJson resp? err
    | .ok (finalEnv, _, added) =>
      let mut allowedAx := standardAxioms
      for ax in allowedAssumptions do
        allowedAx := allowedAx.insert ax
      let mut usedAx : Std.HashSet Name := {}
      for c in added do
        match c with
        | .axiomInfo _ =>
          failJson resp? s!"context artifact must not declare axiom '{c.name}'"
          return
        | _ => pure ()
        match collectKernelAxioms finalEnv [c.name] with
        | .error err =>
          failJson resp? err
          return
        | .ok axs =>
          if let .error err := checkAxiomsAllowed axs allowedAx s!"context declaration '{c.name}'" then
            failJson resp? err
            return
          for ax in axs do
            usedAx := usedAx.insert ax
      let sortedAx := usedAx.toArray.qsort (fun a b => a.toString < b.toString)
      okJson resp? [("axioms", Json.arr (sortedAx.map (fun n => Json.str n.toString)))]

private def handleVerifyAndSealStatement (req : Json) (resp? : Option String) : IO Unit := do
  let .ok sysroot := req.getObjValAs? String "sysroot" | failJson resp? "missing sysroot"
  let .ok depOleans := parseOleanEntries req "dep_oleans" | failJson resp? "invalid dep_oleans"
  let .ok helperOleans := parseOleanEntries req "helper_oleans" | failJson resp? "invalid helper_oleans"
  let .ok entryJson := req.getObjVal? "entrypoint_olean" | failJson resp? "missing entrypoint_olean"
  let .ok entrypointOlean := parseOleanEntry entryJson | failJson resp? "invalid entrypoint_olean"
  let .ok declStr := req.getObjValAs? String "declaration" | failJson resp? "missing declaration"
  let .ok sealedOutPath := req.getObjValAs? String "sealed_out_path" | failJson resp? "missing sealed_out_path"
  let .ok allowedAssumptions := parseNameArray req "allowed_assumptions"
    | failJson resp? "invalid allowed_assumptions"
  let declName := parseName declStr

  initSearchPath (System.FilePath.mk sysroot)
  let allOle := depOleans ++ helperOleans ++ #[entrypointOlean]
  let (baseEnv, trusted) ←
    match ← loadTrustedImports req allOle with
    | .error err =>
      failJson resp? err
      return
    | .ok imps => pure imps
  match ← replaySequence baseEnv depOleans trusted false with
  | .error err => failJson resp? err
  | .ok (depEnv, allowedAfterDeps, _) =>
    match ← replaySequence depEnv helperOleans allowedAfterDeps true with
    | .error err => failJson resp? err
    | .ok (helperEnv, allowedAfterHelpers, helperAdded) =>
      let mut allowedPureAx := standardAxioms
      for ax in allowedAssumptions do
        allowedPureAx := allowedPureAx.insert ax
      for c in helperAdded do
        match c with
        | .axiomInfo _ =>
          failJson resp? s!"statement helper module must not declare axiom '{c.name}'"
          return
        | _ => pure ()
        match collectKernelAxioms helperEnv [c.name] with
        | .error err =>
          failJson resp? err
          return
        | .ok axs =>
          if let .error err := checkAxiomsAllowed axs allowedPureAx s!"statement helper '{c.name}'" then
            failJson resp? err
            return

      match ← replayOleanIntoEnv helperEnv entrypointOlean allowedAfterHelpers true (some declName) with
      | .error err => failJson resp? err
      | .ok (envNoTarget, entryHelpers, targetInfo?) =>
        for c in entryHelpers do
          match c with
          | .axiomInfo _ =>
            failJson resp? s!"statement entrypoint must not declare extra axiom '{c.name}'"
            return
          | _ => pure ()
          match collectKernelAxioms envNoTarget [c.name] with
          | .error err =>
            failJson resp? err
            return
          | .ok axs =>
            if let .error err := checkAxiomsAllowed axs allowedPureAx s!"statement helper '{c.name}'" then
              failJson resp? err
              return

        let some targetInfo := targetInfo?
          | failJson resp? s!"statement declaration '{declName}' not found in '{entrypointOlean.moduleName}'"
            return

        if targetInfo.isUnsafe then
          failJson resp? s!"statement declaration '{declName}' is unsafe"
          return

        match targetInfo with
        | .thmInfo _ => pure ()
        | .axiomInfo _ => pure ()
        | _ =>
          failJson resp? s!"statement declaration '{declName}' must be a theorem or axiom"
          return

        let targetMap : Std.HashMap Name ConstantInfo :=
          ({} : Std.HashMap Name ConstantInfo).insert targetInfo.name targetInfo
        let envFull ←
          try
            replayChecked envNoTarget targetMap
          catch e =>
            failJson resp? s!"kernel replay failed for statement '{declName}': {e.toString}"
            return

        match ← checkIsProp envNoTarget targetInfo.levelParams targetInfo.type with
        | .error err =>
          failJson resp? s!"statement '{declName}' type check failed: {err}"
          return
        | .ok false =>
          failJson resp? s!"statement '{declName}' type is not in Prop"
          return
        | .ok true => pure ()

        match collectKernelAxiomsOnExpr envNoTarget targetInfo.type with
        | .error err =>
          failJson resp? err
          return
        | .ok typeAxs =>
          if let .error err := checkAxiomsAllowed typeAxs allowedPureAx s!"statement type of '{declName}'" then
            failJson resp? err
            return

        let mut allowedStmtAx := allowedPureAx.insert ``sorryAx
        allowedStmtAx := allowedStmtAx.insert declName
        match collectKernelAxioms envFull [declName] with
        | .error err =>
          failJson resp? err
          return
        | .ok stmtAxs =>
          if let .error err := checkAxiomsAllowed stmtAxs allowedStmtAx s!"statement '{declName}'" then
            failJson resp? err
            return

          let .ok oleanDirs := req.getObjValAs? (Array String) "verified_olean_dirs"
            | failJson resp? "missing verified_olean_dirs"
          let extraPaths := oleanDirs.toList.map System.FilePath.mk
          initSearchPath (System.FilePath.mk sysroot) extraPaths
          let (_, entryAllMds) ←
            match ← readFullModuleData entrypointOlean.path with
            | .error err =>
              failJson resp? err
              return
            | .ok res => pure res
          let mut seenSealImp : Std.HashSet Name := {}
          let mut sealImports : Array Import := #[]
          for partMd in entryAllMds do
            for imp in partMd.imports do
              if !seenSealImp.contains imp.module then
                seenSealImp := seenSealImp.insert imp.module
                sealImports := sealImports.push { module := imp.module }
          let mut sealEnv ← importModules sealImports {} 0 (loadExts := false)
          sealEnv := sealEnv.setMainModule entrypointOlean.moduleName
          let mut helperMap : Std.HashMap Name ConstantInfo := {}
          for c in entryHelpers do
            helperMap := helperMap.insert c.name c
          sealEnv ←
            try
              replayChecked sealEnv helperMap
            catch e =>
              failJson resp? s!"sealing helper replay failed for '{entrypointOlean.moduleName}': {e.toString}"
              return
          let axDecl := Declaration.axiomDecl {
            name := targetInfo.name
            levelParams := targetInfo.levelParams
            type := targetInfo.type
            isUnsafe := false
          }
          match sealEnv.addDeclCore (← budget.get).toUSize 1024 axDecl none with
          | .error ex =>
            classify ex
            failJson resp? s!"failed to add sealed axiom '{declName}'"
            return
          | .ok sealedEnv =>
            writeModule sealedEnv sealedOutPath
            okJson resp? [
              ("declaration", Json.str declName.toString),
              ("axioms", Json.arr (stmtAxs.map (fun n => Json.str n.toString)))
            ]

private def handleVerifyProof (req : Json) (resp? : Option String) : IO Unit := do
  let .ok sysroot := req.getObjValAs? String "sysroot" | failJson resp? "missing sysroot"
  let .ok depOleans := parseOleanEntries req "dep_oleans" | failJson resp? "invalid dep_oleans"
  let .ok selfOleans := parseOleanEntries req "self_oleans" | failJson resp? "invalid self_oleans"
  let .ok declStr := req.getObjValAs? String "declaration" | failJson resp? "missing declaration"
  let .ok mode := req.getObjValAs? String "mode" | failJson resp? "missing mode"
  let .ok allowedAssumptions := parseNameArray req "allowed_assumptions"
    | failJson resp? "invalid allowed_assumptions"
  let declName := parseName declStr

  if selfOleans.isEmpty then
    failJson resp? "self_oleans must not be empty"
    return

  initSearchPath (System.FilePath.mk sysroot)

  let mut targetDepOleans : Array OleanEntry := #[]
  let mut targetSelfOleans : Array OleanEntry := #[]
  let mut targetDeclName : Name := .anonymous
  if mode == "proves" || mode == "refutes" then
    let .ok targetJson := req.getObjVal? "target" | failJson resp? "missing target specification"
    let .ok tDeps := parseOleanEntries targetJson "dep_oleans" | failJson resp? "invalid target.dep_oleans"
    let .ok tSelf := parseOleanEntries targetJson "self_oleans" | failJson resp? "invalid target.self_oleans"
    let .ok tDecl := targetJson.getObjValAs? String "declaration" | failJson resp? "missing target.declaration"
    targetDepOleans := tDeps
    targetSelfOleans := tSelf
    targetDeclName := parseName tDecl

  let allOleans := depOleans ++ selfOleans ++ targetDepOleans ++ targetSelfOleans
  let (baseEnv, trusted) ←
    match ← loadTrustedImports req allOleans with
    | .error err =>
      failJson resp? err
      return
    | .ok imps => pure imps
  -- Step 1: Verify Proof artifact in complete isolation
  match ← replaySequence baseEnv depOleans trusted false with
  | .error err => failJson resp? err
  | .ok (depEnv, allowedAfterDeps, _) =>
    match ← replaySequence depEnv selfOleans allowedAfterDeps true with
    | .error err => failJson resp? err
    | .ok (proofEnv, _, proofAdded) =>
      let mut allowedAx := standardAxioms
      for ax in allowedAssumptions do
        allowedAx := allowedAx.insert ax

      for c in proofAdded do
        match c with
        | .axiomInfo _ =>
          failJson resp? s!"proof artifact must not declare axiom '{c.name}'"
          return
        | _ => pure ()

      match declName with
      | .str _ "_unsafe_rec" =>
        failJson resp? s!"proof declaration '{declName}' must not target compiler helper '_unsafe_rec'"
        return
      | _ => pure ()

      let entrypoint := selfOleans.back!
      let (entryMd, _) ←
        match ← readFullModuleData entrypoint.path with
        | .error err =>
          failJson resp? err
          return
        | .ok res => pure res
      if !entryMd.constants.any (fun c => c.name == declName) then
        failJson resp? s!"declaration '{declName}' not found in entrypoint '{entrypoint.moduleName}'"
        return
      if !proofAdded.any (fun c => c.name == declName) then
        failJson resp? s!"declaration '{declName}' was not replayed into kernel environment"
        return
      let some proofInfo := proofEnv.find? declName
        | failJson resp? s!"declaration '{declName}' not found in kernel-replayed proof environment"
          return

      match proofInfo with
      | .thmInfo _ => pure ()
      | .defnInfo _ => pure ()
      | _ =>
        failJson resp? s!"proof declaration '{declName}' must be a theorem or definition"
        return

      match ← checkIsProp proofEnv proofInfo.levelParams proofInfo.type with
      | .error err =>
        failJson resp? s!"proof declaration '{declName}' type check failed: {err}"
        return
      | .ok false =>
        failJson resp? s!"proof declaration '{declName}' does not have type in Prop"
        return
      | .ok true => pure ()

      let proofAxioms ←
        match collectKernelAxioms proofEnv [declName] with
        | .error err =>
          failJson resp? err
          return
        | .ok axs => pure axs

      if let .error err := checkAxiomsAllowed proofAxioms allowedAx s!"proof '{declName}'" then
        failJson resp? err
        return

      for c in proofAdded do
        match collectKernelAxioms proofEnv [c.name] with
        | .error err =>
          failJson resp? err
          return
        | .ok axs =>
          if let .error err := checkAxiomsAllowed axs allowedAx s!"proof helper '{c.name}'" then
            failJson resp? err
            return

      if mode == "standalone" then
        okJson resp? [("axioms", Json.arr (proofAxioms.map (fun n => Json.str n.toString)))]
        return

      -- Step 2: Independently replay Target statement & run kernel-checked comparison in envCheck
      let sameDeps := targetDepOleans.map (·.path) == depOleans.map (·.path)
      match ← (if sameDeps then pure (.ok (depEnv, allowedAfterDeps, #[]))
                else replaySequence baseEnv targetDepOleans trusted false) with
      | .error err => failJson resp? s!"target dependency replay failed: {err}"
      | .ok (tDepEnv, tAllowedAfterDeps, _) =>
        match ← replaySequence tDepEnv targetSelfOleans tAllowedAfterDeps true with
        | .error err => failJson resp? s!"target statement replay failed: {err}"
        | .ok (targetEnv, _, _) =>
          let some targetInfo := targetEnv.find? targetDeclName
            | failJson resp? s!"target declaration '{targetDeclName}' not found"
              return

          -- Build envCheck = baseEnv + deduplicated depOleans(T) + depOleans(P)
          --   + ONLY local constants from T transitively needed by targetInfo.type
          --   + ONLY local constants from P transitively needed by proofInfo.type
          --     (allowing identical copied helper defs, failing closed on any conflict!)
          let mut mergedDeps : Array OleanEntry := #[]
          let mut seenDepPaths : Std.HashSet String := {}
          let mut seenDepMods : Std.HashMap Name String := {}
          for dep in targetDepOleans ++ depOleans do
            if seenDepPaths.contains dep.path then
              pure ()
            else
              match seenDepMods[dep.moduleName]? with
              | some prevPath =>
                if prevPath != dep.path then
                  failJson resp? s!"conflicting dependency module '{dep.moduleName}' between target and proof"
                  return
              | none =>
                seenDepPaths := seenDepPaths.insert dep.path
                seenDepMods := seenDepMods.insert dep.moduleName dep.path
                mergedDeps := mergedDeps.push dep

          match ← (if mergedDeps.map (·.path) == targetDepOleans.map (·.path) then
                       pure (.ok (tDepEnv, tAllowedAfterDeps, #[]))
                     else replaySequence baseEnv mergedDeps trusted false) with
          | .error err => failJson resp? s!"check environment dependency replay failed: {err}"
          | .ok (checkEnv0, _, _) =>
            let tLocalMap ←
              match ← collectSelfLocalConstants targetSelfOleans with
              | .error err =>
                failJson resp? err
                return
              | .ok m => pure m
            let tNeeded :=
              (collectLocalNeededAux tLocalMap targetInfo.type.getUsedConstants.toList {} {})
                |>.erase targetDeclName
            let pLocalMap ←
              match ← collectSelfLocalConstants selfOleans with
              | .error err =>
                failJson resp? err
                return
              | .ok m => pure m
            let pNeeded :=
              (collectLocalNeededAux pLocalMap proofInfo.type.getUsedConstants.toList {} {})
                |>.erase declName

            -- Replay T's type-needed local constants first
            let mut tReplayMap : Std.HashMap Name ConstantInfo := {}
            for (name, ci) in tNeeded.toList do
              match checkEnv0.find? name with
              | some existing =>
                if !constantsCompatible existing ci then
                  failJson resp? s!"conflicting definition for '{name}' in target check environment"
                  return
              | none =>
                tReplayMap := tReplayMap.insert name ci

            let checkEnv1 ←
              try
                replayChecked checkEnv0 tReplayMap
              catch e =>
                failJson resp? s!"check environment target replay failed: {e.toString}"
                return

            -- Replay P's type-needed local constants, allowing identical copied helpers
            let mut pReplayMap : Std.HashMap Name ConstantInfo := {}
            for (name, ci) in pNeeded.toList do
              match checkEnv1.find? name with
              | some existing =>
                if !constantsCompatible existing ci then
                  failJson resp? s!"conflicting definition for '{name}' between target and proof"
                  return
              | none =>
                pReplayMap := pReplayMap.insert name ci

            let checkEnv ←
              try
                replayChecked checkEnv1 pReplayMap
              catch e =>
                failJson resp? s!"check environment proof replay failed: {e.toString}"
                return

            let checkResult ←
              if mode == "proves" then
                checkProvesDefEq checkEnv targetInfo proofInfo
              else if mode == "refutes" then
                checkRefutesDefEq checkEnv targetInfo proofInfo
              else
                pure (.error s!"unknown verification mode '{mode}'")

            match checkResult with
            | .error err =>
              failJson resp? err
            | .ok false =>
              if mode == "proves" then
                failJson resp? s!"proof '{declName}' type is not definitionally equal to target '{targetDeclName}'"
              else
                failJson resp? s!"refutation '{declName}' does not prove negation of target '{targetDeclName}'"
            | .ok true =>
              okJson resp? [("axioms", Json.arr (proofAxioms.map (fun n => Json.str n.toString)))]

def runChecker (args : List String) : IO Unit := do
  match args with
  | [reqPath] =>
    let raw ← IO.FS.readFile reqPath
    match Json.parse raw with
    | .error err => failJson none s!"invalid checker request JSON: {err}"
    | .ok req =>
      let resp? : Option String :=
        match req.getObjValAs? String "response_path" with
        | .ok p => some p
        | .error _ => none
      let some limit := (req.getObjValAs? Nat "max_heartbeats").toOption
        | throw (IO.userError "missing budget")
      unless limit > 0 && limit < 2^63 do throw (IO.userError "invalid budget")
      budget.set limit
      try
        match req.getObjValAs? String "command" with
        | .error err => failJson resp? s!"missing command: {err}"
        | .ok "verify_context" => handleVerifyContext req resp?
        | .ok "verify_and_seal_statement" => handleVerifyAndSealStatement req resp?
        | .ok "verify_proof" => handleVerifyProof req resp?
        | .ok other => failJson resp? s!"unknown checker command '{other}'"
      catch _ =>
        let kind := if ← incomplete.get then "budget" else "incomplete"
        emitJson resp? <| Json.mkObj [("ok", Json.bool false), ("kind", Json.str kind)]
  | _ => failJson none "usage: checker <request.json>"

end DiscoveryVerify
