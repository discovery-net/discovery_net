import Lean

set_option linter.deprecated false

open Lean

namespace DiscoveryVerify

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
  emitJson responsePath? <| Json.mkObj [("ok", Json.bool false), ("reason", Json.str reason)]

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
    let env' ← env.replay newConsts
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

private def defaultMaxHeartbeats : Nat := 200000000
private def defaultMaxRecDepth : Nat := 1024

private def parseMaxHeartbeats (req : Json) : Nat :=
  match req.getObjValAs? Nat "max_heartbeats" with
  | .ok n => if n == 0 then defaultMaxHeartbeats else n
  | .error _ => defaultMaxHeartbeats

private def parseMaxRecDepth (req : Json) : Nat :=
  match req.getObjValAs? Nat "max_rec_depth" with
  | .ok n => if n < 64 then defaultMaxRecDepth else n
  | .error _ => defaultMaxRecDepth

private def collectKernelAxioms (env : Environment) (roots : List Name) :
    Except String (Array Name) := do
  let (_, axioms) ← collectKernelAxiomsAux env roots {} {}
  return axioms.toArray.qsort (fun a b => a.toString < b.toString)

private def collectKernelAxiomsShared
    (env : Environment)
    (roots : List Name)
    (visited : Std.HashSet Name)
    (axioms : Std.HashSet Name) :
    Except String (Std.HashSet Name × Std.HashSet Name) :=
  collectKernelAxiomsAux env roots visited axioms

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

private def checkAxiomSetAllowed
    (axioms : Std.HashSet Name)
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

private def runMetaCheck {α : Type}
    (env : Environment)
    (maxHeartbeats : Nat)
    (action : MetaM α) : IO (Except String α) := do
  let ctx : Core.Context := {
    fileName := "<DiscoveryVerify>"
    fileMap := FileMap.ofString ""
    options := Options.empty.setBool `smartUnfolding false
    maxHeartbeats := maxHeartbeats
  }
  let state : Core.State := { env := env }
  match ← (action.run'.toIO ctx state).toBaseIO with
  | .ok (val, _) => return .ok val
  | .error e => return .error e.toString

private def checkIsProp
    (env : Environment)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
    (levelParams : List Name)
    (e : Expr) :
    Except String Bool :=
  if e.hasMVar || e.hasLevelMVar then
    .error "type expression contains unresolved metavariables"
  else
    let checkDecl := Declaration.defnDecl {
      name := freshKernelCheckName env "_DiscoveryVerify_IsProp"
      levelParams := levelParams
      type := Expr.sort Level.zero
      value := e
      hints := .opaque
      safety := .safe
    }
    match env.addDeclCore maxHeartbeats.toUSize maxRecDepth.toUSize checkDecl none with
    | .ok _ => .ok true
    | .error _ => .ok false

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
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
    (targetLevelParams : List Name)
    (targetType : Expr)
    (renamedProofType : Expr) : Bool :=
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
  let halfHb := Nat.max 1 (maxHeartbeats / 2)
  match envCheck.addDeclCore halfHb.toUSize maxRecDepth.toUSize fwdDecl none with
  | .error _ => false
  | .ok _ =>
    match envCheck.addDeclCore halfHb.toUSize maxRecDepth.toUSize bwdDecl none with
    | .ok _ => true
    | .error _ => false

private def kernelVerifyRefutes
    (envCheck : Environment)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
    (proofLevelParams : List Name)
    (proofType : Expr)
    (concreteTarget : Expr) : Bool :=
  if concreteTarget.hasMVar || concreteTarget.hasLevelMVar then
    false
  else if proofType.hasMVar || proofType.hasLevelMVar then
    false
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
    match envCheck.addDeclCore maxHeartbeats.toUSize maxRecDepth.toUSize checkDecl none with
    | .ok _ => true
    | .error _ => false

private def checkProvesDefEq
    (envCheck : Environment)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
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
  let perCandHb := Nat.max 1 (maxHeartbeats / Nat.max 1 candidates.length)
  for perm in candidates do
    let levels := perm.map Level.param
    let renamedProofType := proofInfo.type.instantiateLevelParams proofInfo.levelParams levels
    if kernelVerifyProves envCheck perCandHb maxRecDepth targetInfo.levelParams targetInfo.type renamedProofType then
      return .ok true
  return .ok false

private def checkRefutesDefEq
    (envCheck : Environment)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
    (targetInfo : ConstantInfo)
    (proofInfo : ConstantInfo) : IO (Except String Bool) := do
  if targetInfo.type.hasMVar || targetInfo.type.hasLevelMVar then
    return .error "target statement type contains metavariables"
  if proofInfo.type.hasMVar || proofInfo.type.hasLevelMVar then
    return .error "refutation type contains metavariables"
  if targetInfo.levelParams.isEmpty then
    return .ok (kernelVerifyRefutes envCheck maxHeartbeats maxRecDepth proofInfo.levelParams proofInfo.type targetInfo.type)
  -- Try direct kernel checks for common universe instantiations before invoking MetaM.
  let directHb := Nat.max 1 (maxHeartbeats / 4)
  let zeroLevels := targetInfo.levelParams.map (fun _ => Level.zero)
  let zeroTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams zeroLevels
  if kernelVerifyRefutes envCheck directHb maxRecDepth proofInfo.levelParams proofInfo.type zeroTarget then
    return .ok true
  if proofInfo.levelParams.length == 1 then
    let p0 := proofInfo.levelParams.head!
    let uniformLevels := targetInfo.levelParams.map (fun _ => Level.param p0)
    let uniformTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams uniformLevels
    if kernelVerifyRefutes envCheck directHb maxRecDepth proofInfo.levelParams proofInfo.type uniformTarget then
      return .ok true
  if proofInfo.levelParams.length == targetInfo.levelParams.length &&
      proofInfo.levelParams.length <= 4 then
    let perms := permutations proofInfo.levelParams
    let perPermHb := Nat.max 1 (directHb / Nat.max 1 perms.length)
    for perm in perms do
      let permLevels := perm.map Level.param
      let permTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams permLevels
      if kernelVerifyRefutes envCheck perPermHb maxRecDepth proofInfo.levelParams proofInfo.type permTarget then
        return .ok true
  let metaRes ← runMetaCheck envCheck directHb do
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
    return .ok (kernelVerifyRefutes envCheck directHb maxRecDepth proofInfo.levelParams proofInfo.type concreteTarget)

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

private def oleanEntriesSamePaths (a : Array OleanEntry) (b : Array OleanEntry) : Bool :=
  if a.size != b.size then
    false
  else
    Id.run do
      for i in [:a.size] do
        if a[i]!.path != b[i]!.path || a[i]!.moduleName != b[i]!.moduleName then
          return false
      return true

private def oleanEntriesHavePrefix (full : Array OleanEntry) (pref : Array OleanEntry) : Bool :=
  if pref.size > full.size then
    false
  else
    Id.run do
      for i in [:pref.size] do
        if full[i]!.path != pref[i]!.path || full[i]!.moduleName != pref[i]!.moduleName then
          return false
      return true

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
      let mut visited : Std.HashSet Name := {}
      let mut usedAx : Std.HashSet Name := {}
      for c in added do
        match c with
        | .axiomInfo _ =>
          failJson resp? s!"context artifact must not declare axiom '{c.name}'"
          return
        | _ => pure ()
        match collectKernelAxiomsShared finalEnv [c.name] visited usedAx with
        | .error err =>
          failJson resp? err
          return
        | .ok (visited', usedAx') =>
          if let .error err := checkAxiomSetAllowed usedAx' allowedAx s!"context declaration '{c.name}'" then
            failJson resp? err
            return
          visited := visited'
          usedAx := usedAx'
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
  let maxHeartbeats := parseMaxHeartbeats req
  let maxRecDepth := parseMaxRecDepth req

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
      let mut helperVisited : Std.HashSet Name := {}
      let mut helperAxioms : Std.HashSet Name := {}
      for c in helperAdded do
        match c with
        | .axiomInfo _ =>
          failJson resp? s!"statement helper module must not declare axiom '{c.name}'"
          return
        | _ => pure ()
        match collectKernelAxiomsShared helperEnv [c.name] helperVisited helperAxioms with
        | .error err =>
          failJson resp? err
          return
        | .ok (v', a') =>
          if let .error err := checkAxiomSetAllowed a' allowedPureAx s!"statement helper '{c.name}'" then
            failJson resp? err
            return
          helperVisited := v'
          helperAxioms := a'

      match ← replayOleanIntoEnv helperEnv entrypointOlean allowedAfterHelpers true (some declName) with
      | .error err => failJson resp? err
      | .ok (envNoTarget, entryHelpers, targetInfo?) =>
        let mut entryVisited : Std.HashSet Name := helperVisited
        let mut entryAxioms : Std.HashSet Name := helperAxioms
        for c in entryHelpers do
          match c with
          | .axiomInfo _ =>
            failJson resp? s!"statement entrypoint must not declare extra axiom '{c.name}'"
            return
          | _ => pure ()
          match collectKernelAxiomsShared envNoTarget [c.name] entryVisited entryAxioms with
          | .error err =>
            failJson resp? err
            return
          | .ok (v', a') =>
            if let .error err := checkAxiomSetAllowed a' allowedPureAx s!"statement helper '{c.name}'" then
              failJson resp? err
              return
            entryVisited := v'
            entryAxioms := a'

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
            envNoTarget.replay targetMap
          catch e =>
            failJson resp? s!"kernel replay failed for statement '{declName}': {e.toString}"
            return

        match checkIsProp envNoTarget maxHeartbeats maxRecDepth targetInfo.levelParams targetInfo.type with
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
              sealEnv.replay helperMap
            catch e =>
              failJson resp? s!"sealing helper replay failed for '{entrypointOlean.moduleName}': {e.toString}"
              return
          let axDecl := Declaration.axiomDecl {
            name := targetInfo.name
            levelParams := targetInfo.levelParams
            type := targetInfo.type
            isUnsafe := false
          }
          match sealEnv.addDeclCore maxHeartbeats.toUSize maxRecDepth.toUSize axDecl none with
          | .error _ =>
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
  let maxHeartbeats := parseMaxHeartbeats req
  let maxRecDepth := parseMaxRecDepth req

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

      match checkIsProp proofEnv maxHeartbeats maxRecDepth proofInfo.levelParams proofInfo.type with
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

      let mut helperVisited : Std.HashSet Name := {}
      let mut helperAxioms : Std.HashSet Name := {}
      for c in proofAdded do
        match collectKernelAxiomsShared proofEnv [c.name] helperVisited helperAxioms with
        | .error err =>
          failJson resp? err
          return
        | .ok (v', a') =>
          if let .error err := checkAxiomSetAllowed a' allowedAx s!"proof helper '{c.name}'" then
            failJson resp? err
            return
          helperVisited := v'
          helperAxioms := a'

      if mode == "standalone" then
        okJson resp? [("axioms", Json.arr (proofAxioms.map (fun n => Json.str n.toString)))]
        return

      -- Step 2: Independently replay Target statement & run kernel-checked comparison in envCheck,
      -- reusing already-replayed dependency environments whenever possible to avoid 3x replay.
      let tDepRes ←
        if oleanEntriesSamePaths targetDepOleans depOleans then
          pure (.ok (depEnv, allowedAfterDeps, #[]))
        else
          replaySequence baseEnv targetDepOleans trusted false
      match tDepRes with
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

          let checkEnv0Res ←
            if oleanEntriesSamePaths mergedDeps depOleans then
              pure (.ok (depEnv, allowedAfterDeps, #[]))
            else if oleanEntriesSamePaths mergedDeps targetDepOleans then
              pure (.ok (tDepEnv, tAllowedAfterDeps, #[]))
            else if oleanEntriesHavePrefix mergedDeps targetDepOleans then
              replaySequence tDepEnv (mergedDeps.extract targetDepOleans.size mergedDeps.size) tAllowedAfterDeps false
            else
              replaySequence baseEnv mergedDeps trusted false
          match checkEnv0Res with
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
                checkEnv0.replay tReplayMap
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
                checkEnv1.replay pReplayMap
              catch e =>
                failJson resp? s!"check environment proof replay failed: {e.toString}"
                return

            let checkResult ←
              if mode == "proves" then
                checkProvesDefEq checkEnv maxHeartbeats maxRecDepth targetInfo proofInfo
              else if mode == "refutes" then
                checkRefutesDefEq checkEnv maxHeartbeats maxRecDepth targetInfo proofInfo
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
      match req.getObjValAs? String "command" with
      | .error err => failJson resp? s!"missing command: {err}"
      | .ok "verify_context" => handleVerifyContext req resp?
      | .ok "verify_and_seal_statement" => handleVerifyAndSealStatement req resp?
      | .ok "verify_proof" => handleVerifyProof req resp?
      | .ok other => failJson resp? s!"unknown checker command '{other}'"
  | _ => failJson none "usage: checker <request.json>"

end DiscoveryVerify
