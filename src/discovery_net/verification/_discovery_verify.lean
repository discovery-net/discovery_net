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

private def defaultMaxHeartbeats : USize := 200000000
private def defaultMaxRecDepth : USize := 1024

private structure KernelLimits where
  maxHeartbeats : USize := defaultMaxHeartbeats
  maxRecDepth : USize := defaultMaxRecDepth
  deriving Inhabited

private inductive CheckerError where
  | rejected (reason : String)
  | heartbeatLimit (reason : String)
  | recursionLimit (reason : String)
  | memoryLimit (reason : String)
  | timeout (reason : String)
  | operational (reason : String)
  deriving Inhabited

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

private def parseKernelLimits (req : Json) : Except CheckerError KernelLimits := do
  let maxHb ←
    match req.getObjVal? "max_heartbeats" with
    | .error _ => pure defaultMaxHeartbeats
    | .ok j =>
      match j.getNat? with
      | .ok n =>
        if n == 0 then
          throw (.operational "max_heartbeats must be positive")
        else
          pure n.toUSize
      | .error _ => throw (.operational "invalid max_heartbeats")
  let maxRec ←
    match req.getObjVal? "max_rec_depth" with
    | .error _ => pure defaultMaxRecDepth
    | .ok j =>
      match j.getNat? with
      | .ok n =>
        if n == 0 then
          throw (.operational "max_rec_depth must be positive")
        else
          pure n.toUSize
      | .error _ => throw (.operational "invalid max_rec_depth")
  return { maxHeartbeats := maxHb, maxRecDepth := maxRec }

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

private def parseOleanEntry (j : Json) : Except CheckerError OleanEntry := do
  match j.getObjValAs? String "module", j.getObjValAs? String "path" with
  | .ok modStr, .ok pathStr => return { moduleName := parseName modStr, path := pathStr }
  | _, _ => throw (.operational "invalid olean entry")

private def parseOleanEntries (j : Json) (field : String) : Except CheckerError (Array OleanEntry) := do
  match j.getObjValAs? (Array Json) field with
  | .error _ => throw (.operational s!"invalid {field}")
  | .ok arr => arr.mapM parseOleanEntry

private def parseNameArray (j : Json) (field : String) : Except CheckerError (Array Name) := do
  match j.getObjValAs? (Array String) field with
  | .error _ => throw (.operational s!"invalid {field}")
  | .ok arr => return arr.map parseName

private def emitJson (responsePath? : Option String) (payload : Json) : IO Unit := do
  let text := payload.compress ++ "\n"
  match responsePath? with
  | some path => IO.FS.writeFile path text
  | none => IO.print text

private def emitErrorJson (responsePath? : Option String) (err : CheckerError) : IO Unit :=
  let (outcome, reason) :=
    match err with
    | .rejected r => ("rejected", r)
    | .heartbeatLimit r => ("heartbeat_limit", r)
    | .recursionLimit r => ("recursion_limit", r)
    | .memoryLimit r => ("memory_limit", r)
    | .timeout r => ("timeout", r)
    | .operational r => ("error", r)
  emitJson responsePath? <| Json.mkObj [
    ("ok", Json.bool false),
    ("outcome", Json.str outcome),
    ("reason", Json.str reason)
  ]

private def okJson (responsePath? : Option String) (fields : List (String × Json)) : IO Unit :=
  emitJson responsePath? <| Json.mkObj (("ok", Json.bool true) :: ("outcome", Json.str "ok") :: fields)

private def classifyKernelException (context : String) (ex : Kernel.Exception) : CheckerError :=
  match ex with
  | .deterministicTimeout => .heartbeatLimit s!"{context}: kernel heartbeat limit exceeded"
  | .deepRecursion => .recursionLimit s!"{context}: kernel recursion depth limit exceeded"
  | .excessiveMemory => .memoryLimit s!"{context}: kernel memory limit exceeded"
  | .interrupted => .timeout s!"{context}: kernel check interrupted"
  | .other msg => .rejected s!"{context}: {msg}"
  | _ => .rejected s!"{context}: kernel rejected declaration"

private def isExhaustionKernelException : Kernel.Exception → Bool
  | .deterministicTimeout => true
  | .deepRecursion => true
  | .excessiveMemory => true
  | .interrupted => true
  | _ => false

private def checkForbiddenExtensions (md : ModuleData) (modName : Name) : Except CheckerError Unit := do
  for (extName, entries) in md.entries do
    if forbiddenExtensions.contains extName && !entries.isEmpty then
      throw (.rejected s!"module '{modName}' uses forbidden attribute/extension '{extName}'")

private def readFullModuleData (path : String) :
    IO (Except CheckerError (ModuleData × Array ModuleData)) := do
  let mFile := System.FilePath.mk path
  let (main, _) ←
    try
      readModuleData mFile
    catch e =>
      return .error (.operational s!"failed to read module '{path}': {e.toString}")
  if !main.isModule then
    return .ok (main, #[main])
  let sFile := OLeanLevel.server.adjustFileName mFile
  let pFile := OLeanLevel.private.adjustFileName mFile
  if !(← sFile.pathExists) || !(← pFile.pathExists) then
    return .error (.operational s!"module '{path}' is missing .olean.server or .olean.private companion files")
  let parts ←
    try
      readModuleDataParts #[mFile, sFile, pFile]
    catch e =>
      return .error (.operational s!"failed to read companion files for '{path}': {e.toString}")
  let allMds := parts.map (·.1)
  match parts[2]? with
  | some (priv, _) => return .ok (priv, allMds)
  | none => return .error (.operational s!"module '{path}' failed to load .olean.private companion data")

private def loadTrustedImports (req : Json) (oleans : Array OleanEntry) :
    IO (Except CheckerError (Environment × Std.HashSet Name)) := do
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
              return .error (.rejected s!"invalid library module name '{imp.module}'")
            seen := seen.insert imp.module
            imports := imports.push { module := imp.module }
  -- Do not extend the direct import allowlist with transitive dependencies of Mathlib.
  try
    let env ← importModules imports {} 0 (loadExts := false)
    return .ok (env, seen)
  catch e =>
    return .error (.operational s!"failed to load trusted imports: {e.toString}")

private def replayOleanIntoEnv
    (env : Environment)
    (entry : OleanEntry)
    (allowedImports : Std.HashSet Name)
    (enforceUserRules : Bool)
    (skipDecl? : Option Name := none) :
    IO (Except CheckerError (Environment × Array ConstantInfo × Option ConstantInfo)) := do
  let (md, allMds) ←
    match ← readFullModuleData entry.path with
    | .error err => return .error err
    | .ok res => pure res
  for partMd in allMds do
    if let .error err := checkForbiddenExtensions partMd entry.moduleName then
      return .error err
    for imp in partMd.imports do
      unless allowedImports.contains imp.module do
        return .error (.rejected s!"module '{entry.moduleName}' imports disallowed module '{imp.module}'")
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
      return .error (.rejected s!"constant '{c.name}' in '{entry.moduleName}' is unsafe")
    else if c.isPartial then
      if isAllowedPartialHelper safeDefnNames c then
        -- Terminating recursive definitions emit a compiler-only `._unsafe_rec` auxiliary
        -- skipped by `Environment.replay`. Skip it only when its safe base def exists here.
        pure ()
      else
        return .error (.rejected s!"constant '{c.name}' in '{entry.moduleName}' is partial")
    else
      if enforceUserRules then
        match c with
        | .opaqueInfo _ =>
          return .error (.rejected s!"constant '{c.name}' in '{entry.moduleName}' is opaque/partial")
        | .quotInfo _ =>
          return .error (.rejected s!"constant '{c.name}' in '{entry.moduleName}' is a quotient primitive")
        | _ => pure ()
      if env.contains c.name || newConsts.contains c.name then
        return .error (.rejected s!"duplicate constant '{c.name}' when replaying '{entry.moduleName}'")
      newConsts := newConsts.insert c.name c
      added := added.push c
  try
    let env' ← env.replay newConsts
    return .ok (env', added, skipped?)
  catch e =>
    return .error (.rejected s!"kernel replay failed for '{entry.moduleName}': {e.toString}")

private partial def collectKernelAxiomsAux
    (env : Environment)
    (worklist : List Name)
    (visited : Std.HashSet Name)
    (axioms : Std.HashSet Name) :
    Except CheckerError (Std.HashSet Name × Std.HashSet Name) :=
  match worklist with
  | [] => return (visited, axioms)
  | n :: rest =>
    if visited.contains n then
      collectKernelAxiomsAux env rest visited axioms
    else
      let visited' := visited.insert n
      match env.find? n with
      | none =>
        throw (.rejected s!"unknown constant '{n}' referenced during kernel axiom check")
      | some ci =>
        if ci.isUnsafe then
          throw (.rejected s!"unsafe constant '{n}' referenced in dependency closure")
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
    Except CheckerError (Array Name) := do
  let (_, axioms) ← collectKernelAxiomsAux env roots {} {}
  return axioms.toArray.qsort (fun a b => a.toString < b.toString)

private def collectKernelAxiomsOnExpr (env : Environment) (e : Expr) :
    Except CheckerError (Array Name) :=
  collectKernelAxioms env e.getUsedConstants.toList

private def checkAxiomsAllowed
    (axioms : Array Name)
    (allowed : Std.HashSet Name)
    (contextLabel : String) : Except CheckerError Unit := do
  for ax in axioms do
    if !allowed.contains ax then
      throw (.rejected s!"{contextLabel} uses disallowed axiom '{ax}'")

private def checkAddedAxiomsShared
    (env : Environment)
    (added : Array ConstantInfo)
    (allowed : Std.HashSet Name)
    (labelPrefix : String) : Except CheckerError (Array Name) := do
  let mut visited : Std.HashSet Name := {}
  let mut usedAx : Std.HashSet Name := {}
  for c in added do
    let (visited', axioms') ← collectKernelAxiomsAux env [c.name] visited {}
    visited := visited'
    for ax in axioms' do
      if !allowed.contains ax then
        throw (.rejected s!"{labelPrefix} '{c.name}' uses disallowed axiom '{ax}'")
      usedAx := usedAx.insert ax
  return usedAx.toArray.qsort (fun a b => a.toString < b.toString)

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
    (limits : KernelLimits)
    (action : MetaM α) : IO (Except CheckerError α) := do
  let ctx : Core.Context := {
    fileName := "<DiscoveryVerify>"
    fileMap := FileMap.ofString ""
    options := Options.empty.setBool `smartUnfolding false
    maxRecDepth := limits.maxRecDepth.toNat
    maxHeartbeats := limits.maxHeartbeats.toNat
  }
  let state : Core.State := { env := env }
  match ← (action.run'.run ctx state).toBaseIO with
  | .ok (val, _) => return .ok val
  | .error e =>
    if e.isMaxRecDepth then
      return .error (.recursionLimit "meta type comparison exceeded recursion depth limit")
    if e.isInterrupt then
      return .error (.timeout "meta type comparison interrupted")
    let msg ← e.toMessageData.toString
    if (msg.splitOn "deterministic timeout").length > 1 then
      return .error (.heartbeatLimit "meta type comparison exceeded heartbeat limit")
    return .error (.rejected msg)

private def checkIsProp
    (env : Environment)
    (limits : KernelLimits)
    (levelParams : List Name)
    (e : Expr) : Except CheckerError Bool :=
  if e.hasMVar || e.hasLevelMVar then
    .error (.rejected "type expression contains unresolved metavariables")
  else
    let checkDecl := Declaration.defnDecl {
      name := freshKernelCheckName env "_DiscoveryVerify_IsProp"
      levelParams := levelParams
      type := Expr.sort Level.zero
      value := e
      hints := .opaque
      safety := .safe
    }
    match env.addDeclCore limits.maxHeartbeats limits.maxRecDepth checkDecl none with
    | .ok _ => .ok true
    | .error ex =>
      if isExhaustionKernelException ex then
        .error (classifyKernelException "checking Prop type" ex)
      else
        .ok false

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
    (limits : KernelLimits)
    (targetLevelParams : List Name)
    (targetType : Expr)
    (renamedProofType : Expr) : Except CheckerError Bool :=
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
  match envCheck.addDeclCore limits.maxHeartbeats limits.maxRecDepth fwdDecl none with
  | .error ex =>
    if isExhaustionKernelException ex then
      .error (classifyKernelException "verifying proof forward equivalence" ex)
    else
      .ok false
  | .ok _ =>
    match envCheck.addDeclCore limits.maxHeartbeats limits.maxRecDepth bwdDecl none with
    | .ok _ => .ok true
    | .error ex =>
      if isExhaustionKernelException ex then
        .error (classifyKernelException "verifying proof backward equivalence" ex)
      else
        .ok false

private def kernelVerifyRefutes
    (envCheck : Environment)
    (limits : KernelLimits)
    (proofLevelParams : List Name)
    (proofType : Expr)
    (concreteTarget : Expr) : Except CheckerError Bool :=
  if concreteTarget.hasMVar || concreteTarget.hasLevelMVar then
    .ok false
  else if proofType.hasMVar || proofType.hasLevelMVar then
    .ok false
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
    match envCheck.addDeclCore limits.maxHeartbeats limits.maxRecDepth checkDecl none with
    | .ok _ => .ok true
    | .error ex =>
      if isExhaustionKernelException ex then
        .error (classifyKernelException "verifying refutation" ex)
      else
        .ok false

private def checkProvesDefEq
    (envCheck : Environment)
    (limits : KernelLimits)
    (targetInfo : ConstantInfo)
    (proofInfo : ConstantInfo) : IO (Except CheckerError Bool) := do
  if targetInfo.type.hasMVar || targetInfo.type.hasLevelMVar then
    return .error (.rejected "target statement type contains metavariables")
  if proofInfo.type.hasMVar || proofInfo.type.hasLevelMVar then
    return .error (.rejected "proof statement type contains metavariables")
  if targetInfo.levelParams.length != proofInfo.levelParams.length then
    return .error (.rejected
      s!"universe parameter count mismatch: target has {targetInfo.levelParams.length}, proof has {proofInfo.levelParams.length}")
  let candidates : List (List Name) :=
    if targetInfo.levelParams.length <= 4 then
      permutations targetInfo.levelParams
    else
      [targetInfo.levelParams]
  for perm in candidates do
    let levels := perm.map Level.param
    let renamedProofType := proofInfo.type.instantiateLevelParams proofInfo.levelParams levels
    match kernelVerifyProves envCheck limits targetInfo.levelParams targetInfo.type renamedProofType with
    | .error err => return .error err
    | .ok true => return .ok true
    | .ok false => pure ()
  return .ok false

private def checkRefutesDefEq
    (envCheck : Environment)
    (limits : KernelLimits)
    (targetInfo : ConstantInfo)
    (proofInfo : ConstantInfo) : IO (Except CheckerError Bool) := do
  if targetInfo.type.hasMVar || targetInfo.type.hasLevelMVar then
    return .error (.rejected "target statement type contains metavariables")
  if proofInfo.type.hasMVar || proofInfo.type.hasLevelMVar then
    return .error (.rejected "refutation type contains metavariables")
  if targetInfo.levelParams.isEmpty then
    return kernelVerifyRefutes envCheck limits proofInfo.levelParams proofInfo.type targetInfo.type
  -- Try direct kernel checks for common universe instantiations before invoking MetaM.
  let zeroLevels := targetInfo.levelParams.map (fun _ => Level.zero)
  let zeroTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams zeroLevels
  match kernelVerifyRefutes envCheck limits proofInfo.levelParams proofInfo.type zeroTarget with
  | .error err => return .error err
  | .ok true => return .ok true
  | .ok false => pure ()
  if proofInfo.levelParams.length == 1 then
    let p0 := proofInfo.levelParams.head!
    let uniformLevels := targetInfo.levelParams.map (fun _ => Level.param p0)
    let uniformTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams uniformLevels
    match kernelVerifyRefutes envCheck limits proofInfo.levelParams proofInfo.type uniformTarget with
    | .error err => return .error err
    | .ok true => return .ok true
    | .ok false => pure ()
  if proofInfo.levelParams.length == targetInfo.levelParams.length &&
      proofInfo.levelParams.length <= 4 then
    for perm in permutations proofInfo.levelParams do
      let permLevels := perm.map Level.param
      let permTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams permLevels
      match kernelVerifyRefutes envCheck limits proofInfo.levelParams proofInfo.type permTarget with
      | .error err => return .error err
      | .ok true => return .ok true
      | .ok false => pure ()
  let metaRes ← runMetaCheck envCheck limits do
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
    return kernelVerifyRefutes envCheck limits proofInfo.levelParams proofInfo.type concreteTarget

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
            let recName := mkRecName v.name
            v.all ++ v.ctors ++ [recName]
          | .ctorInfo v => [v.induct]
          | .recInfo v => v.all
          | _ => []
        collectLocalNeededAux localMap (constantRefs ci ++ extra ++ rest) visited' acc'

private def collectSelfLocalConstants (oleans : Array OleanEntry) :
    IO (Except CheckerError (Std.HashMap Name ConstantInfo)) := do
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
    IO (Except CheckerError (Environment × Std.HashSet Name × Array ConstantInfo)) := do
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

private def entriesEqual (a : Array OleanEntry) (b : Array OleanEntry) : Bool :=
  if a.size != b.size then
    false
  else
    Id.run do
      for i in [:a.size] do
        if a[i]!.moduleName != b[i]!.moduleName || a[i]!.path != b[i]!.path then
          return false
      return true

private def handleVerifyContext (req : Json) (resp? : Option String) : IO Unit := do
  let .ok sysroot := req.getObjValAs? String "sysroot"
    | emitErrorJson resp? (.operational "missing sysroot")
  let .ok depOleans := parseOleanEntries req "dep_oleans"
    | emitErrorJson resp? (.operational "invalid dep_oleans")
  let .ok selfOleans := parseOleanEntries req "self_oleans"
    | emitErrorJson resp? (.operational "invalid self_oleans")
  let .ok allowedAssumptions := parseNameArray req "allowed_assumptions"
    | emitErrorJson resp? (.operational "invalid allowed_assumptions")
  let .ok _limits := parseKernelLimits req
    | emitErrorJson resp? (.operational "invalid kernel limits")

  initSearchPath (System.FilePath.mk sysroot)
  let (baseEnv, trusted) ←
    match ← loadTrustedImports req (depOleans ++ selfOleans) with
    | .error err =>
      emitErrorJson resp? err
      return
    | .ok imps => pure imps
  match ← replaySequence baseEnv depOleans trusted false with
  | .error err => emitErrorJson resp? err
  | .ok (depEnv, allowedMods, _) =>
    match ← replaySequence depEnv selfOleans allowedMods true with
    | .error err => emitErrorJson resp? err
    | .ok (finalEnv, _, added) =>
      let mut allowedAx := standardAxioms
      for ax in allowedAssumptions do
        allowedAx := allowedAx.insert ax
      for c in added do
        match c with
        | .axiomInfo _ =>
          emitErrorJson resp? (.rejected s!"context artifact must not declare axiom '{c.name}'")
          return
        | _ => pure ()
      match checkAddedAxiomsShared finalEnv added allowedAx "context declaration" with
      | .error err => emitErrorJson resp? err
      | .ok sortedAx =>
        okJson resp? [("axioms", Json.arr (sortedAx.map (fun n => Json.str n.toString)))]

private def handleVerifyAndSealStatement (req : Json) (resp? : Option String) : IO Unit := do
  let .ok sysroot := req.getObjValAs? String "sysroot"
    | emitErrorJson resp? (.operational "missing sysroot")
  let .ok depOleans := parseOleanEntries req "dep_oleans"
    | emitErrorJson resp? (.operational "invalid dep_oleans")
  let .ok helperOleans := parseOleanEntries req "helper_oleans"
    | emitErrorJson resp? (.operational "invalid helper_oleans")
  let .ok entryJson := req.getObjVal? "entrypoint_olean"
    | emitErrorJson resp? (.operational "missing entrypoint_olean")
  let .ok entrypointOlean := parseOleanEntry entryJson
    | emitErrorJson resp? (.operational "invalid entrypoint_olean")
  let .ok declStr := req.getObjValAs? String "declaration"
    | emitErrorJson resp? (.operational "missing declaration")
  let .ok sealedOutPath := req.getObjValAs? String "sealed_out_path"
    | emitErrorJson resp? (.operational "missing sealed_out_path")
  let .ok allowedAssumptions := parseNameArray req "allowed_assumptions"
    | emitErrorJson resp? (.operational "invalid allowed_assumptions")
  let limits ←
    match parseKernelLimits req with
    | .error err =>
      emitErrorJson resp? err
      return
    | .ok lim => pure lim
  let declName := parseName declStr

  initSearchPath (System.FilePath.mk sysroot)
  let allOle := depOleans ++ helperOleans ++ #[entrypointOlean]
  let (baseEnv, trusted) ←
    match ← loadTrustedImports req allOle with
    | .error err =>
      emitErrorJson resp? err
      return
    | .ok imps => pure imps
  match ← replaySequence baseEnv depOleans trusted false with
  | .error err => emitErrorJson resp? err
  | .ok (depEnv, allowedAfterDeps, _) =>
    match ← replaySequence depEnv helperOleans allowedAfterDeps true with
    | .error err => emitErrorJson resp? err
    | .ok (helperEnv, allowedAfterHelpers, helperAdded) =>
      let mut allowedPureAx := standardAxioms
      for ax in allowedAssumptions do
        allowedPureAx := allowedPureAx.insert ax
      for c in helperAdded do
        match c with
        | .axiomInfo _ =>
          emitErrorJson resp? (.rejected s!"statement helper module must not declare axiom '{c.name}'")
          return
        | _ => pure ()
      if let .error err := checkAddedAxiomsShared helperEnv helperAdded allowedPureAx "statement helper" then
        emitErrorJson resp? err
        return

      match ← replayOleanIntoEnv helperEnv entrypointOlean allowedAfterHelpers true (some declName) with
      | .error err => emitErrorJson resp? err
      | .ok (envNoTarget, entryHelpers, targetInfo?) =>
        for c in entryHelpers do
          match c with
          | .axiomInfo _ =>
            emitErrorJson resp? (.rejected s!"statement entrypoint must not declare extra axiom '{c.name}'")
            return
          | _ => pure ()
        if let .error err := checkAddedAxiomsShared envNoTarget entryHelpers allowedPureAx "statement helper" then
          emitErrorJson resp? err
          return

        let some targetInfo := targetInfo?
          | emitErrorJson resp? (.rejected s!"statement declaration '{declName}' not found in '{entrypointOlean.moduleName}'")
            return

        if targetInfo.isUnsafe then
          emitErrorJson resp? (.rejected s!"statement declaration '{declName}' is unsafe")
          return

        match targetInfo with
        | .thmInfo _ => pure ()
        | .axiomInfo _ => pure ()
        | _ =>
          emitErrorJson resp? (.rejected s!"statement declaration '{declName}' must be a theorem or axiom")
          return

        let targetMap : Std.HashMap Name ConstantInfo :=
          ({} : Std.HashMap Name ConstantInfo).insert targetInfo.name targetInfo
        let envFull ←
          try
            envNoTarget.replay targetMap
          catch e =>
            emitErrorJson resp? (.rejected s!"kernel replay failed for statement '{declName}': {e.toString}")
            return

        match checkIsProp envNoTarget limits targetInfo.levelParams targetInfo.type with
        | .error err =>
          emitErrorJson resp? err
          return
        | .ok false =>
          emitErrorJson resp? (.rejected s!"statement '{declName}' type is not in Prop")
          return
        | .ok true => pure ()

        match collectKernelAxiomsOnExpr envNoTarget targetInfo.type with
        | .error err =>
          emitErrorJson resp? err
          return
        | .ok typeAxs =>
          if let .error err := checkAxiomsAllowed typeAxs allowedPureAx s!"statement type of '{declName}'" then
            emitErrorJson resp? err
            return

        let mut allowedStmtAx := allowedPureAx.insert ``sorryAx
        allowedStmtAx := allowedStmtAx.insert declName
        match collectKernelAxioms envFull [declName] with
        | .error err =>
          emitErrorJson resp? err
          return
        | .ok stmtAxs =>
          if let .error err := checkAxiomsAllowed stmtAxs allowedStmtAx s!"statement '{declName}'" then
            emitErrorJson resp? err
            return

          let .ok oleanDirs := req.getObjValAs? (Array String) "verified_olean_dirs"
            | emitErrorJson resp? (.operational "missing verified_olean_dirs")
          let extraPaths := oleanDirs.toList.map System.FilePath.mk
          initSearchPath (System.FilePath.mk sysroot) extraPaths
          let (_, entryAllMds) ←
            match ← readFullModuleData entrypointOlean.path with
            | .error err =>
              emitErrorJson resp? err
              return
            | .ok res => pure res
          let mut seenSealImp : Std.HashSet Name := {}
          let mut sealImports : Array Import := #[]
          for partMd in entryAllMds do
            for imp in partMd.imports do
              if !seenSealImp.contains imp.module then
                seenSealImp := seenSealImp.insert imp.module
                sealImports := sealImports.push { module := imp.module }
          let mut sealEnv ←
            try
              importModules sealImports {} 0 (loadExts := false)
            catch e =>
              emitErrorJson resp? (.operational s!"sealing import failed: {e.toString}")
              return
          sealEnv := sealEnv.setMainModule entrypointOlean.moduleName
          let mut helperMap : Std.HashMap Name ConstantInfo := {}
          for c in entryHelpers do
            helperMap := helperMap.insert c.name c
          sealEnv ←
            try
              sealEnv.replay helperMap
            catch e =>
              emitErrorJson resp? (.rejected s!"sealing helper replay failed for '{entrypointOlean.moduleName}': {e.toString}")
              return
          let axDecl := Declaration.axiomDecl {
            name := targetInfo.name
            levelParams := targetInfo.levelParams
            type := targetInfo.type
            isUnsafe := false
          }
          match sealEnv.addDeclCore limits.maxHeartbeats limits.maxRecDepth axDecl none with
          | .error ex =>
            emitErrorJson resp? (classifyKernelException s!"sealing statement '{declName}'" ex)
            return
          | .ok sealedEnv =>
            writeModule sealedEnv sealedOutPath
            okJson resp? [
              ("declaration", Json.str declName.toString),
              ("axioms", Json.arr (stmtAxs.map (fun n => Json.str n.toString)))
            ]

private def handleVerifyProof (req : Json) (resp? : Option String) : IO Unit := do
  let .ok sysroot := req.getObjValAs? String "sysroot"
    | emitErrorJson resp? (.operational "missing sysroot")
  let .ok depOleans := parseOleanEntries req "dep_oleans"
    | emitErrorJson resp? (.operational "invalid dep_oleans")
  let .ok selfOleans := parseOleanEntries req "self_oleans"
    | emitErrorJson resp? (.operational "invalid self_oleans")
  let .ok declStr := req.getObjValAs? String "declaration"
    | emitErrorJson resp? (.operational "missing declaration")
  let .ok mode := req.getObjValAs? String "mode"
    | emitErrorJson resp? (.operational "missing mode")
  let .ok allowedAssumptions := parseNameArray req "allowed_assumptions"
    | emitErrorJson resp? (.operational "invalid allowed_assumptions")
  let limits ←
    match parseKernelLimits req with
    | .error err =>
      emitErrorJson resp? err
      return
    | .ok lim => pure lim
  let declName := parseName declStr

  if selfOleans.isEmpty then
    emitErrorJson resp? (.operational "self_oleans must not be empty")
    return

  initSearchPath (System.FilePath.mk sysroot)

  let mut targetDepOleans : Array OleanEntry := #[]
  let mut targetSelfOleans : Array OleanEntry := #[]
  let mut targetDeclName : Name := .anonymous
  if mode == "proves" || mode == "refutes" then
    let .ok targetJson := req.getObjVal? "target"
      | emitErrorJson resp? (.operational "missing target specification")
    let .ok tDeps := parseOleanEntries targetJson "dep_oleans"
      | emitErrorJson resp? (.operational "invalid target.dep_oleans")
    let .ok tSelf := parseOleanEntries targetJson "self_oleans"
      | emitErrorJson resp? (.operational "invalid target.self_oleans")
    let .ok tDecl := targetJson.getObjValAs? String "declaration"
      | emitErrorJson resp? (.operational "missing target.declaration")
    targetDepOleans := tDeps
    targetSelfOleans := tSelf
    targetDeclName := parseName tDecl

  let allOleans := depOleans ++ selfOleans ++ targetDepOleans ++ targetSelfOleans
  let (baseEnv, trusted) ←
    match ← loadTrustedImports req allOleans with
    | .error err =>
      emitErrorJson resp? err
      return
    | .ok imps => pure imps
  -- Step 1: Verify Proof artifact in complete isolation
  match ← replaySequence baseEnv depOleans trusted false with
  | .error err => emitErrorJson resp? err
  | .ok (depEnv, allowedAfterDeps, _) =>
    match ← replaySequence depEnv selfOleans allowedAfterDeps true with
    | .error err => emitErrorJson resp? err
    | .ok (proofEnv, _, proofAdded) =>
      let mut allowedAx := standardAxioms
      for ax in allowedAssumptions do
        allowedAx := allowedAx.insert ax

      for c in proofAdded do
        match c with
        | .axiomInfo _ =>
          emitErrorJson resp? (.rejected s!"proof artifact must not declare axiom '{c.name}'")
          return
        | _ => pure ()

      match declName with
      | .str _ "_unsafe_rec" =>
        emitErrorJson resp? (.rejected s!"proof declaration '{declName}' must not target compiler helper '_unsafe_rec'")
        return
      | _ => pure ()

      let entrypoint := selfOleans.back!
      let (entryMd, _) ←
        match ← readFullModuleData entrypoint.path with
        | .error err =>
          emitErrorJson resp? err
          return
        | .ok res => pure res
      if !entryMd.constants.any (fun c => c.name == declName) then
        emitErrorJson resp? (.rejected s!"declaration '{declName}' not found in entrypoint '{entrypoint.moduleName}'")
        return
      if !proofAdded.any (fun c => c.name == declName) then
        emitErrorJson resp? (.rejected s!"declaration '{declName}' was not replayed into kernel environment")
        return
      let some proofInfo := proofEnv.find? declName
        | emitErrorJson resp? (.rejected s!"declaration '{declName}' not found in kernel-replayed proof environment")
          return

      match proofInfo with
      | .thmInfo _ => pure ()
      | .defnInfo _ => pure ()
      | _ =>
        emitErrorJson resp? (.rejected s!"proof declaration '{declName}' must be a theorem or definition")
        return

      match checkIsProp proofEnv limits proofInfo.levelParams proofInfo.type with
      | .error err =>
        emitErrorJson resp? err
        return
      | .ok false =>
        emitErrorJson resp? (.rejected s!"proof declaration '{declName}' does not have type in Prop")
        return
      | .ok true => pure ()

      let proofAxioms ←
        match collectKernelAxioms proofEnv [declName] with
        | .error err =>
          emitErrorJson resp? err
          return
        | .ok axs => pure axs

      if let .error err := checkAxiomsAllowed proofAxioms allowedAx s!"proof '{declName}'" then
        emitErrorJson resp? err
        return

      if let .error err := checkAddedAxiomsShared proofEnv proofAdded allowedAx "proof helper" then
        emitErrorJson resp? err
        return

      if mode == "standalone" then
        okJson resp? [("axioms", Json.arr (proofAxioms.map (fun n => Json.str n.toString)))]
        return

      -- Step 2: Independently replay Target statement (reusing depEnv when deps match identically)
      let sameDeps := entriesEqual targetDepOleans depOleans
      let (tDepEnv, tAllowedAfterDeps) ←
        if sameDeps then
          pure (depEnv, allowedAfterDeps)
        else
          match ← replaySequence baseEnv targetDepOleans trusted false with
          | .error err =>
            emitErrorJson resp? err
            return
          | .ok (env', allowed', _) => pure (env', allowed')

      match ← replaySequence tDepEnv targetSelfOleans tAllowedAfterDeps true with
      | .error err => emitErrorJson resp? err
      | .ok (targetEnv, _, _) =>
        let some targetInfo := targetEnv.find? targetDeclName
          | emitErrorJson resp? (.rejected s!"target declaration '{targetDeclName}' not found")
            return

        let checkEnv0 ←
          if sameDeps then
            pure depEnv
          else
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
                    emitErrorJson resp? (.rejected s!"conflicting dependency module '{dep.moduleName}' between target and proof")
                    return
                | none =>
                  seenDepPaths := seenDepPaths.insert dep.path
                  seenDepMods := seenDepMods.insert dep.moduleName dep.path
                  mergedDeps := mergedDeps.push dep
            match ← replaySequence baseEnv mergedDeps trusted false with
            | .error err =>
              emitErrorJson resp? err
              return
            | .ok (env0, _, _) => pure env0

        let tLocalMap ←
          match ← collectSelfLocalConstants targetSelfOleans with
          | .error err =>
            emitErrorJson resp? err
            return
          | .ok m => pure m
        let tNeeded :=
          (collectLocalNeededAux tLocalMap targetInfo.type.getUsedConstants.toList {} {})
            |>.erase targetDeclName
        let pLocalMap ←
          match ← collectSelfLocalConstants selfOleans with
          | .error err =>
            emitErrorJson resp? err
            return
          | .ok m => pure m
        let pNeeded :=
          (collectLocalNeededAux pLocalMap proofInfo.type.getUsedConstants.toList {} {})
            |>.erase declName

        let mut tReplayMap : Std.HashMap Name ConstantInfo := {}
        for (name, ci) in tNeeded.toList do
          match checkEnv0.find? name with
          | some existing =>
            if !constantsCompatible existing ci then
              emitErrorJson resp? (.rejected s!"conflicting definition for '{name}' in target check environment")
              return
          | none =>
            tReplayMap := tReplayMap.insert name ci

        let checkEnv1 ←
          try
            checkEnv0.replay tReplayMap
          catch e =>
            emitErrorJson resp? (.rejected s!"check environment target replay failed: {e.toString}")
            return

        let mut pReplayMap : Std.HashMap Name ConstantInfo := {}
        for (name, ci) in pNeeded.toList do
          match checkEnv1.find? name with
          | some existing =>
            if !constantsCompatible existing ci then
              emitErrorJson resp? (.rejected s!"conflicting definition for '{name}' between target and proof")
              return
          | none =>
            pReplayMap := pReplayMap.insert name ci

        let checkEnv ←
          try
            checkEnv1.replay pReplayMap
          catch e =>
            emitErrorJson resp? (.rejected s!"check environment proof replay failed: {e.toString}")
            return

        let checkResult ←
          if mode == "proves" then
            checkProvesDefEq checkEnv limits targetInfo proofInfo
          else if mode == "refutes" then
            checkRefutesDefEq checkEnv limits targetInfo proofInfo
          else
            pure (.error (.operational s!"unknown verification mode '{mode}'"))

        match checkResult with
        | .error err =>
          emitErrorJson resp? err
        | .ok false =>
          if mode == "proves" then
            emitErrorJson resp? (.rejected s!"proof '{declName}' type is not definitionally equal to target '{targetDeclName}'")
          else
            emitErrorJson resp? (.rejected s!"refutation '{declName}' does not prove negation of target '{targetDeclName}'")
        | .ok true =>
          okJson resp? [("axioms", Json.arr (proofAxioms.map (fun n => Json.str n.toString)))]

def runChecker (args : List String) : IO Unit := do
  match args with
  | [reqPath] =>
    let raw ←
      try
        IO.FS.readFile reqPath
      catch e =>
        emitErrorJson none (.operational s!"failed reading checker request: {e.toString}")
        return
    match Json.parse raw with
    | .error err => emitErrorJson none (.operational s!"invalid checker request JSON: {err}")
    | .ok req =>
      let resp? : Option String :=
        match req.getObjValAs? String "response_path" with
        | .ok p => some p
        | .error _ => none
      match req.getObjValAs? String "command" with
      | .error err => emitErrorJson resp? (.operational s!"missing command: {err}")
      | .ok "verify_context" => handleVerifyContext req resp?
      | .ok "verify_and_seal_statement" => handleVerifyAndSealStatement req resp?
      | .ok "verify_proof" => handleVerifyProof req resp?
      | .ok other => emitErrorJson resp? (.operational s!"unknown checker command '{other}'")
  | _ => emitErrorJson none (.operational "usage: checker <request.json>")

end DiscoveryVerify
