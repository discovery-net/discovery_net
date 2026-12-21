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

private def maxCanonLines : Nat := 1_000_000
private def maxCanonBytes : Nat := 64 * 1024 * 1024

private structure VerifyErr where
  code : String
  msg : String
  deriving Inhabited

private def mkErr (code : String) (msg : String) : VerifyErr :=
  { code := code, msg := msg }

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

private def defaultMaxHeartbeats : Nat := 200000000
private def defaultMaxRecDepth : Nat := 1024

private partial def freshKernelCheckNameAux (env : Environment) (base : Name) (idx : Nat) : Name :=
  let candidate := Name.mkNum base idx
  if env.contains candidate then
    freshKernelCheckNameAux env base (idx + 1)
  else
    candidate

private def freshKernelCheckName (env : Environment) (base : String) : Name :=
  freshKernelCheckNameAux env (Name.mkSimple base) 0

private def kernelDeclCheckResult (contextLabel : String) :
    Except Kernel.Exception Environment → Except VerifyErr Bool
  | .ok _ => .ok true
  | .error .deterministicTimeout =>
    .error (mkErr "kernel_check_failed" s!"{contextLabel} exceeded maxHeartbeats")
  | .error .deepRecursion =>
    .error (mkErr "kernel_check_failed" s!"{contextLabel} exceeded maxRecDepth")
  | .error .excessiveMemory =>
    .error (mkErr "kernel_check_failed" s!"{contextLabel} exceeded kernel memory limit")
  | .error .interrupted =>
    .error (mkErr "kernel_check_failed" s!"{contextLabel} interrupted")
  | .error _ => .ok false

private def verifyPartialHelperType
    (env : Environment)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
    (baseVal : DefinitionVal)
    (helperVal : DefinitionVal)
    (modName : Name) : Except VerifyErr Unit := do
  if helperVal.levelParams != baseVal.levelParams then
    throw (mkErr "invalid_module"
      s!"partial helper '{helperVal.name}' in '{modName}' universe parameters mismatch '{baseVal.name}'")
  if helperVal.type == baseVal.type then
    return ()
  let checkDecl := Declaration.defnDecl {
    name := freshKernelCheckName env "_DiscoveryVerify_PartialHelper"
    levelParams := helperVal.levelParams
    type := helperVal.type
    value := mkConst baseVal.name (helperVal.levelParams.map Level.param)
    hints := .opaque
    safety := .safe
  }
  match kernelDeclCheckResult s!"partial helper '{helperVal.name}' type check"
      (env.addDeclCore maxHeartbeats.toUSize maxRecDepth.toUSize checkDecl none) with
  | .error err => throw err
  | .ok true => return ()
  | .ok false =>
    throw (mkErr "invalid_module"
      s!"partial helper '{helperVal.name}' in '{modName}' type does not match base definition '{baseVal.name}'")

private def isTypeValuedInductive (indVal : InductiveVal) : Bool :=
  let rec go : Nat → Expr → Bool
    | 0, .sort lvl => !lvl.isZero
    | n + 1, .forallE _ _ body _ => go n body
    | _, _ => false
  go (indVal.numParams + indVal.numIndices) indVal.type

private def isExpectedCtorIdxImplBody
    (indBase : Name)
    (indVal : InductiveVal)
    (value : Expr) : Bool :=
  let k := indVal.numParams + indVal.numIndices
  let indHead := Expr.const indBase (indVal.levelParams.map Level.param)
  let expectedXDomain :=
    mkAppN indHead (Array.ofFn (n := k) (fun i => Expr.bvar (k - 1 - i.val)))
  let expectedTargetApp :=
    mkAppN indHead (Array.ofFn (n := k) (fun i => Expr.bvar (k - i.val)))
  let rec peelParams : Nat → Expr → Option Expr
    | 0, e => some e
    | n + 1, .lam _ _ body _ => peelParams n body
    | _, _ => none
  match peelParams k value with
  | some (.lam _ xDomain body _) =>
    if xDomain != expectedXDomain then
      false
    else
      match body with
      | .app (.app (.const ``getObjTagNat [_]) targetApp) (.bvar 0) =>
        targetApp == expectedTargetApp
      | _ => false
  | _ => false

private def isAllowedCtorIdxImpl (localMap : Std.HashMap Name ConstantInfo) (name : Name) : Bool :=
  match name with
  | .str (.str indBase "ctorIdx") "_impl" =>
    match localMap[indBase]?, localMap[Name.str indBase "ctorIdx"]?, localMap[name]? with
    | some (.inductInfo indVal), some (.defnInfo ctorIdxVal), some (.defnInfo implVal) =>
      !indVal.isUnsafe && indVal.ctors.length > 1 && isTypeValuedInductive indVal &&
        ctorIdxVal.safety == .safe && ctorIdxVal.levelParams == indVal.levelParams &&
        implVal.safety == .unsafe && implVal.hints == .opaque &&
        implVal.levelParams == ctorIdxVal.levelParams && implVal.type == ctorIdxVal.type &&
        isExpectedCtorIdxImplBody indBase indVal implVal.value
    | _, _, _ => false
  | _ => false

private unsafe def decodeImplementedByEntriesImpl
    (entries : Array EnvExtensionEntry) : Array (Name × Name) :=
  entries.map (fun e => unsafeCast e)

@[implemented_by decodeImplementedByEntriesImpl]
private def decodeImplementedByEntries
    (_entries : Array EnvExtensionEntry) : Array (Name × Name) :=
  #[]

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

private def parseOptionalString (req : Json) (field : String) : Except VerifyErr (Option String) := do
  match req.getObjVal? field with
  | .error _ => return none
  | .ok (.str s) => return some s
  | .ok _ => throw (mkErr "invalid_request" s!"field '{field}' must be a string")

private def parseOptionalBool (req : Json) (field : String) (default : Bool) :
    Except VerifyErr Bool := do
  match req.getObjVal? field with
  | .error _ => return default
  | .ok (.bool b) => return b
  | .ok _ => throw (mkErr "invalid_request" s!"field '{field}' must be a boolean")

private def parseStatementKind (req : Json) : Except VerifyErr String := do
  match req.getObjVal? "statement_kind" with
  | .error _ => return "claim"
  | .ok (.str "claim") => return "claim"
  | .ok (.str "axiom") => return "axiom"
  | .ok _ => throw (mkErr "invalid_request" "invalid statement_kind: expected 'claim' or 'axiom'")

private def emitJson (responsePath? : Option String) (payload : Json) : IO Unit := do
  let text := payload.compress ++ "\n"
  match responsePath? with
  | some path => IO.FS.writeFile path text
  | none => IO.print text

private def failJson (responsePath? : Option String) (reason : String)
    (code : String := "kernel_check_failed") : IO Unit := do
  emitJson responsePath? <| Json.mkObj [
    ("ok", Json.bool false),
    ("code", Json.str code),
    ("reason", Json.str reason)
  ]

private def failErr (responsePath? : Option String) (err : VerifyErr) : IO Unit :=
  failJson responsePath? err.msg err.code

private def okJson (responsePath? : Option String) (fields : List (String × Json)) : IO Unit := do
  emitJson responsePath? <| Json.mkObj (("ok", Json.bool true) :: fields)

-- Canonical DAG-memoized Expr serializer (invariant to alpha, BinderInfo, mdata, and
-- universe parameter renaming/permutation).
private def lenPrefix (s : String) : String :=
  s!"{s.utf8ByteSize}:{s}"

private def canonName : Name → String
  | .anonymous => "A"
  | .str p s => s!"S({canonName p},{lenPrefix s})"
  | .num p n => s!"N({canonName p},{n})"

private def stripMData : Expr → Expr
  | .mdata _ inner => stripMData inner
  | e => e

private structure LevelCollectState where
  visitedExprs : Std.HashSet Expr := {}
  visitedLevels : Std.HashSet Level := {}
  paramMap : Std.HashMap Name Name := {}
  rootLevels : Array Level := #[]

private partial def collectLevelParamsFromLevel (l : Level) : StateM LevelCollectState Unit := do
  if (← get).visitedLevels.contains l then
    return
  modify fun s => { s with visitedLevels := s.visitedLevels.insert l }
  match l with
  | .zero => pure ()
  | .mvar _ => pure ()
  | .succ inner => collectLevelParamsFromLevel inner
  | .max a b =>
    collectLevelParamsFromLevel a
    collectLevelParamsFromLevel b
  | .imax a b =>
    if b.isZero then
      pure ()
    else
      collectLevelParamsFromLevel a
      collectLevelParamsFromLevel b
  | .param n =>
    let st ← get
    if !st.paramMap.contains n then
      let canon := Name.mkNum `u st.paramMap.size
      modify fun s => { s with paramMap := s.paramMap.insert n canon }

private partial def collectLevelParamsFromExpr (e : Expr) : StateM LevelCollectState Unit := do
  let e := stripMData e
  if (← get).visitedExprs.contains e then
    return
  modify fun s => { s with visitedExprs := s.visitedExprs.insert e }
  match e with
  | .bvar _ => pure ()
  | .fvar _ => pure ()
  | .mvar _ => pure ()
  | .lit _ => pure ()
  | .sort l =>
    modify fun s => { s with rootLevels := s.rootLevels.push l }
    collectLevelParamsFromLevel l
  | .const _ ls =>
    for l in ls do
      modify fun s => { s with rootLevels := s.rootLevels.push l }
      collectLevelParamsFromLevel l
  | .app f a =>
    collectLevelParamsFromExpr f
    collectLevelParamsFromExpr a
  | .lam _ t b _ =>
    collectLevelParamsFromExpr t
    collectLevelParamsFromExpr b
  | .forallE _ t b _ =>
    collectLevelParamsFromExpr t
    collectLevelParamsFromExpr b
  | .letE _ t v b _ =>
    collectLevelParamsFromExpr t
    collectLevelParamsFromExpr v
    collectLevelParamsFromExpr b
  | .proj _ _ s => collectLevelParamsFromExpr s
  | .mdata _ inner => collectLevelParamsFromExpr inner

private inductive LevelNodeKind where
  | zero
  | param (canon : Name)
  | mvar (name : Name)
  | succ (base : Nat) (offset : Nat)
  | max (args : Array Nat)
  | imax (a : Nat) (b : Nat)
  deriving Inhabited

private structure LevelNode where
  kind : LevelNodeKind
  height : Nat
  isZero : Bool
  neverZero : Bool
  deriving Inhabited

private structure LevelDagState where
  nodes : Array LevelNode := #[]
  levelMap : Std.HashMap Level Nat := {}
  maxWorkLeft : Nat := 4_000_000
  maxNodes : Nat := maxCanonLines

private def addLevelNode (node : LevelNode) : StateT LevelDagState (Except VerifyErr) Nat := do
  let st ← get
  if st.nodes.size >= st.maxNodes then
    throw (mkErr "kernel_check_failed" "canonical type representation exceeded line limit")
  let id := st.nodes.size
  modify fun s => { s with nodes := s.nodes.push node }
  return id

private def splitLevelOffset (nodes : Array LevelNode) (id : Nat) : Nat × Nat :=
  match nodes[id]!.kind with
  | .succ base k => (base, k)
  | _ => (id, 0)

private def mkSuccNode (aid : Nat) (k : Nat) : StateT LevelDagState (Except VerifyErr) Nat := do
  if k == 0 then
    return aid
  let n := (← get).nodes[aid]!
  match n.kind with
  | .succ base k0 =>
    addLevelNode { kind := .succ base (k0 + k), height := n.height, isZero := false, neverZero := true }
  | _ =>
    addLevelNode { kind := .succ aid k, height := n.height + 1, isZero := false, neverZero := true }

private def mkMaxFromArgs (rawArgs : Array Nat) : StateT LevelDagState (Except VerifyErr) Nat := do
  let st ← get
  let nodes := st.nodes
  let mut seen : Std.HashSet Nat := {}
  let mut merged : Array Nat := #[]
  for x in rawArgs do
    if !nodes[x]!.isZero && !seen.contains x then
      seen := seen.insert x
      merged := merged.push x
  if merged.isEmpty then
    return rawArgs[0]!
  if merged.size == 1 then
    return merged[0]!
  let firstOff := (splitLevelOffset nodes merged[0]!).2
  let minOff := merged.foldl (fun m x => min m (splitLevelOffset nodes x).2) firstOff
  if minOff > 0 then
    let mut shifted : Array Nat := #[]
    let mut seenShifted : Std.HashSet Nat := {}
    for x in merged do
      let (base, off) := splitLevelOffset (← get).nodes x
      let rem := off - minOff
      let sid ← if rem == 0 then pure base else mkSuccNode base rem
      if !(← get).nodes[sid]!.isZero && !seenShifted.contains sid then
        seenShifted := seenShifted.insert sid
        shifted := shifted.push sid
    if shifted.isEmpty then
      let zId ← addLevelNode { kind := .zero, height := 0, isZero := true, neverZero := false }
      return ← mkSuccNode zId minOff
    if shifted.size == 1 then
      return ← mkSuccNode shifted[0]! minOff
    let curNodes := (← get).nodes
    let h := shifted.foldl (fun acc x => max acc curNodes[x]!.height) 0 + 1
    let nz := shifted.any (fun x => curNodes[x]!.neverZero)
    let innerId ← addLevelNode { kind := .max shifted, height := h, isZero := false, neverZero := nz }
    return ← mkSuccNode innerId minOff
  let h := merged.foldl (fun acc x => max acc nodes[x]!.height) 0 + 1
  let nz := merged.any (fun x => nodes[x]!.neverZero)
  addLevelNode { kind := .max merged, height := h, isZero := false, neverZero := nz }

private def mkMaxNode (aid bid : Nat) : StateT LevelDagState (Except VerifyErr) Nat := do
  if aid == bid then
    return aid
  let st ← get
  if st.nodes[aid]!.isZero then
    return bid
  if st.nodes[bid]!.isZero then
    return aid
  let argsA := match st.nodes[aid]!.kind with | .max xs => xs | _ => #[aid]
  let argsB := match st.nodes[bid]!.kind with | .max xs => xs | _ => #[bid]
  let cost := argsA.size + argsB.size
  if cost > st.maxWorkLeft then
    throw (mkErr "kernel_check_failed" "canonical type representation exceeded work limit")
  modify fun s => { s with maxWorkLeft := s.maxWorkLeft - cost }
  mkMaxFromArgs (argsA ++ argsB)

private partial def buildLevelDagAux
    (paramMap : Std.HashMap Name Name)
    (l : Level) : StateT LevelDagState (Except VerifyErr) Nat := do
  if let some id := (← get).levelMap[l]? then
    return id
  let id ←
    match l with
    | .zero =>
      addLevelNode { kind := .zero, height := 0, isZero := true, neverZero := false }
    | .param n =>
      let cn := paramMap.getD n n
      addLevelNode { kind := .param cn, height := 0, isZero := false, neverZero := false }
    | .mvar m =>
      addLevelNode { kind := .mvar m.name, height := 0, isZero := false, neverZero := false }
    | .succ a =>
      let aid ← buildLevelDagAux paramMap a
      mkSuccNode aid 1
    | .max a b =>
      let aid ← buildLevelDagAux paramMap a
      let bid ← buildLevelDagAux paramMap b
      mkMaxNode aid bid
    | .imax a b =>
      let bid ← buildLevelDagAux paramMap b
      if (← get).nodes[bid]!.isZero then
        pure bid
      else
        let aid ← buildLevelDagAux paramMap a
        let nodes := (← get).nodes
        if nodes[bid]!.neverZero then
          mkMaxNode aid bid
        else if aid == bid || nodes[aid]!.isZero then
          pure bid
        else
          let h := max nodes[aid]!.height nodes[bid]!.height + 1
          addLevelNode { kind := .imax aid bid, height := h, isZero := false, neverZero := false }
  modify fun s => { s with levelMap := s.levelMap.insert l id }
  return id

private structure CanonState where
  exprMap : Std.HashMap Expr Nat := {}
  levelCanonId : Std.HashMap Level Nat := {}
  reprMap : Std.HashMap String Nat := {}
  lines : Array String := #[]
  linesLeft : Nat := maxCanonLines
  bytesLeft : Nat := maxCanonBytes

private def internLine (repr : String) : StateT CanonState (Except VerifyErr) Nat := do
  let st ← get
  if let some existingId := st.reprMap[repr]? then
    return existingId
  let cost := repr.utf8ByteSize + 1
  if st.linesLeft == 0 then
    throw (mkErr "kernel_check_failed" "canonical type representation exceeded line limit")
  if cost > st.bytesLeft then
    throw (mkErr "kernel_check_failed" "canonical type representation exceeded byte limit")
  let newId := st.lines.size
  modify fun s => {
    s with
    reprMap := s.reprMap.insert repr newId
    lines := s.lines.push repr
    linesLeft := s.linesLeft - 1
    bytesLeft := s.bytesLeft - cost
  }
  return newId

private def canonicalizeLevels
    (paramMap : Std.HashMap Name Name)
    (rootLevels : Array Level) : StateT CanonState (Except VerifyErr) Unit := do
  if rootLevels.isEmpty then
    return
  let initLines := (← get).linesLeft
  let dagAction : StateT LevelDagState (Except VerifyErr) (Array Nat) := do
    let mut roots : Array Nat := #[]
    for l in rootLevels do
      let rid ← buildLevelDagAux paramMap l
      roots := roots.push rid
    return roots
  let (rootIds, dag) ← liftM (dagAction.run { maxNodes := max 1 (initLines * 4) })
  let nNodes := dag.nodes.size
  let mut reachable := Array.replicate nNodes false
  let mut stack := rootIds
  while !stack.isEmpty do
    let cur := stack.back!
    stack := stack.pop
    if !reachable[cur]! then
      reachable := reachable.set! cur true
      match dag.nodes[cur]!.kind with
      | .zero | .param _ | .mvar _ => pure ()
      | .succ base _ => stack := stack.push base
      | .max args =>
        for a in args do
          stack := stack.push a
      | .imax a b =>
        stack := stack.push a
        stack := stack.push b
  let mut maxH := 0
  for i in [0:nNodes] do
    if reachable[i]! then
      maxH := max maxH dag.nodes[i]!.height
  let mut buckets : Array (Array Nat) := Array.replicate (maxH + 1) #[]
  for i in [0:nNodes] do
    if reachable[i]! then
      let h := dag.nodes[i]!.height
      buckets := buckets.set! h (buckets[h]!.push i)
  let mut canonId := Array.replicate nNodes 0
  let mut canonSucc : Std.HashMap Nat (Nat × Nat) := {}
  for h in [0:maxH + 1] do
    let mut pending : Array (String × Nat × Option (Nat × Nat)) := #[]
    for idx in buckets[h]! do
      match dag.nodes[idx]!.kind with
      | .zero =>
        pending := pending.push ("L0", idx, none)
      | .param cn =>
        pending := pending.push (s!"LP({canonName cn})", idx, none)
      | .mvar mn =>
        pending := pending.push (s!"LV({canonName mn})", idx, none)
      | .succ base k =>
        let cb := canonId[base]!
        let (finalBase, finalK) :=
          match canonSucc[cb]? with
          | some (b2, k2) => (b2, k2 + k)
          | none => (cb, k)
        pending := pending.push (s!"LS({finalBase},{finalK})", idx, some (finalBase, finalK))
      | .max args =>
        let mut seen : Std.HashSet Nat := {}
        let mut cargs : Array Nat := #[]
        for a in args do
          let ca := canonId[a]!
          if !seen.contains ca then
            seen := seen.insert ca
            cargs := cargs.push ca
        if cargs.size == 1 then
          canonId := canonId.set! idx cargs[0]!
        else
          let sorted := cargs.qsort (· < ·)
          if sorted.size * 2 > (← get).bytesLeft then
            throw (mkErr "kernel_check_failed" "canonical type representation exceeded byte limit")
          let repr := s!"LM({",".intercalate (sorted.toList.map toString)})"
          pending := pending.push (repr, idx, none)
      | .imax a b =>
        let ca := canonId[a]!
        let cb := canonId[b]!
        if ca == cb then
          canonId := canonId.set! idx cb
        else
          pending := pending.push (s!"LI({ca},{cb})", idx, none)
    let sortedPending := pending.qsort (fun x y => x.1 < y.1)
    for (repr, idx, succInfo?) in sortedPending do
      let lid ← internLine repr
      canonId := canonId.set! idx lid
      if let some si := succInfo? then
        canonSucc := canonSucc.insert lid si
  let mut resolved : Std.HashMap Level Nat := {}
  for (rawLvl, dagIdx) in dag.levelMap do
    if reachable[dagIdx]! then
      resolved := resolved.insert rawLvl canonId[dagIdx]!
  modify fun s => { s with levelCanonId := resolved }

private def lookupCanonLevel (l : Level) : StateT CanonState (Except VerifyErr) Nat := do
  match (← get).levelCanonId[l]? with
  | some id => return id
  | none => throw (mkErr "kernel_check_failed" "missing canonical level id")

private partial def canonExprAux (e : Expr) : StateT CanonState (Except VerifyErr) Nat := do
  let e := stripMData e
  if let some id := (← get).exprMap[e]? then
    return id
  let repr ←
    match e with
    | .bvar i => pure s!"bv({i})"
    | .fvar id => pure s!"fv({canonName id.name})"
    | .mvar id => pure s!"mv({canonName id.name})"
    | .sort l =>
      let lid ← lookupCanonLevel l
      pure s!"sort({lid})"
    | .const n ls =>
      let lids ← ls.mapM lookupCanonLevel
      let lvls := ",".intercalate (lids.map toString)
      pure s!"const({canonName n},[{lvls}])"
    | .app f a =>
      let fid ← canonExprAux f
      let aid ← canonExprAux a
      pure s!"app({fid},{aid})"
    | .lam _ t b _ =>
      let tid ← canonExprAux t
      let bid ← canonExprAux b
      pure s!"lam({tid},{bid})"
    | .forallE _ t b _ =>
      let tid ← canonExprAux t
      let bid ← canonExprAux b
      pure s!"pi({tid},{bid})"
    | .letE _ t v b nonDep =>
      let tid ← canonExprAux t
      let vid ← canonExprAux v
      let bid ← canonExprAux b
      let nd := if nonDep then "1" else "0"
      pure s!"let({tid},{vid},{bid},{nd})"
    | .lit (.natVal n) =>
      if n.log2 / 3 + 16 > (← get).bytesLeft then
        throw (mkErr "kernel_check_failed" "canonical type representation exceeded byte limit")
      pure s!"nat({n})"
    | .lit (.strVal s) =>
      if s.utf8ByteSize + 16 > (← get).bytesLeft then
        throw (mkErr "kernel_check_failed" "canonical type representation exceeded byte limit")
      pure s!"str({lenPrefix s})"
    | .proj n idx s =>
      let sid ← canonExprAux s
      pure s!"proj({canonName n},{idx},{sid})"
    | .mdata _ inner =>
      let innerId ← canonExprAux inner
      return innerId
  let id ← internLine repr
  modify fun s => { s with exprMap := s.exprMap.insert e id }
  return id

private def formatCanonExpr
    (levelParams : List Name)
    (e : Expr)
    (linesLeft : Nat := maxCanonLines)
    (bytesLeft : Nat := maxCanonBytes) : Except VerifyErr (String × Nat × Nat) := do
  let (_, collectSt) := (collectLevelParamsFromExpr e).run {}
  let action : StateT CanonState (Except VerifyErr) Nat := do
    canonicalizeLevels collectSt.paramMap collectSt.rootLevels
    canonExprAux e
  let (rootId, canonSt) ← action.run { linesLeft := linesLeft, bytesLeft := bytesLeft }
  let body := "\n".intercalate canonSt.lines.toList
  let header := s!"u={levelParams.length};r={rootId}\n"
  if header.utf8ByteSize > canonSt.bytesLeft then
    throw (mkErr "kernel_check_failed" "canonical type representation exceeded byte limit")
  return (header ++ body, canonSt.linesLeft, canonSt.bytesLeft - header.utf8ByteSize)

private def constantKindTag : ConstantInfo → String
  | .axiomInfo _ => "axiom"
  | .defnInfo _ => "defn"
  | .thmInfo _ => "thm"
  | .opaqueInfo _ => "opaque"
  | .quotInfo _ => "quot"
  | .inductInfo _ => "induct"
  | .ctorInfo _ => "ctor"
  | .recInfo _ => "rec"

private def formatContextTypeRepr (added : Array ConstantInfo) : Except VerifyErr String := do
  let sorted := added.qsort (fun a b => canonName a.name < canonName b.name)
  let mut linesLeft := maxCanonLines
  let mut bytesLeft := maxCanonBytes
  let mut entries : Array String := #[]
  for c in sorted do
    let (typeStr, remLines, remBytes) ← formatCanonExpr c.levelParams c.type linesLeft bytesLeft
    let prefixStr := s!"{lenPrefix (canonName c.name)}|{constantKindTag c}|{c.levelParams.length}|"
    let overhead := prefixStr.utf8ByteSize + 24
    if overhead > remBytes then
      throw (mkErr "kernel_check_failed" "canonical type representation exceeded byte limit")
    linesLeft := remLines
    bytesLeft := remBytes - overhead
    entries := entries.push (prefixStr ++ lenPrefix typeStr)
  return "\n".intercalate entries.toList

private def writeTypeRepr (typeReprPath? : Option String) (content : String) :
    IO (Except VerifyErr Unit) := do
  match typeReprPath? with
  | none => return .ok ()
  | some path =>
    try
      IO.FS.writeFile path content
      return .ok ()
    catch e =>
      return .error (mkErr "kernel_check_failed" s!"failed to write type_repr: {e.toString}")

private def checkForbiddenExtensions
    (md : ModuleData)
    (localMap : Std.HashMap Name ConstantInfo)
    (modName : Name) : Except VerifyErr (Std.HashSet Name) := do
  let mut pairedImpls : Std.HashSet Name := {}
  for (extName, entries) in md.entries do
    if forbiddenExtensions.contains extName && !entries.isEmpty then
      if extName == `Lean.Compiler.implementedByAttr then
        let pairs := decodeImplementedByEntries entries
        if pairs.size != entries.size then
          throw (mkErr "forbidden_extension"
            s!"module '{modName}' has malformed '{extName}' entries")
        for (declName, implName) in pairs do
          unless implName == Name.mkStr declName "_impl" && isAllowedCtorIdxImpl localMap implName do
            throw (mkErr "forbidden_extension"
              s!"module '{modName}' uses forbidden attribute/extension '{extName}' on '{declName}'")
          pairedImpls := pairedImpls.insert implName
      else
        throw (mkErr "forbidden_extension"
          s!"module '{modName}' uses forbidden attribute/extension '{extName}'")
  return pairedImpls

private def readFullModuleData (path : String) :
    IO (Except VerifyErr (ModuleData × Array ModuleData)) := do
  let mFile := System.FilePath.mk path
  let (main, _) ←
    try
      readModuleData mFile
    catch e =>
      return .error (mkErr "invalid_module" s!"failed to read module '{path}': {e.toString}")
  let sFile := OLeanLevel.server.adjustFileName mFile
  let pFile := OLeanLevel.private.adjustFileName mFile
  if !main.isModule then
    if (← sFile.pathExists) || (← pFile.pathExists) then
      return .error (mkErr "invalid_module"
        s!"non-module '{path}' must not have .olean.server or .olean.private companion files")
    return .ok (main, #[main])
  if !(← sFile.pathExists) || !(← pFile.pathExists) then
    return .error (mkErr "invalid_module"
      s!"module '{path}' is missing .olean.server or .olean.private companion files")
  let parts ←
    try
      readModuleDataParts #[mFile, sFile, pFile]
    catch e =>
      return .error (mkErr "invalid_module" s!"failed to read module parts '{path}': {e.toString}")
  let allMds := parts.map (·.1)
  if allMds.size != 3 || !allMds.all (·.isModule) then
    return .error (mkErr "invalid_module"
      s!"module '{path}' has malformed or non-module companion parts")
  match parts[2]? with
  | some (priv, _) => return .ok (priv, allMds)
  | none =>
    return .error (mkErr "invalid_module"
      s!"module '{path}' failed to load .olean.private companion data")

private def loadTrustedImports (req : Json) (oleans : Array OleanEntry) :
    IO (Except VerifyErr (Environment × Std.HashSet Name)) := do
  let mathlib ←
    match parseOptionalBool req "mathlib" false with
    | .error err => return .error err
    | .ok b => pure b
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
              return .error (mkErr "invalid_module" s!"invalid library module name '{imp.module}'")
            seen := seen.insert imp.module
            imports := imports.push { module := imp.module }
  -- Do not extend the direct import allowlist with transitive dependencies of Mathlib.
  try
    let env ← importModules imports {} 0 (loadExts := false)
    return .ok (env, seen)
  catch e =>
    return .error (mkErr "invalid_module" s!"failed to import trusted modules: {e.toString}")

private def hasDuplicateNames (names : List Name) : Bool :=
  let rec go (seen : Std.HashSet Name) : List Name → Bool
    | [] => false
    | n :: ns => if seen.contains n then true else go (seen.insert n) ns
  go {} names

private def validateInductiveStructure
    (newConsts : Std.HashMap Name ConstantInfo)
    (modName : Name) : Except VerifyErr Unit := do
  for (name, c) in newConsts do
    match c with
    | .inductInfo v =>
      if v.all.isEmpty || !v.all.contains name ||
          hasDuplicateNames v.all || hasDuplicateNames v.ctors then
        throw (mkErr "invalid_module"
          s!"malformed inductive '{name}' in '{modName}': invalid mutual/constructor list")
      for indName in v.all do
        match newConsts[indName]? with
        | some (.inductInfo indV) =>
          if indV.all != v.all || indV.levelParams != v.levelParams ||
              indV.numParams != v.numParams then
            throw (mkErr "invalid_module"
              s!"malformed mutual inductive '{name}' in '{modName}': mismatched mutual header on '{indName}'")
        | _ =>
          throw (mkErr "invalid_module"
            s!"malformed inductive '{name}' in '{modName}': mutual member '{indName}' missing")
      for ctorName in v.ctors do
        match newConsts[ctorName]? with
        | some (.ctorInfo ctorV) =>
          if ctorV.induct != name then
            throw (mkErr "invalid_module"
              s!"malformed inductive '{name}' in '{modName}': constructor '{ctorName}' targets '{ctorV.induct}'")
        | _ =>
          throw (mkErr "invalid_module"
            s!"malformed inductive '{name}' in '{modName}': constructor '{ctorName}' missing")
      match newConsts[mkRecName name]? with
      | some (.recInfo _) => pure ()
      | _ =>
        throw (mkErr "invalid_module"
          s!"malformed inductive '{name}' in '{modName}': recursor '{mkRecName name}' missing")
    | .ctorInfo v =>
      match newConsts[v.induct]? with
      | some (.inductInfo indV) =>
        unless indV.ctors.contains name do
          throw (mkErr "invalid_module"
            s!"malformed constructor '{name}' in '{modName}': not listed on inductive '{v.induct}'")
      | _ =>
        throw (mkErr "invalid_module"
          s!"malformed constructor '{name}' in '{modName}': parent inductive '{v.induct}' missing")
    | .recInfo v =>
      if v.all.isEmpty || hasDuplicateNames v.all then
        throw (mkErr "invalid_module"
          s!"malformed recursor '{name}' in '{modName}': invalid 'all' list")
      for indName in v.all do
        match newConsts[indName]? with
        | some (.inductInfo _) => pure ()
        | _ =>
          throw (mkErr "invalid_module"
            s!"malformed recursor '{name}' in '{modName}': target inductive '{indName}' missing")
    | _ => pure ()

private def validateModulePartConstants
    (partMd : ModuleData)
    (partLabel : String)
    (modName : Name)
    (localMap : Std.HashMap Name ConstantInfo)
    (newConsts : Std.HashMap Name ConstantInfo)
    (verifiedPartialHelpers : Std.HashSet Name)
    (pairedCtorImpls : Std.HashSet Name)
    (skipDecl? : Option Name)
    (skipped? : Option ConstantInfo) : Except VerifyErr Unit := do
  if partMd.constNames != partMd.constants.map (·.name) then
    throw (mkErr "invalid_module"
      s!"{partLabel} part of '{modName}' has mismatched constNames table")
  let mut seen : Std.HashSet Name := {}
  for partC in partMd.constants do
    if seen.contains partC.name then
      throw (mkErr "duplicate_constant"
        s!"duplicate constant '{partC.name}' in {partLabel} part of '{modName}'")
    seen := seen.insert partC.name
    if skipDecl? == some partC.name then
      match skipped? with
      | none =>
        throw (mkErr "invalid_module"
          s!"{partLabel} part of '{modName}' declares '{partC.name}' missing from private module")
      | some privC =>
        if partC != privC then
          match partC with
          | .axiomInfo ax =>
            unless !ax.isUnsafe && ax.levelParams == privC.levelParams && ax.type == privC.type do
              throw (mkErr "invalid_module"
                s!"{partLabel} part axiom stub '{partC.name}' in '{modName}' mismatches private signature")
          | _ =>
            throw (mkErr "invalid_module"
              s!"{partLabel} part constant '{partC.name}' in '{modName}' mismatches private module")
    else
      match newConsts[partC.name]? with
      | some verifiedC =>
        if partC != verifiedC then
          match partC with
          | .axiomInfo ax =>
            unless !ax.isUnsafe && ax.levelParams == verifiedC.levelParams &&
                ax.type == verifiedC.type do
              throw (mkErr "invalid_module"
                s!"{partLabel} part axiom stub '{partC.name}' in '{modName}' mismatches verified signature")
          | _ =>
            throw (mkErr "invalid_module"
              s!"{partLabel} part constant '{partC.name}' in '{modName}' mismatches verified definition")
      | none =>
        match localMap[partC.name]? with
        | some privC =>
          if pairedCtorImpls.contains partC.name && isAllowedCtorIdxImpl localMap partC.name then
            unless partC == privC do
              throw (mkErr "invalid_module"
                s!"{partLabel} part helper '{partC.name}' in '{modName}' mismatches private helper")
          else if verifiedPartialHelpers.contains partC.name then
            let okPartial :=
              partC == privC ||
                match partC with
                | .axiomInfo ax =>
                  ax.isUnsafe && ax.levelParams == privC.levelParams && ax.type == privC.type
                | _ => false
            unless okPartial do
              throw (mkErr "invalid_module"
                s!"{partLabel} part partial helper '{partC.name}' in '{modName}' mismatches private helper")
          else
            throw (mkErr "invalid_module"
              s!"{partLabel} part constant '{partC.name}' in '{modName}' was not verified")
        | none =>
          throw (mkErr "invalid_module"
            s!"{partLabel} part constant '{partC.name}' in '{modName}' missing from private module")

private def replayOleanIntoEnv
    (env : Environment)
    (entry : OleanEntry)
    (allowedImports : Std.HashSet Name)
    (enforceUserRules : Bool)
    (maxHeartbeats : Nat := defaultMaxHeartbeats)
    (maxRecDepth : Nat := defaultMaxRecDepth)
    (skipDecl? : Option Name := none) :
    IO (Except VerifyErr (Environment × Array ConstantInfo × Option ConstantInfo)) := do
  let (md, allMds) ←
    match ← readFullModuleData entry.path with
    | .error err => return .error err
    | .ok res => pure res
  if md.constNames != md.constants.map (·.name) then
    return .error (mkErr "invalid_module"
      s!"module '{entry.moduleName}' has mismatched constNames table")
  let mut localMap : Std.HashMap Name ConstantInfo := {}
  for c in md.constants do
    if localMap.contains c.name then
      return .error (mkErr "duplicate_constant"
        s!"duplicate constant '{c.name}' when replaying '{entry.moduleName}'")
    localMap := localMap.insert c.name c
  let mut pairedCtorImpls : Std.HashSet Name := {}
  for partMd in allMds do
    match checkForbiddenExtensions partMd localMap entry.moduleName with
    | .error err => return .error err
    | .ok impls =>
      for implName in impls do
        pairedCtorImpls := pairedCtorImpls.insert implName
    for imp in partMd.imports do
      unless allowedImports.contains imp.module do
        return .error (mkErr "disallowed_import"
          s!"module '{entry.moduleName}' imports disallowed module '{imp.module}'")
  let mut newConsts : Std.HashMap Name ConstantInfo := {}
  let mut added : Array ConstantInfo := #[]
  let mut skipped? : Option ConstantInfo := none
  let mut partialHelpers : Array (Name × DefinitionVal) := #[]
  for c in md.constants do
    if skipDecl? == some c.name then
      if skipped?.isSome then
        return .error (mkErr "duplicate_constant"
          s!"duplicate constant '{c.name}' when replaying '{entry.moduleName}'")
      skipped? := some c
    else if c.isUnsafe then
      let allowedCtorImpl :=
        match c with
        | .defnInfo _ => pairedCtorImpls.contains c.name && isAllowedCtorIdxImpl localMap c.name
        | _ => false
      if allowedCtorImpl then
        -- Lean 4.36 auto-generates an unsafe `T.ctorIdx._impl` compiler helper for
        -- multi-constructor Type-valued inductives; skip it only when paired via
        -- `implementedByAttr` and its body is literally `getObjTagNat T x`.
        pure ()
      else
        return .error (mkErr "unsafe_constant"
          s!"constant '{c.name}' in '{entry.moduleName}' is unsafe")
    else if c.isPartial then
      match c with
      | .defnInfo v =>
        match v.name with
        | .str base "_unsafe_rec" =>
          if v.safety == .partial then
            partialHelpers := partialHelpers.push (base, v)
          else
            return .error (mkErr "partial_constant"
              s!"constant '{c.name}' in '{entry.moduleName}' is partial")
        | _ =>
          return .error (mkErr "partial_constant"
            s!"constant '{c.name}' in '{entry.moduleName}' is partial")
      | _ =>
        return .error (mkErr "partial_constant"
          s!"constant '{c.name}' in '{entry.moduleName}' is partial")
    else
      if enforceUserRules then
        match c with
        | .opaqueInfo _ =>
          return .error (mkErr "opaque_or_quot"
            s!"constant '{c.name}' in '{entry.moduleName}' is opaque/partial")
        | .quotInfo _ =>
          return .error (mkErr "opaque_or_quot"
            s!"constant '{c.name}' in '{entry.moduleName}' is a quotient primitive")
        | _ => pure ()
      if env.contains c.name || newConsts.contains c.name then
        return .error (mkErr "duplicate_constant"
          s!"duplicate constant '{c.name}' when replaying '{entry.moduleName}'")
      newConsts := newConsts.insert c.name c
      added := added.push c
  let mut verifiedPartialHelpers : Std.HashSet Name := {}
  let mut deferredPartialHelpers : Array (DefinitionVal × DefinitionVal) := #[]
  for (base, helperVal) in partialHelpers do
    match newConsts[base]? with
    | some (.defnInfo baseVal) =>
      if baseVal.safety != .safe then
        return .error (mkErr "partial_constant"
          s!"partial helper '{helperVal.name}' in '{entry.moduleName}' lacks safe base definition")
      if helperVal.levelParams != baseVal.levelParams then
        return .error (mkErr "invalid_module"
          s!"partial helper '{helperVal.name}' in '{entry.moduleName}' universe parameters mismatch '{base}'")
      verifiedPartialHelpers := verifiedPartialHelpers.insert helperVal.name
      if helperVal.type != baseVal.type then
        deferredPartialHelpers := deferredPartialHelpers.push (baseVal, helperVal)
    | _ =>
      return .error (mkErr "partial_constant"
        s!"constant '{helperVal.name}' in '{entry.moduleName}' is partial without verified base definition")
  if let .error err := validateInductiveStructure newConsts entry.moduleName then
    return .error err
  if allMds.size > 1 then
    if let .error err := validateModulePartConstants
        allMds[0]! "exported" entry.moduleName localMap newConsts verifiedPartialHelpers
        pairedCtorImpls skipDecl? skipped? then
      return .error err
    if let .error err := validateModulePartConstants
        allMds[1]! "server" entry.moduleName localMap newConsts verifiedPartialHelpers
        pairedCtorImpls skipDecl? skipped? then
      return .error err
  let env' ←
    try
      env.replay newConsts
    catch e =>
      return .error (mkErr "kernel_replay_failed"
        s!"kernel replay failed for '{entry.moduleName}': {e.toString}")
  for (name, c) in newConsts do
    match c with
    | .inductInfo _ | .ctorInfo _ | .recInfo _ =>
      if env'.find? name != some c then
        return .error (mkErr "invalid_module"
          s!"replayed inductive family constant '{name}' in '{entry.moduleName}' does not match module declaration")
    | _ => pure ()
  for (baseVal, helperVal) in deferredPartialHelpers do
    if let .error err :=
        verifyPartialHelperType env' maxHeartbeats maxRecDepth baseVal helperVal entry.moduleName then
      return .error err
  return .ok (env', added, skipped?)

private partial def collectKernelAxiomsAux
    (env : Environment)
    (worklist : List Name)
    (visited : Std.HashSet Name)
    (axioms : Std.HashSet Name) :
    Except VerifyErr (Std.HashSet Name × Std.HashSet Name) :=
  match worklist with
  | [] => return (visited, axioms)
  | n :: rest =>
    if visited.contains n then
      collectKernelAxiomsAux env rest visited axioms
    else
      let visited' := visited.insert n
      match env.find? n with
      | none =>
        throw (mkErr "unknown_constant" s!"unknown constant '{n}' referenced during kernel axiom check")
      | some ci =>
        if ci.isUnsafe then
          throw (mkErr "unsafe_constant" s!"unsafe constant '{n}' referenced in dependency closure")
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
              (axioms, v.type.getUsedConstants.toList ++ v.all ++ v.ctors)
            | .ctorInfo v =>
              (axioms, v.type.getUsedConstants.toList ++ [v.induct])
            | .recInfo v =>
              let ruleNames := v.rules.foldl (fun acc r =>
                r.rhs.foldConsts (r.ctor :: acc) (fun c lst => c :: lst)) []
              (axioms, v.type.getUsedConstants.toList ++ v.all ++ ruleNames)
            | .quotInfo v =>
              (axioms, v.type.getUsedConstants.toList)
          collectKernelAxiomsAux env (nextNames ++ rest) visited' axioms'

private def parseMaxHeartbeats (req : Json) : Nat :=
  match req.getObjValAs? Nat "max_heartbeats" with
  | .ok n => if n == 0 then defaultMaxHeartbeats else n
  | .error _ => defaultMaxHeartbeats

private def parseMaxRecDepth (req : Json) : Nat :=
  match req.getObjValAs? Nat "max_rec_depth" with
  | .ok n => if n < 64 then defaultMaxRecDepth else n
  | .error _ => defaultMaxRecDepth

private def collectKernelAxioms (env : Environment) (roots : List Name) :
    Except VerifyErr (Array Name) := do
  let (_, axioms) ← collectKernelAxiomsAux env roots {} {}
  return axioms.toArray.qsort (fun a b => a.toString < b.toString)

private def collectKernelAxiomsShared
    (env : Environment)
    (roots : List Name)
    (visited : Std.HashSet Name)
    (axioms : Std.HashSet Name) :
    Except VerifyErr (Std.HashSet Name × Std.HashSet Name) :=
  collectKernelAxiomsAux env roots visited axioms

private def collectKernelAxiomsOnExpr (env : Environment) (e : Expr) :
    Except VerifyErr (Array Name) :=
  collectKernelAxioms env e.getUsedConstants.toList

private def checkAxiomsAllowed
    (axioms : Array Name)
    (allowed : Std.HashSet Name)
    (contextLabel : String) : Except VerifyErr Unit := do
  for ax in axioms do
    if ax == ``sorryAx && !allowed.contains ax then
      throw (mkErr "sorry_detected" s!"{contextLabel} uses disallowed axiom '{ax}'")
  for ax in axioms do
    if !allowed.contains ax then
      throw (mkErr "disallowed_axiom" s!"{contextLabel} uses disallowed axiom '{ax}'")

private def checkAxiomSetAllowed
    (axioms : Std.HashSet Name)
    (allowed : Std.HashSet Name)
    (contextLabel : String) : Except VerifyErr Unit := do
  let sorted := axioms.toArray.qsort (fun a b => a.toString < b.toString)
  checkAxiomsAllowed sorted allowed contextLabel

private def runMetaCheck {α : Type}
    (env : Environment)
    (maxHeartbeats : Nat)
    (action : MetaM α) : IO (Except VerifyErr α) := do
  let ctx : Core.Context := {
    fileName := "<DiscoveryVerify>"
    fileMap := FileMap.ofString ""
    options := Options.empty.setBool `smartUnfolding false
    maxHeartbeats := maxHeartbeats
  }
  let state : Core.State := { env := env }
  match ← (action.run'.toIO ctx state).toBaseIO with
  | .ok (val, _) => return .ok val
  | .error e => return .error (mkErr "kernel_check_failed" e.toString)

private def checkIsProp
    (env : Environment)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
    (levelParams : List Name)
    (e : Expr) :
    Except VerifyErr Bool :=
  if e.hasMVar || e.hasLevelMVar then
    .error (mkErr "unresolved_metavariables" "type expression contains unresolved metavariables")
  else
    let checkDecl := Declaration.defnDecl {
      name := freshKernelCheckName env "_DiscoveryVerify_IsProp"
      levelParams := levelParams
      type := Expr.sort Level.zero
      value := e
      hints := .opaque
      safety := .safe
    }
    kernelDeclCheckResult "Prop check"
      (env.addDeclCore maxHeartbeats.toUSize maxRecDepth.toUSize checkDecl none)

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
    (renamedProofType : Expr) : Except VerifyErr Bool :=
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
  match kernelDeclCheckResult "proof equivalence check"
      (envCheck.addDeclCore halfHb.toUSize maxRecDepth.toUSize fwdDecl none) with
  | .error err => .error err
  | .ok false => .ok false
  | .ok true =>
    kernelDeclCheckResult "proof equivalence check"
      (envCheck.addDeclCore halfHb.toUSize maxRecDepth.toUSize bwdDecl none)

private def kernelVerifyRefutes
    (envCheck : Environment)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
    (proofLevelParams : List Name)
    (proofType : Expr)
    (concreteTarget : Expr) : Except VerifyErr Bool :=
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
    kernelDeclCheckResult "refutation check"
      (envCheck.addDeclCore maxHeartbeats.toUSize maxRecDepth.toUSize checkDecl none)

private def checkProvesDefEq
    (envCheck : Environment)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
    (targetInfo : ConstantInfo)
    (proofInfo : ConstantInfo) : IO (Except VerifyErr Bool) := do
  if targetInfo.type.hasMVar || targetInfo.type.hasLevelMVar then
    return .error (mkErr "unresolved_metavariables" "target statement type contains metavariables")
  if proofInfo.type.hasMVar || proofInfo.type.hasLevelMVar then
    return .error (mkErr "unresolved_metavariables" "proof statement type contains metavariables")
  if targetInfo.levelParams.length != proofInfo.levelParams.length then
    return .error (mkErr "universe_mismatch"
      s!"universe parameter count mismatch: target has {targetInfo.levelParams.length}, proof has {proofInfo.levelParams.length}")
  let candidates : List (List Name) :=
    if targetInfo.levelParams.length <= 4 then
      permutations targetInfo.levelParams
    else
      [targetInfo.levelParams]
  let perCandHb := Nat.max 1 (maxHeartbeats / Nat.max 1 candidates.length)
  for perm in candidates do
    let levels := perm.map Level.param
    let renamedProofType := proofInfo.type.instantiateLevelParams proofInfo.levelParams levels
    match kernelVerifyProves envCheck perCandHb maxRecDepth targetInfo.levelParams targetInfo.type renamedProofType with
    | .error err => return .error err
    | .ok true => return .ok true
    | .ok false => pure ()
  return .ok false

private def checkRefutesDefEq
    (envCheck : Environment)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
    (targetInfo : ConstantInfo)
    (proofInfo : ConstantInfo) : IO (Except VerifyErr Bool) := do
  if targetInfo.type.hasMVar || targetInfo.type.hasLevelMVar then
    return .error (mkErr "unresolved_metavariables" "target statement type contains metavariables")
  if proofInfo.type.hasMVar || proofInfo.type.hasLevelMVar then
    return .error (mkErr "unresolved_metavariables" "refutation type contains metavariables")
  if targetInfo.levelParams.isEmpty then
    return kernelVerifyRefutes envCheck maxHeartbeats maxRecDepth proofInfo.levelParams proofInfo.type targetInfo.type
  -- Try direct kernel checks for common universe instantiations before invoking MetaM.
  let directHb := Nat.max 1 (maxHeartbeats / 4)
  let zeroLevels := targetInfo.levelParams.map (fun _ => Level.zero)
  let zeroTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams zeroLevels
  match kernelVerifyRefutes envCheck directHb maxRecDepth proofInfo.levelParams proofInfo.type zeroTarget with
  | .error err => return .error err
  | .ok true => return .ok true
  | .ok false => pure ()
  if proofInfo.levelParams.length == 1 then
    let p0 := proofInfo.levelParams.head!
    let uniformLevels := targetInfo.levelParams.map (fun _ => Level.param p0)
    let uniformTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams uniformLevels
    match kernelVerifyRefutes envCheck directHb maxRecDepth proofInfo.levelParams proofInfo.type uniformTarget with
    | .error err => return .error err
    | .ok true => return .ok true
    | .ok false => pure ()
  if proofInfo.levelParams.length == targetInfo.levelParams.length &&
      proofInfo.levelParams.length <= 4 then
    let perms := permutations proofInfo.levelParams
    let perPermHb := Nat.max 1 (directHb / Nat.max 1 perms.length)
    for perm in perms do
      let permLevels := perm.map Level.param
      let permTarget := targetInfo.type.instantiateLevelParams targetInfo.levelParams permLevels
      match kernelVerifyRefutes envCheck perPermHb maxRecDepth proofInfo.levelParams proofInfo.type permTarget with
      | .error err => return .error err
      | .ok true => return .ok true
      | .ok false => pure ()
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
    return kernelVerifyRefutes envCheck directHb maxRecDepth proofInfo.levelParams proofInfo.type concreteTarget

private def constantRefs (ci : ConstantInfo) : List Name :=
  match ci with
  | .axiomInfo v => v.type.getUsedConstants.toList
  | .thmInfo v => v.type.getUsedConstants.toList ++ v.value.getUsedConstants.toList
  | .defnInfo v => v.type.getUsedConstants.toList ++ v.value.getUsedConstants.toList
  | .opaqueInfo v => v.type.getUsedConstants.toList ++ v.value.getUsedConstants.toList
  | .inductInfo v => v.type.getUsedConstants.toList ++ v.all ++ v.ctors
  | .ctorInfo v => v.type.getUsedConstants.toList ++ [v.induct]
  | .recInfo v =>
    let ruleNames := v.rules.foldl (fun acc r =>
      r.rhs.foldConsts (r.ctor :: acc) (fun c lst => c :: lst)) []
    v.type.getUsedConstants.toList ++ v.all ++ ruleNames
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
    IO (Except VerifyErr (Std.HashMap Name ConstantInfo)) := do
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
    (enforceUserRules : Bool)
    (maxHeartbeats : Nat := defaultMaxHeartbeats)
    (maxRecDepth : Nat := defaultMaxRecDepth) :
    IO (Except VerifyErr (Environment × Std.HashSet Name × Array ConstantInfo)) := do
  let mut env := baseEnv
  let mut allowed := initialAllowed
  let mut seenMods : Std.HashSet Name := {}
  let mut allAdded : Array ConstantInfo := #[]
  for entry in entries do
    if seenMods.contains entry.moduleName then
      return .error (mkErr "conflicting_module"
        s!"duplicate module '{entry.moduleName}' in module sequence")
    seenMods := seenMods.insert entry.moduleName
    match ← replayOleanIntoEnv env entry allowed enforceUserRules maxHeartbeats maxRecDepth with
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
  let .ok sysroot := req.getObjValAs? String "sysroot"
    | failJson resp? "missing sysroot" "invalid_request"
  let .ok depOleans := parseOleanEntries req "dep_oleans"
    | failJson resp? "invalid dep_oleans" "invalid_request"
  let .ok selfOleans := parseOleanEntries req "self_oleans"
    | failJson resp? "invalid self_oleans" "invalid_request"
  let .ok allowedAssumptions := parseNameArray req "allowed_assumptions"
    | failJson resp? "invalid allowed_assumptions" "invalid_request"
  let typeReprPath? ←
    match parseOptionalString req "type_repr_out_path" with
    | .error err =>
      failErr resp? err
      return
    | .ok p => pure p

  let maxHeartbeats := parseMaxHeartbeats req
  let maxRecDepth := parseMaxRecDepth req

  initSearchPath (System.FilePath.mk sysroot)
  let (baseEnv, trusted) ←
    match ← loadTrustedImports req (depOleans ++ selfOleans) with
    | .error err =>
      failErr resp? err
      return
    | .ok imps => pure imps
  match ← replaySequence baseEnv depOleans trusted true maxHeartbeats maxRecDepth with
  | .error err => failErr resp? err
  | .ok (depEnv, allowedMods, _) =>
    match ← replaySequence depEnv selfOleans allowedMods true maxHeartbeats maxRecDepth with
    | .error err => failErr resp? err
    | .ok (finalEnv, _, added) =>
      let mut allowedAx := standardAxioms
      for ax in allowedAssumptions do
        allowedAx := allowedAx.insert ax
      let mut visited : Std.HashSet Name := {}
      let mut usedAx : Std.HashSet Name := {}
      for c in added do
        match c with
        | .axiomInfo _ =>
          failJson resp? s!"context artifact must not declare axiom '{c.name}'" "unexpected_axiom_declaration"
          return
        | _ => pure ()
        match collectKernelAxiomsShared finalEnv [c.name] visited usedAx with
        | .error err =>
          failErr resp? err
          return
        | .ok (visited', usedAx') =>
          if let .error err := checkAxiomSetAllowed usedAx' allowedAx s!"context declaration '{c.name}'" then
            failErr resp? err
            return
          visited := visited'
          usedAx := usedAx'
      if typeReprPath?.isSome then
        match formatContextTypeRepr added with
        | .error err =>
          failErr resp? err
          return
        | .ok repr =>
          if let .error err := ← writeTypeRepr typeReprPath? repr then
            failErr resp? err
            return
      let sortedAx := usedAx.toArray.qsort (fun a b => a.toString < b.toString)
      okJson resp? [("axioms", Json.arr (sortedAx.map (fun n => Json.str n.toString)))]

private def parseStatementSelfOleans (req : Json) :
    Except VerifyErr (Array OleanEntry × OleanEntry × Array OleanEntry) := do
  match req.getObjVal? "self_oleans" with
  | .ok _ =>
    let selfOleans ←
      match parseOleanEntries req "self_oleans" with
      | .ok xs => pure xs
      | .error _ => throw (mkErr "invalid_request" "invalid self_oleans")
    let entryModStr ←
      match req.getObjValAs? String "entrypoint_module" with
      | .ok s => pure s
      | .error _ => throw (mkErr "invalid_request" "missing entrypoint_module")
    let entryMod := parseName entryModStr
    let mut seen : Std.HashSet Name := {}
    let mut entryIdx? : Option Nat := none
    for i in [0:selfOleans.size] do
      let modName := selfOleans[i]!.moduleName
      if seen.contains modName then
        throw (mkErr "conflicting_module" s!"duplicate module '{modName}' in self_oleans")
      seen := seen.insert modName
      if modName == entryMod then
        entryIdx? := some i
    let some idx := entryIdx?
      | throw (mkErr "declaration_not_found"
          s!"entrypoint module '{entryModStr}' not found in self_oleans")
    return (selfOleans.extract 0 idx, selfOleans[idx]!, selfOleans.extract (idx + 1) selfOleans.size)
  | .error _ =>
    let helperOleans ←
      match parseOleanEntries req "helper_oleans" with
      | .ok xs => pure xs
      | .error _ => throw (mkErr "invalid_request" "invalid helper_oleans")
    let entryJson ←
      match req.getObjVal? "entrypoint_olean" with
      | .ok j => pure j
      | .error _ => throw (mkErr "invalid_request" "missing entrypoint_olean")
    let entrypointOlean ←
      match parseOleanEntry entryJson with
      | .ok e => pure e
      | .error _ => throw (mkErr "invalid_request" "invalid entrypoint_olean")
    if helperOleans.any (fun h => h.moduleName == entrypointOlean.moduleName) then
      throw (mkErr "conflicting_module"
        s!"duplicate module '{entrypointOlean.moduleName}' in statement helpers and entrypoint")
    return (helperOleans, entrypointOlean, #[])

private def verifyPublicPartialHelper
    (sealedEnv : Environment)
    (privMap : Std.HashMap Name ConstantInfo)
    (targetName : Name)
    (modName : Name)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
    (helperVal : DefinitionVal) : Except VerifyErr Unit := do
  match helperVal.name with
  | .str base "_unsafe_rec" =>
    if helperVal.safety != .partial || base == targetName then
      throw (mkErr "partial_constant"
        s!"public part contains disallowed partial constant '{helperVal.name}'")
    match privMap[base]? with
    | some (.defnInfo baseVal) =>
      if baseVal.safety != .safe then
        throw (mkErr "partial_constant"
          s!"public part partial helper '{helperVal.name}' lacks safe base definition")
      verifyPartialHelperType sealedEnv maxHeartbeats maxRecDepth baseVal helperVal modName
    | _ =>
      throw (mkErr "partial_constant"
        s!"public part partial helper '{helperVal.name}' lacks verified base definition")
  | _ =>
    throw (mkErr "partial_constant" s!"public part contains partial constant '{helperVal.name}'")

private def buildVerifiedPublicPart
    (sealedEnv : Environment)
    (origMd : ModuleData)
    (cleanPriv : ModuleData)
    (privMap : Std.HashMap Name ConstantInfo)
    (localOrigMap : Std.HashMap Name ConstantInfo)
    (modName : Name)
    (targetName : Name)
    (axInfo : ConstantInfo)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat) : Except VerifyErr ModuleData := do
  let mut origPubMap : Std.HashMap Name ConstantInfo := {}
  for origC in origMd.constants do
    if origC.name == targetName then
      origPubMap := origPubMap.insert origC.name origC
    else if origC.isUnsafe then
      match origC with
      | .defnInfo _ =>
        unless isAllowedCtorIdxImpl localOrigMap origC.name do
          throw (mkErr "unsafe_constant" s!"public part contains unsafe constant '{origC.name}'")
      | .axiomInfo ax =>
        match localOrigMap[origC.name]? with
        | some (.defnInfo privV) =>
          unless ax.isUnsafe && ax.levelParams == privV.levelParams && ax.type == privV.type do
            throw (mkErr "invalid_module"
              s!"public part partial helper stub '{origC.name}' mismatches private helper")
          verifyPublicPartialHelper
            sealedEnv privMap targetName modName maxHeartbeats maxRecDepth privV
        | _ =>
          throw (mkErr "unsafe_constant" s!"public part contains unsafe constant '{origC.name}'")
      | _ =>
        throw (mkErr "unsafe_constant" s!"public part contains unsafe constant '{origC.name}'")
    else if origC.isPartial then
      match origC with
      | .defnInfo v =>
        verifyPublicPartialHelper sealedEnv privMap targetName modName maxHeartbeats maxRecDepth v
      | _ =>
        throw (mkErr "partial_constant" s!"public part contains partial constant '{origC.name}'")
    else
      match privMap[origC.name]? with
      | none =>
        throw (mkErr "invalid_module"
          s!"public part references constant '{origC.name}' missing from verified module")
      | some verifiedC =>
        if origC == verifiedC then
          origPubMap := origPubMap.insert origC.name verifiedC
        else
          match origC with
          | .axiomInfo origAx =>
            unless !origAx.isUnsafe && origAx.levelParams == verifiedC.levelParams &&
                origAx.type == verifiedC.type do
              throw (mkErr "invalid_module"
                s!"public part axiom stub '{origC.name}' does not match verified signature")
            let stub := ConstantInfo.axiomInfo {
              name := verifiedC.name
              levelParams := verifiedC.levelParams
              type := verifiedC.type
              isUnsafe := false
            }
            origPubMap := origPubMap.insert origC.name stub
          | _ =>
            throw (mkErr "invalid_module"
              s!"public part constant '{origC.name}' does not match verified definition")
  let cs := cleanPriv.constants.filterMap (fun c =>
    if c.name == targetName then
      if origPubMap.contains targetName then some axInfo else none
    else
      origPubMap[c.name]?)
    |>.qsort (lt := fun c₁ c₂ => c₁.name.quickCmp c₂.name == .lt)
  return {
    cleanPriv with
    imports := origMd.imports
    constNames := cs.map (·.name)
    constants := cs
    entries := #[]
    extraConstNames := #[]
  }

private def writeSealedStatementModule
    (sysroot : String)
    (oleanDirs : Array String)
    (entrypointOlean : OleanEntry)
    (entryHelpers : Array ConstantInfo)
    (targetInfo : ConstantInfo)
    (maxHeartbeats : Nat)
    (maxRecDepth : Nat)
    (sealedOutPath : String) : IO (Except VerifyErr Unit) := do
  let extraPaths := oleanDirs.toList.map System.FilePath.mk
  initSearchPath (System.FilePath.mk sysroot) extraPaths
  let (entryMain, entryAllMds) ←
    match ← readFullModuleData entrypointOlean.path with
    | .error err => return .error err
    | .ok res => pure res
  let axDecl := Declaration.axiomDecl {
    name := targetInfo.name
    levelParams := targetInfo.levelParams
    type := targetInfo.type
    isUnsafe := false
  }
  let mut helperMap : Std.HashMap Name ConstantInfo := {}
  for c in entryHelpers do
    helperMap := helperMap.insert c.name c
  if !entryMain.isModule then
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
        return .error (mkErr "kernel_replay_failed"
          s!"sealing import failed for '{entrypointOlean.moduleName}': {e.toString}")
    sealEnv := sealEnv.setMainModule entrypointOlean.moduleName
    sealEnv ←
      try
        sealEnv.replay helperMap
      catch e =>
        return .error (mkErr "kernel_replay_failed"
          s!"sealing helper replay failed for '{entrypointOlean.moduleName}': {e.toString}")
    match sealEnv.addDeclCore maxHeartbeats.toUSize maxRecDepth.toUSize axDecl none with
    | .error _ =>
      return .error (mkErr "kernel_replay_failed" s!"failed to add sealed axiom '{targetInfo.name}'")
    | .ok sealedEnv =>
      try
        writeModule sealedEnv sealedOutPath
        return .ok ()
      catch e =>
        return .error (mkErr "kernel_replay_failed"
          s!"failed to write sealed module '{targetInfo.name}': {e.toString}")
  else
    if entryAllMds.size < 3 then
      return .error (mkErr "invalid_module"
        s!"module '{entrypointOlean.moduleName}' missing exported/server/private parts")
    let pubMd := entryAllMds[0]!
    let srvMd := entryAllMds[1]!
    let privMd := entryAllMds[2]!
    let mut seenSealImp : Std.HashSet (Name × Bool × Bool × Bool) := {}
    let mut sealImports : Array Import := #[]
    for imp in pubMd.imports do
      let key := (imp.module, true, imp.importAll, imp.isMeta)
      if !seenSealImp.contains key then
        seenSealImp := seenSealImp.insert key
        sealImports := sealImports.push { imp with isExported := true }
    for imp in privMd.imports do
      let key := (imp.module, imp.isExported, imp.importAll, imp.isMeta)
      if !seenSealImp.contains key then
        seenSealImp := seenSealImp.insert key
        sealImports := sealImports.push imp
    let mut sealEnv ←
      try
        importModules sealImports {} 0 (loadExts := false) (level := .exported)
      catch e =>
        return .error (mkErr "kernel_replay_failed"
          s!"sealing module import failed for '{entrypointOlean.moduleName}': {e.toString}")
    sealEnv := sealEnv.setMainModule entrypointOlean.moduleName
    sealEnv := sealEnv.setExporting false
    sealEnv ←
      try
        sealEnv.replay helperMap
      catch e =>
        return .error (mkErr "kernel_replay_failed"
          s!"sealing helper replay failed for '{entrypointOlean.moduleName}': {e.toString}")
    let sealedEnv ←
      match sealEnv.addDeclCore maxHeartbeats.toUSize maxRecDepth.toUSize axDecl none with
      | .error _ =>
        return .error (mkErr "kernel_replay_failed" s!"failed to add sealed axiom '{targetInfo.name}'")
      | .ok s => pure s
    let privRaw ←
      try
        mkModuleData sealedEnv .private
      catch e =>
        return .error (mkErr "kernel_replay_failed" s!"failed to build sealed private module: {e.toString}")
    let sortedPrivConsts := privRaw.constants.qsort (lt := fun c₁ c₂ => c₁.name.quickCmp c₂.name == .lt)
    let cleanPriv : ModuleData := {
      privRaw with
      constNames := sortedPrivConsts.map (·.name)
      constants := sortedPrivConsts
      entries := #[]
      extraConstNames := #[]
    }
    let mut privMap : Std.HashMap Name ConstantInfo := {}
    for c in sortedPrivConsts do
      privMap := privMap.insert c.name c
    let mut localOrigMap : Std.HashMap Name ConstantInfo := {}
    for c in privMd.constants do
      localOrigMap := localOrigMap.insert c.name c
    let axInfo := ConstantInfo.axiomInfo {
      name := targetInfo.name
      levelParams := targetInfo.levelParams
      type := targetInfo.type
      isUnsafe := false
    }
    let expOut ←
      match buildVerifiedPublicPart sealedEnv pubMd cleanPriv privMap localOrigMap
          entrypointOlean.moduleName targetInfo.name axInfo maxHeartbeats maxRecDepth with
      | .error err => return .error err
      | .ok m => pure m
    let srvOut ←
      match buildVerifiedPublicPart sealedEnv srvMd cleanPriv privMap localOrigMap
          entrypointOlean.moduleName targetInfo.name axInfo maxHeartbeats maxRecDepth with
      | .error err => return .error err
      | .ok m => pure m
    let outFile := System.FilePath.mk sealedOutPath
    try
      saveModuleDataParts entrypointOlean.moduleName #[
        (OLeanLevel.exported.adjustFileName outFile, expOut),
        (OLeanLevel.server.adjustFileName outFile, srvOut),
        (OLeanLevel.private.adjustFileName outFile, cleanPriv)
      ]
      return .ok ()
    catch e =>
      return .error (mkErr "kernel_replay_failed"
        s!"failed to write sealed module parts '{targetInfo.name}': {e.toString}")

private def handleVerifyAndSealStatement (req : Json) (resp? : Option String) : IO Unit := do
  let .ok sysroot := req.getObjValAs? String "sysroot"
    | failJson resp? "missing sysroot" "invalid_request"
  let .ok depOleans := parseOleanEntries req "dep_oleans"
    | failJson resp? "invalid dep_oleans" "invalid_request"
  let (preHelpers, entrypointOlean, postHelpers) ←
    match parseStatementSelfOleans req with
    | .error err =>
      failErr resp? err
      return
    | .ok parts => pure parts
  let .ok declStr := req.getObjValAs? String "declaration"
    | failJson resp? "missing declaration" "invalid_request"
  let .ok sealedOutPath := req.getObjValAs? String "sealed_out_path"
    | failJson resp? "missing sealed_out_path" "invalid_request"
  let .ok allowedAssumptions := parseNameArray req "allowed_assumptions"
    | failJson resp? "invalid allowed_assumptions" "invalid_request"
  let statementKind ←
    match parseStatementKind req with
    | .error err =>
      failErr resp? err
      return
    | .ok k => pure k
  let typeReprPath? ←
    match parseOptionalString req "type_repr_out_path" with
    | .error err =>
      failErr resp? err
      return
    | .ok p => pure p
  let declName := parseName declStr
  let maxHeartbeats := parseMaxHeartbeats req
  let maxRecDepth := parseMaxRecDepth req

  initSearchPath (System.FilePath.mk sysroot)
  let allOle := depOleans ++ preHelpers ++ #[entrypointOlean] ++ postHelpers
  let (baseEnv, trusted) ←
    match ← loadTrustedImports req allOle with
    | .error err =>
      failErr resp? err
      return
    | .ok imps => pure imps
  match ← replaySequence baseEnv depOleans trusted true maxHeartbeats maxRecDepth with
  | .error err => failErr resp? err
  | .ok (depEnv, allowedAfterDeps, _) =>
    match ← replaySequence depEnv preHelpers allowedAfterDeps true maxHeartbeats maxRecDepth with
    | .error err => failErr resp? err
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
            "unexpected_axiom_declaration"
          return
        | _ => pure ()
        match collectKernelAxiomsShared helperEnv [c.name] helperVisited helperAxioms with
        | .error err =>
          failErr resp? err
          return
        | .ok (v', a') =>
          if let .error err := checkAxiomSetAllowed a' allowedPureAx s!"statement helper '{c.name}'" then
            failErr resp? err
            return
          helperVisited := v'
          helperAxioms := a'

      match ← replayOleanIntoEnv helperEnv entrypointOlean allowedAfterHelpers true
          maxHeartbeats maxRecDepth (some declName) with
      | .error err => failErr resp? err
      | .ok (envNoTarget, entryHelpers, targetInfo?) =>
        let mut entryVisited : Std.HashSet Name := helperVisited
        let mut entryAxioms : Std.HashSet Name := helperAxioms
        for c in entryHelpers do
          match c with
          | .axiomInfo _ =>
            failJson resp? s!"statement entrypoint must not declare extra axiom '{c.name}'"
              "unexpected_axiom_declaration"
            return
          | _ => pure ()
          match collectKernelAxiomsShared envNoTarget [c.name] entryVisited entryAxioms with
          | .error err =>
            failErr resp? err
            return
          | .ok (v', a') =>
            if let .error err := checkAxiomSetAllowed a' allowedPureAx s!"statement helper '{c.name}'" then
              failErr resp? err
              return
            entryVisited := v'
            entryAxioms := a'

        let some targetInfo := targetInfo?
          | failJson resp? s!"statement declaration '{declName}' not found in '{entrypointOlean.moduleName}'"
              "declaration_not_found"
            return

        if envNoTarget.contains targetInfo.name then
          failJson resp? s!"statement declaration '{declName}' shadows an existing constant"
            "duplicate_constant"
          return

        if targetInfo.isUnsafe then
          failJson resp? s!"statement declaration '{declName}' is unsafe" "unsafe_constant"
          return

        if targetInfo.isPartial then
          failJson resp? s!"statement declaration '{declName}' is partial" "partial_constant"
          return

        if statementKind == "axiom" then
          match targetInfo with
          | .axiomInfo _ => pure ()
          | _ =>
            failJson resp? s!"statement declaration '{declName}' must be an axiom"
              "invalid_declaration_kind"
            return
        else
          match targetInfo with
          | .thmInfo _ => pure ()
          | .axiomInfo _ => pure ()
          | _ =>
            failJson resp? s!"statement declaration '{declName}' must be a theorem or axiom"
              "invalid_declaration_kind"
            return

        let targetMap : Std.HashMap Name ConstantInfo :=
          ({} : Std.HashMap Name ConstantInfo).insert targetInfo.name targetInfo
        let envFull ←
          try
            envNoTarget.replay targetMap
          catch e =>
            failJson resp? s!"kernel replay failed for statement '{declName}': {e.toString}"
              "kernel_replay_failed"
            return

        match checkIsProp envNoTarget maxHeartbeats maxRecDepth targetInfo.levelParams targetInfo.type with
        | .error err =>
          failJson resp? s!"statement '{declName}' type check failed: {err.msg}" err.code
          return
        | .ok false =>
          failJson resp? s!"statement '{declName}' type is not in Prop" "not_a_prop"
          return
        | .ok true => pure ()

        match collectKernelAxiomsOnExpr envNoTarget targetInfo.type with
        | .error err =>
          failErr resp? err
          return
        | .ok typeAxs =>
          if let .error err := checkAxiomsAllowed typeAxs allowedPureAx s!"statement type of '{declName}'" then
            failErr resp? err
            return

        let mut allowedStmtAx := allowedPureAx.insert ``sorryAx
        allowedStmtAx := allowedStmtAx.insert declName
        match collectKernelAxioms envFull [declName] with
        | .error err =>
          failErr resp? err
          return
        | .ok stmtAxs =>
          if let .error err := checkAxiomsAllowed stmtAxs allowedStmtAx s!"statement '{declName}'" then
            failErr resp? err
            return

          if !postHelpers.isEmpty then
            let postAxDecl := Declaration.axiomDecl {
              name := targetInfo.name
              levelParams := targetInfo.levelParams
              type := targetInfo.type
              isUnsafe := false
            }
            let envPostBase ←
              match envNoTarget.addDeclCore maxHeartbeats.toUSize maxRecDepth.toUSize postAxDecl none with
              | .error _ =>
                failJson resp? s!"failed to prepare post-entrypoint env for '{declName}'"
                  "kernel_replay_failed"
                return
              | .ok e => pure e
            let allowedAfterEntry := allowedAfterHelpers.insert entrypointOlean.moduleName
            match ← replaySequence envPostBase postHelpers allowedAfterEntry true
                maxHeartbeats maxRecDepth with
            | .error err =>
              failErr resp? err
              return
            | .ok (postEnv, _, postAdded) =>
              let allowedPostAx := allowedPureAx.insert declName
              let mut postVisited : Std.HashSet Name := {}
              let mut postAxioms : Std.HashSet Name := {}
              for c in postAdded do
                match c with
                | .axiomInfo _ =>
                  failJson resp? s!"statement helper module must not declare axiom '{c.name}'"
                    "unexpected_axiom_declaration"
                  return
                | _ => pure ()
                match collectKernelAxiomsShared postEnv [c.name] postVisited postAxioms with
                | .error err =>
                  failErr resp? err
                  return
                | .ok (v', a') =>
                  if let .error err := checkAxiomSetAllowed a' allowedPostAx s!"statement helper '{c.name}'" then
                    failErr resp? err
                    return
                  postVisited := v'
                  postAxioms := a'

          let .ok oleanDirs := req.getObjValAs? (Array String) "verified_olean_dirs"
            | failJson resp? "missing verified_olean_dirs" "invalid_request"
          if typeReprPath?.isSome then
            match formatCanonExpr targetInfo.levelParams targetInfo.type with
            | .error err =>
              failErr resp? err
              return
            | .ok (repr, _, _) =>
              if let .error err := ← writeTypeRepr typeReprPath? repr then
                failErr resp? err
                return
          match ← writeSealedStatementModule sysroot oleanDirs entrypointOlean entryHelpers
              targetInfo maxHeartbeats maxRecDepth sealedOutPath with
          | .error err => failErr resp? err
          | .ok () =>
            okJson resp? [
              ("declaration", Json.str declName.toString),
              ("axioms", Json.arr (stmtAxs.map (fun n => Json.str n.toString)))
            ]

private def handleVerifyProof (req : Json) (resp? : Option String) : IO Unit := do
  let .ok sysroot := req.getObjValAs? String "sysroot"
    | failJson resp? "missing sysroot" "invalid_request"
  let .ok depOleans := parseOleanEntries req "dep_oleans"
    | failJson resp? "invalid dep_oleans" "invalid_request"
  let .ok selfOleans := parseOleanEntries req "self_oleans"
    | failJson resp? "invalid self_oleans" "invalid_request"
  let .ok declStr := req.getObjValAs? String "declaration"
    | failJson resp? "missing declaration" "invalid_request"
  let .ok mode := req.getObjValAs? String "mode"
    | failJson resp? "missing mode" "invalid_request"
  let .ok allowedAssumptions := parseNameArray req "allowed_assumptions"
    | failJson resp? "invalid allowed_assumptions" "invalid_request"
  let entrypointMod? ←
    match parseOptionalString req "entrypoint_module" with
    | .error err =>
      failErr resp? err
      return
    | .ok p => pure p
  let typeReprPath? ←
    match parseOptionalString req "type_repr_out_path" with
    | .error err =>
      failErr resp? err
      return
    | .ok p => pure p
  let declName := parseName declStr
  let maxHeartbeats := parseMaxHeartbeats req
  let maxRecDepth := parseMaxRecDepth req

  if mode != "standalone" && mode != "proves" && mode != "refutes" then
    failJson resp? s!"unknown verification mode '{mode}'" "invalid_request"
    return

  if selfOleans.isEmpty then
    failJson resp? "self_oleans must not be empty" "invalid_request"
    return

  initSearchPath (System.FilePath.mk sysroot)

  let mut targetDepOleans : Array OleanEntry := #[]
  let mut targetSelfOleans : Array OleanEntry := #[]
  let mut targetDeclName : Name := .anonymous
  if mode == "proves" || mode == "refutes" then
    let .ok targetJson := req.getObjVal? "target"
      | failJson resp? "missing target specification" "invalid_request"
    let .ok tDeps := parseOleanEntries targetJson "dep_oleans"
      | failJson resp? "invalid target.dep_oleans" "invalid_request"
    let .ok tSelf := parseOleanEntries targetJson "self_oleans"
      | failJson resp? "invalid target.self_oleans" "invalid_request"
    let .ok tDecl := targetJson.getObjValAs? String "declaration"
      | failJson resp? "missing target.declaration" "invalid_request"
    targetDepOleans := tDeps
    targetSelfOleans := tSelf
    targetDeclName := parseName tDecl

  let allOleans := depOleans ++ selfOleans ++ targetDepOleans ++ targetSelfOleans
  let (baseEnv, trusted) ←
    match ← loadTrustedImports req allOleans with
    | .error err =>
      failErr resp? err
      return
    | .ok imps => pure imps
  -- Step 1: Verify Proof artifact in complete isolation
  match ← replaySequence baseEnv depOleans trusted true maxHeartbeats maxRecDepth with
  | .error err => failErr resp? err
  | .ok (depEnv, allowedAfterDeps, _) =>
    match ← replaySequence depEnv selfOleans allowedAfterDeps true maxHeartbeats maxRecDepth with
    | .error err => failErr resp? err
    | .ok (proofEnv, _, proofAdded) =>
      let mut allowedAx := standardAxioms
      for ax in allowedAssumptions do
        allowedAx := allowedAx.insert ax

      for c in proofAdded do
        match c with
        | .axiomInfo _ =>
          failJson resp? s!"proof artifact must not declare axiom '{c.name}'"
            "unexpected_axiom_declaration"
          return
        | _ => pure ()

      match declName with
      | .str _ "_unsafe_rec" =>
        failJson resp? s!"proof declaration '{declName}' must not target compiler helper '_unsafe_rec'"
          "invalid_declaration_kind"
        return
      | .str (.str _ "ctorIdx") "_impl" =>
        failJson resp? s!"proof declaration '{declName}' must not target compiler helper 'ctorIdx._impl'"
          "invalid_declaration_kind"
        return
      | _ => pure ()

      let entrypoint? : Option OleanEntry :=
        match entrypointMod? with
        | none => some selfOleans.back!
        | some modStr =>
          let targetMod := parseName modStr
          selfOleans.find? (fun e => e.moduleName == targetMod)
      let some entrypoint := entrypoint?
        | failJson resp?
            s!"entrypoint module '{entrypointMod?.getD ""}' not found in self_oleans"
            "declaration_not_found"
          return
      let (entryMd, _) ←
        match ← readFullModuleData entrypoint.path with
        | .error err =>
          failErr resp? err
          return
        | .ok res => pure res
      if !entryMd.constants.any (fun c => c.name == declName) then
        failJson resp? s!"declaration '{declName}' not found in entrypoint '{entrypoint.moduleName}'"
          "declaration_not_found"
        return
      if !proofAdded.any (fun c => c.name == declName) then
        failJson resp? s!"declaration '{declName}' was not replayed into kernel environment"
          "declaration_not_found"
        return
      let some proofInfo := proofEnv.find? declName
        | failJson resp? s!"declaration '{declName}' not found in kernel-replayed proof environment"
            "declaration_not_found"
          return

      match proofInfo with
      | .thmInfo _ => pure ()
      | .defnInfo _ => pure ()
      | _ =>
        failJson resp? s!"proof declaration '{declName}' must be a theorem or definition"
          "invalid_declaration_kind"
        return

      match checkIsProp proofEnv maxHeartbeats maxRecDepth proofInfo.levelParams proofInfo.type with
      | .error err =>
        failJson resp? s!"proof declaration '{declName}' type check failed: {err.msg}" err.code
        return
      | .ok false =>
        failJson resp? s!"proof declaration '{declName}' does not have type in Prop" "not_a_prop"
        return
      | .ok true => pure ()

      let proofAxioms ←
        match collectKernelAxioms proofEnv [declName] with
        | .error err =>
          failErr resp? err
          return
        | .ok axs => pure axs

      if let .error err := checkAxiomsAllowed proofAxioms allowedAx s!"proof '{declName}'" then
        failErr resp? err
        return

      let mut helperVisited : Std.HashSet Name := {}
      let mut helperAxioms : Std.HashSet Name := {}
      for c in proofAdded do
        match collectKernelAxiomsShared proofEnv [c.name] helperVisited helperAxioms with
        | .error err =>
          failErr resp? err
          return
        | .ok (v', a') =>
          if let .error err := checkAxiomSetAllowed a' allowedAx s!"proof helper '{c.name}'" then
            failErr resp? err
            return
          helperVisited := v'
          helperAxioms := a'

      if mode == "standalone" then
        if typeReprPath?.isSome then
          match formatCanonExpr proofInfo.levelParams proofInfo.type with
          | .error err =>
            failErr resp? err
            return
          | .ok (repr, _, _) =>
            if let .error err := ← writeTypeRepr typeReprPath? repr then
              failErr resp? err
              return
        okJson resp? [("axioms", Json.arr (proofAxioms.map (fun n => Json.str n.toString)))]
        return

      -- Step 2: Independently replay Target statement & run kernel-checked comparison in envCheck,
      -- reusing already-replayed dependency environments whenever possible to avoid 3x replay.
      let tDepRes ←
        if oleanEntriesSamePaths targetDepOleans depOleans then
          pure (.ok (depEnv, allowedAfterDeps, #[]))
        else
          replaySequence baseEnv targetDepOleans trusted true maxHeartbeats maxRecDepth
      match tDepRes with
      | .error err => failJson resp? s!"target dependency replay failed: {err.msg}" err.code
      | .ok (tDepEnv, tAllowedAfterDeps, _) =>
        match ← replaySequence tDepEnv targetSelfOleans tAllowedAfterDeps true
            maxHeartbeats maxRecDepth with
        | .error err => failJson resp? s!"target statement replay failed: {err.msg}" err.code
        | .ok (targetEnv, _, _) =>
          let some targetInfo := targetEnv.find? targetDeclName
            | failJson resp? s!"target declaration '{targetDeclName}' not found"
                "declaration_not_found"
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
                    "conflicting_module"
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
              replaySequence tDepEnv (mergedDeps.extract targetDepOleans.size mergedDeps.size)
                tAllowedAfterDeps true maxHeartbeats maxRecDepth
            else
              replaySequence baseEnv mergedDeps trusted true maxHeartbeats maxRecDepth
          match checkEnv0Res with
          | .error err =>
            failJson resp? s!"check environment dependency replay failed: {err.msg}" err.code
          | .ok (checkEnv0, _, _) =>
            let tLocalMap ←
              match ← collectSelfLocalConstants targetSelfOleans with
              | .error err =>
                failErr resp? err
                return
              | .ok m => pure m
            let tNeeded :=
              (collectLocalNeededAux tLocalMap targetInfo.type.getUsedConstants.toList {} {})
                |>.erase targetDeclName
            let pLocalMap ←
              match ← collectSelfLocalConstants selfOleans with
              | .error err =>
                failErr resp? err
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
                    "conflicting_module"
                  return
              | none =>
                tReplayMap := tReplayMap.insert name ci

            let checkEnv1 ←
              try
                checkEnv0.replay tReplayMap
              catch e =>
                failJson resp? s!"check environment target replay failed: {e.toString}"
                  "kernel_replay_failed"
                return

            -- Replay P's type-needed local constants, allowing identical copied helpers
            let mut pReplayMap : Std.HashMap Name ConstantInfo := {}
            for (name, ci) in pNeeded.toList do
              match checkEnv1.find? name with
              | some existing =>
                if !constantsCompatible existing ci then
                  failJson resp? s!"conflicting definition for '{name}' between target and proof"
                    "conflicting_module"
                  return
              | none =>
                pReplayMap := pReplayMap.insert name ci

            let checkEnv ←
              try
                checkEnv1.replay pReplayMap
              catch e =>
                failJson resp? s!"check environment proof replay failed: {e.toString}"
                  "kernel_replay_failed"
                return

            let checkResult ←
              if mode == "proves" then
                checkProvesDefEq checkEnv maxHeartbeats maxRecDepth targetInfo proofInfo
              else
                checkRefutesDefEq checkEnv maxHeartbeats maxRecDepth targetInfo proofInfo

            match checkResult with
            | .error err =>
              failErr resp? err
            | .ok false =>
              if mode == "proves" then
                failJson resp?
                  s!"proof '{declName}' type is not definitionally equal to target '{targetDeclName}'"
                  "type_mismatch"
              else
                failJson resp?
                  s!"refutation '{declName}' does not prove negation of target '{targetDeclName}'"
                  "type_mismatch"
            | .ok true =>
              if typeReprPath?.isSome then
                let reprRes : Except VerifyErr String :=
                  if mode == "proves" then do
                    let (repr, _, _) ← formatCanonExpr targetInfo.levelParams targetInfo.type
                    return repr
                  else do
                    let (tRepr, remL, remB) ← formatCanonExpr targetInfo.levelParams targetInfo.type
                    let (pRepr, _, _) ←
                      formatCanonExpr proofInfo.levelParams proofInfo.type remL remB
                    return tRepr ++ "\n---\n" ++ pRepr
                match reprRes with
                | .error err =>
                  failErr resp? err
                  return
                | .ok repr =>
                  if let .error err := ← writeTypeRepr typeReprPath? repr then
                    failErr resp? err
                    return
              okJson resp? [("axioms", Json.arr (proofAxioms.map (fun n => Json.str n.toString)))]

def runChecker (args : List String) : IO Unit := do
  match args with
  | [reqPath] =>
    let raw ←
      try
        IO.FS.readFile reqPath
      catch e =>
        failJson none s!"failed to read checker request: {e.toString}" "invalid_request"
        return
    match Json.parse raw with
    | .error err => failJson none s!"invalid checker request JSON: {err}" "invalid_request"
    | .ok req =>
      let resp? : Option String :=
        match req.getObjValAs? String "response_path" with
        | .ok p => some p
        | .error _ => none
      match req.getObjValAs? String "command" with
      | .error err => failJson resp? s!"missing command: {err}" "invalid_request"
      | .ok "verify_context" => handleVerifyContext req resp?
      | .ok "verify_and_seal_statement" => handleVerifyAndSealStatement req resp?
      | .ok "verify_proof" => handleVerifyProof req resp?
      | .ok other => failJson resp? s!"unknown checker command '{other}'" "invalid_request"
  | _ => failJson none "usage: checker <request.json>" "invalid_request"

end DiscoveryVerify
