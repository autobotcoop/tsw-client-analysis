# Function naming

Function names in the Ghidra project follow the project's standard operating procedure (SOP-REV-001, kept locally).
The goal is zero heuristic contamination: a name in the project must be something we can prove, not a good guess.

## The rule

A function (`FUN_xxxxxxxx`) gets a formal name only when **all** of these hold:

1. **Three anchors converge without conflict:**
   - **Identity:** MSVC RTTI (the function is in the named class's vtable) or Funcom's own log string naming it
     (`Class::Method(...)`).
   - **Source:** the function's own assert/log source path (`.cpp` file, line).
   - **Mechanical:** concrete code or wire evidence: memory offsets, serializer calls, the class's vtable-store
     sequence, a byte-exact decode of the message it reads.
2. Its decompiled code has been read.
3. The Phase 7 sanity gates pass: arity, namespace (class belongs to the source file), payload byte sum,
   vtable bounds, uniqueness (no folded code). Arity (approved 2026-11-09): if the Anchor 1 string has a
   parameter list, its count must equal the function's parameter count; Funcom's log strings print `Name()` with
   empty parentheses, so otherwise the function's physical argument count (from `ret N`) must equal the arguments
   pushed at a verified call site that loads it from its vtable slot or calls it directly. 64-bit parameters
   (approved 2026-11-09): a 64-bit integer or a `double` passed by value occupies two stack slots on 32-bit x86, so it
   counts 2 (references and pointers count 1); each such parameter must be confirmed by an 8-byte write in the body
   (u64 writer 0x45f010, or an 8-byte raw write for doubles). By-value `String` / `std::string` (adopted 2026-11-10,
   accuracy first): counts 7 slots when the function itself proves the type and the slot, i.e. it destroys that
   parameter's stack slot (`[ebp + offset]`, offset from the parameters before it) with the `std::string` cleanup
   0x402300, and the declared parameters counted that way add up to `ret N`. (`sop_gates.byvalue_strings` also
   recognises the inlined form of the same cleanup, `cmp [ebp+off+0x14],0x10; jb; push [ebp+off]; call 0x883070`,
   and labels it as such; SOP Rev 1.6 names only 0x402300, so no name may rely on the inlined form until the user
   decides. Only `GuildApplication` uses it, and it still needs a capture.) The size is VC++ 2010's
   `sizeof(std::string)` = 28 (game compiler, `/MT` release); a stand-in compiled with it reproduces
   `PlayStockphraseAsSubtitle`'s frame (string at `+0xc`, next parameter at `+0x28`, `ret 0x24`). Other by-value
   objects (ID32, vectors, keys) have no compiler-side size and still fail.
4. The user approved the change by typing `COMMIT` for the script that applies it.

One anchor alone, or a vtable-slot or call-graph match alone, is only a candidate. Placeholder names
(`Class::vf12`, `f_4025b0`, `Method_ovl2`) are never formal names. Addresses shared by several classes, slots or
source files (identical-code folding, inheritance) are quarantined (`SHARED_ICF_...` labels), never given a
method name.

## UI bindings (decided 2026-11-09)

Native handlers behind the Flash UI's ActionScript methods: Identity = the registration code's own method-name
string bound to the handler plus the UI script's declaration; Source = the handler's **own `.cpp` path string only**
(the declaring `.as` file does not count); Mechanical = the handler pointer stored by the registration code plus
argument reads matching the declared parameters (code review). Gates 3 and 4: `NOT_APPLICABLE`. Result: of 714 UI
handlers only 37 contain a `.cpp` path, and nearly all of those come from inlined helpers (`GameClient.cpp`,
`n3engineclient.cpp`, `GlobalSignals.cpp`); only `LoreBase.GetHeaderNodeId` (0xFAEA70, `Scaleform\ASLore.cpp`,
class `ASLore`) clearly passes Gate 2. Most UI candidates therefore stay `[UNRESOLVED]` (missing Source).

Decided 2026-11-10 (user, accuracy first): the `AS` prefix of a binding class is **not** stripped for Gate 2
(`DistributedValueBase.Forget`, 0x980900, `DistributedValue.cpp` vs class `ASDistributedValue`, stays
`[UNRESOLVED]`): equating the two would assume a naming habit the binary does not prove. Call-graph evidence (next
section) **does** count for UI handlers, under exactly the same standard as for any other function; few qualify,
because the Flash binding reaches them indirectly.

## Call-graph evidence (decided 2026-11-09)

A call-graph hop proven at the instruction level counts as the **Mechanical** anchor: a direct `call`/`jmp` to the
function, or a vtable call whose receiver's class is proven (for example through the object's constructor), with the
pushed arguments matching the function's arity. Functions that already have Identity (their own log string) and
Source (their own `.cpp` path) can then be promoted. Gates 3 (byte sum) and 4 (vtable bounds) are `NOT_APPLICABLE`
for functions without a network payload or without a vtable binding. A vtable slot offset alone never proves a hop
(VERTICAL_SLICES.md, calibration findings).

Implemented as the `callgraph` kind in `tools/ghidra/sop_gates.py` (`review_packet.py --screen callgraph`):

- **Identity:** an own string that starts `Class::Method(...)` and continues with message text. If any own string
  starts with a *different* qualified name (with or without parentheses, e.g. `n3Dynel::AddListener: ...`), the
  function is `[UNRESOLVED]`: two method names in one body suggest inlined code. A vtable binding, if present, must
  be a single one of the same class. The name uses the RTTI class path when exactly one RTTI class has that name.
  A string the function passes to the assert handler as the asserted expression is code, not a message, and never
  counts as Identity (2026-11-10: `Thread_c::GetCurrentThreadID() == ...` and similar had produced six false
  candidates; a gate caught each of them).
- **Source:** own `.cpp` path; assert lines count only when the assert's file argument is that `.cpp` (asserts from
  inlined headers such as `StaticVector.h` or `fastwire.h` are not the function's source).
- **Mechanical:** direct `call`/`jmp rel32` hops whose bytes decode, at an instruction boundary of the caller, as a
  hop to this function; at least one `call`. Vtable hops with a proven receiver are manual findings.
- **Gate 1:** `ret N` gives N stack arguments; every proven call passes N, or for a plain `ret`, as many as the
  caller removes with `add esp`. Arguments are counted backwards inside the call's basic block
  (`sop_gates.count_args`): pushes, and `sub esp, M` outside the frame setup (objects passed by value) as M/4;
  pushes consumed by an inner call (its `ret N` or the `add esp` after it) are skipped (nested calls); the leading
  prologue run, a `sub esp` right after `mov ebp, esp` / `and esp` (frame allocation), and pushes of saved registers
  (restored before a `ret`, not written earlier in the function, no loop back over the push; also shrink-wrapped
  saves on later paths) are not arguments; an indirect inner call ends the count (its stack effect is unknown), and
  the site cannot be verified if an inner call is still owed arguments there. Two further proofs (2026-11-09), each
  recorded per call site in the plan and used only when the in-block count disagrees:
  - *argument run across blocks* (`pushes_across_blocks`): when the count inside the call's block is short, the
    pushes of every predecessor block (one level, no other stack effect in it) are added; the site passes only if
    every predecessor gives the same total and it equals N (example: `ScriptFormula_t::EvalAsInt` at 0xF160F8,
    `push 0x65` on the fall-through and `push 0x43; jmp` on the other path, then `push ebx`).
  - *slot of the next call* (`excess_to_next_call`): pushes beyond what the call consumes belong to the next call if
    that call, in straight-line code, removes exactly its own pushes plus the excess. With a plain-`ret` callee the
    same `add esp` could be a merged cleanup of both calls, so the callee must also provably read no stack
    parameter (`reads_no_stack_params`: EBP frame, no `[ebp + 8..]`); a `ret N` callee pops exactly N (example:
    `n3Dynel::GetPos` at 0x6D20B5, where the float slot pushed before it is the second argument of 0xC1D9D0;
    counter-example found in the audit: `RenderInfoListManager_n::GetActiveMB` reads four stack parameters, so its
    site is a merged cleanup and stays unproven).
- **Gate 3:** `NOT_APPLICABLE` only when the function calls no serializer, stream reader or proxy send; with a payload
  it fails until capture evidence exists (example: `n3Engine::AddNetWorkMessage` 0x50E440 reads the stream).
- **Gate 5:** at most one vtable binding, one `.cpp`, and no other function carries a log string for the same
  `Class::Method`.

First screen (2026-11-09): 94 candidates, 10 pass and were code-read. Main failures: arity (62, often register or
mixed conventions), no direct caller (46, virtual-only), namespace (37), uniqueness (33).

## Library matches (decided 2026-11-10)

Functions that are byte-identical to compiled third-party library code (LIBRARY_MATCH.md) form a fourth evidence
kind, decided by the user on 2026-11-10. Gates and evaluation: `tools/ghidra/libgates.py`.

- **Identity:** the symbol name in the compiled library object. C names lose their compiler decoration (`_inflate` ->
  `inflate`); C++ names are demangled with Microsoft's `undname` from the VC++ 2010 SP1 kit (name-only form; spaces
  become `_`, as in Ghidra's own demangler).
- **Source:** the library and version, the source archive with its SHA-256, the object file with its SHA-256, and the
  build recipe (`tools/libbuild.ps1`).
- **Mechanical:** a unique masked byte match (`tools/libmatch.py`) that passes the strict cut: section of at least 16
  bytes, at least one patched call or data target that agrees with the other matches, none that disagree, one
  identity.
  Incoming confirmation (user decision 2026-11-10, later the same day): a match of at least 16 bytes with no
  disagreeing target also passes when at least one reference (call or data) made by a match that passes the outgoing
  cut lands exactly at its address under its own symbol name and no such reference to that symbol lands elsewhere.
  This covers leaf functions, which have no outgoing reference to check (e.g. `memchr`, `Curl_tvlong`).
- **Code review:** the proven byte identity with the named source function replaces the per-function code read (user
  decision 2026-11-10).
- **Gates:** 1 arity PASS by byte identity (the return instruction included); 2 namespace from the symbol, FAIL when the
  address sits in an RTTI vtable of a class that is neither the symbol's class nor derived from it (template and
  anonymous-namespace classes, which the RTTI tool shortens, therefore stay `[UNRESOLVED]`); 3 byte sum
  NOT_APPLICABLE; 4 vtable bounds PASS when bound, else NOT_APPLICABLE; 5 uniqueness: one place, one identity, and
  the compiled symbol used by no other candidate (rule B, user decision 2026-11-10, replacing the earlier rule that
  left overloads `[UNRESOLVED]`): overloads share a readable name but each has its own compiled (mangled) symbol, so they
  pass, and the committer accepts the same readable name on another function only when that one is a library match
  (or a candidate of the same plan) with a different compiled symbol. File-local functions that share a symbol string
  (e.g. `_hextodec` in two runtime objects) still fail. Two copies of one library (decided by the user on 2026-11-10):
  uniqueness is checked within each library build, so both copies get the library's names (for example libjpeg in
  Funcom's VC++ 2010 copy and in Scaleform's VC++ 2005 copy); each provenance comment names its build, and the
  committer accepts the same readable name on a library match of another build.
- **Existing Function ID names:** a strict library match replaces the name Ghidra's Function ID analysis gave
  (ANALYSIS source), including its conflicts and its one wrong name (user decision 2026-11-10). A redundant analysis
  label of exactly the same name at the same address is removed, and the removal is logged.
- Compiler exception-handling stubs (`__unwindfunclet$...`, `__ehhandler$...`) are not named; thunks are not renamed
  (renaming a thunk renames its target).
- Planner `plan_library_names.py` (READ_ONLY), committer `commit_library_names.py`: its rehearsal applies every name
  inside a project checkpoint, verifies it and rolls back; the user's COMMIT applies and saves. Plate comment:
  `[Library Match]` with library, source, object, recipe, symbol, declaration, match and gates.

## Lua bindings (decided 2026-11-10, SOP Rev 1.11)

Game functions that the game registers with Lua are named after their Lua name and the table Funcom's records document:
`LuaApi::<table>::<name>` (for example `LuaApi::res::load`). Funcom's C++ name stays unknown. Four documented tables
(Character, Playfield, Engine, Dynel) reach scripts under the global `Legacy_<table>`, stored by their caller 0x7C9820;
the plate comment's "Lua Global" line states the global for every name (user decision 2026-11-10: keep the documented
names, state the global in the comment).

- **Identity:** the Lua name pushed as a literal right before the one `lua_pushcclosure` that pushes the function, and
  the table it goes into.
- **Source:** Funcom's own documentation records in the registering function: the function record (0x863990: help
  text, name, table), whose name and table must equal the registration's, and the nearest preceding table record
  (0x8637D0) with the same table. Parameter (0x863B40) and return (0x863CA0) records go into the plate comment only:
  many functions read their documented parameters as named fields of one table, so they give no arity check.
- **Mechanical:** exactly one base relocation points at the function, and it is the push at its registration; no
  direct call or jump reaches it.
- **Code read:** kept (no byte identity with a known source replaces it); the review must find a Lua C function whose
  behaviour does not contradict its help text. `Playfield.removeparticle` (0x7EA4E0) fails this: its help text
  describes adding, its code removes.
- **Gates:** 1 the Lua C-function shape (EBP frame, nothing read above `[ebp+8]`, plain `ret`); 2 the same table in all
  three records and no RTTI vtable binding; 3 and 4 `NOT_APPLICABLE`; 5 the (table, name) pair and the function
  registered once.
- Only group A qualifies (user decision): a table named only in the function record (55 registrations, e.g. `GUI`)
  stays `[UNRESOLVED]`, as do registrations without a function record (metamethods, luabind internals).
- Planner `plan_lua_names.py` (READ_ONLY), shared logic `luagates.py`, committer `commit_lua_names.py` (rehearsal by
  default; the user's COMMIT applies). Plate comment: `[Lua Binding]` with the registration, the documentation records,
  the mechanical evidence and the gates.

## Constructors and destructors (SOP Rev 1.18, decided 2026-11-11)

A function that stores an RTTI class's primary vtable into the object (`this`) is that class's constructor or
destructor (`tools/ghidra/sop_gates.py`: `_ctordtor`, `evaluate_ctordtor`).
- **Destructor `D::~D`:** D's deleting destructor (slot 0 of D's primary vtable, used by D alone) calls the function
  first, the function's first vtable store is D's and later stores run down D's inheritance chain, and it never
  returns `this`.
- **Constructor `D::D`:** **restricted (user, 2026-11-11, stricter than the Rev 1.18 text):** at least two vtable stores
  in base-to-derived order ending with D's, and `this` returned at every `ret`. Returning `this` does not separate a
  constructor from a scalar deleting destructor (both return it; the code reads found two:
  `this->vtable = X; if (flags & 1) free(this); return this`), and with one store the order proves nothing, so
  single-store constructors stay `[UNRESOLVED]`. Several constructors of one class collide (Gate 5).
- **Positive evidence (SOP Rev 1.33, 2026-11-12):** a class without a vtable whose first member is a polymorphic D
  makes the same stores and returns `this`; a ground-truth program had the rule name 12 such wrappers. A constructor
  name therefore also needs one of the following (`sop_gates._ctor_positive`):
  - (a) the function is the copy constructor in D's CatchableType;
  - (b) a caller's new-expression allocates exactly the function's extent (`push size`, allocator, `mov ecx, eax`,
    null test past the call);
  - (c) a derived class's constructor calls it on its own `this`.

  At adoption all 8 committed constructor names have it (6 by (a), 2 by (b)), and the standing validation re-checks
  them.
- **Standing validation:** every plan re-checks the committed `C::C` / `C::~C` names (any disagreement, or a class with
  two destructors, stops the plan). Independent base at adoption: 10 agree, 0 disagree; consistency of the stores with
  the RTTI inheritance chains: all predictions consistent.
- **Not named:** classes that the RTTI table shows only as template/anonymous stand-ins (no placeholder names);
  functions already carrying an analysis name (e.g. `type_info::~type_info`, Function ID).
- First batch: 181 names (174 destructors, 7 constructors), every one read in full; several confirm themselves in
  their own log strings ("Entering n3Playfield destructor", "MagicCommand_c::~MagicCommand_c()").

## Deleting destructors (SOP Rev 1.19, decided 2026-11-11)

The compiler-generated deleting destructor at slot 0 of class D's primary vtable is named
`` D::`scalar_deleting_destructor' `` or `` D::`vector_deleting_destructor' `` (`sop_gates.py`: `_ddtor`, `evaluate_ddtor`).
- **Identity:** slot 0 of D's primary vtable (RTTI), used by no other class's primary vtable.
- **Source:** its first direct call is the committed `D::~D` (any evidence kind).
- **Mechanical:** every `ret` is `ret 4`, and it tests the flags argument for value 1 (vector form: also for value 2),
  directly or through a register loaded from it and not overwritten in between.
- **Validated before adoption** against the compiler's own symbols in our library builds and the VC2010 runtime libraries
  (pre-linker): 368 of 368 `??_G` and 1 of 1 `??_E` found, 0 hits among 19,777 other functions (8 `??_E` adjustor
  thunks correctly not taken); in the game, 9 of 9 library-matched `??_G`, 0 of 4,529 others. Standing validation: the
  committed deleting-destructor names at a slot 0 (3 independent protobuf names at adoption) must agree on class and form.
- **Not named:** deleting destructors that inline `D::~D` (first call is a member's destructor), slot-0 functions shared
  by several classes (folded), and those whose `D::~D` is not yet named.
- **Weak spot:** the vector form rests on one compiler example and one game function.
- First batch: 183 names (182 scalar, 1 vector), every one read in full.

## Inlined and tail-jump destructors (SOP Rev 1.20, decided 2026-11-11)

Two extensions of the rules above, each validated against the compiler's own symbols in our library builds and the
VC2010 runtime libraries before adoption:
- **Deleting destructor with the destructor inlined** (Rev 1.19 Anchor 2 alternative): when the deleting destructor's
  first call is not a named `D::~D`, its own first vtable store into the object must be D's, with later stores down
  D's chain. Validation: 96 of 96 `??_G` that begin with their own class's store are that class's. When D's destructor
  does nothing, the compiler drops D's own store and the function begins with a base's store (72 in the objects, 38 in
  the game); those are not taken, so the drop cannot produce a wrong name.
- **Destructor ending in a tail jump** (Rev 1.18 Anchor 3): a function with no `ret` whose last instruction jumps out
  of it (to the base destructor) counts as "returns this at no ret"; Gate 1 then requires that it reads no stack
  argument. Validation: 31 of 31 such functions are the class's `??1`, 0 other functions match.
- **Known limit (not relaxed):** frameless code whose stack depth cannot be followed (indirect calls with unknown
  argument counts) fails Gate 1 and stays `[UNRESOLVED]` (53 Umbra/DPVS destructors, 17 tail-jump destructors, 11 + 3
  deleting destructors at the first measurement).
- Batches: 861 (101 tail-jump destructors, 760 inlined deleting destructors), then 98 deleting destructors of the
  tail-jump destructors through Rev 1.19; every one read in full.
- Rejected the same day: single-store constructors (98.5% against compiler symbols, safe only through Gate 5
  incidentally; HISTORY.md).

## Compiled vtables (SOP Rev 1.23, decided 2026-11-11; Rev 1.24 additions)

For classes we compiled ourselves from byte-verified sources (protobuf 2.4.0a, Funcom's generated .pb code, TinyXML
2.6.2, NVTT 2.0.8; since SOP Rev 1.31 also luabind 0.9.1 and DXUT11 -- 13 names committed 2026-11-12, log
promotion_log_20261112T154140Z_COMMIT.json), the compiler's own primary vtable `??_7D@@6B@` names every slot through its relocations. A game
function at slot k of D's primary vtable (RTTI) is named after the compiled slot-k symbol when:

- **Identity:** it is bound in exactly one vtable slot, slot k of D's primary vtable;
- **Source:** the compiled vtable of the same class has at slot k a symbol that is a member of D itself (a base-class
  member, `_purecall` or a compiler-generated helper such as the deleting destructor gives no name; slot-0 deleting
  destructors are named by Rev 1.19 only);
- **Mechanical:** both vtables have the same number of slots, and `ret` pops 4 bytes per parameter slot derived from the
  symbol's signature (validated against compiled code: 1,851 of 1,851).

Functions with any library byte-match claim are left to the library rules. Every plan re-checks the already-named
functions at compiled slots (557 agree, 0 disagree at implementation) and stops on any disagreement. Rev 1.24: a function
both Rev 1.19 and Rev 1.23 would name stops the plan (none by construction); a function bound at more than one slot is
`QUARANTINED_SHARED_ICF`; one whose address is also stored elsewhere in data is `[UNRESOLVED]` (possible folded code).
358 names committed on 2026-11-11 (283 + 75 parsers); 4 held back.

## Static Gate 3 for outgoing RPC proxies (SOP Rev 1.26, decided 2026-11-11; Rev 1.27 additions)

Gate 3 ("field byte lengths sum to the payload") for an outgoing proxy that no capture shows can pass in a static form:
the token sequence implied by the proxy's own signature (Anchor 1; type -> kind via `tools/rpc_args.py`) must equal
the sequence of writer calls in the proxy's code, in linear order (raw writes with their constant size, the ID32 and
u64 writers, length-prefixed strings, the composite writers listed in `sop_gates.py`). A capture form wins wherever
the method is captured; a later capture failure stops the line. Dispatchers stay capture-only (their field names
come from their own strings, so a static comparison would be circular). Validation before adoption: 120 of 120
captured proxies agree. The static form proves that the binary is consistent with itself, not that the server
expects that layout; the code read must reject loops or branch-dependent writes. Rev 1.27 (outside review, decided
2026-11-11): a writer kind that no capture-agreeing client method uses (computed from the capture counts,
`capture_covered_kinds`; raw-write kinds exempt) passes only when its writer's instruction-level output is recorded in
`SG3_WRITER_READ` (7 kinds read: ID32 list, u64 list, u32 map, guild member, guild, tradepost search; they serve 12
committed proxies; the rule refuses none of the 259 static passes); a later capture failure records the function as
`[UNRESOLVED]` until the user decides; candidate and committed counts are reported separately. 252 proxies committed
on 2026-11-11 (log promotion_log_20261112T032011Z_COMMIT.json), all code-read.

## RPC handlers (SOP Rev 1.28, decided 2026-11-11; owner rule Rev 1.29, 2026-11-12)

A dispatcher (Rev 1.16) passes the decoded arguments to the client's handler through one virtual call (virtual-base
entry +0xc, then a constant offset into the `*Interface_i` handler table). Every class deriving from that base holds a
vtordisp thunk at the slot; the thunk's jump target is the handler, named `<owner>::<Method>` from the dispatcher's own
string. The owner is the class, among all classes whose table reaches the handler, that is a base of all the others
(Rev 1.29, after an outside review found 4 wrong owners in the uncommitted Rev 1.28 plan). Refusals: folded thunks,
vtable-less intermediates, own text naming another method or class. Thunks keep default names (plate comment only).
245 committed on 2026-11-12; their 258 vtordisp thunks received plate comments the same day (default names kept,
not counted; tools/ghidra/plan_thunk_comments.py + commit_thunk_comments.py, log
thunk_comment_log_20261112T081632Z_COMMIT.json; the leftover pre-SOP rtti_names.py notes they carried were replaced,
the old text is in the log). Independent owner check: the thunks' this-adjustments (computed by the compiler from the
real overrider) land on the owner in 245 of 245. Rev 1.30 (adopted 2026-11-12) makes that check a gate with a tie
rule and a standing invariant over every committed handler, after a ground-truth test against compiler symbols
(`tools/ghidra/groundtruth_vtordisp/`: 16 of 16 and 8 of 8 owners agree, 0 disagree; the test also found and fixed a
thunk-shape defect with no effect on the game). Log text naming the interface class is not a rival when the thunk
check pins the owner: 3 PvP handlers became candidates and were committed the same day (log promotion_log_20261112T083401Z_COMMIT.json; 248 handlers).

## Similarity-screened library evidence (SOP Rev 1.31, decided 2026-11-12)

For library code that link-time code generation reshaped (luabind, see LIBRARY_MATCH.md), a BSim screen hit (unique
top hit, significance >= 30; `Ledger\bsim_screen_*.json`) only selects which compiled function to check. The name
stands on the library's own assert line: every library assert in the function is held by that one compiled function
of the asserts-on build (`build\final\luabind_assert`), plus the usual arity gate (not relaxed) and code read.
Validated before adoption on a PDB'd `/LTCG` test program (0 wrong names; BSim alone was wrong 8 of 50). The
call-set anchor is deferred (3 wrong at a minimum of 4 callees). In the game it names nothing yet: the three
assert-line functions fail Gate 1 because the linker moved parameters into registers (HISTORY.md, erratum); since
Rev 1.33 two of them pass under the link-time rule (below).
`sop_gates._simscreen` / `evaluate_simscreen`.

## Gate 1 under link-time code generation (SOP Rev 1.33, decided 2026-11-12)

In compiled-vtable evidence, similarity-screened evidence, and the instruction-level read of Rev 1.32 UI handlers,
Gate 1 also passes when all three hold:
- a register other than ECX is live on entry;
- every `ret` pops 4 x S;
- S + R = T.

Here S is the stack slots read, R the live-in registers among EAX, ECX, EDX, EBX, ESI and EDI, and T the signature's
slots with `this` (`sop_gates.live_in_registers` / `gate1_link_time`). Validated against PDB signatures: luabind in
sample, TinyXML out of sample. Correct counts accepted on link-time code: 66% -> 77% out of sample, with wrong
counts accepted at 9.3%.

**The user's adoption note:** a function that passes **only** under this rule is flagged. The plan, the review packet
(`REVIEW FLAG`) and the comment ("Gate 1 pass condition") all show it. Its code review confirms that the behavior
matches the named function beyond the arity check. At adoption this covers 2 functions, the luabind `class_rep`
constructors 0xDF5040 and 0xDF5300.

## UI-handler registration evidence (SOP Rev 1.32, Gate 1 by Rev 1.34; decided 2026-11-12)

A native handler of an ActionScript method M is named `asc::X::M` when the registration code of exactly one
`ActionScriptClassDecl<asc::X>` (RTTI) stores it under exactly one method-name string, and the UI script declares M
in the registered ActionScript class (Identity). The name states the binding, not Funcom's C++ member name.
Refusals (Rev 1.32): vtable-bound, address stored in data more than once, another handler of X under the same name,
own log text or `AS*.cpp` path naming another class or another method of X, own non-shared `.cpp` path of another
name, a name from another evidence kind.

Rev 1.34: the register helper called at the binding site builds a Scaleform function object whose RTTI name carries
the handler's C++ signature, `SFMethodObjectN<asc::X, asc::X, R, A1..AN>` (instance method, thiscall) or
`SFStaticFunctionObjectN<ActionScriptClass, ActionScriptClass, R, A1..AN>` (static, cdecl). Refused: no single such
template; the declaration's parameter count differs from N (variable arguments excepted). Gate 1: T = the
parameters' stack slots (pointer / reference / 32-bit scalar 1, double / 64-bit 2, by-value class: no anchored size,
fails), plus one hidden slot for a class returned by value only when EAX provably holds the first stack argument at
every `ret`; instance methods pop 4 x T, static methods read exactly T slots; or the Rev 1.33 link-time route
(flagged). Standing validation, re-checked by every plan: template kind = the declaration's `static` flag (653 of
653) and every instance template names `asc::X` (247 of 247); a disagreement stops every plan. Measured: 782
registered handlers -> 701 after Rev 1.32 -> 653 after Rev 1.34 -> 527 pass every automatic gate (61 classes), 100 not
decompiled yet. Negative control: a wrong template of the same kind still passes Gate 1 about a third of the time
(most handlers take 0-2 slots), so the full code read of every handler stays the backstop. Batches: one class at a
time (`review_packet.py --screen uihandler`; order from `C:\TSW_Analysis\next_batch\ui134_order.py`, local).
`sop_gates._uihandler` / `evaluate_uihandler` / `gold_comment_uihandler`; inputs `as_native_map.json` (tracked) and the
binding scan `C:\TSW_Analysis\next_batch\as_bindings.json` (local; `tools/scan_as_bindings.py`), both hashed into
every comment.

## Description layer (SOP Rev 1.21, decided 2026-11-11): not names

`tools/ghidra/describe_functions.py` describes every function without a formal name with facts re-derivable from the
bytes: RTTI class and slot, signature, `this` and argument field accesses (reads / writes / reads and writes, called
"updates" until Rev 1.36), calls, callers,
own strings, trivial shapes, instruction count, and roles from a closed vocabulary (e.g. calls `_CxxThrowException`
-> "throws a C++ exception"). Each record has a summary line that leads with what the function does, then its
fingerprint. Descriptions never go into the name field and are not naming evidence. Output is local only
(`C:\TSW_Analysis\descriptions\`, contains game text); regeneration is byte-identical; writing them into Ghidra is a
separate, later decision. Rev 1.22 (2026-11-11) adds structural facts (blocks, cyclomatic complexity, loop = control-flow cycle, jump-table switch, idioms such as `rep movs` and `lock`, recursion, tail jump, exception frame); with them no function leads with `function`. Review record: `C:\TSW_Analysis\descriptions\review_740f7c4572e324f8.md`.

## Status vocabulary

| Status | Meaning |
|---|---|
| `CANDIDATE_PENDING_GATES` | Exactly one vtable binding, not folded; anchors and gates still to come |
| `[UNRESOLVED]` | A required anchor is missing; the reason says which |
| `QUARANTINED_SHARED_ICF` | Bound from more than one distinct (class, slot) or source file |
| `QUARANTINED_KNOWN_STUB` | A known stub (for example `__purecall`) |
| `[ARITY_MISMATCH]`, `[NAMESPACE_CONFLICT]`, `[PAYLOAD_SUM_ERROR]`, `[OOB_VTABLE]`, `[COLLISION_ALERT]` | Phase 7 gate failures |
| `NOT_APPLICABLE` | A gate that cannot apply by the function's nature (UI bindings: Gate 3 byte sum, Gate 4 vtable bounds); added 2026-11-09 |

Decided 2026-11-10 (user): a candidate missing any anchor is `[UNRESOLVED]`, as the SOP's status table says (the
SOP prevails over the operating prompt's wording); with all three anchors it is `CANDIDATE_PENDING_GATES` whether or
not it has a vtable binding (the call-graph kind covers functions without one). Either way nothing is named before
all five gates pass and the user types `COMMIT`.

Member names in structures (Phase 6), decided 2026-11-10 (user): only assert expressions passed to the assert handler
0x4643f0, with the class's own `.cpp`, anchor a member name. Error-log checks that name a member (for example
`ScriptFormula_t::EvalAsInt() : m_bIsStringFormula == true!`, logged through 0x466040 with `scriptformula.cpp` and a
line) do not, for now: a new anchor type would gain one name and widen the rule; revisit only if many such cases
appear.

## Process

- **Planners are read-only; committers are separate.** A committer consumes only a plan file the user approved,
  defaults to a dry run, refuses to run without the program's SHA-256, the plan's SHA-256 and a fresh verified
  snapshot of the project, and logs the before/after state of every change.
- Every plan and log records the program name, its SHA-256, the script name and the run mode (`READ_ONLY` / `COMMIT`).
- Plans and logs live in `C:\TSW_Analysis\Ledger\` (local).
- Workflow: `review_packet.py --screen` finds candidates; `review_packet.py <addr>` prints a review packet; after
  reading the code in full, `review_packet.py --record` stores the review with the decompiled file's SHA-256 in
  `tools/ghidra/reviews.tsv` (a changed file makes the review stale); `plan_promotion.py` plans; `make_snapshot.py`
  snapshots; `commit_promotion.py` dry-runs and, after the user's COMMIT, applies. All gates live in `sop_gates.py`.
  A project hook in `.claude/settings.json` makes Claude Code ask before any command containing `--commit`.
- Outgoing RPC proxies: Gate 1 uses the parameter list of the `... streamed payload` log string; Gate 3 needs the
  method's client calls to decode byte-exactly in the captures; Gate 5 needs the pushed method id (hash or index) to
  be unique in the class. Method id 0 is often pushed from a register (`push ebx`) instead of as a number; since
  2026-11-10 it counts as proven only when that register is callee-saved (`ebx`, `esi`, `edi`) and its only write in
  the function, apart from the epilogue's `pop`, is one `xor r, r` before the function's first branch
  (`sop_gates.zero_register`).

## Fold proofs (SOP Rev 1.35; adopted 2026-11-12)

A body is folded (one machine-code body serving several source functions after the linker's identical-code folding)
only on one of three grounds; nothing else (resemblance, similarity, caller context) counts:
1. **Address context** (every kind): `tools/ghidra/fold_context.py` reads the exe's relocations, RTTI and thunk bytes
   and lists every use of the address (vtable slots, adjustor/vtordisp thunks, code-stored tables without RTTI, data
   pointers). Proof: a binding in an unrelated or base class, two slots of one table, a derived binding at a foreign
   slot, or a table without RTTI while the name's class has RTTI. Validated on `tools/ghidra/groundtruth_icf/`
   (VC++ 2010 programs linked with and without folding, maps as the answer key): 8 builds, 0 wrong.
2. **Linker fold** (library names): the VC++ 2010 linker folds the compiled symbol with a different symbol
   (`tools/libicf.ps1`, `tools/ghidra/icf_folds.py`).
3. **Byte claims** (library names): two library builds claim the bytes under different symbols and each claim fits its
   relocation targets.

Every promotion plan checks its candidates (a proof keeps a candidate out); committed names with a proof are
quarantined by plan, snapshot, dry run and `COMMIT` (`plan_fold_quarantine.py` / `commit_fold_quarantine.py`, or the
library pair); a name whose only ground no longer holds can be restored. Every plan records the ground-truth result for
the current scanner (`fold_gates.standing`) and stops without it. Shared code: `tools/ghidra/fold_gates.py`.

## Description layer as a global rule (SOP Rev 1.36; adopted 2026-11-12)

Every function without a formal name gets a behaviour description in the local export (`describe_functions.py`,
`C:\TSW_Analysis\descriptions\`, never in git): facts from the bytes only, fixed verbs, no intent words, never a name or
naming evidence. A `[Description Only]` plate comment in Ghidra is optional and only through a planner/committer with a
fail-closed comment lifecycle. Implemented 2026-11-13 (queue E batch E1): `export_function_list.py` (read-only, PYG)
writes the project's function list with body ranges; `describe_functions.py --function-list <file>` takes its universe
and bodies from it (it stops unless the project's USER_DEFINED set equals the formal names of the COMMIT logs), writes
one record per unnamed function with numbered facts and their supporting addresses, the unresolved items (indirect
calls, unnamed callees, tracker stops, indirect jumps, strings not available or from other body ranges, undecoded body
bytes), the generation date and the review-sample id; folded bodies list every known use (`fold_gates.uses`); the
verb "updates" is now "reads and writes"; a `.meta.json` per run holds provenance, coverage and the known limits.
The 30-record review (batch E2) is still open.

## Behaviour notes: the light description form (SOP Rev 1.39, Amendment L; adopted 2026-12-14)

A behaviour note is an optional record, written by hand, that says what a function, a list of functions, a class or a
group under a label of our own (`[group] <words>`) does. It has five fields: subject, word, one sentence, because,
date. The word says what the sentence rests on: `READ` (a full read of the code of every function the note names, each
recorded in `tools/ghidra/reviews.tsv`), `OBSERVED` (captured messages decoded exactly, or another saved measurement),
`STRUCTURAL` (structural facts or the export only, no full code read) or `OPEN` (what is not known; it claims nothing
and nothing may rest on it). The because field names at most three things that can be looked up. The notes are kept in
`BEHAVIOR_NOTES.tsv` in the repository root, in our own words only: no decompiled code, no game text, no capture
content, no personal strings; a string or a table is cited by its address. A note is a description, not a name: it is
never a name, a name candidate or naming evidence; no planner, committer, screen or review packet reads the file; it
changes no function's status and is never written into the Ghidra project. A function with a formal name may have a
note; a function without one is given by its address only. A note found wrong is struck and corrected by a new line
with a new date. The machine-made description export of the section above is unchanged and stays local.

## Current state (2026-12-16)

- **Formal names: 7,277** (2026-12-24): four functions of Intel TBB 3.0 Update 8 named, the first of
  that library (HISTORY.md line 2831).
- Earlier: 7,273 (2026-12-24): ten nvtt functions named after the library was rebuilt as the game's
  copy is built (HISTORY.md line 2824).
- Earlier: 7,263 (2026-12-24): 294 deleting destructors of template classes added (Rev 1.47,
  Amendment V), then two library names withdrawn, 0x11AE510 and 0x157C8F0 (Rev 1.40; the gate had
  counted a match's own vote); 6,971 before, after three library names were taken back on 2026-12-22.
- Earlier: 6,974 (reset 2026-12-15, counted 2026-12-16): 116 override-kind names of scalar deleting
  destructors taken back; their functions carry Ghidra's default name again, status `[UNRESOLVED]` (log
  override_reset_log_20261215T034800Z_COMMIT.json, 116 of 116; HISTORY.md lines 2226 and 2460). Virtual overrides now
  244.
- Earlier, **7,090** (2026-12-14): 92 UI handlers under Rev 1.32/1.34 that the first decompiler export had left
  out; decompiled read-only, each read in full, Gate 1 by the existing rule (plan
  promotion_plan_20261214T182507Z.json, log promotion_log_20261214T183926Z_COMMIT.json, verified 92/0; re-screen 0 new
  passes, 0 lost; HISTORY.md lines 2173 and 2174). UI handlers now 619; the 34 left all fail Gate 1.
- Earlier, **6,998** (2026-12-10): 6 RPC dispatchers (Rev 1.16; log promotion_log_20261210T233416Z_COMMIT.json;
  HISTORY.md line 2144).
- Earlier, **6,992** (2026-12-10): 516 UI handlers under Rev 1.32/1.34 in three commits of 20, 20 and 476 (logs
  promotion_log_20261210T204711Z_COMMIT.json, promotion_log_20261210T210802Z_COMMIT.json and
  promotion_log_20261210T232147Z_COMMIT.json; HISTORY.md lines 2137, 2140 and 2142).
- Earlier, **6,476** (2026-12-10): 56 Boost library names (log library_name_log_20261210T180522Z_COMMIT.json;
  HISTORY.md line 2111).
- Earlier, **6,420** (2026-11-14): two library matches from a new library build, protobuf 2.4.0a compiled with
  VC++ 2010 RTM (`protobuf_2.4.0a_rtm`, tools/libbuild.ps1 block "protobuf_rtm"; Rev 1.7-1.10):
  `google::protobuf::DescriptorPool::Tables::Rollback` 0x15A63D0 (1,465 bytes, 27/0 relocation targets) and the private
  overload `google::protobuf::Descriptor::DebugString(int, std::string*)` 0x15AA5E0 (2,478 bytes, 39/0). Adding the build
  changed no other library record (4,683 records, 2 new). Plan library_name_plan_20261114T202231Z.json, log
  library_name_log_20261114T202500Z_COMMIT.json, verified 2/0; re-screen 0 new passes, 0 lost. Write-up in LIBRARY_MATCH.md.
- Earlier, **6,418** (2026-11-14): class `ASNametags`, `asc::ASNametags::GetAggroStanding` 0xFA3300 and
  `asc::ASNametags::RefreshNametags` 0xFA3340 (Rev 1.32/1.34, Gate 1 by the existing rule; log
  promotion_log_20261114T175445Z_COMMIT.json, verified 2/0; re-screen 0 new passes).
- Earlier, **6,416** (2026-11-14): three UI handlers under Rev 1.32/1.34, one class each, Gate 1 by the existing
  rule: `asc::ASPvPScoreboard::Close` 0xFCD200, `asc::ASCharacterLFG::HasRole` 0xFBF630,
  `asc::ASPlayfield::HasDifficultyMode` 0xFDAB50 (log promotion_log_20261114T174415Z_COMMIT.json, verified 3/0;
  re-screen 0 new passes).
- Earlier, **6,413** (2026-11-14): the UI handler `asc::ASSkillWheel::ClaimDeck` 0xF8F840 (Rev 1.32/1.34, Gate 1
  by the existing rule; log promotion_log_20261114T171931Z_COMMIT.json, verified 1/0; re-screen 0 new passes).
- Earlier, **6,412** (2026-11-14): 30 RPC dispatchers (Rev 1.16) unlocked by another player's captures (Queue D; log
  promotion_log_20261114T114543Z_COMMIT.json; details in HISTORY.md "Batch D1-D5 DONE").
- Earlier, **6,382** (2026-11-13): override `CDXUTSlider::UpdateRects` 0xC01BB0 (Rev 1.17; its base
  `CDXUTControl::UpdateRects` was named as a library match on 2026-11-12; found by an all-kinds re-screen; log
  promotion_log_20261113T003046Z_COMMIT.json, verified 1/0).
- Earlier, **6,381** (2026-11-13): the fifth UI handler under Rev 1.32/1.34,
  `asc::ASChat::SetChatInput` 0xBA7B00 (log promotion_log_20261113T001958Z_COMMIT.json, verified 1/0).
- Earlier, **6,380** (2026-11-13): the fourth UI handler under Rev 1.32/1.34,
  `asc::ASTargetingInterface::SetTarget` 0xB9C5F0 (log promotion_log_20261113T000326Z_COMMIT.json, verified 1/0).
- Earlier, **6,379** (2026-11-12): the third UI handler under Rev 1.32/1.34,
  `asc::ASMovementBlocker::ReleaseBlock` 0xF93E60 (log promotion_log_20261112T235345Z_COMMIT.json, verified 1/0).
- Earlier, **6,378** (2026-11-12): folding review batch 4 under SOP Rev 1.35. Quarantined (`QUARANTINED_SHARED_ICF`,
  default name, quarantine note listing every use of the body): 0xE52CA0 `ProtoInventoryGameEntry::SetCachedSize`
  (override evidence; fold ground 1: entry 21 of three code-stored tables without RTTI; log
  fold_quarantine_log_20261112T234019Z_COMMIT.json) and 8 protobuf library names (ground 2, the linker's fold log;
  0x15BF820 and 0x15C6000 also ground 3; log library_quarantine_log_20261112T234042Z_COMMIT.json). Restored: 0x15A2C80
  `std::vector<std::pair<const Descriptor*, int>>::push_back` and 0x15B68E0 `UnknownFieldSetFieldSkipper::SkipMessage`
  (the luabind claims are ruled out by their relocation targets; log library_name_log_20261112T234118Z_COMMIT.json).
  Verified 11/0; Ghidra and the COMMIT logs both count 6,378.
- Earlier, **6,385** (2026-11-12): the second UI handler under Rev 1.32/1.34, `asc::ASResource::GetResourceAmount`
  (log promotion_log_20261112T193109Z_COMMIT.json), after the first, `asc::ASInput::RegisterHotkey`
  (log promotion_log_20261112T191926Z_COMMIT.json), and after the 2 luabind `class_rep` constructors (Rev 1.31 + Rev 1.33
  link-time route; log promotion_log_20261112T185057Z_COMMIT.json); the steps between 6,365 and 6,381 are in
  HISTORY.md's count line. 6,365: 245 RPC handlers (SOP Rev 1.28, owner rule Rev 1.29) on 2026-11-12 (plan promotion_plan_20261112T080348Z.json, log promotion_log_20261112T080704Z_COMMIT.json; all verified). Owner validation after the commit, independent of the RTTI base relation: each vtordisp thunk's this-adjustment lands exactly where the owner expects this (245 of 245); among all candidate base classes only the owner fits for 239, and for the other 6 the tied interface class's own slot leads to a shared empty default (so it does not define the method). Before that: 6,120 after 17 library names (DXUT from the DirectX SDK June 2010 and luabind 0.9.1; log library_name_log_20261112T073613Z_COMMIT.json) and 3 protobuf names withdrawn as folded across libraries (QUARANTINED_SHARED_ICF; log library_quarantine_log_20261112T073840Z_COMMIT.json) on 2026-11-11. Before that: 6,106 after 252 outgoing RPC proxies under the static form of Gate 3 (Rev 1.26) on 2026-11-11 (plan promotion_plan_20261112T031601Z.json, log promotion_log_20261112T032011Z_COMMIT.json; all verified). Before that: 5,854 after 75 more compiled-vtable names (Rev 1.23: the generated MergePartialFromCodedStream parsers) on 2026-11-11 (log promotion_log_20261112T023520Z_COMMIT.json). Before that: 5,779 after 283 compiled-vtable names (Rev 1.23: protobuf message overrides, TinyXML, NVTT and protobuf library slots) on 2026-11-11 (log promotion_log_20261111T234331Z_COMMIT.json); the rule now also refuses a function bound at more than one slot or whose address is stored in data beyond its vtable bindings (possible folded code; 4 held back). Before that: 5,496 after 116 overrides (deleting destructors of derived classes, Rev 1.17) on 2026-11-11 (log promotion_log_20261111T231622Z_COMMIT.json); the override rule now also refuses RTTI stand-in classes. Before that, 5,380: 9 capture-unlocked names on 2026-11-11 (7 proxies, 2 dispatchers from the captures Missing_Persons, Cabal_Types and PVP\Fusang; log promotion_log_20261111T223422Z_COMMIT.json). Before that, 5,371: 861 inlined / tail-jump destructors (SOP Rev 1.20; plan promotion_plan_20261111T213447Z.json, log promotion_log_20261111T213557Z_COMMIT.json) and 98 deleting destructors (log promotion_log_20261111T213924Z_COMMIT.json) on 2026-11-11. Before that, 4,412: 183 deleting destructors on 2026-11-11 (SOP Rev 1.19; plan promotion_plan_20261111T180931Z.json, log promotion_log_20261111T181205Z_COMMIT.json). Before that, 4,229: 181 constructors and destructors on 2026-11-11 (SOP Rev 1.18 as restricted; plan promotion_plan_20261111T174114Z.json, log promotion_log_20261111T174255Z_COMMIT.json). Before that, 4,048: 1 library name withdrawn on 2026-11-11 (0x15D7970, std::locale::facet::facet: it references another class's vtable per the RTTI; libgates.py now counts such a target as disagreeing; log library_quarantine_log_20261111T170237Z_COMMIT.json). Before that, 4,049: 98 library names on 2026-11-11 (NVIDIA Texture Tools 2.0.8, label nvtt_2.0.8; log library_name_log_20261111T164552Z_COMMIT.json). Before that, 3,951: 11 library names on 2026-11-11 (TinyXML 2.6.2 and its std template instantiations, labels tinyxml_2.6.2 / tinyxml_2.6.2_headers; __tzset; log library_name_log_20261111T074504Z_COMMIT.json). Before that, 3,940: 1 more RPC dispatcher on 2026-11-11 (DispatchCharacterSearchResult at 0xe1e5a0; log promotion_log_20261111T072504Z_COMMIT.json). Before that, 3,939: 244 virtual overrides on 2026-11-11 (SOP Rev 1.17: 243 generated protobuf methods and N3EngineClientProject::SetMainDynel; standing validation 263 agree, 0 differ; plan promotion_plan_20261111T054331Z.json, log promotion_log_20261111T060108Z_COMMIT.json). Before that, 3,695: 4 more RPC dispatchers on 2026-11-11 after the 0x40D570 repair (their ret was in a chunk no function owned; plan promotion_plan_20261111T024841Z.json, log promotion_log_20261111T025055Z_COMMIT.json). Before that, 3,691: 76 server-to-client RPC dispatchers on 2026-11-11 under SOP Rev 1.16 (own log string + the router at one case + router reached from slot 3 of the RTTI vtable (offset 0x1c) + name table; every captured frame exact; each code-read; plan promotion_plan_20261111T022708Z.json, log promotion_log_20261111T022836Z_COMMIT.json; all verified). Before that, 3,615: 5 more on 2026-11-11 under Rev 1.7: protobuf 2.4.0a header code and a VC++ 2010 standard-library template instantiated in the generated .pb.cc objects (label protobuf_2.4.0a_headers; plan library_name_plan_20261111T013510Z.json, log library_name_log_20261111T020033Z_COMMIT.json). Before that, 3,610: 142 more on 2026-11-11 under SOP Rev 1.15 (code generated by protoc 2.4.0a from Funcom's 37 .proto files, each reproducing its embedded descriptor byte for byte; recipe tools/pbgen_build.ps1; plan library_name_plan_20261111T012954Z.json, log library_name_log_20261111T013124Z_COMMIT.json; all verified). Before that, 3,468: On 2026-11-11 the library name at 0x108DDD0 (google::protobuf::DescriptorProto_ExtensionRange::Clear) was quarantined as folded code (QUARANTINED_SHARED_ICF: one Clear body bound in 8 vtables of unrelated classes; Rev 1.7 Gate 2 had passed it because libgates.py required only one binding to match; fixed; plan library_quarantine_plan_20261111T012122Z.json, log library_quarantine_log_20261111T012234Z_COMMIT.json). Before that, 3,469: 2 more on 2026-11-11 from the capture Travel\Death_Travel (ClearGhosting, ExecuteChatCommand; promotion_plan_20261111T010317Z.json, log promotion_log_20261111T010652Z_COMMIT.json; verified). Before that, 3,467: 9 more outgoing RPC proxies on 2026-11-11 from the capture Inventory\Inventory_Gear_Bars (gear builds, repair, stack, CancelBuff, SetSelectedTag; promotion_plan_20261111T003841Z.json, log promotion_log_20261111T004049Z_COMMIT.json; all verified). Before that, 3,458: 13 more outgoing RPC proxies on 2026-11-10 from the captures Cabal_Management_boz, ActualSelling and Auction_House_Mail_System (promotion_plan_20261110T234317Z.json, log promotion_log_20261110T234859Z_COMMIT.json; all verified). Before that, 3,445: 39 outgoing RPC proxies promoted on 2026-11-10 from the two cabal captures (promotion_plan_20261110T214605Z.json, log promotion_log_20261110T214716Z_COMMIT.json; all verified). Before that, 3,406: 130 Lua-binding names (LuaApi::<table>::<name>) committed on 2026-11-10 (plan lua_name_plan_20261110T152826Z.json, log lua_name_log_20261110T153540Z_COMMIT.json; all verified). Before that, 3,276: 194 expat names committed on 2026-11-10 (Scaleform's expat 2.0.1, VC++ 2010 /O2 /Oy- /Ob1 /GS; log library_name_log_20261110T150249Z_COMMIT.json; all verified). Before that, 266 more library names committed on 2026-11-10 from the VC++ 2005 builds (119 Scaleform's
  libjpeg copy, 147 libpng 1.2.32; plan `library_name_plan_20261110T144053Z.json`, user COMMIT, log
  `library_name_log_20261110T145023Z_COMMIT.json`). Before them, 2,816: 94 more library names committed on 2026-11-10 under Gate 5 rule B (overloads; plan
  `library_name_plan_20261110T081034Z.json`, user COMMIT, log `library_name_log_20261110T143959Z_COMMIT.json`; 11 replaced
  Function ID names). Before them, 2,722. 318 more library matches committed later on 2026-11-10 (plan
  `library_name_plan_20261110T074012Z.json`, user COMMIT, log `library_name_log_20261110T074312Z_COMMIT.json`): 52 from
  curl's synchronous-resolver build and 266 by incoming confirmation; 56 replaced Function ID names. Before them,
  2,404: 2,329 library matches committed on 2026-11-10 (plan
  `library_name_plan_20261110T071403Z.json`, user COMMIT, log `library_name_log_20261110T071652Z_COMMIT.json`):
  Microsoft runtime 714, protobuf 2.4.0a 676, Lua 5.1.4 511, libcurl 7.19.7 324, libjpeg 6b 69, zlib 1.2.5 35; 576
  of them replaced Function ID names. The other 75 come from the game's own evidence. On 2026-11-10 also 8 `GameCharAgentProxy_t` proxies whose Gate 3 evidence came from the
  Crafting and Kingsmouth captures: RespawnMe, CloseShop, BuyItem, SellItem, TryLootAll, RequestCraftingFeedback,
  MoveShortcut, PassiveAbilityUnequip (plan `promotion_plan_20261110T060146Z.json`, user COMMIT, log
  `promotion_log_20261110T062135Z_COMMIT.json`). Before them, 67; on 2026-11-10 also `GameCharAgentProxy_t::PlayStockphraseAsSubtitle` (plan `promotion_plan_20261110T021556Z.json`, user COMMIT), the first name through the by-value `std::string` rule of Gate 1. Before it, 3 more on 2026-11-10 (plan `promotion_plan_20261110T013648Z.json`, user COMMIT): the proxies
  `GameAgentProxy_t::Authenticate2`, `UniverseAgentProxy_t::InitiateAuthentication` and
  `GameCharAgentProxy_t::RequestAggroStatus`, which had full capture evidence and failed only Gate 5 until method id 0
  pushed from a register could be proven (Process section).
- 14 were promoted earlier on 2026-11-10 (plan `promotion_plan_20261110T001600Z.json`, user COMMIT):
  12 outgoing RPC proxies whose methods first appeared in the capture `Intros\Illuminati` (login, character creation,
  faction introduction) — `PlayerAgentProxy_t::CreateCharacterWithData`, `::RequestSuggestNickname`;
  `GameCharAgentProxy_t::ScryMessageBoxAnswer`, `::AddShortcut`, `::RemoveShortcut`, `::PassiveAbilityEquip`,
  `::EnterPassiveMode`, `::ExitPassiveMode`; `GameCharAgentProjectProxy_t::SetCharacterCreationData`,
  `::SetSurgeryData`; `CSPlayerAgentProxy_t::PvPRequestTimeToStatusUpdate`, `::GetWorldStat` — and two call-graph
  names that pass Gate 1 through the two proofs above: `n3Dynel::GetPos` (0x511CC0) and
  `ScriptFormula_t::EvalAsInt` (0x76B170). The first 49 (promoted 2026-11-09 with `tools/ghidra/plan_promotion.py` and
  `tools/ghidra/commit_promotion.py`, all five gates passed, user COMMIT): the PassBlob readers
  `QuestFullUpdateIIR::ReadSubClass` (0x737F30) and `SimpleCharFullUpdateIIR_t::ReadSubClass` (0x9A9D50), and 30
  outgoing RPC proxies of `PlayerAgentProxy_t`, `UniverseAgentProxy_t`, `GameCharAgentProxy_t`, plus `GameAgentProxy_t::SignalPassBlob` (the client's PassBlob send),
  `GameCharAgentProjectProxy_t` and `CSPlayerAgentProxy_t` (reviews in `tools/ghidra/reviews.tsv`). Each carries the
  SOP Section 5 provenance comment. Ten more were promoted the same day with call-graph evidence (`callgraph` kind, see above): `RaidInterface_c::VerifyRaidMapIntegrity`, `n3Engine::DoExternalInput`, `n3Dynel::OnPlayfieldChange`, `n3Dynel::StopDying`, `ScriptFormula_t::Eval`, `View::UnlinkChild`, `WindowDockView_c::SetGlobalDockName`, `FlashFile::NoError`, `Graphics_n::ParticleEmitter_c::ParticleEmitter_c` and `BCCEmoteScriptCommand_t::CalcNextCommand`.
- **Candidate lists** (`tools/ghidra/*_names.tsv`): about 22,150 candidate names from RTTI, constructor/destructor
  detection, debug strings, UI bindings, source paths and hand tracing. They were applied to the project in bulk
  earlier, which did not meet the rule; on 2026-11-09 all 22,152 were reset to Ghidra's default names
  (`tools/ghidra/plan_name_removal.py`, `tools/ghidra/commit_name_removal.py`; pre-reset snapshot kept locally).
  A fresh scan of the project found 0 user-defined function names afterwards.
- In the removal plan only 6 candidates had all three anchors; 4 of them are placeholder forms (`vf0`).
  The two PassBlob readers among them were the first promoted.
- Not functions, so not covered by the reset: 1,952 stat object labels. Library and import names from Ghidra's own
  analysis (Function ID) are not ours and were not touched.
