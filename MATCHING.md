# Matching the compiled code (2026-12-26)

The main goal of the project is decompilation: C++ that we wrote ourselves which, built with the game's compiler and
linker, gives the machine code of the game. Where that cannot be reached, the goal is code that does the same. This page
says how far that is, how it is checked, and what the numbers do not show.

## Kinds of result

| Result | What was compared | Functions |
|---|---|---:|
| Compared one at a time | the instructions, and the places the linker fills in | 28 |
| Same instructions | the instructions; the places the linker fills in only as far as described below | 22,613 of 85,992 |
| of these, calls and data hold too | also where each call goes, and the data that can be compared | 13,214 |
| of these, every place right, all functions called finished too | also the variables and tables the function itself refers to | 11,149 |
| of these, everything they need | the same for every function of ours they call or refer to, to the end | 10,193 |

**The last two rows count byte-for-byte matches**, apart from the addresses the linker fills in. The harder one is the last.
For a variable, only the value it has when the program starts is compared; which variable of the game is meant is not
proven. Of the 13,214, 2,065 are not right in every place: mostly their table of exceptions differs, or they refer to a table
of functions of a stand-in class of ours. For the rest of the 22,613 a call is not proven yet, or the data differs.

The 28 are 20 small functions drawn at random and 8 of the functions they call, among them two of the string functions of
the runtime library. One of the 20 (`0xf3e800`) matches only while a function it calls is a stand-in. Calls among
functions we wrote were checked to go to the right ones; calls to other stand-ins were not.

**Correction (2026-12-26):** this page gave 19,699 functions with the same instructions before. One of them, `0x40b430`, was
counted wrongly: the comparison ended at its catch block, and the code behind it differs from ours. It was in none of the
three stricter rows. The same mending of the comparison is a reason why the numbers rose; see "How it is checked".

## Libraries, counted apart

The client also holds libraries whose source we have. Their functions need no C++ of ours: the library is built with the old
compilers, and its functions are compared with the client's, byte for byte apart from the places the linker fills in (N286).
Libraries we cannot get (Scaleform, FMOD, PhysX, Umbra, CRI Movie, amBX, Substance) are left out.

| | Functions | Bytes |
|---|---:|---:|
| same as a function of a library | 6,253 | 1,166,496 |
| same instructions as our own sources (table above) | 22,613 | 1,414,358 |
| new from libraries compiled as a part of the game, from the game's memory functions and from Microsoft's runtime in pieces (N287 to N308, below) | 2,694 | 354,917 |
| together, without counting twice | 30,202 | 2,884,474 (15.2%) |

**Code matched** is the harder figure, the one on the front page. One rule holds for our own sources and the libraries
(N315, N316, 2026-12-27): every instruction agrees, every call goes to the right function, and all data the function uses are
right. The function called need not be finished itself, but it must be clear which one it is.

| Right in every place | Functions | Bytes |
|---|---:|---:|
| our own sources (N315) | 11,809 | 755,301 |
| libraries compiled as a part of the game (N315) | 633 | 62,891 |
| libraries built from their source or taken from the compiler (N316) | 4,752 | 772,017 |
| right in every place, each counted once | 16,369 | 1,546,254 (8.21% of 18,841,309) |

The first three rows overlap. This rule is a draft: it is to become a part of the project's rule book, after a review.

- **Which function is called:** the client has no names. A call counts when our function is a stand-in named after the address,
  when a library function of exactly that name stands there, when no other function of the client has the same instructions,
  or when all calls and data of the function called are right too, to the end.
- **Data:** imported Windows functions must have the same name; texts, constants and tables the same bytes. Of a variable only
  the value at the start is compared; which variable is meant is not proven. In a library an empty variable counts only when at
  least two functions lead to the same address.
- **Where they come from (N317):** 4,264 functions come from libraries. Of the 12,105 of our own, 4,504 come from templates of
  ours, 1,673 are single functions, and 5,928 are small pieces the compiler makes for exceptions and for the start and end of
  the program. They stand under 2,599 different names. One template may give many functions of the client. **We do not claim
  that our sources are what the developers wrote.** 4,147 of the 16,369 are shorter than 16 bytes, together 37,427 bytes.
- **Controls:** with every call sent to a wrong place, 14 and 13 of 8,446 functions still pass; with every address in the
  libraries moved, 7 of 3,927; with names of ours exchanged, none of 1,060. A first version asked only that the function called
  has the same instructions. It failed: 171 of 9,718 passed, most because of two neighbours that differ in one constant.
- **Other projects:** the tool objdiff, which many use, counts a function when its instructions agree, and in its progress
  reports it does not look at where calls go unless a project asks for it. A stricter setting compares the names. Our rule is
  near that one, and asks more of data. The looser way of counting is nearer to our 15.2%.

**Correction (2026-12-27):** this page gave 14,403 functions and 6.92% before. That figure joined two sets made by different
rules: our own sources by a harder one (every function called had to be finished too), the libraries by a looser one. By the
harder rule for all it would be 15,872 functions and 7.95%.
- **Two kinds of comparison:** the row of our own sources is the looser one, "same instructions".
- **Controls:** of 1,062 functions of Scaleform, PhysX and FMOD none agreed. Where several matched functions refer to one name,
  11,975 of 12,032 references lead to the same address of the client.
- **Bytes** of the first row are counted from first to last byte of a function's parts (total 18,841,309); the last two rows count
  as the table of our own sources does (total 18,931,848).
- **Libraries compiled as a part of the game:** TBB, luabind and TinyXML were compiled together with the game's own code, so the
  linker mixed them. Their sources are compiled into a small test program in the same way. N287 gave 890 functions that no
  other count has (31,595 instructions): 295 by TBB, 257 by luabind, 46 by TinyXML, 82 templates of C++ and Boost, and 210
  others, mostly small destructors of the game's own classes with the same code as one in our test program. In TBB's own part
  of the program, 277 of 292 functions are now reproduced. Equal code does not show where a small function comes from: of
  15,942 functions of Scaleform, PhysX and FMOD, 13 small destructors agree with one of TBB's.
- **TinyXML, second round (N288):** 66 more functions (5,530 instructions): 41 of TinyXML, 23 of the C++ library and 2 others.
  In TinyXML's part of the program, 93 of 107 functions are now reproduced. One thing made most of the difference: the test
  program now also holds a file compiled in the ordinary way, as the client's ready-built libraries are. These 66 need
  stand-ins: some functions of TinyXML and of the C++ library's headers are marked "do not put inline", and the string
  destructor is written out or marked for alignment. The marks stand for choices the linker made over the whole game; they
  are not claimed to be in the game's source. No function of Scaleform, PhysX or FMOD agrees with these builds.
- **luabind and Boost's network library (N289):** 154 more functions (5,332 instructions): 103 of Boost, 41 of luabind, 7 of the
  C++ library and 3 others. This count passed three of its four checks. The fourth wanted eight example functions to agree, and
  one does not: luabind's `cast` at 0xDF3680 has the same instructions in our build, but two of its calls lead to another of the
  game's functions for freeing memory. It is not counted. Nine of the 154 come only from a build with another setting for
  exceptions (`/EHa`); a library has one setting, so for those the cause is not found. Of 15,942 functions of Scaleform, PhysX
  and FMOD, 12 small destructors agree with one of luabind's.
- **Boost's network library, second round (N290):** 85 more functions (4,661 instructions), all of Boost, with all four checks
  passed and no function of Scaleform, PhysX or FMOD agreeing. The cause was found in the client: the function with which this
  library reports an error (0x43A670) makes the error object, takes it down again and returns. It never throws. So the game
  built this library with C++ exceptions switched off and with an error handler of its own that does nothing. In the library's
  main part of the program (0x88F000 to 0x8A9000), 180 of 546 functions are now reproduced.
- **Boost's network library, third round (N291):** 58 more functions (2,928 instructions), all four checks passed; 203 of the 546
  are now reproduced. Two causes were read from the client. First, the test program now uses the library as the client does.
  Second, it now also holds Boost's thread library as a file compiled in the ordinary way, like the ready-built one the game was
  linked with. That library brings its own copies of small time functions; the linker takes those, and they change the code
  of every function that calls them. No header had to be changed for these 58.
- **luabind as the game changed it (N293):** 69 more functions (3,088 instructions), all four checks passed. 59 are luabind's; most
  of these are the small functions through which a Lua script calls a function of the game, spread over the game's own code. They
  match since our build of luabind has the game's own changes: one more virtual function in the class that holds an object for Lua,
  and luabind's own switch for "no exceptions" (`LUABIND_NO_EXCEPTIONS`). The other 10 are containers of the C++ library from files
  built without exceptions. In luabind's own part of the program, 161 of 221 functions are now reproduced.
- **luabind with two settings (N294):** 322 more functions (12,372 instructions), all four checks passed: 314 from luabind, 8 from
  Boost's network library. Half of luabind is templates, and the game's own files bring those into being. So luabind's own files
  have one compiler setting (with C++ exceptions) and the templates have the game's (without). We had used one setting for both.
  Most of the 322 are small functions through which a script calls the game, one per kind of argument and result; our test
  program now registers functions of many kinds. Those kinds are guesses, not read from the client. In luabind's own part of the
  program 178 of 221 functions are now reproduced, among them its two largest open ones, `0xDF7090` and `0xDF3AC0`. For Boost, our test
  program now asks for network addresses in the background, as the client does.
- **More kinds of functions for scripts, and TBB with two settings (N295):** 110 more functions (4,268 instructions), all four checks
  passed: 108 of luabind, 2 of TBB. The test program now goes through pairs of results and arguments one by one; the kinds are ours,
  not read from the client.
- **Kinds read from the client, and one more change of luabind (N296):** 271 more functions (14,638 instructions), all four checks
  passed: 231 of luabind, 31 of Boost, 9 of the C++ library. The client's own type names state which arguments, results,
  constructors and operators the game gives to scripts; the test program now uses those. The game's luabind also asks whether an
  object still exists before it hands it to a function by value or by pointer; the public version does not. For Boost, the
  class of the game that gets the results of the network has a shared (virtual) base class, and a thread is made with
  `make_shared`.
- **The game's memory functions (N300):** 86 more functions (2,367 instructions), all four checks passed. These are not a library: we
  wrote the game's own memory functions (0x882A00 to 0x88A400) after the client's code, and 30 of the 86 stand in that range,
  where 41 of 135 are now reproduced. They are counted here because they are built the same way. 47 of the 86 are one small
  function, the one that deletes an object of a simple class; its code fits many classes of the game, so it says nothing about
  what those classes are. The error handler, `new` and the start of the memory functions call each other in a circle, and
  the test program now has that circle too.
- **Microsoft's runtime library (N308):** 146 more functions (4,096 instructions), all four checks passed. This count compares in
  another way: it takes whole code sections out of the library files that Microsoft shipped with Visual C++ 2010 SP1 and looks for
  them in the client. Many functions of the runtime are cut in pieces by the disassembler (blocks that catch errors, assembler
  code with several entries, such as the decimal functions `pow`, `exp` and `atan`), and the earlier counts could not compare the
  pieces. A section counts only when every name it refers to stands for one address all over the program. None of the 15,942
  functions of Scaleform, PhysX and FMOD is covered. Of the 150 functions of the runtime's area that were open, 18 are left.
- **TBB, 290 of 292 (N307):** 12 more functions (714 instructions), all four checks passed. Three causes. Five functions hold or
  contain a catch block, which the disassembler and our comparison cut at different places; compared as whole stretches, jump
  tables included, they are equal. Two were equal and not compared: one has a plain C name, one ends in an `int3` that only our
  side lost. Five needed two changes of ours that are not shown to be the game's text: TBB's helper that throws errors calls one
  small function per kind of error, and `operator delete` is compiled in the ordinary way. TinyXML was tried again without gain.
- **NVIDIA Texture Tools, complete, and libjpeg (N306):** 66 more functions (10,122 instructions), all five checks passed. Every
  function of the texture tools in the client is now reproduced: 242 in the two stretches where they lie. Two things were
  missing: the setting for fast decimal arithmetic without the library's SSE switches, and the changes that Allegorithmic, the
  makers of Substance, had made in their copy. The big functions that this page's counts had listed as open parts of the texture
  tools are not theirs: they belong to Substance, which we cannot get.
- **xdelta3, complete (N305):** 29 more functions (3,786 instructions), every one that the client has of this library; all five
  checks passed. xdelta3 works out the differences between two versions of a file. It was not compiled with the game: it is an
  object file of the older compiler Visual C++ 2005, like libpng. The author's repository keeps every revision, and only those of
  2 to 14 December 2007 give all the functions. This count also checks the addresses: each name of ours stands for one address in
  the client, and each call between the functions goes to the right one.
- **mhook 2.1 (N304):** 18 more functions (1,615 instructions), all four checks passed. mhook is the small library with which the
  client redirects functions of Windows. It sits right behind TBB in the program, and 18 of its 27 functions there are now
  reproduced (corrected: this page first said 23 functions; four more follow behind). The comparison had passed over its disassembler, because it skipped every function with a plain C name to keep
  Microsoft's C runtime out; mhook's C names are now let in by a list. The first run failed its first check, because the function
  chosen for that check holds no number that could be changed; with another one it passed, and the 18 are the same.
- **luabind's description of classes, and one mark in the string class (N303):** 312 more functions (19,725 instructions), all four
  checks passed, and no function of Scaleform, PhysX or FMOD agrees. 308 are luabind's. In luabind's own part of the program,
  203 of 221 functions are now reproduced. Two causes. First, our test program never asked luabind to describe classes to
  scripts, so the linker had left that part out; the client uses it, and the game's copy has one more function there,
  `class_name`, which the public version lacks. Second, 287 of the 312 match only when one function of the string class
  (`_Tidy`; in one build the destructor too) is marked "do not put inline" in the library's own header. As with the 953
  below, that mark is not in the game's source; why the game's build left these calls out of line is not known.

### Library code by the rule now in force: a draft measurement (2026-12-28)

By the rule book as it stands today (SOP Rev 1.54), 1,094 of the program's 85,992 functions are code matched
(result M4 of the rule book) as library code: 212,951 of 18,931,821 bytes, 1.125 in 100 of the bytes (N606).
This is a draft measurement. It is not an official figure and it is not added to any figure on this page.

**What it counts.** Functions that the counting tool of Rev 1.54 accepted under the rules for library code:
every instruction and byte agrees with a pinned build of the library, apart from the places the linker fills
in; the exact name of the library function is established at that place in the program apart from the
comparison; and every call and every piece of data the function uses is verified.

**By library.** Lua 391; a joint build of Lua and luabind adds 7 (5 small functions of Microsoft's C++
library and 2 of luabind); libcurl 183, expat 149, libpng 108, libjpeg 91, Protocol Buffers 68, NVIDIA
Texture Tools 46, zlib 28, Boost regex 12, TinyXML 10, DXUT 6, TBB 3, Logitech LCD 1. A function can stand under more than one build, so the rows add up to more
than 1,094.

**Why it is so much lower than the 4,752 library functions in the table above.** That row was counted on
2026-12-27 by an older draft rule (N316). There are two causes, and how much each takes was not measured.
First, the rule in force asks more: the exact name must be established at the entry, and every place the
function refers to must be verified. Second, the new count does not hold everything the older one held:
1,046 of the 4,752 are functions of Microsoft's runtime, and no build of that runtime itself has been fixed
for the new comparison yet. The older row has not been counted again by the new rule and is itself a draft.

**The checks the rule asks before a figure is official, and where they stand.** They were run as a trial
over all accepted functions, library code and our own sources together.
- Passed: one byte of each constant changed (K1); all places the linker fills in moved at once (K2); a call
  led to a different function with other instructions (K3a); names exchanged (K5).
- Failed: one reference to data moved (K7): 8 of 380 functions still passed, the limit is 1 in 100. Of the
  380, 260 are library code; none of the 8 is. The failure stands.
- Too few cases to say: tables exchanged (K4), 128 functions where 300 are asked, 124 of them library code;
  a call that is right only because the function called is right to the end (K3b), no case.
- Missing: the check with a wrong source (K8). For library code it cannot be filled today at all: a library
  that is not in the program is turned away at the name, before any later check is reached. For our own
  sources, no outside library is expected to reach the checks of calls, constants and tables in the numbers
  we propose: its functions are turned away earlier, at the instructions. The rule book does not excuse a
  check that was not reached. Together with the failed check (K7) and the checks with too few cases, this
  keeps the figure a draft for now. The rule book was changed on 2026-12-29 (SOP Rev 1.55) so that this
  check can be run for our own sources. It has not been run yet, and the figure stays a draft.

**The total.** 18,931,821 bytes counts every byte once. The older tables on this page were counted another
way and use another total, so their percentages cannot be set beside this one digit for digit.

## What the 22,613 consist of

| | Functions |
|---|---:|
| all | 22,613 |
| of these, five instructions or more | 16,561 |
| of these, not a piece the compiler makes for exceptions | 14,078 |
| match only with a changed library header (see below) | 953 |

- **By size it is much less:** 1,437,471 of 18,931,848 bytes, about 7.6%. Small functions are easy to reproduce and there are
  many of them.
- **3,152 different shapes** give the 22,613. The program holds many copies of the same code with other numbers in it, mostly
  from C++ templates, so one small source file can cover hundreds of functions.
- **Types are partly read from the game.** For the classes that connect a signal to the function that answers it, the
  kinds of arguments and the place of a base class were read from the game before our source was written. That those
  agree shows nothing; that the rest of the code agrees does.
- **The sizes of list and map elements** were read from the game in the same way, for the containers of the C++ library.
- **386 more** come from Microsoft's runtime library alone and are not counted as ours.
- **The 953:** they match only when two functions of the string class in the library's own header are marked "do not put
  inline". That mark is not in the game's source. The game's build left these calls out of line too; why is not known.
- **It is not all Funcom's code.** The count runs over the whole program, including third-party libraries linked into it.
- **No names come from this.** That two functions have the same instructions does not say what the original was called.

## How it is checked

1. The 85,992 functions are sorted by shape: the instructions with every number and address left out. There are 54,815
   shapes; 34,850 functions share a shape with at least one other.
2. A small C++ file is written for one shape, compiled with Visual C++ 2010 SP1 (`cl 16.00.40219.01`) and linked into a
   test program with the flags in [`BUILD_FLAGS.md`](BUILD_FLAGS.md).
3. Each function of the test program is compared with all functions of the game that have its shape, now with the numbers.
   It is refused when a constant differs, when code stands where the other has data, when one address of ours would have to
   stand for two of the game, or when a call goes to another function than the one ours stands for.
4. Controls run every time: a function with a changed constant must be refused, and a program without our sources must
   reproduce none of the examples.

In the last run 23,091 functions had the shape of one of ours, and 92 of them were refused.

Functions are compared whole. Two mistakes hid matches until 2026-12-26: the part of our functions behind a catch block was
cut off, and the filler bytes in front of some loops were missing from the game's side, because the disassembler leaves them
out of its list.

## How calls and data are checked

A call counts as right when our function is named after the address the game calls, or when our function is itself a proven
match of the function called there. This is repeated until nothing changes, so one unproven function also holds back
everything that calls it. Functions of Microsoft's runtime library count as known where a separate comparison with the
library file found them ([`LIBRARY_MATCH.md`](LIBRARY_MATCH.md)); functions of the C++ library count when one of our test
programs reproduces them.

Data counts as right when an imported function has the same name, a constant the same bytes and a text the same text.
Functions that differ there are not counted, even when all instructions agree.

Variables and tables are compared in a second step. A variable is right when the bytes the function reads or writes are the
same at the start of the program, or, when only its address is used, when it lies in memory that starts empty in both. A
table of exceptions is right when its numbers agree and all code it points to is proven; a table of functions when it has as
many entries and each is proven. Class names stored in front of such tables are not compared. The jump tables of a `switch`
are right when they have as many entries and each leads to the same place in the function.

Of the 13,214, 7,218 have five instructions or more and are no piece the compiler makes for exceptions; by size the 13,214 are
825,068 bytes, about 4% of the program. The 11,149 are 724,486 bytes, the 10,193 are 668,119. None of the 953 with the
changed header is among them. 7,156 more functions lack one proven call target only.

## What it showed about the build

- **Functions depend on their callers.** With link-time code generation the compiler chooses registers and stack layout
  for a function together with the functions around it. So a function often matches only when built with what it calls, and
  sometimes only with the right kind of caller.
- **Stack alignment travels.** Functions far below one that aligns its stack to 8 bytes keep that alignment with an
  unused stack slot. A caller with an exception frame gives no such guarantee; the function it calls then aligns itself.
  Code of a ready-built library gives none either: where such a library brings its own copy of a small function, the game's copy
  and the functions that hold it inline align themselves (seen in our builds of Boost's timers, N291).
- **`new` and `delete`** are thin functions (`0x40d550`, `0x40d570`) around the game's own memory functions, and the linker
  puts them inline in some places and not in others.
- **The memory functions and the containers call each other in a loop:** the memory functions call the error handler, the
  handler makes strings and uses containers, and those call the memory functions. Many functions of the C++ library's
  containers match only when our test program has that loop too; without it they differ in one unused stack slot.
- **The size of the program matters:** the old compiler copies less code inline as a program grows, in steps. The same source
  gives the client's form of the functions that insert into a map only when our test program has about 16,000 functions.
- **Unused functions were probably left out by the linker** (`/OPT:REF`). Only with that setting does the compiler put small
  helpers of the C++ library inline as in the game. This is concluded from the code; the file itself does not say it.
- **The Flash library** was built without link-time code generation: its call wrappers with numbers match only without `/GL`
  and without `/arch:SSE2`.
- **Most of the game was probably built without C++ exceptions (N292).** Of 5,880 functions outside the matched libraries that
  clean up a string and call at least five functions, 112 (1.9 %) have an exception frame; in luabind, whose own files fit only with
  exceptions, 7 of 10 that free memory have one. In all, 1,569 of 79,739 functions have such a frame, so some files do use them.
- **Not every file has the same flags.** Some files of the game were built without the stack check (`/GS-`).

## The sources, and what is not here

Our source files are in [`matched/`](matched/README.md), with a list of all matched functions, what we changed in open-source
libraries, and how to build a group. No code of the game is here. Microsoft's compiler, headers and libraries are not here
either; what we changed in three headers is described there.
