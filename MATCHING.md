# Matching the compiled code (2026-12-26)

The main goal of the project is decompilation: C++ that we wrote ourselves which, built with the game's compiler and
linker, gives the machine code of the game. Where that cannot be reached, the goal is code that does the same. This page
says how far that is, how it is checked, and what the numbers do not show.

## Two kinds of result

| Result | What was compared | Functions |
|---|---|---:|
| Compared one at a time | the instructions, and the places the linker fills in | 28 |
| Reproduced by shape | the instructions; places the linker fills in only as far as described below | 18,156 of 85,992 |

**The second number is not a count of byte-for-byte matches.** A function counts as reproduced when one of our functions
has the same instructions in the same order, and the addresses in it can stand for each other. Two things are not checked
there: what the data at those addresses holds, and which function a call goes to when ours is a stand-in without a known
counterpart in the game.

The 28 are 20 small functions drawn at random and 8 of the functions they call, among them two of the string functions of
the runtime library. One of the 20 (`0xf3e800`) matches only while a function it calls is a stand-in. Calls among functions we wrote were checked to go to the right
ones; calls to other stand-ins were not.

## What the 18,156 consist of

| | Functions |
|---|---:|
| all | 18,156 |
| of these, five instructions or more | 12,369 |
| of these, not a piece the compiler makes for exceptions | 10,860 |
| match only with a changed library header (see below) | 955 |

- **By size it is much less:** 943,860 of 18,931,848 bytes, about 5%. Small functions are easy to reproduce and there are
  many of them.
- **878 different shapes** give the 18,156. The program holds many copies of the same code with other numbers in it, mostly
  from C++ templates, so one small source file can cover hundreds of functions.
- **352 more** come from Microsoft's runtime library alone and are not counted as ours.
- **The 955:** they match only when two functions of the string class in the library's own header are marked "do not put
  inline". That mark is not in the game's source. The game's build left these calls out of line too; why is not known.
- **It is not all Funcom's code.** The count runs over the whole program, including third-party libraries linked into it.
- **No names come from this.** That two functions have the same instructions does not say what the original was called.

## How it is checked

1. The 85,992 functions are sorted by shape: the instructions with every number and address left out. There are 54,813
   shapes; 34,854 functions share a shape with at least one other.
2. A small C++ file is written for one shape, compiled with Visual C++ 2010 SP1 (`cl 16.00.40219.01`) and linked into a
   test program with the flags in [`BUILD_FLAGS.md`](BUILD_FLAGS.md).
3. Each function of the test program is compared with all functions of the game that have its shape, now with the numbers.
   It is refused when a constant differs, when code stands where the other has data, when one address of ours would have to
   stand for two of the game, or when a call goes to another function than the one ours stands for.
4. Controls run every time: a function with a changed constant must be refused, and a program without our sources must
   reproduce none of the examples.

In the last run 18,838 functions had the shape of one of ours, and 330 of them were refused.

## What it showed about the build

- **Functions depend on their callers.** With link-time code generation the compiler chooses registers and stack layout
  for a function together with the functions around it. So a function often matches only when built with what it calls, and
  sometimes only with the right kind of caller.
- **Stack alignment travels.** Functions far below one that aligns its stack to 8 bytes keep that alignment with an
  unused stack slot. A caller with an exception frame gives no such guarantee; the function it calls then aligns itself.
- **`new` and `delete`** are thin functions (`0x40d550`, `0x40d570`) around the game's own memory functions, and the linker
  puts them inline in some places and not in others.
- **The Flash library** was built without link-time code generation: its call wrappers with numbers match only without `/GL`
  and without `/arch:SSE2`.
- **Not every file has the same flags.** Some files of the game were built without the stack check (`/GS-`), and some
  without exceptions.

## What is not here

Our source files for this are not published, nor is any code of the game. The compiler and the libraries belong to
Microsoft and are not here either.
