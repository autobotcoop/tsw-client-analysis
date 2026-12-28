# References

Books, articles, papers and pages consulted for this project. Being listed does not mean that a source supports a result here, and mistakes in how we used one are ours.

How much was read:

- **read**: the whole text, or the whole page;
- **in part**: some sections, or a long page whose rest was only summarized for us;
- **abstract**: only the abstract or summary was read.

Tools and libraries we use or match are credited where they are used: [`LIBRARY_VERSIONS.md`](LIBRARY_VERSIONS.md) and the credits in [`README.md`](README.md). Pages that only turned up in a search, and pages that would not open, are left out. The list was put together on 2026-12-28 from the work log and the record of pages opened; earlier sources may be missing.

## How the compiler worked

| Source | Used for | How much |
|---|---|---|
| Brandon Bray (Microsoft), ["Whole Program Optimization with Visual C++ .NET"](https://web.archive.org/web/20121025133612/http://www.codeproject.com/Articles/1660/Whole-Program-Optimization-with-Visual-C-NET), CodeProject, 10 December 2001 (archived copy) | Names "region based stack double alignment", the root function and the calls below it | read |
| Matt Pietrek, ["Under the Hood: Link-time Code Generation"](https://learn.microsoft.com/en-us/previous-versions/dotnet/articles/bb985904(v=msdn.10)), MSDN Magazine, May 2002 | Link-time code generation, calling conventions | read |
| ["Using the Visual C++ Programming Model and Compiler Optimizations"](https://learn.microsoft.com/en-us/archive/msdn-magazine/2005/january/using-the-visual-c-programming-model-and-compiler-optimizations), MSDN Magazine, January 2005 | Whole program optimization | in part |
| Ten Tzen (Microsoft), [on Visual C++ code generation in Visual Studio 2010](https://devblogs.microsoft.com/cppblog/?p=4203), Visual C++ Team Blog, 2 November 2009 | What changed in the game's compiler version | in part |
| Microsoft, [/LTCG](https://learn.microsoft.com/en-us/cpp/build/reference/ltcg-link-time-code-generation), [older /LTCG page](https://learn.microsoft.com/en-us/previous-versions/xbf3tbeh(v=vs.85)), [/GL](https://learn.microsoft.com/en-us/cpp/build/reference/gl-whole-program-optimization), [warning C4714](https://learn.microsoft.com/en-us/previous-versions/a98sb923(v=vs.85)) | Double alignment, changed calling conventions, reasons against inlining | read |
| Keith D. Cooper and Linda Torczon, *Engineering a Compiler*, 2nd edition, Morgan Kaufmann | Inlining, code placement, register allocation | in part |
| Agner Fog, ["Calling conventions for different C++ compilers and operating systems"](https://www.agner.org/optimize/calling_conventions.pdf) (editions of 2012 and 2015) | Stack alignment, calling conventions | in part |
| Youfeng Wu and James R. Larus, ["Static Branch Frequency and Program Profile Analysis"](https://klasses.cs.uchicago.edu/archive/2017/fall/32001-1/papers/wu-larus-profiling.pdf), 1994 | How a compiler guesses how often loops and calls run | in part |
| [US patent 6,070,010](https://patents.google.com/patent/US6070010A/en) (IBM) | One published way of aligning the stack | in part |
| Geoff Chappell, [options of the compiler's back end](https://geoffchappell.com/studies/msvc/cl/c2/options/index.htm) | Names of undocumented compiler options | read |
| [richprint](https://github.com/dishather/richprint) and [richheader](https://github.com/kirschju/richheader) | Reading which compiler builds made the game's object files | in part |

## Processor and Windows

| Source | Used for | How much |
|---|---|---|
| AMD, *Software Optimization Guide for AMD64 Processors*, publication 25112, revision 3.06, September 2005 | An instruction form at the end of functions | in part |
| Microsoft, [x86 architecture](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture), [direction flag](https://learn.microsoft.com/en-us/cpp/c-runtime-library/direction-flag), [TerminateProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-terminateprocess), [ExitProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-exitprocess) | What a function may rely on, and which calls do not return | read |

## Research papers

| Source | Used for | How much |
|---|---|---|
| Andrea Marcelli and others, ["How Machine Learning Is Solving the Binary Function Similarity Problem"](https://www.usenix.org/conference/usenixsecurity22/presentation/marcelli), USENIX Security 2022 | How such tools are tested, and what the tests leave out | in part |
| Edward J. Schwartz, Cory F. Cohen and others, ["Using Logic Programming to Recover C++ Classes and Methods from Compiled Executables"](https://edmcman.github.io/papers/ccs18.pdf), CCS 2018, and the 2020 [poster on its improvements](https://www.sei.cmu.edu/library/poster-improvements-to-object-oriented-construct-recovery-using-ooanalyzer/) | Whether OOAnalyzer suits this game | in part |
| Andre Pawlowski and others, ["VPS: Excavating High-Level C++ Constructs from Low-Level Binaries to Protect Dynamic Dispatching"](https://arxiv.org/abs/2007.03302), ACSAC 2019 | Finding the targets of virtual calls | in part |
| Lorenzo Binosi and others, ["BINO: Automatic recognition of inline binary functions from template classes"](https://doi.org/10.1016/j.cose.2023.103312), Computers & Security, 2023 | Recognizing inlined library code | abstract |
| Xiaoao Zhu and others, ["Lifting Optimized Binaries to Canonical Compiler IR via Structure-Aware Retrieval and Iterative Verification"](https://aclanthology.org/2026.acl-long.527/), ACL 2026 | Whether optimization can be undone | abstract |

## Other decompilation projects

| Source | Used for | How much |
|---|---|---|
| [halo2-decompiled](https://github.com/kirklandsig/halo2-decompiled) | Matching code built with link-time optimization | in part |
| [th10-decomp](https://github.com/levzzz5154/th10-decomp/blob/main/matching2/reference/whole_program_ltcg.md), notes on whole-program builds | The same, on a smaller game | in part |
| widberg, [wiki page on decompiling FUEL](https://github.com/widberg/fmtk/wiki/Decompilation) | Method, and what counts as a match | in part |
| Maurice Heumann, [on decompiling a game](https://heumann.dev/posts/2026-10-09-game-decompilation/), 9 October 2026 | Guarding the checking tools against shortcuts | in part |
| [decompdecomp](https://github.com/decompteam/decompdecomp/pull/185), a proposal for link-time builds and its review | Mistakes to avoid when checking such builds | in part |
| [decomp.dev](https://decomp.dev/), [objdiff](https://github.com/encounter/objdiff), [dtk-template](https://github.com/encounter/dtk-template), [reccmp](https://github.com/isledecomp/reccmp) with the [LEGO Island project](https://github.com/isledecomp/isle) | How projects define and report progress | in part |
| [decomp-permuter](https://github.com/simonlindholm/decomp-permuter), [cpp_permuter](https://github.com/CriminalRETeam/cpp_permuter), [concord](https://github.com/wakamex/concord) | Searching for a source that gives the same bytes | in part |
| Trail of Bits, ["Devirtualizing C++ with Binary Ninja"](https://blog.trailofbits.com/2017/02/13/devirtualizing-c-with-binary-ninja/), 2017 | Reading virtual calls | in part |

## The game

| Source | Used for | How much |
|---|---|---|
| Ze5, [guide on Steam](https://steamcommunity.com/sharedfiles/filedetails/?id=270921429) | Players' damage formulas, checked against the client and our recordings | in part |
| Articles on the single-server technology and the engine: [Engadget](https://www.engadget.com/2012-07-19-chaos-theory-the-secret-worlds-single-server-tech.html) (2012), [Ten Ton Hammer](https://www.tentonhammer.com/news/martin-bruusgaard-on-single-server-technology-in-the-secret-world.amp), [VideoGamer](https://www.videogamer.com/news/the-secret-worlds-game-engine-detailed/) | Background | read |

## Our own code style

Luciano Ramalho, *Fluent Python*, 2nd edition (O'Reilly, 2022); Herb Sutter and Andrei Alexandrescu, *C++ Coding Standards: 101 Rules, Guidelines, and Best Practices* (Addison-Wesley, 2004). The rules we took from them for our own code are in our own words.
