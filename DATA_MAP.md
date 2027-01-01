# What the data of the program is made of

A program is more than code. `TheSecretWorldDX11.exe` also holds 4,892,456 bytes of data: texts, tables, pictures and the starting values of its variables. This page says what those bytes are, how many of them we have the same from another source, and what their order tells about Funcom's source files. It is for people who want to rebuild the program byte for byte.

How to read it: the figures were counted by scripts in the program file itself. Only the two data sections `.rdata` and `.data` are counted, and only the part that is stored in the file. Addresses are for the program described in [`BUILD_FINGERPRINT.md`](BUILD_FINGERPRINT.md).

## In short

- **Each byte has a kind, except 3,049 (0.06%).** Those stand in 485 places, most of them with 8 open bytes or fewer.
- **At least 18.9% of the data is the same as in a library or in our own source.** This is a first sum and no official score.
- **The program keeps the functions of one source file together**, in the list of what runs at the start.
- **Variables of one source file also lie together in memory.**
- **So do the functions themselves, in the code, and the functions of one class come from one file.** That gives 8,266 functions a probable source file, about one in ten.
- The program still names 819 source files and 109 header files. [`SOURCE_FILES.md`](SOURCE_FILES.md) lists them all.

## What the bytes are

| Kind | Bytes | Part |
|---|---:|---:|
| Text | 1,224,533 | 25.0% |
| Zeros (see below) | 1,106,501 | 22.6% |
| Names and family trees of classes | 826,834 | 16.9% |
| Addresses of functions, tables and texts | 724,080 | 14.8% |
| Files inside the program: 260 shaders, one picture, 38 descriptions of network messages | 578,290 | 11.8% |
| Numbers and tables that the code reads | 160,588 | 3.3% |
| Tables for handling errors | 122,268 | 2.5% |
| Tables of other kinds, found later: library tables, lists of records, a colour table, a curve, identifiers of Windows | 91,619 | 1.9% |
| Small tables, explained last ([see below](#the-small-tables)) | 34,209 | 0.7% |
| Names of Windows functions that the program uses | 20,485 | 0.4% |
| Still open | 3,049 | 0.06% |

"Numbers and tables that the code reads" is no proof of where each table ends. Of the lists of records (9,446 bytes) we know only the shape, not what they are for.

### The zeros

| What the zeros are | Bytes |
|---|---:|
| Empty places in tables that hold only addresses | 476,832 |
| Variables that start at zero | 231,340 |
| Empty fields in the instruction tables of the library Mhook | 130,362 |
| Part of a small number | 94,891 |
| Zeros behind other data of the same block | 82,042 |
| Filler, so that the next item starts on a round address | 35,794 |
| Empty fields in lists of records | 31,664 |
| Inside library tables | 23,524 |
| End of a section | 52 |

"Variables" and "filler" go by their shape, so some may be in the wrong group.

### The small tables

An earlier version of this page left 37,258 bytes open. Most of them have a kind now. Zeros inside these tables are counted with the zeros above, so the tables themselves are larger than the figures here.

| What they are | Bytes |
|---|---:|
| 250 descriptions of shaders, for the interface library Scaleform | 18,652 |
| Texts of one to three characters | 3,050 |
| Constants written four times in a row, for instructions that work on four numbers at once | 2,389 |
| Rest of the instruction tables of Mhook | 1,714 |
| The same table, copied to three or more places | 1,585 |
| The edges and sides of a box, as numbers of its corners | 1,544 |
| Scaleform's tables of script classes and their methods | 1,090 |
| Records of the Visual C++ compiler: classes, errors that can be caught, guarded code | 1,027 |
| Decimal numbers, such as 0.5 or 160,000 | 997 |
| Tables for pictures and video: a cosine transform, the MPEG-2 weights and the zigzag order | 676 |
| Lists of numbers that go on by the same step or by halves | 242 |
| The fields of a corner of a 3D model: what each is, its type and its place | 228 |
| Two identifiers of Windows, copied into many source files by a header of Boost | 222 |
| Factorials, powers of ten, primes that about double | 211 |
| Angles, color masks and rows of a name with a number | 155 |
| Parameters of FMOD's sound effects | 150 |
| A table that sorts characters into classes, in the form that the tool flex makes | 143 |
| Records of the program file itself: debug data, storage for threads, libraries loaded late | 134 |
| **Together** | **34,209** |

- **The shader descriptions** were checked against the shaders they belong to. Each shader says what size it has and which inputs, constants and textures it uses, and all 250 descriptions agree.
- **The tables of numbers** were worked out again from their formula, or compared with the published table.
- **The fields of a model's corner** must follow each other without a gap, and in the tables counted here they do.
- **The short texts** could be mistaken for small numbers. Of 3,553 short places that the code reads as numbers, 47 (1.3%) look like such a text.
- **Of 5,213 bytes we know only the form, or that they are copies**, not what they are for: the constants written four times, the copied tables, the decimal numbers and the lists with a step.
- **Three more rules failed their tests and are not used.** Their bytes stay open, though some of them look right.

## How much is the same

| Data that is the same to the last byte | Bytes |
|---|---:|
| Tables from libraries | 297,542 |
| A picture from Microsoft's DirectX sample code | 262,272 |
| Shaders of the interface library Scaleform, from our own source | 215,948 |
| The 46 instruction tables of Mhook, compared with its source text | 149,408 |
| **Together** | **925,170 (18.9%)** |

In the library tables, the places that the linker fills in were only checked to be addresses, not to be the right ones. Library pieces under 16 bytes, and texts, are not in the sum. There is no rule yet for what counts as matched data, so the front page still says "not counted yet".

## The start-up list

Before the game begins, the program runs a list of functions that set up its variables. The list stands from `0x16e6ab4` to `0x175f9e8`. The code at `0x110a1fe` walks through it, skips each empty place and calls each address it finds.

- The list has 123,853 places. Only 3,930 hold an address. The other 97% are empty.
- Our guess is that the compiler first kept a place for each start-up task and then emptied most of them while it optimized. That is not shown.

**Does the list keep source files together?** Some functions name their own source file, because an error message in them holds its path. That gave 101 of the 3,930 a source file, without looking at the order.

| Test | Result | In chance order |
|---|---:|---:|
| Neighbours with the same source file | 47 of 100 | about 5, at most 9 in 200 tries |
| Files with two or more functions that stand in one unbroken group | 14 of 19 | not measured |

So the answer is yes, for the files that we could test. Functions without a file that stand between two of the same file probably belong to it too.

## Variables lie together too

The compiler throws the names of variables away. We know where they lie, not what they were called. But their places say something:

- Neighbours in the start-up list have their variables near each other: less than 4,096 bytes apart in 2,785 of 3,209 steps. In chance order it is about 449, and at most 498.
- Variables that are used by functions of one known source file tend to lie beside others of that file: 119 of 935 neighbours. In chance order it is about 13, and at most 24. Pairs that share a function were left out, since they prove nothing.

This gives a second way to find the source file of a start-up function: look at the variables right before and right behind its own. If both belong to one file, the function probably does too. The two ways could be compared for 23 functions, and **22 times they gave the same file**.

Together the two ways give 145 of the 3,930 functions a source file, from 58 files. Three other ways did not help: classes, the variables that classes use, and header files. The first and last gave too few results to test. The second agreed 12 of 12 times but failed the other test we had set beforehand, so it is not used.

### Does it work for all functions?

No. We tried the same with the functions outside the start-up list, and it failed. The bar was set beforehand: at least 80% right.

| The variable is used by | Right |
|---|---:|
| One function | 32 of 42 (76%) |
| 2 or 3 functions | 17 of 45 (38%) |
| 4 or more functions | 55 of 146 (38%) |

Our guess at the reason: many variables are shared between source files. So the place of a variable gives no source file here.

## Functions of one source file lie side by side

The order of the code itself works much better. Outside the start-up list, 2,495 functions name just one source file in a text of their own. They point to 785 different files. Files that more than 40 functions name were left out, since those are helpers that the compiler copied into many places.

- Of 2,494 neighbours among them, 1,506 have the same source file. In chance order it is about 7, and at most 14.
- Then each of these functions was hidden in turn. If the nearest ones before and behind it name the same file, it should belong to that file too:

| Functions between those two | Right |
|---|---:|
| Up to 10 | 823 of 842 (98%) |
| 11 to 50 | 149 of 156 (96%) |
| More than 50 | 16 of 20, not used: it failed another check that we had set beforehand |

With the first two groups, 4,322 more functions get a probable source file.

### One class, one source file

The program keeps tables of the functions of each class. Do the functions of one class come from one file? Again each function that names its file was hidden in turn. This time the others of its class had to tell the file:

| Others in the class that name a file | Right |
|---|---:|
| One | 272 of 282 (96%) |
| Two or more | 163 of 163 (100%) |

This gives 2,174 functions a file, from 442 classes. For 1,064 of them the order of the code had given a file too, and **1,062 times it was the same one**. The two ways use different clues, so that is a good sign for both.

### The map so far

The functions placed by their class can serve as new signposts for the order of the code. With up to 10 functions between two signposts that was right 347 of 354 times (98%). With 11 to 50 it was 14 of 17, and it failed one of the checks we had set beforehand, so it is not used.

| How the function got its source file | Functions |
|---|---:|
| It names the file itself | 2,495 |
| By its class | 2,172 |
| By its place in the code | 3,599 |
| **Together** | **8,266 of 77,451 (10.7%), from 785 files** |

The start-up list is not in this table. 151 places from the first round were taken back, because one of the new signposts stands in between. The two functions where class and place did not agree are left out of the class row.

One weak spot: a function can name a file only because a small helper from that file was copied into it. `variant.cpp` probably looks bigger than it was for that reason.

## Source files and headers

The program names 819 different source files and 109 headers; [`SOURCE_FILES.md`](SOURCE_FILES.md) lists them all. (An earlier version of this page said 811 and 104. That count had missed some names.) Of the headers, 88 stand with their full path in Funcom's own folders. Some examples:

| Header | Our guess at what it is for, from its name |
|---|---|
| `coreptr\ptr.h` | pointers that keep track of memory |
| `corenetwork\iorouter.h` | network traffic |
| `corerpc\endpointmanager.h` | messages between client and server |
| `coresound\soundengine.h` | sound |
| `coreguitoolkit\guimodule.h` | windows and menus |

Only the names are there, not what the files held. A header is named only where an error check in it is used, so there were surely more.

## What we do not know

- What the last 3,049 bytes are. For 2,774 of them we know which functions use the place, but those functions have not been read for it yet.
- The source file of the other 3,785 start-up functions, and of about 69,000 other functions.
- Whether the order of the list is exactly the order in which the linker read the files. To rebuild the program byte for byte we need that order.
- Why 97% of the start-up list is empty.

A source file given here is a conclusion from texts and places, no proof. With this way of building, the compiler may also move code from one file into another.
