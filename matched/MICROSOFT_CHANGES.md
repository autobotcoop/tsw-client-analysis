# Changes to three headers of the compiler

Some groups were built with a changed copy of a header of Visual C++ 2010 SP1. The headers belong to Microsoft and are not given
out here. To build those groups, copy the header from your own compiler into the group's folder and make the change there. The
file `NOT_GIVEN_OUT.txt` that `unpack.py` writes names the headers a group needs; `groups.json` holds the first eight characters
of the SHA-256 of each changed copy, so you can check yours.

The marks are stand-ins: they repeat a choice the linker made over the whole game, not something known of the game's source.

| Header | SHA-256 begins | Change |
|---|---|---|
| `xstring` | `6f4277ae`, `ee19424d` | line 1985: `_Tidy` is marked `__declspec(noinline)` |
| `xstring` | `496e7b19`, `11fd932f` | line 1985 as above, and line 751: the destructor of `basic_string` is marked `__declspec(noinline)` |
| `xstring` | `32e0d851` | line 1985 as above, and line 753: the destructor frees the memory itself instead of calling `_Tidy` |
| `xstring` | `b3224a78` | line 1985 as above, and in front of line 753: an unused array of 8 characters, aligned to 8, in the destructor |
| `sstream` | `df729eba` | line 339: `_Tidy`, and line 534: the constructor of `basic_ostringstream`, are marked `__declspec(noinline)` |
| `ostream` | `33a3fd82` | line 1002: `operator<<` for a text is marked `__declspec(noinline)` |

Two copies with the same change differ in line ends or spaces only.
