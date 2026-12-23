# Shaders and the shader cache

The small programs that run on the graphics card. Which script and which native code uses which
shader is in [`LUA_SHADER_MAP.md`](LUA_SHADER_MAP.md); this page is about where they come from.
Read from the client's code and files on 2026-12-23. Descriptions, not names.

## In short

- **The source code ships with the game.** `Data/prog` holds the shaders as readable HLSL files.
  Nothing has to be decompiled.
- **The client compiles them itself**, with Microsoft's compiler 9.29.952.3111
  (`D3DCompiler_43.dll`, `d3dx11_43.dll`), and keeps the results in cache files.
- **One source gives many shaders.** Flags switch parts of it on and off. The DirectX 11 cache
  holds 76,981 combinations for 75 shader objects; 30,778 of the shaders are different.

## How a shader is made

1. `shaders.xml` and then `shaders.dx11.xml` are read (`0xd73e30`). They name each shader object,
   its source files per stage, and its flags.
2. For a combination of flags the source is run through the preprocessor and compiled with the
   entry point `main` (`0xd729c0`). The options are optimization level 3 and strict mode, or
   the backwards compatible mode when the object is marked `DX9Compatibility`.
   The preprocessor gets these defines (`0xd73990`, `0xdd66f0`):
   - every flag that the list of the stage names, with its value, also when it is 0;
     a flag that the list does not name is not defined;
   - the shader model with the value 1, for example `ps_5_0`;
   - `DX10` with 1, and `DX9_COMPATIBILITY` with 1 or 0 by the mark of the object;
   - in a debug mode also the name of that mode.
3. If the preprocessed text is one that was compiled before, the older result is used again.
   So many combinations share one shader.
4. The result goes into the cache. A cached shader counts only while the hash of its source file
   is still the same (`0xd75cb0`).

## The cache files

They stand in the install folder. The client reads a main file and then a local one, whose
name ends in `.local3`.

| File | Shader model | Combinations | Different shaders |
|---|---|---:|---:|
| `shader.cache` | 3.0 (DirectX 9) | 76,636 | 15,664 |
| `shader.cache.dx10` | 4.0 | 35,520 | 16,299 |
| `shader.cache.dx11` | 5.0 | 76,981 | 30,778 |
| `shader.cache.dx11.local3` (one PC) | 5.0 | 131 | 125 |

Layout, little-endian, read to the last byte in all four files (`0xd75f80`, `0xd75cb0`,
`0xdd6ac0`):

| Part | Content |
|---|---|
| head | u32 (the loader does not use it), `SHCA`, u32 version `0x21` |
| common flags | a flag list |
| objects | u32 count, then per object a name and six stages |
| stage | u32 hash of the source; 0 means that the object has no such stage and nothing follows |
| | a flag list, u32 number of entries |
| entry | 32-byte key, u32 size (at most `0x8000`), the compiled shader |
| name | u32 length, then the letters |
| flag list | u16 count, then per flag a name, u8 first bit, u8 number of bits |

In the key the common flags start at bit 0 and the flags of the stage at bit 32.

## Where the combinations are (DirectX 11)

| Shader object | Combinations | Used for |
|---|---:|---|
| `ModelColorPass` | 51,789 | models, color |
| `ModelDepthPass` | 17,752 | models, depth and normals |
| `WaterPlane` | 2,880 | water |
| `ColorControl` | 2,561 | final color correction |
| `DPP_Light` | 489 | lights |
| `DepthPrePass` | 432 | depth |
| `Postprocess` | 383 | effects on the finished picture |

"Used for" follows the name of the object and its source files. 16 objects have no compiled
shader in this file, among them `RainSnowNEW`, `Lightning` and `ScreenBlood`. Either they are
compiled when needed or they are not used; which of the two is not known.

## Rebuilding them

The shipped sources give the shipped shaders. All 30,778 different shaders of
`shader.cache.dx11` were compiled again on 2026-12-23, and **every one was equal byte for
byte**. They are vertex, hull, domain and pixel shaders; the file holds no others. Where several
combinations of flags share one shader, one of the combinations was compiled.

It takes the `fxc.exe` that ships in `Data/prog` and two steps, as in the client:

1. `fxc /D <flag>=<value> ... /P <text> <source>`, with the defines listed above;
2. `fxc /T <model> /E main /O3 /Gec /Fo <result> <text>`.

For an object without the mark `DX9Compatibility` the client's code asks for strict mode, `/Ges`
in place of `/Gec`. That was not tested: every object with a shader in this file has the mark.
The DirectX 9 and 10 caches and the local file were not rebuilt.

## Other compiled shaders

The program file itself holds 260 finished shaders too, of model 4.0 and 5.0. None of them stands
in the DirectX 10 or 11 cache. Whose they are has not been read.
