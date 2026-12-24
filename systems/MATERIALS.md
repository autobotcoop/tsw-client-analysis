# What surfaces are made of: materials

A plain-English description of how the client (`TheSecretWorldDX11.exe`) decides what a surface looks like, in our own words.

How to read it: every statement below was read in the code. The names that begin with `g_` stand in the program itself. **Interpretation** means our best explanation, which may be wrong. We only read the code; we did not run the game for this page.

## In short

- A **material** is a list of named values plus a few pictures (textures). Metal, skin and cloth differ in these values.
- There are three kinds in the code: the **general** one, one for **rivers** and one for **lava**.
- One function reads the values (`0xcd1080`) and one makes the material (`0xcd0930`).

## The kinds

The value `g_MaterialID` says which kind it is (`0xcd1080`):

| Text in the file | Kind | Class |
|---|---|---|
| `base` | general | `FMEMaterial_c` |
| `river` | river | `RiverMaterial_c` |
| `lava` | lava | `LavaMaterial_c` |
| `reflectivesurface` | reads values of its own, but the general class is used | `FMEMaterial_c` |

Everything that is neither river nor lava becomes a general material. All three classes build on one shared class, `BaseMaterial_c`.

Older files carry a number instead of a text. A small table turns the old numbers into the new kinds (`0xcd09d0`).

## Where the values come from

There are two ways in, and both end in the same reading function:

1. **With the mesh.** A mesh file holds the description of its own material: a list of textures, then the block of named values (`0xc9e940`, `0xcd2d90`). If the block cannot be read, the client logs "Mesh ... has broken shader description" and gives up on the mesh.
2. **From a table of materials.** Another resource holds entries called "Material", each with a name, its textures and its values (`0xcc8610`). The result is a `MaterialTable`.

River and lava first get built-in starting values. The file then replaces those it names.

## The pictures of a general material

There is room for 16. Each has a switch (for example `g_bNormalMap`); the file's choice of picture is read only if the switch is on (`0xcd1080`). The pictures are then looked up one by one (`0xd48d60`):

| Name in the file | What it is for |
|---|---|
| `g_DiffuseTex`, `g_Diffuse2Tex` | the colour, and a second colour layer |
| `g_NormalTex`, `g_Normal2Tex` | small bumps that only change the light |
| `g_SpecularTex`, `g_Specular2Tex` | how shiny each spot is (the client's own report calls the first one "Gloss") |
| `g_DetailTex` | fine structure for a close look |
| `g_SelfIllumTex` | parts that glow by themselves |
| `g_ParallaxTex` | a height map (the report calls it "Height") |
| `g_TranslucencyTex` | light through or around thin parts (the report calls it "Rimlight") |
| `g_LightmapTex` | light worked out beforehand |
| `g_EnvTex` | a mirror image of the surroundings |
| `g_TintmapTex` | where the tint colours apply |
| `g_Mask2Tex` | a mask for the second layer |
| `g_DisplacementTex`, `g_Displacement2Tex` | real bumps |

The right-hand column is partly **interpretation**: it follows the names. We did not read the shaders for this page.

## The other values

A general material can also say, among other things:

- whether it is see-through, has holes (`g_bAlphaTested`), is seen from both sides, takes light and fog;
- how strong bumps, shine, glow and mirror image are;
- up to six tint colours (`g_Tint1` to `g_Tint6`);
- for four sets of texture positions: shift, repeat and speed. **Interpretation:** the speed makes a picture slide over the surface.

## River and lava

| | River | Lava |
|---|---|---|
| Pictures | two for foam, one for bumps | cold lava, hot lava, bumps for the distortion, bumps for the shine |
| Values of its own | foam strength, depth colour, wave length, distortion | brightness beyond white, height effect, mask, wave length, distortion |
| Where | `0xdbfc30` | `0xdbffe0` |

## How the pictures are loaded

1. The file names a picture by two numbers, kind and number, written as `1010004:123`. River and lava also accept the second number alone and then take kind 1010004, the ordinary texture (`0x922860`).
2. The material asks the texture manager for each one (`0xd49de0`, `0xdbfce0`, `0xdc00c0`).
3. A picture of kind 1010061 is not a stored picture. It is given to the Substance library, with the settings written beside it (`0xd5ce40`). **Interpretation:** the library works the picture out on the player's computer.
4. For each picture the manager keeps notes: where it is seen, how large, and how densely it covers the surface (`0xd20ac0`, `0xd20d10`, `0xd20dd0`). **Interpretation:** this decides how sharp a version is loaded.
5. When the material is thrown away or replaced, each picture is given back. The manager drops it when nobody uses it any more (`0xd1f880`).

**A setting that saves memory.** The height map of a general material is asked for only while the setting `RenderSetting_ParallaxQuality` is on (`0xd48d60`, `0xcb1f50`). With it off, the picture is not loaded at all.

**A switch for the developers.** The debug menu has "Disable TexManager" (`0xc08c90`). While it is on, a general material looks up none of its pictures.

## Changing the material of an object

A mesh keeps one material. To change it, the client copies in the new values, gives the old material back and makes a new one (`0xca1260`). If that fails, the mesh is left without a material.

## What we do not know

- Which shader is chosen for which mix of switches.
- What the drawing code of each frame does with a material. The colour step is on the page [Drawing a frame](DRAWING_A_FRAME.md).
- Where in the game each kind appears.
