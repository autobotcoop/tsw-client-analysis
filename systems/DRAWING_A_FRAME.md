# How the client draws one frame

A plain-English description of how the client (`TheSecretWorldDX11.exe`) makes one picture, in our own words.

How to read it: every step below stands in the code, in this order. The order was checked by a script that follows the jumps in the machine code. Most of the functions are **partly read**: we know what they call and which shader or source file they name, but not every line. **Interpretation** means our best explanation, which may be wrong.

## Two threads share the work

The **main thread** runs the game. The **render thread** talks to the graphics card.

1. The main thread runs the game for one step (`0x421170`) and collects its drawing orders in a list.
2. At the end of that step (`0xc14c20`) it waits until the render thread has finished the picture before (`0xc145a0`).
3. It shows that finished picture on the screen (`0xc146d0`, `0xc28ad0`) and hands over the new orders.
4. The render thread wakes up (`0xc152c0`) and draws the new picture (`0xc151a0`), while the main thread is already busy with the next step.

So what you see is one step behind what the game has worked out. That is the price for using two processor cores. The client can also work without this overlap; then it shows the picture at the end of the same step.

## Before drawing

`0xc14da0` prepares what will be drawn. Among other things it finds the part of the world the camera stands in, and updates the effects of the surroundings (`EnvironmentEffect.cpp`).

## Drawing the world

`0xc17170` does this, in this order:

| Step | What happens | Where | How we know |
|---|---|---|---|
| 1 | **What can be seen?** The Umbra library is asked which objects are not hidden behind others | `0xd83d20` | `VisibilitySystem.cpp` |
| 2 | **Depth first.** The solid objects are drawn without colours, only to note how far away each point is | `0xd837f0`, `0xd83a80`, `0xd845f0` | `DepthPrepassShader_c` raises the count "DPP" on the client's own statistics screen |
| 3 | The visible objects are gathered in one list | `0xd84340` | the timer "Step Depth Post" |
| 4 | **Shadow maps**: the world seen from the light | `0xd35300`, `0xd31190` | `ShadowmapsPool.cpp`, `DynamicShadowMap.cpp` |
| 5 | **Ambient occlusion**: corners get darker (NVIDIA HBAO+ on the higher settings) | `0xd45dd0` | `ssao.cpp`; see [`SHADERS.md`](../SHADERS.md) |
| 6 | **Lights** are added up for each point of the screen | `0xd43fe0` | `Lighting.cpp`; it raises the count "Deferred" |
| 7 | **Colours**: the objects are drawn a second time, now with their materials and the light of step 6 | `0xc16f70` | `ModelColorPassShader_c` raises the count "StaticPhong" |
| 8 | **Light shafts** | `0xceb520` | shader `Godrays` |
| 9 | Under water: a tint over the picture (interpretation) | `0xce7f70` | it runs only if the camera is below the water |
| 10 | **Marks on surfaces**, a last group | `0xd87bb0` | `Decal.cpp`, shader `DecalDPP` |

If there is a sea in view, its waves are worked out between steps 6 and 7 (`0xd94b90`, shader `FFT`; interpretation).

Drawing depth first saves work: in step 7 the graphics card can skip everything that is hidden (interpretation).

### Inside step 7

1. Reflections in surfaces (`0xc450f0`).
2. Grass (`0xd81b80`, shader `DPP_Grass`).
3. The first part of the list: the solid objects.
4. In between, at the first object that is marked for the second part (`0xc17d70`): marks on surfaces, then the **water** (`0xcdd360`), then the depth of the [rivers](GROUND_GRASS_WATER.md) (`0xc17d00`).
5. The second part of the list. The rivers get their colours here. **Interpretation:** the others are the see-through things, such as glass, smoke and particles. They must come after everything that lies behind them.
6. Some objects one by one (`0xd84c80`). We did not find out which.
7. Fog made of particles, if there is any (`0xc16690`, shader `CompositeParticleFog`).

## Changing the finished picture

Back in `0xc15870`, the world is now one picture. It goes through these steps:

1. **Post-processing**, first round (`0xd68470`): the effects of the list below.
2. **Blood on the screen**, while its timer runs (`0xd68a70`, shader `ScreenBlood`).
3. Smoothing of edges, if one certain kind is chosen (`0xd44080`; interpretation).
4. The client's own simple 2D drawing (`0xcfe670`, `guirenderer.PL.cpp`).
5. Post-processing, second round. With the shipped scripts it has nothing to do.
6. The statistics screen of the developers, if it is on (`0xc0f5e0`).
7. **The interface**: all Flash windows (`0xac4400`, installed by `ScaleformModule.cpp`).

The interface comes last, so blur and colour effects never touch the windows. A switch can put it before step 3 instead; the client starts with it last.

Then the picture waits until the main thread shows it, as described at the top.

### The effects

The program loads `renderscript.lua`, which only loads `rendering_tsw.lua`. There the effects stand in this order:

| Effect | What it does | When it runs |
|---|---|---|
| Movement blur, full and half size | blurs the picture when the camera moves | setting *motion blur* at 2 or 1. All five slider positions set it to 0 |
| Colour table | gives each place its own mood of colours | on |
| Depth of field | near or far things get blurred | off; effects and cutscenes can turn it on (`0x6d22d0`) |
| Radial blur | blurs outward from one point | only while the game asks for it, and only if movement blur is off (`0xd1d740`) |
| Colour control | dark corners, sharpness, film grain, bending of the picture | on |
| Shock wave | bends the picture in a ring | on in the script |
| Debug picture | for the developers | off |

The middle column partly follows the names in the scripts (interpretation).

**Two rounds.** Every effect belongs to the first round unless its script says otherwise (`0xdbb6c0`, `0xdb74e0`). The only script that asks for the second round is `stage_ambx.lua`, and the list does not name it. Interpretation: it was meant for the coloured ambX lamps, which should follow the finished picture.

**Left out.** The stage with bloom and automatic brightness (`stage_hdr`) is loaded, but its place in the list is commented out.

## What we do not know

- Which settings of the colour table belong to which place.
- What exactly the picture from above (`0xd86770`) is for. It is drawn before step 1, looks straight down, and is drawn again when the camera has moved a whole step. The two shaders of the ground read it (`0xd53f50`, `0xde3f80`), the first one only with the setting *rain shading*. Interpretation: it keeps the ground dry under a roof.
- Which objects are the single ones of `0xd84c80`. They are models with a mark of their own (`0xd840c0`, `0xd59e70`); we did not find who sets it.
- How long each step takes. We only read the code; we did not run the game for this.
