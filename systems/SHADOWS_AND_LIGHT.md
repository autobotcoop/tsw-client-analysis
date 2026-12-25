# Shadows, light and mirrors

How the client (`TheSecretWorldDX11.exe`) works out light and shadow, and what limits them, in our own words. The page [Drawing a frame](DRAWING_A_FRAME.md) shows where these steps stand in a picture.

How to read it: most functions here are **partly read**: we know what they decide and which numbers they use, not every line. The shaders, the small programs that run on the graphics card, ship with the game as readable files (see [`SHADERS.md`](../SHADERS.md)); we read those named here in full or in the part that matters. Scripts checked the main statements. **Interpretation** means our best explanation, which may be wrong.

## In short

- There are three separate kinds of shadow: from the **sun** (or moon), from **moving things**, and from **lamps**.
- The sun's shadow is kept from picture to picture, and only small squares of it are drawn new. This is the clever part, and it saves a lot of work.
- On the lowest setting there are no such shadows at all.
- Light is worked out **before** the colours: first how much light reaches each point of the screen, then what the surface does with it.

## How a shadow map works

The client looks at the world from the light and writes down how far the light gets at each point. When it draws the real picture, it compares: is this point farther away than the light got? Then it is in the shadow.

## 1. The sun

The source file is `ASM.cpp`. Interpretation: the letters stand for *adaptive shadow maps*, a known method.

- The map has 4096 x 4096 points, cut into 256 squares of 256 x 256 (`0xd2b7a0`, `0xd2b3e0`).
- Near the camera one square covers a small part of the world, so the shadow is sharp. Far away it covers a large part. A square is split into four when the camera comes near, up to three times (`0xd27e90`).
- **At most one square is drawn new in each picture** (`0xd2bb00`, `0xd2bec0`). The coarse squares come first, and among equals probably the nearest (interpretation). All others stay as they are. After a reset, everything needed is drawn at once.
- A second, simple map covers everything roughly (`RoughShadowMap.cpp`, `0xdcc3c0`). It is used only where the big map has nothing yet (`lpp_sunlight.psh`).

**When the sun moves**, all squares are wrong. So there are two sets (`0xd31aa0`):

| The sun has turned by | What happens |
|---|---|
| up to 5 degrees | nothing |
| 5 to 15 degrees | a new set is begun, at most once a minute |
| more than 15 degrees | a new set is begun at once |

The new set is filled square by square while the old one is still shown. Then the client fades from one to the other within one second. So a shadow does not wander with the sun; it moves on in soft steps.

The sun is never taken to be higher than 80 degrees (`0xd31950`).

## 2. Moving things

The squares above are kept, so a thing that moves would leave its shadow behind. Such things get a map of their own (`DynamicShadowMap.cpp`):

- There is room for **16** at a time (`0xdcd300`). If more ask, the nearest win (interpretation of the number it compares).
- They must be nearer than 70 units and not very small.
- All 16 are packed on sheets of 1024 x 1024 (`0xdccba0`, `0xdcd720`).

We did not read which things carry the mark for this. Interpretation: characters.

## 3. Lamps

Lamps share a pool of maps (`ShadowmapsPool.cpp`, `0xd35300`). The best ones get a map, the others light without a shadow. A map that nobody has used for five minutes is given back.

| Lamp | Size of the map | Where |
|---|---|---|
| shines in one direction | 1024 x 1024 | `0xdf1230` |
| shines all round | 1536 x 1024: six sides of 512 x 512 | `0xdd0760` |

How many lamps of each kind get one depends on the setting: none, 5 or 10 (`0xd34760`).

## From light to picture

This is done for each point of the screen, in this order.

**1. What is there?** The depth pass has already noted three things for each point: how far away it is, which way the surface faces, and two small numbers. One says how shiny it is, the other how far light creeps around it (for skin or leaves, for example; interpretation). Each has only 16 steps.

**2. The sun** (`0xd42750`, `lpp_sunlight.psh`). The more a surface faces the sun, the brighter it gets. The result is multiplied by the shadow:

- The client takes the shadow from the kept squares and the shadow of moving things, and **the darker one counts**. They are not added up.
- While the client fades to a new set, it works out both sets and mixes them.
- In the *full* kind, the edge of a shadow gets softer the farther away the thing is that throws it, as in nature. In the *simple* kind all edges are equally sharp.

**3. The lamps** (`0xd3f9b0`, `dpp_light.psh`). One after the other, each lamp adds its light. It gets weaker with the distance and has a fixed end. Lamps with a map are multiplied by their shadow.

Steps 2 and 3 fill one buffer. For each point it holds the light in red, green and blue, and one number for the shine. **The shine has no colour of its own**, because there is only room for one number. A red lamp gives a surface red light, but its glint has the colour that the material sets.

**4. The surface** (`0xc16f70`, `colp_model.psh`). Now each object is drawn with its [material](MATERIALS.md):

1. Take the light from the buffer.
2. Add the light that comes from everywhere (the sky and the surroundings). It depends only on the direction the surface faces.
3. Multiply both by the dark corners, see below.
4. Multiply by the colour of the material.
5. Add the shine, times the shine colour of the material.
6. Add what glows by itself.
7. Mix in the fog.

Two things here differ from nature. The dark corners also darken direct sunlight, not only the light from everywhere. And they do not darken the shine.

**Things you can see through** cannot use the buffer, because it knows only the nearest solid surface. They get a simpler light, worked out for their corners (interpretation).

## Light shafts

For each point of the screen the client walks from the camera to that point in **96 steps** (`0xceb520`, `godrays.psh`). At each step it asks the map of the sun: light or shadow? The share of steps in the light gives the brightness of the shaft. It uses a coarse part of the map for this. This is a lot of work, and only the slider positions 4 and 5 turn it on.

## Dark corners

Corners and folds get a little darker (*ambient occlusion*, `0xd45dd0`). The setting has the values 0 to 3:

| Value | What happens |
|---|---|
| 0 | off |
| 1 | the client's own way, at half size (`0xd46210`) |
| 2 or 3 | the NVIDIA library HBAO+ (`0xd45e90`). If the graphics card is below the Direct3D 11 level, the client's own way is used |

No slider position gives the value 1.

## Mirrors

A flat mirror, such as still water, needs the world drawn once more, upside down (`0xc450f0`, `0xd0c320`). To save this work, the client first asks the graphics card whether any part of the mirror can be seen (`0xd0cdc0`). It waits for the answer for at most a quarter of a second. If none comes, it writes a line into its log and goes on.

## What the sliders do

From the file `PrefsMap.xml`. The choices Low, Medium, High and Ultra are positions 2 to 5.

| Slider | Setting | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| Lighting | kind of shadows | none | simple | simple | full | full |
| Lighting | lamps with shadows | 0 | 0 | 5 | 5 | 10 |
| Effects | mirrors in water (number) | 0 | 0 | 1 | 1 | 2 |
| Advanced | dark corners (value) | 0 | 0 | 0 | 2 | 3 |
| Advanced | light shafts | off | off | off | on | on |

- The words "simple" and "full" are ours. In the full kind the rough map has twice the size, and an extra map makes the edges softer, see below.
- There is also a setting for the size of the shadow maps, `RenderSetting_ShadowMapResolution`. We found nobody who reads it, so changing it should do nothing.

## For anyone who builds a client

This part is our advice, not something we read in the client.

- The kept squares date from a time when graphics cards were slow. A modern card can draw the sun's shadow new in every picture. This is simpler, and the shadow then moves smoothly with the sun.
- To look like the original, keep the oddities: the darker shadow counts, the shine has no light colour, and dark corners darken the sun too.
- If you keep the squares, you also need the separate maps for moving things.
- Do not wait for the graphics card in the middle of a picture. Use the answer from the picture before.

## Still open

- Which things get a map of their own, and what marks them.
- How the client ranks the lamps when there are too many.
- What the values 1 and 2 change for mirrors in water.
- How exactly the shadows of moving things get into the buffer that the sun's shader reads.
- How the light that comes from everywhere is set for each place.
