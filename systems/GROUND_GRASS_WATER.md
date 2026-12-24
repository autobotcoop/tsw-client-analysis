# How the client draws the ground, the grass and the water

A plain-English description of how the client (`TheSecretWorldDX11.exe`) builds and draws these three things, and what sets their detail, in our own words.

How to read it: a script checked the calls, the numbers and which setting feeds which rule. Some facts about the look come from the shipped shader files. Most of the functions are **partly read**. **Interpretation** means our best explanation, which may be wrong.

## In short

- The **ground** is made of square pieces. Near the camera a piece is replaced by four smaller ones with more detail.
- The **grass** is planted by the client itself, only around the camera, following a map that says how dense it is.
- The **water** is a flat surface with waves added on the graphics card. Its mirror image is a picture drawn separately.

## The ground

**Pieces.** The map is covered by large squares, 512 height points wide (`0xc82a60`). Each can be split into four, and those again, up to three times: 512, 256, 128, 64 (`0xc8ab20`). A complete piece always has 8,192 triangles (`0xc84f40`, `0xc87b00`), whatever its size. So a smaller piece shows finer ground.

**When a square is split.** The client uses one distance, the setting *ground distance*, and doubles it twice (`0xc83270`, `0xc8a2f0`):

| Piece | Is used when the camera is within |
|---|---|
| 64 points wide (the finest) | 1 x the ground distance |
| 128 points wide | 2 x |
| 256 points wide | 4 x |
| 512 points wide | everywhere else |

The distances are counted in height points. How far apart two points are is set by the map. The client looks again after the camera has moved 8 units (`0xc83770`). Pieces that are no longer needed are dropped (`0xc8a120`).

**No gaps.** Where a fine piece meets a coarse one, their edges would not fit. Each piece knows which neighbours it has and uses matching strips of triangles along its edges (`0xc87b00`). Interpretation: this closes the gaps.

**Two kinds of surface.** Only the finest pieces mix up to four materials, with fine bumps, and only if the map is made for it (`0xc88440`). All larger pieces show one ready-made picture (interpretation: a small view of the same ground). With tessellation on, the graphics card can also add real bumps close to the camera.

## The grass

**Planting.** The ground is divided into grass regions. For every spot of 2 x 2 units a map says how dense each kind of grass is. The client turns this into a number *n* and plants *n* x *n* blades there, each moved, turned and sized a little at random (`0xd9d000`, `0xd9c600`). There can be several kinds in one place.

**Distance.** The *grass distance* is the smaller of the setting and the limit of the map, but never less than 10 (`0xc6d8f0`). With R for this distance:

| Distance from the camera | What happens |
|---|---|
| up to R | full grass |
| R to 1.2 x R | the blades fade |
| up to 1.2 x R | regions are planted and drawn |
| up to 4.8 x R | regions are kept in memory, not drawn |
| farther | regions are thrown away (`0xc6df80`) |

**Two kinds of grass.** Normal grass is flat pictures that turn to face the camera. Very near the camera, real little models can take their place (*mesh grass*). At most 25 regions have it at one time. When all places are taken, a nearer region takes the place of the farthest one (`0xd0fe40`).

**Movement.** Wind is a simple wave, worked out on the graphics card. At the highest setting, mesh grass is also calculated like springs: something can push it down, and it swings back. The only thing we found that pushes is a **vehicle** (`VehicleGrassForceEmitter`, `0x791130`).

## The water

**The surface.** A map has one water level with one or more flat rectangles (`0xc64a00`). The client asks the graphics card whether a rectangle can be seen at all. If the answer takes longer than a quarter of a second, the rectangle is skipped at that moment (`0xd0cdc0`).

**The waves.** Several simple waves are added together on the card. At higher settings there is also a computed sea surface of 256 x 256 points (`0xd94b90`), based on a method called FFT that is common for oceans. A ready-made map of 512 x 512 points comes with the water of each game map (`0xcda090`). Interpretation: it calms the waves and places the foam near the shore.

**The mirror image.** This picture is drawn before the water, and only if the camera is above it (`0xcdd360`):

| Setting | What the picture holds |
|---|---|
| 0 | nothing |
| 1 | the background (interpretation: the sky) |
| 2 | the background and the objects; beyond 15 units, small objects are left out |

**Under water.** When the camera is below the surface, the client adds fog, a tint and moving patterns of light instead (`0xce7730`).

## Lava

**What it is.** Lava is not part of the water. It is an ordinary fixed model with a lava [material](MATERIALS.md) on it. When such a model is drawn, the client looks at each of its parts: a part with a lava material goes to the lava shader, a part with a river material to the river shader, all others the usual way (`0xd6e810`, `0xddd800`).

**The look** (from the shipped files `lava.psh` and `lava.vsh`):

- There are two pictures, cold crust and hot melt. A moving pattern decides at each spot how much of each is seen.
- The pattern is made from one channel of the crust picture, read three times at different sizes, or five times with full shading.
- The hot picture is laid over itself twice, at two sizes and two speeds. A bump picture bends both, so the melt seems to flow.
- The surface itself rises and falls: four waves are added to the height of each corner of the model.
- The model's own corner colours steer this. Red keeps the melt visible, green sets how high the waves go, blue makes the spot brighter.

**The numbers.** The material gives the speed, the picture size, the wave height and the bending (`0xcc1780`). The fixed factors in the program are the same as those noted in the shader files.

**Simple shading.** One setting, *lava simple shading*, leaves out the two finest pattern steps, the false depth of the crust, the shine and the glow of the sky. It is on only at the lowest of the five positions.

**Not found:** in the functions we read, lava makes no light of its own and does no harm to the player.

## Rivers

**What it is.** Like lava, a river is not part of the water. It is a part of a fixed model with a river [material](MATERIALS.md) on it (`0xd6e810`). So it can run downhill, which the flat water surface cannot (interpretation).

**It is drawn twice** (`0xd392b0`):

1. **How deep is it?** Right after the sea, the client draws every river once without colours (`0xc17d00`). For each point it notes how far the river bed lies behind the surface.
2. **The colours.** The river is drawn again later, with the see-through things. It uses the depths of the first round.

**The look** (from the shipped files `river.psh` and `river.vsh`):

- **You see the bed through the water.** The picture of the world behind the river is bent by moving bumps, less where the water is shallow.
- **Deep water takes on the river's own colour**, and gets darker. At the very edge the river fades out, so there is no hard shore line.
- **There are two kinds of foam**, thin and thick, mixed from one or two pictures that slide along at different speeds.
- **The surface rises and falls**: four waves are added to the height of each corner of the model.
- **The sun glints on it.** The two shader files read no mirror image, so a river does not show the trees or houses beside it.
- The model's own corner colours steer this: one sets the thick foam, one the thin foam, and two together the height of the waves.

**The numbers.** The material gives the colours, the foam strength, the speeds, the wave length and height and the bending (`0xd36eb0`). The four fixed factors for the sliding foam are the same as those noted in the shader file. The wave height also grows with the size of the model.

**Rain does nothing you can see.** With the setting *rain shading* on (positions 4 and 5) the client gives the river shader the amount of rain and a picture of drops. But the shipped pixel shader never uses either of them.

**Not in the sea's mirror image.** When the client draws the mirror image for the water, it leaves rivers out.

**Not found:** in the functions we read, no setting makes a river simpler or turns it off. A switch for that stands in the program, always on; we found no place that changes it.

## What the sliders do

Each slider has five positions. The choices Low, Medium, High and Ultra are positions 2 to 5.

| Slider | Setting | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| World detail | Ground distance | 48 | 64 | 64 | 72 | 96 |
| | Ground quality | 1 | 2 | 2 | 2 | 2 |
| Vegetation | Grass distance | 0 | 30 | 40 | 80 | 120 |
| | Grass | no | yes | yes | yes | yes |
| | Mesh grass | no | no | no | yes | yes |
| | Mesh grass distance | 0 | 0 | 0 | 30 | 50 |
| | Grass can be pushed | no | no | no | no | yes |
| Effects | Mirror image | 0 | 0 | 1 | 1 | 2 |
| | Computed sea surface | no | no | no | yes | yes |
| | Highlights on the water | no | no | yes | yes | yes |
| | Soft shore line | no | yes | yes | yes | yes |

**Ground quality does nothing here.** The program treats 1 and 2 as the same value (`0xc83cf0`), so all five positions look alike.

Nine more numbers for the ground (`Ground_LowQuality_LodRange0` and so on) stand in the shipped file `Variables.xml`, but their names do not occur in the program. Interpretation: they are leftovers.

## For a modern version of the client

The ground distance and the grass distance are the two numbers that change the picture most. Both rules work with higher values, but the cost in speed and memory was not measured. The limit of 25 mesh grass regions stands in the program itself, not in a file.

## What we do not know

- Where in the game rivers of this kind appear, and how the current moves a swimmer, if it does.
- In which step of the frame lava is drawn, and where in the game it appears.
- How the ground pieces are stored in the game files. When they are loaded is on the page about [loading](WORLD_LOADING.md).
- How the computed sea surface gets its wind and wave height.
- Whether anything other than a vehicle can push the grass.

How the client finds the height of the ground for walking is a different system: [the ground and the walls](COLLISION.md).
