# How the client makes particles and effects

A plain-English description of how the client (`TheSecretWorldDX11.exe`) shows smoke, sparks, spell effects and weapon trails, and what limits them, in our own words.

How to read it: a script checked the calls, the numbers and which setting feeds which rule. Some facts about the look come from the shipped shader files. Most of the functions are **partly read**. **Interpretation** means our best explanation, which may be wrong.

## In short

- An **effect package** is a list of things that happen at set times: a sound, an animation, a particle system and so on.
- A **particle system** is one of those things. It holds one or more *emitters*, which are sources that throw out small pictures.
- The processor decides when a particle is born and when it dies. The graphics card works out where it is in between.

## Effect packages

**Who starts one.** The server can send a message that names a package and a character (`EffectPackageIIR`, `0x640730`). If that package already runs on that character, the client uses the running one; if not, it makes a new one. A second message starts an effect at a place on the ground (`GroundEffectIIR_t`, `0x633bc0`). The client also starts packages itself, for example from its scripts.

**What can be in one.** The client knows 20 kinds of entries by name (`0x6b5a00`):

| Group | Kinds |
|---|---|
| Things you see | particle, weapon trails, tracer, moving mesh, text, picture effects over the whole screen, effects of the surroundings |
| Characters | animation, movement |
| Cutscenes | camera path, dialogue camera, dialogue line, target of a dialogue line, state of the cutscene |
| Other | sound, another effect package, scattered effect packages, a script, a "scry" message, a "BCT" event |

The names are the program's own; the groups are ours. We do not know what the last two kinds do.

**Loading first.** A package can wait until its files are loaded. If that takes too long, it starts anyway, without the missing parts (`0x697e20`).

**How many.** One character can hold at most 2,048 packages at a time (`0x5e4da0`). A new one beyond that is not added.

## The life of a particle

1. **Birth.** Each emitter has a rate: so many particles per second, a little random. The client adds up the parts of a second, so no particle is lost at a high frame rate (`0xcd7cc0`).
2. **Path.** The particle gets a starting place, a speed, a pull and a lifetime. These are sent to the graphics card once. From the time that has passed, the card works out the place, the size, the colour and how see-through it is. So a flying particle costs the processor very little.
3. **Drawing.** The card turns each point into a flat picture with four corners.
4. **Death.** When its time is over, the last particle in the list takes its place. The list never has holes.

An effect can also hold small 3D models, flat pictures that lie in the world, and lights (`0xc79240`, `0xc7a3b0`, `0xc7bc00`). Some particles can leave a mark where they hit something.

## What limits them

| Limit | Rule | Where |
|---|---|---|
| Particles per emitter | The effect's own number, but never more than 500. Above 200 the program only writes a warning | `0xcd7250` |
| Density | The setting multiplies both the rate and the highest number. At least one particle is always allowed | `0xcd7cc0` |
| Distance | Up to the particle distance the effect is fully visible. It fades over the next 10 units and is then not drawn. Some effects are marked as exempt | `0xc78750`, `0xc7b030` |
| Out of sight | An effect that was not drawn just now is moved on only about twice a second. Some stop completely until they are seen again | `0xd5f300`, `0xc78ad0` |

**The distance starts at your character**, one unit above its position, not at the camera. In a special view mode another point is used (`0x997630`). Interpretation: that is the free camera of cutscenes.

There is no limit on all particles together that we could find.

## Weapon trails and shockwaves

- A **trail** remembers up to 512 places the weapon has been and draws a coloured band through them (`0xda17c0`).
- A **shockwave** bends the picture behind it. It is not made of particles. An emitter can start one, if the setting is on and it is near enough (`0xc7b320`).

## What the slider does

All of these belong to the slider *Effects*, except the distance, which belongs to *View distance*. The choices Low, Medium, High and Ultra are positions 2 to 5.

| Setting | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| Particle density | 0.5 | 0.7 | 1 | 1 | 1 |
| Particle quality | 0 | 1 | 2 | 2 | 2 |
| Shockwaves | no | no | yes | yes | yes |
| Particle distance | 40 | 60 | 100 | 150 | 200 |

**Particle quality is really a yes or no.** The drawing code only asks if it is 2 (`0xcd9050`). Then smoke fades softly where it touches a wall, instead of showing a hard edge. Between 0 and 1 we found no difference.

## For a modern version of the client

- The two numbers for particles per emitter, 200 and 500, have names in the program (`Rendering_MaxParticleCountSoftCap` and `Rendering_MaxParticleCountHardCap`). It reads them by name, so they may be changeable without changing code. We did not test this.
- Above *Medium*, the slider adds nothing for density, quality and shockwaves. Only the distance still grows.

## What we do not know

- How a particle system is stored in the game files, field by field.
- Which effects are marked as exempt from the distance.
- How the fog made of particles is filled.
- How long a package waits for its files.
- What the "scry" message and the "BCT" event are.
