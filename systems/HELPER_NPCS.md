# Helper NPCs: characters that are really stage equipment

Some NPCs in the game are not meant to be met. They are there so that something can happen: fire on the ground, a fight between other NPCs, an effect in the air. This page collects what we know about them, in our own words. It is a first version.

The idea came from a player on Discord, who described the walls of fire in Hell Raised and the "Assault Controller" NPCs. We checked what we could in the game's texts and in recorded network traffic.

How to read it: **Seen** means it stands in the game's texts or in the recordings. **Interpretation** means our best explanation, which may be wrong. **Told** means a player said it and we have not confirmed it.

## The walls of fire in Hell Raised

In the fights against the Corroder and the Traumadriver, walls of fire cross the floor. They are made by NPCs (seen).

The NPCs are called "Ruptured Pipeline". The server creates them like any other character, sends them walking orders, and sends the fire as ground effects that belong to them. The effect is called "Helljet".

We looked at four visits to the dungeon, all recorded by another player. Each had exactly three of these NPCs, always with the same three starting places:

| | First | Second | Third |
|---|---|---|---|
| Nearest boss | Corroder | Corroder | Traumadriver |
| Distance to that boss when it appears | 41 | 9 | 37 to 38 |
| Places on its path | 6 | 3 | 2 for each order |
| Distance between two fires | 1.1 to 2.5 | 0.7 to 0.9 | 5.2 |
| Number of the effect | 7037337 | 7037337 | 6546845 |

Distances are in the game's own units, most likely metres. All the fires lie on or close to the path, at most 0.9 away from it.

**What differs between the visits:** the third NPC got orders to walk in two of the four visits. In the other two its orders only named the place where it already stood, and its fire stayed there.

**What the recordings do not show:**

- Whether these NPCs are invisible. The player says so (told). We did not check how they look.
- Whether the Corroder's NPCs walk back again (told). All their orders led the same way, and we saw fire on the first part of the path only.

## Other helpers in the list of NPC names

The game's texts hold 10,168 names of NPCs. 629 of them begin with "XX", and 35 have "invis" in them (seen). Many names with "XX" say that something is a test, unused or to be deleted, so the mark seems to mean "players should not see this name" (interpretation).

A name alone does not show that an NPC is used, or what it does. These sound like helpers:

| Kind | Names |
|---|---|
| Controls something | XX_Assault Controller, XX_ScenarioAssault Controller, XX Spawner, XX HateWipeDetector |
| Unseen, uses abilities or carries effects | XX Invisicaster, XX InvisSpotlight, XX InvisParticleHolder, XX_Effects Holder |
| A thing as an NPC | XX Helicopter, XX FighterJet, XX_Caesar's Toy Plane, XX_Tanker Falls Here |

"XX_Effects Holder" also appeared in one of the four visits to Hell Raised (seen).

According to the player, an "Assault Controller" makes a script run, for example so that helicopters and birds fight in Kaidan (told). The name is in the list, but we have not seen one at work.

## Why build it like this?

In the messages we decoded, a ground effect always comes with a character that it belongs to (seen). So an NPC is a simple way to get moving fire: give it a path, and let it use an ability again and again (interpretation).

## For anyone who builds a server

This part is our advice, not something we read in the client.

- Such an NPC needs no code of its own in the client. A character, a path and a ground effect are enough.
- The server decides when it appears, where it walks and when it uses the ability.

## Still open

- Which NPCs of the list are really used, and where.
- How these NPCs look in the game's data.
- What an "Assault Controller" does.

How abilities and scripts work is on the page about [scripts](SCRIPTS.md). How characters move is on the page about [movement](MOVEMENT.md).
