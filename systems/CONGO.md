# Traces of the Congo

The Congo is not a place you can visit in The Secret World. But the lore, two characters and many files point to it. This page collects what we found. It is for anyone who is curious about where the story might have gone after Tokyo.

How to read it: the texts are the English texts of one installed copy of the game, and the file names come from the game's own list. Both were searched by a script. **Interpretation** means our best explanation, which may be wrong. There are spoilers for the Tokyo story.

## In short

- **No map or place is named after the Congo** in the English texts.
- **120 files** belong to a Congo ape or a "Congo Filth". 101 of them are in the installed game. The other 19 are missing there, but the patch server still had them.
- **The Congo Filth was used in Tokyo.** The second Tokyo map names its props 228 times.
- **The lore ties the Congo to Philip Marquard**, the leader of the Morninglight.

## The story

**A voice in a well.** This is from the Tokyo lore "The Cargo", piece 6:

> There is a dark bend in the Congo. There is a well there. The well runs deep. There is a voice in the well. The voice runs from deep time. A man once heard that voice, and it changed his life. Now, he changes the world.

**The man is Philip Marquard.** The Tokyo lore "The Bomb", piece 11, says who he is:

> Look to the Mother of Monsters. She did not birth every monster she made. Some she sculpted. She sculpted this one from a man she met from out of the Congo. The man who heard the whispers in the well -- murky, muddy, and deep.

It ends with "Do not underestimate Philip Marquard." Interpretation: the Mother of Monsters is Lilith. In a Tokyo scene she says: "I handed Marquard the Morninglight on a platter."

**A cargo ship.** "The Cargo" is about a ship in the harbour of Kaidan whose crew went mad. Piece 1 speaks of a "Nzadi o Nzere protocol" and of going "deeper and deeper into the heart of darkness", and it cries "The horror! The horror!" Interpretation: Nzadi o Nzere is an old name of the Congo river. The rest is from "Heart of Darkness", Joseph Conrad's novel about a journey up that river. So the ship's cargo may have come from the Congo.

**The Templars were there.** Zamira, who trains new Templars, says:

> I just got back from the Congo, me. You wouldn't believe what they've got hiding in that jungle.

**Sol Invictus may be there.** After the mission "The Last Legion", a report about the Roman sun cult says: "I've got some disturbing reports coming out of Congo. So let's assume we haven't seen the last of doric columns."

## The ape

The game's list of creature types has a "Congo Ape" and a "Congo Fungal Filth", a few lines after the Tokyo Spectre and the Jiang Shi. Two creatures are named "XX_Melee Congo Filth Ape". Interpretation: "XX" marks a name that players were not meant to see. Other names with it are "XX test docks monster" and "XX InvisSpotlight".

In the files the animal is called `bondo_ape`. Interpretation: it is named after the Bondo ape, a kind of large chimpanzee from the north of the Congo.

It is a finished creature, not a sketch:

- **Body:** a model with the Filth on it, `bondo_ape_filth.fme`, with skin and fur. An older body without the Filth, and three versions called tier 1, 2 and 3, are among the 19 files that only the patch server had.
- **Movement:** 26 animations. It walks, runs, threatens, charges, rolls and makes the ground shake.
- **Voice:** it borrows the sounds of the zombie hulk.
- **Effects:** a rage, an attack around it, and a shield called `fx_monster_bondo_ape_boss_invincibility_shield`.

Its description also lists a move for AEGIS, the shield system that came with Tokyo, and one called `cinematic_bongo_ape_attack`. Interpretation: the ape was made for the Tokyo chapters, as a boss, and for a cutscene. We did not find out where players meet it. The server decides which creatures appear.

## The Congo Filth

Beside the ape there is a whole set of growths named after the Congo: large, medium and small fungi, clusters, marks on the ground, smoke and spikes.

- There are 18 clusters. The second Tokyo map ("TSW_Tokyo_Part_2_Master_Art", number 3071) names 9 of them, 228 times in all. Interpretation: each time is one cluster that stands on the map.
- Those 9 are exactly the clusters that are in the installed game.
- A test map (number 9999) names 17 clusters once each. Interpretation: it was a shelf for looking at them all.

Interpretation: this is the kind of Filth that reached Tokyo, by the ship or by the bomb. That fits the lore.

## What we did not find

- **A map.** Nothing in the English texts names a map or a place in the Congo.
- **Congo sounds.** 11 sound scripts have "jungle" in the name, but none says Congo. One says El Dorado.
- **A plan.** No file says that the story was to go to the Congo next. That it was is a fair guess from the hints above, not something the files state.
