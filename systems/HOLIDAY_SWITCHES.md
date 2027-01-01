# Holiday switches

The Secret World used to have events for Halloween, Christmas and its own anniversary. Each has a named switch in the game's data, and the server tells the client the value at every login. This page lists the switches, what we saw the server send, and the missions. It is for anyone who wonders where the events went, or who wants them back on a server of their own.

How to read it: a switch is a **named value**, a name with a number. 0 means off and 1 means on. "In the data" is the value in one installed copy of the game. "Sent" is what the server sent in our recordings. **Interpretation** means our best explanation, which may be wrong.

## In short

- **60 missions** belong to a holiday or event.
- **The switches are still there**, and so are many scripts that check them.
- **Halloween was off on October 31, 2026.** We have a recording from that day.
- **Christmas no longer comes either**, as players know from the game: the holiday events stopped after Funcom ended active development. Our recordings fit that, but none of them is from December.
- **Two switches were on:** the 2013 anniversary and the seasonal token vendor.
- **The server decides.** Changing a value only in your own client should not bring an event back.

This page is about the original game from 2012. Its relaunch, Secret World Legends, is a separate game with its own servers, and it still has such events: a player guide gives [dates for Samhain 2026](https://tswdb.com/events/samhain).

## What the server sends

At login the server sends a list of 139 named values (`OverrideGameTweaks`). They replace the values in the client's own data. We have 42 such lists, and all 42 are the same:

| When | Lists |
|---|---:|
| July 6 to 17, 2025 | 13 |
| October 26 and 31, 2026 | 2 |
| November 2 to 21, 2026 | 26 |
| A recording with an impossible date (2054) | 1 |

The days are in UTC and come from the first data packet of each recording.

## The holidays

| Switch | In the data | Sent |
|---|---:|---:|
| `Seasonal_Halloween` | 0 | 0 |
| `Seasonal_Halloween_SpawnRider` | 0 | 0 |
| `Seasonal_Halloween_RiderRitualExtension` | 0 | not sent |
| `Seasonal_Christmas_2014` | 0 | 0 |
| `Seasonal_Christmas_2016_DisableSnowballs` | 0 | not sent |
| `Seasonal_Krampus_2013` | 0 | 0 |
| `Seasonal_LordofMisrule_2013` | 0 | 0 |
| `Seasonal_FeedingHungerWithFamine` | 0 | 0 |
| `Seasonal_Valentine` | 0 | not sent |
| `Seasonal_Valentine_Vendor` | 0 | 0 |
| `Seasonal_Apocalypse` | 0 | 0 |
| `Seasonal_Mayan_2013` | 0 | not sent |
| `Seasonal_Dressing_Agartha` | 0 | 0 |
| `Seasonal_Agartha_Dungeon` | 0 | 0 |
| `Seasonal_Token_Vendor` | 0 | **1** |
| `SeasonalAchievementsActive` | 0 | 0 |

When a switch is not sent, the client only has the value from its own data. That does not tell us what the server itself uses.

## Anniversaries and other events

| Switch | In the data | Sent |
|---|---:|---:|
| `TSW_Anniversary_2013` | 0 | **1** |
| `TSW_Anniversary_2013_Respawn` | 10,800 | 10,800 |
| `TSW_Anniversary_2013_HPMultiplier` | 1 | 1 |
| `TSW_Anniversary_2014` | 0 | 0 |
| `TSW_Anniversary_2014_Respawn` | 21,600 | 10,800 |
| `TSW_Anniversary_2014_HPMultiplier` | 1 | 1 |
| `TSW_Anniversary_2014_AEGISMultiplier` | 1 | not sent |
| `TSW_Anniversary_2016` | 0 | 0 |
| `TSW_Anniversary_2016_CustodianHPMultiplier` | 1 | 1 |
| `TSW_Anniversary_2016_CustodianHealMultiplier` | 1 | not sent |
| `TSW_Anniversary_2016_GatekeeperHPMultiplier` | 1 | 1 |
| `TSW_GoldGolemEvent_2013` | 0 | 0 |
| `Seasonal_AgarthaFilth` | 0 | 0 |
| `Seasonal_AgarthaFilth_AmbrosiaWorldValue` | 100 | 20 |
| `Seasonal_AgarthaFilth_InstanceWorldValue` | 100 | 1 |
| `Seasonal_AgarthaFilth_BossLife` | 1 | not sent |

**Interpretation:** the two `Respawn` values look like seconds. 10,800 would be three hours and 21,600 six hours.

Three values belong to an "event challenge" and name mission 3945. As dates, the server's start is February 14, 2017, 14:15 UTC, and the end is March 20, 2017, 16:00 UTC. The start in the data is three days later. Nobody has changed them since.

## Bonus weekends

| Switch | In the data | Sent |
|---|---:|---:|
| `Weekend_AP` | 0 | 0 |
| `Weekend_SP` | 0 | 0 |
| `Weekend_AEGIS` | 0 | 0 |
| `Weekend_Aureus` | 0 | 0 |
| `Weekend_BB` | 0 | not sent |

## Two misspelled names

The server also sends two names that are not in the client's data:

| Sent name | Value | The name in the data | Its value as sent |
|---|---:|---|---:|
| `Seaonal_Token_Vendor` | 1 | `Seasonal_Token_Vendor` | 1 |
| `Seasonal_AgarthFilth` | 3 | `Seasonal_AgarthaFilth` | 0 |

**Interpretation:** these look like typing mistakes on the server. Someone may have tried to set the Agartha filth event to 3 and set a name that nothing uses.

## The missions

The makers put a label in front of most mission titles, such as "Seasonal" or "Anniversary". These labels are in the game's data, and players do not see them. 119 titles carry the label of a holiday or event. Many missions have several titles, one for each rank (bronze, silver, gold). Counted once each, they are **60 missions**:

| Event | Missions | Names |
|---|---:|---|
| Halloween (Samhain) | 17 | The Meowling, Crossing the Black Path, The Cat God, The Gypsy's Diary, The Hiker, The Ghost of Jack-o-Lantern, The Rogue Groundskeeper, The Hermit, The Death of Dr. Armitage, The Lantern Man, The Organ Smugglers, The Phantom Email, Spooky Stories of Solomon Island, Return of the Cat God, Revenge of the Cat God, The Broadcast, The Seven Silences |
| Halloween 2016 | 9 | Torment of Orthus, Mephitic Aberration, Phantasmagoria Confluence, Akumu Inugami, Quell the Curse, Lucid Mephitic Aberration, Lucid Phantasmagoria Confluence, Meikaina Akumu Inugami, Lucid Torment of Orthus |
| Christmas 2013 | 2 | Mother of a Season, Feeding Hunger With Famine |
| Christmas 2014 | 1 | The Christmas Conspiracy |
| Apocalypse (End of Days) | 9 | The End of Something, The Nameless Days, Harvesting the Sun, The Final Countdown, Resplendent Wisdom, The Echoing Doom of Solomon Island, The Echoing Doom of Egypt, The Echoing Doom of Transylvania, Echoing Doom |
| Anniversary 2013 | 10 | The Guardian of Earth, The Guardian of Water, The Guardian of Stone, The Guardian of Fire, The Guardian of Sand, The Verdant Guardian, The Guardian of Pestilence, The Guardian of Ice, The Guardian of Strife, The Guardians |
| Anniversary 2014 | 1 | The Patchwork Horror |
| Anniversary 2016 | 1 | The Gatekeeper |
| Golden golem | 1 | The Gilded Rage |
| Filth in Agartha, before Tokyo opened | 7 | The Cleansing Protocol, Enter the Filth, The Cleansing Protocol Phase 2, The Cleansing Protocol Phase 3, Enter The Filth Phase 2, Enter The Filth Phase 3, Enter The Filth Phase 2 Nightmare |
| Time-limited challenges | 2 | Doomboard, Gravity Skates |

- "The Guardians" and "Echoing Doom" are shared titles for the lower ranks of a group, so the number of real fights is a little smaller.
- Five of these missions are checked together with a switch in the script file: The Meowling, Crossing the Black Path, The Cat God and Spooky Stories of Solomon Island with `Seasonal_Halloween`, and The End of Something with `Seasonal_Apocalypse`.
- A mission without such a label is missing here. One example is The Road to Xibalba, which [a guide by players](https://legacy.tswdb.com/missions/seasonal) lists as seasonal. We did not find its title.
- The title of a mission is in the data even when the mission can no longer be started.

## What the switches do

The game's data has one large file of scripts. We counted how often these scripts ask for a switch:

| Switch | Times asked |
|---|---:|
| `Seasonal_Halloween` | 19 |
| `Seasonal_Apocalypse` | 5 |
| `Weekend_AP` | 3 |
| `Weekend_SP` | 3 |
| `Seasonal_Christmas_2014` | 1 |
| `Seasonal_Christmas_2016_DisableSnowballs` | 1 |
| `Seasonal_FeedingHungerWithFamine` | 1 |
| `TSW_Anniversary_2016_CustodianHealMultiplier` | 1 |

Most of these are conditions: something is allowed only while the switch is 1. Many also need an earlier mission to be done. Some scripts also carry a switch as a setting of their own, for Halloween and for Christmas 2014. Those are not in the count.

Other switches, such as `Seasonal_Krampus_2013`, are not asked for in this file. **Interpretation:** they are probably used by scripts that only the server has.

## Switches that close a mission

The server's list also has 37 names that begin with `Disable_`, most of them for one mission each. All 37 were 0, so nothing was closed this way.

## Could the events come back?

- **On the official server**, only Funcom can set the switches.
- **In your own client**, a changed value would at most change what the client checks for itself. Monsters, vendors and missions come from the server.
- **On a server of your own**, the switches are a good starting point. Much of the event content is still in the game's files, but the server's own event scripts are not, so those would have to be written again.

## Still open

- What does the 2013 anniversary switch do today, now that it is on?
- Who runs the scripts that ask for the switches, the server or the client?

See also: [Scripts](SCRIPTS.md), [Events and named values](EVENTS.md), [Loading a world](WORLD_LOADING.md).
