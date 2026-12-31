# How the maps connect

This page lists the teleports between the maps of The Secret World, and the places where a dead character can come back. It is for players who are curious, and for people who want to build a new client or server.

How to read it: the lists come from the files of the game, read by a script in one installed copy. **Interpretation** means our best explanation, which may be wrong.

- [teleports.csv](teleports.csv): 365 teleports, each with its position and the map it leads to
- [resurrection_points.csv](resurrection_points.csv): 423 places to come back, with their positions

## Teleports

One file (type 1000087) lists 450 teleports. Each has a position on one map and the number of the map it leads to. The file does not say where on the new map you arrive.

Our table has 365 of them. They make 284 different connections. We left out the others because they start or end on a map of the developers, such as a copy for sound work, or on a map without a name.

**Tested** with recordings of the network traffic. In 51 recordings that show a map, players changed maps in 122 different ways, and 66 of these are in the table. To compare, we mixed the same maps at random: then only 23 of 119 were in it. Interpretation: the table is what doors, gates and portals do. Many of the other changes lead to dungeons and PvP maps, which the game can also send you to in other ways.

### The big maps

A name that stands for several maps, such as "The Mithraeum", is listed once here. The CSV file has the number of each map.

| From | To |
|---|---|
| London | Agartha; Albion Ballroom Theatre; Amity House; British Museum of the Occult; Cold Room; Londinium Excavation; London Fight Club; Ockham's Razor; Squatter's Den; Tabula Rasa; The Crucible; The Crusades Club; The Mithraeum |
| New York | Agartha; Brooklyn Fight Club; Co-op City Parking Garage; Illuminati Office; Manhattan Exclusion Zone; New York Sewers; Orochi Office; Seoul; The Modern Prometheus; Warehouse |
| Seoul | Agartha; Dojang; Orochi Office; Seoul Fight Club; Shambala; The Abandoned Asylum |
| Agartha | City of the Sun God; Kaidan; Kaidan Station; Kingsmouth Town; London; New York; Seoul; The Besieged Farmlands; The Blue Mountain; The Carpathian Fangs; The Savage Coast; The Scorched Desert; The Shadowy Forest; The Sunken Library |
| Kingsmouth Town | Agartha; Dr Bannerman's Clinic; Illuminati Cellar; Kingsmouth Sewer; Kingsmouth Sewer Junction; Maintenance Tunnels; Mining Museum Basement; N'gha-Pei the Corpse-Island; The Blue Mountain; The Illuminati Tunnels; The Polaris; The Savage Coast |
| The Savage Coast | Agartha; Atlantic Island Park Shadow; Hell Raised; Illuminati Archives; Illuminati Underground; Innsmouth Academy Basement; Kingsmouth Town; Lair of Darkness; Mancave; Room 13; Safehouse; The Blue Mountain |
| The Blue Mountain | Agartha; Beyond the Sargasso Sea; Blue Ridge Mine; Kingsmouth Town; The Ak'ab Abyss; The Darkness War; The Devore Mansion; The Fog; The Guardian's Cave; The Savage Coast; The Shadow World; Well of Our Forefathers |
| The Scorched Desert | Agartha; Ancient Marya Atheneum; Ancient Tomb; Aten Temple; Butcher shop cellar; City of the Sun God; Date Factory; Hotel Wahid Basement; Old al-Merayah; Sol Glorificus, 329 AD; The Ankh; The Last Train to Cairo; Thinis, 1897 BCE; al-Merayah Tunnels |
| City of the Sun God | Agartha; Beneath Black Pyramid; Hell Fallen; The Black Pyramid; The Howling; The Pinnacle; The Prison; The Scorched Desert |
| The Besieged Farmlands | Agartha; Dutchman's lair; The Facility; The Shadowy Forest; Underground Bunker |
| The Shadowy Forest | Agartha; Dimir Farm Cellar; Dracul's Rest; Hatchet Falls Facility; Hell Eternal; Occulted Crypt; The Abandoned Asylum; The Besieged Farmlands; The Carpathian Fangs; Tomb of the Prince |
| The Carpathian Fangs | Agartha; Dracula's Castle; Dreaming Prison; Emma's Dream; Emma's Dreamscape; The Nursery; The Palace Below; The Shadowy Forest; The Slaughterhouse |
| Kaidan | Agartha; Akiyama Building Parking Garage; Hell; Ibaraki's Lair; Kaidan District Sewers; Kaidan International Hospital; Kaidan Station; Mefisto Security; The AV Suite; The Clubhouse; The Collective Unconscious; The Fear Nothing Foundation; The Orochi Underground; Yasuraka House; Yuichi's Apartment |

72 of the connections have no teleport back in our table. Interpretation: you leave such a place in another way, for example when a mission sends you out.

## Where the dead come back

Each map can have a file with its resurrection points (type 1000090). The files hold 815 points. Our table has the 423 that are on 186 maps of the game.

| Map | Points |
|---|---|
| London | 1 |
| New York | 1 |
| Seoul | 1 |
| Agartha | 1 |
| Kingsmouth Town | 5 |
| The Savage Coast | 9 |
| The Blue Mountain | 7 |
| The Scorched Desert | 9 |
| City of the Sun God | 11 |
| The Besieged Farmlands | 8 |
| The Shadowy Forest | 7 |
| The Carpathian Fangs | 8 |
| Kaidan | 7 |

- **Discoverable:** 310 of the 423 points carry this mark. Interpretation: you have to find such a point before you can use it.
- The game calls the points in the open world anima wells. What happens when a character dies is described in [Death and fast travel](DEATH_AND_TRAVEL.md).

## What we do not know

- Whether a teleport in the file works in the game today. The server decides that.
- Which teleports need a mission, a level or a key.
- Which other ways to travel exist. Missions, dungeons and the server can move a character too.
