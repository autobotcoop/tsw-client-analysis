# Example: "The League of Monster Slayers" (Savage Coast, NPC John Wolf)

Decoded from the user's capture with `tools/timeline.py` and `tools/quest_stages.py`. The user placed the capture markers (`WIRESHARK_MARKER_n`) at quest stages; each one falls 1–3 seconds after the matching server event. Player identifiers are omitted.

- **NPC:** John Wolf = `ID32(50000, 0x24aa62)`
- **Quest:** id **2364** (name: LDB 50300/2364)

| Stage (marker) | Time | Server events |
|---|---|---|
| Talk | 6.5 s | `StartConversation(John Wolf)` → `KnubotOpenChatWindowIIR`, `KnubotAnswerListIIR` (dialogue 50001/18290, 50001/18291), `SendConversationInfo` |
| 1: accepted | 33.4 s | C→S `RM_GetQuestFromQuestgiver(2364)` → feedback `NewMainQuest`, `MainQuestUpdateIIR_c`, `ScryScriptIIR_c`, `QuestFullUpdateIIR` (goals 50304/7875, 10918, 10919) |
| 2 | 173.8 s | cinematic ends; John Wolf's voice line (50000/7847); dialogue closed. Goal 7875 done at 204.4 s (tier 14962) |
| 3 | 205.2 s | goal 10918 done (232.5 s) |
| 4 | 236.2 s | goal 10919 done, then **tier 14962 → 16843** (`QuestIIR_c`, `JournalUpdateIIR` 50303/14962, new goals 10920, 10927, 10928) at 245.2 s |
| 5 | 248.4 s | goals 10920 (382.9 s), 10927 (409.7 s) |
| 6 | 411.2 s | goal 10928, then **tier 16843 → 16844** (goals 10922, 10926, 10929) at 424.8 s; goal 10922 at 533.0 s |
| 7 | 535.1 s | goal 10926 (546.4 s) |
| 8 | 548.8 s | goal 10929, then **tier 16844 → 16845** (goals 10923, 10930) at 570.5 s |
| 9 | 573.9 s | goal 10923 (605.7 s) |
| 10 | 607.4 s | goal 10930, then **tier 16845 → 16846** (goals 10924, 10931, 10932) at 615.0 s |
| 11 | 615.7 s | goals 10924 (629.2 s), 10931 (716.8 s) |
| 12 | 719.5 s | goal 10932, then **tier 16846 → 16847** (goals 10925, 10933) at 735.5 s |
| 13 | 738.2 s | goal 10925 (860.0 s) |
| 14 | 863.3 s | goal 10933, then **mission complete** at 872.3 s: `QuestRewardUpdateIIR`, final `JournalUpdateIIR` listing all six tiers, `QuestCooldownIIR`, `MainQuestUpdateIIR_c`, and the next main-quest goal (tier 20604, goal 18577) |
| 15 | 875.9 s | C→S `QuestRewardSelectionIIR_c` (888.2 s) → token updates, `QuestRewardUpdateIIR` |
| 16 | 888.7 s | end |

The mission has 6 tiers: 14962, 16843, 16844, 16845, 16846 and 16847. Each goal is reported with state 1 and then 3.

## Resolved text (from the extracted LDB)

- Quest 2364: **"[The Savage Coast - Action] The League of Monster Slayers"**
- John Wolf's voice line (50000/7847): **"[Wolf]Hey."**

Goal completions, in order:

| Time | Tier | Goal | Text |
|---|---|---|---|
| 204.4 s | 14962 | 7875 | Find the treehouse |
| 232.5 s | 14962 | 10918 | Enter the treehouse |
| 382.9 s | 16843 | 10920 | Find Dead Man's Canyon |
| 409.7 s | 16843 | 10927 | Poke a dead body |
| 533.0 s | 16844 | 10922 | Find the shortcut |
| 546.4 s | 16844 | 10926 | Go to Devil's Fork |
| 605.7 s | 16845 | 10923 | Go to the Cave of the Sleeping One |
| 629.2 s | 16846 | 10924 | Go to the Black Pool |
| 716.8 s | 16846 | 10931 | Spit into the Black Pool |
| 860.0 s | 16847 | 10925 | Go to the God Cave |

### Full mission structure (from `QuestFullUpdateIIR`, `tools/quest_iir.py`)

Region: **The Savage Coast**, superregion **Solomon Island**. The marker gives x, z, radius and y.

| Tier | Goal | Type | Target | Marker |
|---|---|---|---|---|
| 14962 | Find the treehouse | LocateDistrict | – | 492, 898, r15, y145.6 |
| 14962 | Enter the treehouse | LocateDistrict | – | 492, 898, r10 |
| 14962 | Read the League's initiation ritual | InteractWithObject | League initiation ritual | 492, 898, r5 |
| 16843 | Find Dead Man's Canyon | LocateDistrict | – | 562, 967, r15 |
| 16843 | Poke a dead body | ExternalTrigger | – | same |
| 16843 | Kill the Body | DestroyCharacter | The Body | same |
| 16844 | Find the shortcut | LocateDistrict | – | 411, 990, r35 |
| 16844 | Go to Devil's Fork | LocateDistrict | – | 355, 911, r20 |
| 16844 | Kill the Shadowrunner | DestroyCharacter | The Shadowrunner | same |
| 16845 | Go to the Cave of the Sleeping One | LocateDistrict | – | 290, 1008, r25 |
| 16845 | Pick a black rose | ExternalTrigger | – | 303, 1013, r5 |
| 16846 | Go to the Black Pool | LocateDistrict | – | 204, 985, r15 |
| 16846 | Spit into the Black Pool | ExternalTrigger | – | same |
| 16846 | Kill the Filthy Thing | DestroyCharacter | Filthy Thing | same |
| 16847 | Go to the God Cave | LocateDistrict | – | 252, 785, r15 |
| 16847 | Read the note from the League | InteractWithObject | A note from the league | 252, 785, r5 | The `KnubotAnswerListIIR` body (the dialogue choices) uses its own encoding beyond the few `remoteformat` labels ("Yourself", "John Wolf", "The secret world") and still needs per-class decoding.
