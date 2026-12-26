# How combat works

A plain-English description of combat in the client (`TheSecretWorldDX11.exe`), in our own words: the combat state, targets, what happens when an ability is used, the checks before it, weapon resources, cooldowns, buffs, and what a hit looks like when its result comes back.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read. **Seen in captures** means that we counted it in our own recordings of the game's network traffic. **Interpretation** means our best explanation, which may be wrong. The short form of the read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## In combat or not

Each player character has a small record with its combat state, a number from 0 to 3.

| State | "Threatened" (`0xb7ef60`, read) | "In combat" (`0xb7ee40`, read) |
|---|---|---|
| 0 | no | no |
| 1 | yes | no |
| 2 | yes | yes |
| 3 | yes | yes |

- **Where it comes from:** a message carries the new state, and the client stores it (`0x63b530`, read).
- **Changing state** (`0x69b990`, read): the client announces each change to the rest of the program, with a different event for each state. It also makes one extra call when the state leaves 0 and another when it returns to 0.
- **One odd rule:** a change from 3 to 2 is ignored.
- **Exceptions:** while a player character has one of three particular buffs, the state is kept at 0 whatever the message says. The client knows them only by fixed numbers: 149771, 3666828 and 4061768 (`0x6870b0`, read). None of the three is in our copy of the game's data, where all powers but one have numbers above 4,490,000. Interpretation: they are leftovers from an earlier time, so a server can probably ignore this rule. That the list searched is the list of active buffs is also an interpretation: the code that starts a buff (`0x67b570`, partly read) tests one of the same numbers.
- **Other characters:** for characters that are not players, a separate message only says "in combat" or "not in combat" (`0xf33f00`, read).

Interpretation: 1 means something has noticed you, and 2 and 3 are two kinds of real combat.

**State 2 and state 3.** Seen in captures: the difference goes with the place. State 2 came on every map where players fought. State 3 came on only 11 maps and never on the 32 other maps that had state 2. The 11 are places for group content: 8 are dungeons and 2 are raids in the game's own list of achievements. The last one, map 5720, is not in that list, but a label inside the map calls it a raid. The game's list has 2 more dungeons (the Manufactory and its second version), which are not in our captures. It is not about fighting other players: 715 of the 716 hits between players fell in state 2. On those 11 maps both states occur. The enemies fought in state 3 were mostly tougher (middle value of their health about 208,000, against 63,000 in state 2), but the two groups overlap. State 3 goes with bosses, but not strictly. The server marks some enemies as bosses, and the client reads that mark (`0xb7f040`, read). We counted each stretch of time that one player spent in state 2 or 3 on the 11 maps, where we know at least one of the enemies. A marked boss was being fought in 409 of 523 stretches in state 3 (78%), and in 85 of 278 in state 2 (31%). The mark alone does not decide it: on the other maps a marked boss was fought in 102 stretches, all in state 2. One map (5170) is different: 76 of its 133 stretches in state 3 had no marked boss. Interpretation: state 3 is for the special fights of dungeons and raids, mostly the fights with bosses. We did not see what makes the server choose it. All the captures with state 3 come from one source, and for about half of the fights in state 2 we do not know the health of the enemy.

The state is used outside combat too: gear cannot be changed in states 2 and 3 (see [How the inventory works](INVENTORY.md)).

## Targets

A character has two targets at the same time: an offensive one (`0xb7f810`, read) and a defensive one (`0xb7f8c0`, read). The interface sets a target with one call (`0xb9c5f0`, read), without saying which of the two it is.

The client picks the right one from what the target is (`0x616880`, read): a friend becomes the defensive target, anyone else the offensive one. So you can fight an enemy while you keep an ally selected. How targets are found is described in [How you choose a target](TARGETING.md).

## Using an ability

1. **The button** (`0xba32a0`, read): if the call names a target, that target is set first. Then the client takes whatever is in that place on the bar and tells it to act.
2. **The ability** (`0x6b1920`, read) hands its number to the part of the character that controls behaviour. Mounts take a separate path.
3. **The control step** (`0x9fa270`, read) looks the ability up, checks what the character is already doing, builds a command for it, and puts it in the character's command queue. Abilities with a certain mark are dropped while another ability is still running. If the ability needs a target and there is none, the client can look for one within a set range.

Interpretation: the command waits its turn there, and the queue also feeds the cast bar.

## How long an ability takes

Three lengths come from the ability's own data:

| Part | Value in the data | Unit |
|---|---|---|
| the cast | 294, "item delay" (`0x6635a0` and `0x9d3f70`, the second partly read) | hundredths of a second |
| the recharge after it | 210, "recharge delay" (`0x9d6f90`, read) | hundredths of a second |
| the wait before the effect lands | 2000562, "projectile delay", plus the distance to the target divided by 2000422, "projectile speed" (`0x9d3b40`, read) | seconds |

- **The character can change these values**, most likely through buffs and gear. The client first looks for a value that replaces the one in the data. If there is none, it adds the fixed changes and then applies the percentage, which is counted in hundredths of a percent (`0x715710` and `0x715920`, read). So 1,000 means 10% more.
- **A late start is made up for.** The time that has already passed is taken off the cast, but never below 0 (`0x606bf0`, partly read).
- **Far targets are hit later.** If the projectile speed is 0, the distance does not matter.

The names are the client's own; why a cast is called an "item delay" is not known.

**What our captures show.** The command for an ability carries its cast length, in hundredths of a second (`activation_time`). In all 27,695 commands of the player it was the value 294 of the ability's data, or 0 when the data has none. In 19,241 of 19,355 real casts, the server's message that the cast is over came after that time, within 0.15 seconds. So we saw no case where buffs or gear changed the length of a cast.

## The checks before an ability

Before an ability starts, the client asks itself whether it is possible (`0x9bdc50`, read). It stops at the first check that fails, and some failures have their own number. All others give -1, and 0 means that the ability is possible:

| Order | Check | Number |
|---|---|---|
| 1 | abilities are not all locked at the moment | 2 |
| 2 | the ability is in the game's data, and the character knows it | -1 |
| 3 | none of the groups the ability belongs to is locked; an ability can belong to up to nine (`0x6748b0`, read) | 6 |
| 4 | the ability's own timer has run out (`0x6670e0`, read); this check can be switched off | 7 |
| 5 | if the target is someone else: it is not protected against this kind of effect for a while (`0x6795b0`, read) | 8 |
| 6 | the ability's own conditions hold for the character and the target | -1 |
| 7 | the target's buffs allow it | 9 |

A target whose game master value has a certain mark cannot be used at all, except by itself. This is checked just before step 5 and gives -1.

Interpretation: this saves a useless request and lets the interface give a quick answer. The server most likely makes its own checks. Step 6 is also where some abilities check their weapon resources (see below).

## Weapon resources

Weapon resources have no counter of their own. **They are buffs**, and the client counts them by looking through a character's buffs (`0x9b5340` and `0x9b5520`, read).

| Number | Name in the client | Where it counts |
|---|---|---|
| 1, 2, 3 | cut, slam, strike | on the character itself, whoever put it there |
| 4, 5, 6 | blood, chaos, elemental | on the character itself, whoever put it there |
| 7, 8, 9 | clip, shell, bullet | on any character, but only if **you** put it there |

- For the first six, one buff carries a number, and that number is the amount.
- For the last three, each amount from 1 to 5 is a separate buff (`0x9b51e0`, read).

Interpretation: the first three belong to the melee weapons, the next three to magic and the last three to guns. That fits the last rule: gun resources build up on the enemy, so two players shooting the same enemy must each see only their own.

### What an ability needs

An ability has no separate number for its cost. The cost is one of the **conditions** in the ability's data, checked in step 6 above (`0x70fc20`, read). One kind of condition says "the number on this buff must be higher than N" (`0x5e2eb0`, read), another says "lower than N" (`0x5e2fc0`, read). They only count: nothing is taken away here.

We looked through the abilities and effects in our copy of the game's data for conditions of the first kind on a weapon resource. 54 have one that decides if they can be used at all:

| Resource | How many | Needed |
|---|---|---|
| cut | 11 | at least 1 |
| slam | 10 | at least 1 |
| strike | 11 | at least 1 |
| chaos | 10 | at least 1 |
| blood | 12 | at least 2, 3 or 5 (four of each) |
| elemental, clip, shell, bullet | none | |

So this check does not stop a player who has no elemental or gun resources. Interpretation: either those abilities can be used without any, or only the server refuses them.

**The effects depend on the amount too.** The same conditions stand on single effects inside an ability, mostly as a pair: "higher than 2" and "lower than 4" together mean exactly 3. Of 382 effects with such a condition, 362 are for exactly one amount, about the same number for each amount from 1 to 5. Some effects for the gun resources ask instead if the target has your buff for a certain amount.

### Builders and spenders

Some abilities build up weapon resources, others spend them. **The server does both, and tells the client with buff messages.** We followed the amounts through 63 captures. All messages about a resource came from the server; the client never sent one.

We compared the amount before a use with the amount at the character's next use:

- **Abilities that need a resource** ended with less of it in 5,894 of 6,444 uses (91%). We did not look at why the others did not.
- **Abilities can be sorted by what happens after them.** 18 times an ability was clearly a builder of one resource, and 34 times a spender of one. An ability that builds two resources counts twice here.
- **The sorting fits the game's data.** All 21 spenders of cut, slam, strike, blood and chaos have the resource as a condition for their use, and no builder has.
- **Gun spenders** (8) have it only as a condition on single effects. **Elemental spenders** (5) do not name it in any condition. So the data we read does not always show that an ability is a spender.

Blood was often spent only in part. The other four that can be needed were mostly used up completely. The next part shows why.

### How much is built or spent

**The amount is in the game's data.** An ability is a list of actions, and some actions give or take a resource. The action can be in the ability itself or in another effect that the ability starts.

| Resources | Building | Spending |
|---|---|---|
| cut, slam, strike, blood, chaos, elemental | action 53108 raises the number on the resource buff | action 53109 lowers it |
| clip, shell, bullet | action 53051, which gives any buff, gives the buff for an amount | no action; the server removes the buff (below) |

We checked this against our captures. Every clear builder leads to an action that gives its resource. Every clear spender of the first six leads to one that takes it. For the first six, one number in the action is the amount:

- **Amount 1:** the number on the buff moved by exactly 1 in 15,709 of 15,717 changes in the expected direction.
- **Amount 5 when building:** the buff went straight to 5, also from 1. So 5 works as the limit.
- **Amount 5 when spending:** everything was taken, however much there was, in all but one of 4,914 cases. It means "up to 5".

Most builders we saw (13 of 15) give 1. All spenders of cut, slam, strike and chaos take up to 5. All spenders of blood and elemental take 1 at a time, but more than once: in 1,790 of 1,859 uses that took some, there were two or more such steps, mostly two. We did not look at what repeats the action.

**Guns are different.** Each of clip, shell and bullet is not one buff with a number but five separate buffs, one for each amount from 1 to 5, which you put on the enemy. A builder takes the buff for the old amount off and puts on the one for the new amount. The captures never show the number on a gun buff changing; the buffs only come and go.

The ability data never says to take a gun buff away. Every ability record that names one either gives it or tests for it; no other ability record holds their numbers. A spender's effects ask which amount the target carries and hit harder for more: the same effect with a larger multiplier for each amount, or an effect run as many times as the amount.

In the captures the server does the taking, all at once:

| Resource | Uses of a spender | What happened to the buff on the target |
|---|---|---|
| clip | 1,670 | removed in one message, every time; the amount went to 0 |
| bullet | 533 | the same |
| shell | 771 | removed in all but one; in 133 uses the target carried 5 again by the end of the same use |

So for guns the rule "a spender takes everything" is in the server, not in the ability data. We did not look at what puts the shell buff back.

**Which weapon is which.** The game's own ability texts name the weapon. For the 50 builders and spenders we sorted from the captures, they agree with the resources we measured: clip is the assault rifle, shell the shotgun, bullet the pistol. Every builder's text but one says it builds, and every spender's text says it consumes. The one without the word "builds" puts pistol resources on all nearby enemies (record `0x69ef0c`).

One builder looked out of place: record `0x69ef01`, sorted under shell, is a pistol ability. It is not a mistake in the game. Its text says it builds a resource for each weapon you have equipped, so with a shotgun as the second weapon it builds shells too. Our sorting puts each ability under one resource only, and this one fell under shell.

## Cooldowns

The client keeps a list of timers for each ability. When it checks one, it removes the timer if its end time has passed; if a timer is still there, the ability is not ready (`0x666a80`, read).

A cooldown is not always for one ability. The names the client gives its interface show several kinds: one ability, a group of abilities, all abilities, and a short shared one after each use. An ability can also change the cooldown of another ability or of a group.

When an ability is used, the client can run the ability's own cooldown effects by itself (`0x9d9380`, read). For a player this happens only if the ability has a certain mark in the game's data, and only for three kinds of effects. For all other abilities this function does nothing.

**The groups are called "spell lines".** An ability can be in up to nine of them. A line can be locked in two ways:

- **The whole line is locked.** The character has a list of locked lines, and every ability in such a line is blocked (`0x6748b0`, read). This is check 3 in the table above.
- **A cooldown is given to a line.** The client has no timer for the line itself. It goes through all abilities the character knows and sets the timer of each one that is in the line (`0x671e10`, read).

**Setting a timer.** A new timer replaces the old one of that ability (`0x666c20`, read). The code for all abilities at once can also be told to only lengthen a timer, or to only shorten it (`0x667230`, read). It can leave out abilities with a certain mark (`0x674940`, read). Its message counts in hundredths of a second, while the message for one ability counts in seconds. We never saw the message for all abilities in our captures.

Seen in captures: shared cooldowns arrive as one message for each ability, not as one for the group. The same four abilities got a cooldown of 10 seconds together 589 times, with the four messages right after each other. In messages of that kind (flags `0x80`), each of the 30 abilities always had the same length.

Seen in captures: the server sends ability cooldowns itself. A message with the ability, a time in seconds and flags (`0x485200`, read) came 8,655 times, in 41 of 63 captures. The most common times were 4, 10, 5 and 25 seconds.

## Buffs

Buffs and debuffs arrive in one kind of message, which does one of three things (`0x636450`, read):

| Number | What happens |
|---|---|
| 0 | a buff is added, with who cast it, how long it lasts and, if it has one, its counter |
| 1 | a buff is removed |
| 2 | the counter or the remaining time changes |

- **Delay is taken off.** The message carries the server's time, so the client can shorten the remaining time if the message was late.
- **Who cast it can matter.** For some buffs the client keeps one per caster, so the same debuff from two players can be there twice. Others are shared, whoever cast them (`0x67b2d0`, read).
- **Cancelling** a buff yourself passes the buff and its caster on to another part of the client (`0xb9fa30`, read), most likely the one that asks the server.

## What a hit looks like

The result of an attack arrives as a message with one entry per attacker and target. The field names come from the client's own message description, and the numbers from the table the client registers for its interface (`0xf4b850`, partly read).

| Part | Values |
|---|---|
| Result | 0 hit, 1 critical hit, 15 heal, 16 critical heal, 18 evade |
| Offensive level | 0 missed, 1 glancing, 2 normal, 3 heavy, 4 overwhelming |
| Defensive level | 0 penetrated, 1 blocked, 2 normal |

An entry also holds the damage and its type, the ability used, whether it was a critical hit and whether it was the killing blow. Separate lists cover damage that was absorbed or passed to someone else, and AEGIS damage.

The client turns each entry into its own form (`0xf30e40`, read). If the attacker is still busy with the ability that the message belongs to, the result goes to that ability. If not, it is used at once.

**The client then changes the target's health itself** (`0x9ce090`, read):

- A hit or critical hit takes the damage off the target's health. One value of the target can set a lowest point, as a share of its maximum health.
- A heal or critical heal adds to it, up to the maximum.
- Damage that was passed to someone else is taken off that character's health.

Interpretation: the amounts and the outcome come with the message, so the server decides them, and the client only does the subtraction. The client also has a damage formula of its own, see [below](#the-damage-formula), but it is not used here.

Seen in captures: the client has to do this subtraction. For characters other than the player, 82% of the hits (196,213 of 238,991) were never followed by a new health value. Where a value did come and the server had also sent regeneration, the old health minus the damage plus the regeneration gave the new value in 575 of 604 cases. Without a regeneration message the values mostly did not fit, and we do not know why yet.

## The damage formula

The client can work out the damage of an ability by itself. Its scripts call this (`0xa34870`), for example for the text of an ability. Nothing happens to anyone; the result is only a number. The amount of a real hit comes from the server.

**1. Rating to efficiency** (`0x9c94b0`, read). `e` is 2.718..., and the numbers are the ones the server sent at every login in our captures:

`efficiency = 1 + 4 × (e^(2 × rating / 2800) − 1) / (e^(2 × rating / 2800) + 1)`

So each further point of rating brings a little less. This curve only runs up to a rating of 5200, where the efficiency is 4.81. **Every point above 5200 adds a fixed 0.0004** (**tested**, by running the function).

**2. Combat power** (`0x9c8b00`, read):

`combat power = weapon power × 0.2 × efficiency`

Weapon power is 375 without a weapon. This is exactly the formula in a [player's guide](https://steamcommunity.com/sharedfiles/filedetails/?id=270921429) for the game: `(375 − 600 / (e^(rating / 1400) + 1)) × (1 + weapon power / 375)`, where "weapon power" is what the weapon adds. The two agree to the last digit up to a rating of 5200 (**tested**). The guide's formula does not have the extra above it.

**3. Damage of an ability** (`0x9ca3c0`, read):

1. Weapon part: `weapon power × 0.2 × weapon share` (the share is 1 at login). There is a separate weapon power for melee, ranged, fire, death and chaos ("jinx") damage.
2. `average = base value of the ability × 1 + weapon part × (1 + the ability's own weapon share)`
3. Times `1 + bonus for the kind of attack + bonus for the damage type`, and times `1 + two bonuses from effects`, both kept with the attacker.
4. Times the efficiency of the rating, and times the length of the attack in seconds.
5. Times a random number from 0.9 to 1.1.
6. Times `1 + a bonus for the direction` (front, left, right, behind), a value of the target.

An ability can be marked to do a fixed amount. Then only the base value, a random part and the direction count.

**Where the numbers of an ability are.** Each hit has an entry of the kind 53257 in the ability's file (type 1000621), with the base value (761), the damage type (794) and the length of the attack in seconds (2000303). An ability can have several such entries with conditions, for example one for each number of weapon resources.

**Tested against real hits.** For abilities with one hit entry and base value 0, a normal hit is about **combat power × length**. In 62 captures we compared 33 such abilities with different sets of gear. The middle of the 110 comparisons we had not looked at before was 0.998 times the rule, and 93 of them lay between 0.75 and 1.35 times. With the lengths dealt out at random only 18 did. The protection of the enemy, bonuses from other effects and changes of gear after the login are not in this comparison. They may explain the rest, but we did not check that.

**Hits in other files.** Many abilities have no hit entry of their own. They start other abilities, and one of those with the same name holds the hits. This is common for abilities that hit an area, a column or several times. Of the 195 weapon abilities we found with hits, 112 work this way.

**Several hit strengths are less certain.** For three abilities with several hit entries we have enough real hits. We compared the middle hit with the range in the file, from 0.75 times the weakest to 1.35 times the strongest. 8 of 12 comparisons were inside. All four misses were one ability, Three Round Burst: up to 1.9 times its strongest entry.

The effects described further below explain these misses. We worked out the full rule for each of its 671 hits, with passives, short bonuses, your multipliers and the wards of the enemy. Sorted by gear and passives they make 8 groups. Without the effects 3 of the 8 lie in the range of the file, with them all 8 do. The file has five strengths, and each asks for a number of rifle resources on the enemy, from 1 to 5. Only the resources that you put there yourself count, not those of other players. The server takes them off the enemy and then reports the hit, so the last one taken off is the one that counted:

| Resources | Hits | Strength in the file | Real strength |
|---:|---:|---:|---:|
| 1 | 8 | 0.433 | 0.413 |
| 2 | 2 | 0.538 | 0.488 |
| 3 | 4 | 0.643 | 0.522 |
| 4 | 11 | 0.750 | 0.724 |
| 5 | 646 | 0.858 | 0.811 |

The real strength is the middle hit divided by everything else in the rule. It rises as the file says, though there are few hits below five resources.

**Passives explain a part.** A passive can raise the damage of a whole group of abilities. It does so with an entry of the kind 53075: the group (the "spell line") is in value 723, the bonus in ten-thousandths in 761. The groups of an ability are its values 128 and 1290 to 1302. The passive Improved Bursts adds 10% to bursts (line 401), and Three Round Burst and Safety Off are bursts.

We compared Safety Off with rifle abilities that are not bursts, in the same captures. Without the passive it hit 0.97 to 1.06 times as hard as they did (11 cases), with it 1.08 to 1.46 times (7 cases). The middle rose by 14%, a little more than the 10% of the passive. So other things add to it at times.

**Short bonuses.** Some passives give you a buff for a short time, and the buff has the same kind of entry (53075). An entry can depend on the counter of the buff. Lethality adds 1.25% per step, up to 12.5% at a counter of 10. No Contest adds 8% while its buff runs. The server reports every buff and counter, so for each hit in the captures we know which bonuses were running. We compared hits of the same ability on the same enemy, at most ten seconds apart:

| Bonus | Hits | Expected rise | Real rise |
|---|---:|---:|---:|
| none (control) | 28,601 | 0% | 0% |
| No Contest | 2,789 | 7.3% | 6.9% |
| Lethality, higher against lower counter | 218 | 10.4% | 16% |

No Contest does what its file says. The 8% are 7.3% here because they are added to a fixed 10% of another passive. Lethality raises damage as well, but by more than its file explains. It builds up during a fight, so other things that build up at the same time may be mixed in; we did not check that. These bonuses are too small to explain hits of 1.5 times the rule and more. The next part does that.

**Effects on you and on the enemy.** Buffs can also change stats, with entries of the kind 53045. Two groups of stats matter for damage, each with one stat for magic, melee and ranged: damage multipliers (`e_DamageMultiplierMagic` and so on) and wards (`e_WardMagic` and so on). This rule fits the captures:

```text
damage = power x length x (1 + bonuses) x (1 + your multipliers) x (1 - wards of the enemy)
```

"Wards of the enemy" are only those from buffs we saw. A negative ward makes the enemy take more damage. Exposed lowers all three wards by 2% per step, down to -20% at a counter of 10. Vulnerable to Ranged and Vulnerable to Magic lower theirs by 20%, Vulnerable to Melee by 25%.

| Effect | Hits | Expected factor | Real factor |
|---|---:|---:|---:|
| Lower wards of the enemy, against hits on the same enemy within ten seconds | 2,040 | 1.17 | 1.16 |
| Gaia Incarnate, against hits without it | 373 | 2.26 | 2.21 |

Gaia Incarnate has two strengths, for two different places (+125% and +650%). We did not read the place and used the first, which fits. Anima Overcharge adds 200%. We had no hits without it to compare with, so we compared its 458 hits with the rule: they are 2.75 times the rule without this factor and 0.91 times with it. Over all hits the middle is 0.89.

Of 31,422 normal hits, 1,266 were at 1.5 times the rule or more. With both factors 185 are left. They have two causes:

- **Effects without an attack type.** Some hits come from an effect, for example damage over time, whose file does not say whether it is ranged, melee or magic. Your multipliers count for these hits too. The 122 such hits with a big multiplier are 2.30 times the rule without it and 0.94 times with it. Vulnerable to Magic also raises the magical ones: hits on the same enemy were 17% harder with it (31 hits). Vulnerable to Ranged and to Melee did not raise them. We had too few hits to say which one raises the physical ones.
- **PvP.** 51 hits were made while Equal Footing was running, a buff that scales you in PvP. They are about 3.6 times what the gear gives. The character wore weak gear, so this number is not a general one. The server does not send the scaled combat power. Another PvP buff, High Powered Weaponry, lowers the length of some attacks (spell line 133) to 0.65 in its file. In the captures these hits are 0.64 times the others.

Outside PvP one single hit is left at 1.5 times the rule or more.

**Which passives are equipped** is in the login message (`FullPlayerCharacterIIR`), in the list of owned abilities. The first number after an ability is its slot, or 0xFFFFFFFF when it is not equipped. Slots 0 to 7 occur in our captures; 7 is rare.

**4. Chances** (`0x9c8c00`, read) use the same curve, shown on the character sheet:

| Chance | Without rating | Rating can add up to | Curve number |
|---|---:|---:|---:|
| Critical hit | 5% | 50% | 1575 |
| Evade | 5% | 25% | 1400 |

`chance = first + second × (e^(2 × rating / number) − 1) / (e^(2 × rating / number) + 1)`

**5. Protection** (`0x9ca060`, read):

`part stopped = least + (most − least) × protection / (protection + 1500)`

| Hit | Least | Most |
|---|---:|---:|
| normal | not sent, so 0 | 70% |
| blocked | 30% | 82.5% |
| penetrating | −50% (it does more) | 63.75% |

Healing works like damage, with its own values (`0x9cb300`, read).

**Does the server use the same formula?** Partly checked, in 62 captures:

- **The random part fits.** For the same attacker, ability and target within 2 seconds, the greatest hit is seldom more than 1.22 times the smallest, which is what 0.9 to 1.1 gives: 424 groups lie just below that edge and 42 just above it. For critical hits there were too few groups to say.
- **Blocked hits fit.** They did 0.70 of a normal hit (middle of 1,708), and the formula gives 0.70 against a target without protection. We compared this only after seeing the number.
- **Penetrating hits fit, once you count an effect named Breaching.** All together they did 1.61 of a normal hit, and the formula gives at most 1.5. But Breaching lowers the "least" value of the target, for 7 seconds, by 0.08, 0.16 or 0.24. We wrote down what that should give, and then split the hits by it:

| On the target | The formula gives, without protection | Seen (middle) | Hits |
|---|---:|---:|---:|
| no Breaching | 1.50 | 1.48 | 2,903 |
| Breaching, 0.16 | 1.66 | 1.66 | 707 |
| Breaching, 0.24 | 1.74 | 1.73 | 2,346 |

  Abilities with a penetration bonus of their own are left out here. Protection of the target makes the numbers a little smaller. Blocked hits do not change with Breaching, as expected.
- **Glancing hits do about 0.4 of a normal hit**, and this is a multiplier of its own on top of the others. We foretold the two numbers for hits that glance and penetrate:

| Glancing hit | 0.4 times the formula | Seen (middle) | Hits |
|---|---:|---:|---:|
| normal | 0.40 | 0.41 | 237 |
| and penetrating, no Breaching | 0.60 | 0.60 | 60 |
| and penetrating, Breaching 0.24 | 0.70 | 0.71 | 76 |
| and blocked | 0.28 | 0.29 | 11 |

  The client only knows the name of this value (`e_HitLOSL2DamageMultiplier`). No function we decompiled uses it, no message in our captures sends it, and it is not in the 268,606 files of the game's data that we searched. So the number is most likely kept on the server (interpretation).

The guide also says about 40% less for glancing and blocked hits, about 40% more for penetrating ones, and 30% less from 800 protection (the formula gives 24%). None of these four was confirmed.

**Where the 5200 comes from.** 782 settings are built into the program with a value each (`0x446d80`, partly read). The client fills them in first (`0x442b50`, read) and then lets the file of settings change some of them. The limit of 5200 and the 0.0004 are among the built-in ones, and the file does not name them. An earlier version of this page said that the two were missing and counted as 0. That was wrong.

**How sure are the formulas?** We ran the client's own functions for combat power, critical chance and protection by themselves, one instruction after the other, without the game. A stand-in character gave them the values from above. All 32 results were the ones our formulas had foretold. We did the same with the function for a whole ability (step 3) and 40 made-up attacks, with all kinds of attack, five damage types and all directions: all 40 results fit. The parts that need the running game got fixed answers there, so they are read but not tested: the angle between the two characters, the bonuses from effects, and the ability's own weapon share.

## For anyone who builds a server

This part is our advice, not something we read in the client. We do not know how the real server does it. Anyone can change a client, so its checks are only for comfort, and the server has to decide. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The combat state, the buffs, the damage and the result of a hit all come from the server.
- Buff messages carry the server's time, so the client can correct for a delay.
- It starts some cooldowns by itself, without waiting. So the server should keep its own timers, send the cooldowns, and tell the client when they differ.
- It changes health by itself when a hit arrives. So the amounts must be exact, and the server should keep the true health and send it when it changes in another way.

**What the server should check:**

- The character knows the ability and has it ready on the bar.
- The cooldowns, locks and weapon resources, from the server's own numbers.
- The target exists, is allowed, and is in range and in sight.
- The character is alive and can act at that moment.
- Requests do not come faster than the game allows.

## Still open

- What exactly makes the server choose combat state 3 instead of 2. The boss mark is not enough to explain it.
- What puts a shell buff back right after a spender took it.
- Which abilities are in which spell line. That is in the game's data, not in the code.

The layout of the result message is in [`protocol/proto/LAYOUTS.md`](../protocol/proto/LAYOUTS.md), and the links from the interface to these functions in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
