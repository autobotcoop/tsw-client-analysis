# Vertical slices (SOP-REV-001 Phase 4)

End-to-end paths through the client, traced hop by hop to calibrate the naming automation and to supply call-graph
evidence. Every hop says how it is proven:

- **direct**: a `call rel32` / `jmp rel32` instruction at the given address
- **vtable**: an indirect call through a vtable slot (the load and the call instruction are given)
- **catalog**: the RPC catalog's dispatcher for an interface method (`protocol/RPC_CATALOG.md`)

Names in **bold** are formal names (NAMING.md). Other functions are identified only by their own strings, quoted;
those quotes are evidence, not names. Read-only work: nothing here changes the Ghidra project.

## Slice 1 (inbound): a game message (PassBlob) from the network to its class reader

Server → client RPC `GameInterface.PassBlob(b)` (method 0), e.g. a quest update.

| # | Function | Evidence for the function | Hop to the next function |
|---|---|---|---|
| 1 | `0x458aa0` | own strings "GameInterfaceDispatch_t::DispatchMethod", "… not possible before being authenticated!", "… method out of range!" (the GameInterface method router) | direct: `call 0x459170` at `0x458bf4` |
| 2 | `0x459170` | catalog: dispatcher of `GameInterface.PassBlob`; own string "GameInterfaceDispatch_t::DispatchPassBlob() not possible, stream bad after 'b'"; reads `b` as a u32-length blob (`0x899720`) into a local stream | vtable: virtual-base vtable slot 1 (`mov edx,[edx+4]` at `0x4592bc`, `call edx` at `0x4592c6`) with the stream |
| 3 | `0x4503b0` | thunk in `BassiNet_n::GameInterface_t`'s vtable at object offset 0x1c4, slot 1: `sub ecx,[ecx-4]` (virtual-base adjustment) | direct: `jmp 0x44fd70` at `0x4503b3` |
| 4 | `0x44fd70` | forwarder: if the engine global (`DAT_024883c0`) exists, pass it the stream | direct: `call 0x50e440` at `0x44fda1` |
| 5 | `0x50e440` | own strings "n3Engine::AddNetWorkMessage() : could not EnqueueSelfMessage", "… sent an IIR that could not be constructed!"; source `n3engine.cpp` | direct: `call 0x52b3d0` at `0x50e4c5`; the constructed message then goes to `0x50ebd0` (one of the functions logging "n3Engine::EnqueueSelfMessage") |
| 6 | `0x52b3d0` | own string "n3infoitemremote::Construct. RECEIVED IIR: " (reads the PassBlob header, builds the class for the opcode) | vtable: slot 8 (`mov eax,[edx+0x20]` at `0x52b9bd`, `call eax` at `0x52b9c0`) with the stream (one pushed argument) |
| 7 | class reader, e.g. **`QuestFullUpdateIIR::ReadSubClass`** (`0x737f30`), **`SimpleCharFullUpdateIIR_t::ReadSubClass`** (`0x9a9d50`) | formal names (all gates passed) | (end of the read path) |

The step after the reader (the message's `Activate`, vtable slot 2) is Slice 5. The two slot-2 calls inside
`0x50e440` (`0x50e7d4`, `0x50e9d3`) follow a reference-count decrement, so they release an object; they are not the
activation.

What this slice confirms for automation: PassBlob readers are reached only through slot 8 from `0x52b3d0` with one
argument (the basis of the call-site arity rule), and the whole path from the RPC router to the reader is static and
unique.

## Slice 2 (outbound): the client's ping

Client → server RPC `GameCharAgent.Ping(uint32 i_nSequence)` (438 of 438 captured calls decode exactly).

| # | Function | Evidence for the function | Hop to the next function |
|---|---|---|---|
| 1 | `0x836040` | own strings "m_pGameClient", source `n3engineclient.cpp`; allocates a 0x24-byte object and binds the callback | callback registration: `push 0x836550` at `0x8361f4`, `call 0x8368c0` at `0x8361ff` (the function pointer becomes the callback) |
| 2 | `0x836550` | increments a counter at `this+0xd0`, asserts "m_pGameClient" (`n3engineclient.cpp` line 0x40), gets a receiver from `0x47b370`, then re-arms itself (`0x97d450(200000, 0, 0)`) | vtable: slot 144 (`+0x240`) at `0x836642`, one argument: the counter (matches `Ping(uint32 i_nSequence)`) |
| 3 | **`GameCodeEndpoints_n::GameCharAgentProxy_t::Ping`** (`0x4bc200`) | formal name; slot 144 of `GameCharAgentProxy_t` | writes the u32 big-endian, sends with method index 0x8d |

Receiver proven: `0x47b370` is a lazy getter that allocates 0x50 bytes and constructs them with `0x4a7680`, which
stores the `rpc::Proxy_t` vtable and then the `GameCodeEndpoints_n::GameCharAgentProxy_t` vtable at object offset 0
(`0x4a770c`, `0x4a7776`; base before derived, a constructor). So the slot-144 call at `0x836642` goes to
`GameCharAgentProxy_t`, whose slot 144 is **`Ping`**. Slice 2 is proven at every hop.

## Calibration findings (for automation)

- **A vtable-slot offset alone does not prove a hop.** The loot candidate failed this test: `0xa7b100` calls slot 73
  (`+0x124`, the slot of `GameCharAgentProxy_t::TryLootItem`), but it is a context-menu builder asking a target
  object many yes/no questions through different slots; its receiver is the target, not the agent proxy. A hop through
  a vtable needs the receiver's class (where the object pointer comes from), not only the slot offset.
- Proxies are never called directly: every promoted proxy is reached only through its vtable, so outbound slices must
  be traced through receivers, callbacks and UI handlers.
- Inbound PassBlobs follow one fixed static path (Slice 1); readers are reached only through slot 8 from `0x52b3d0`.

## Slice 3 (outbound): everything that calls the GameCharAgentProxy

`0x47b370` is the client's getter for its `GameCharAgentProxy_t` (proven in Slice 2: it constructs the object with
`0x4a7680`, which stores the `GameCharAgentProxy_t` vtable). Each caller below takes the returned object, loads its
vtable and calls one slot within the next 12 instructions; the slot gives the proxy method (from the method's own
"streamed payload" log string). UI-handler callers are marked with their UI script method (`as_native_map.json`).
Mapped 133 of 141 call sites (8 unresolved: 0x4da0d0, 0x5c2030, 0x5ebbf0, 0x66f0b0, 0x82c640, 0xabf480, 0xe78680, 0x10697e0).

Cross-check: the UI handlers `NeedGreed.Need` / `Greed` / `Pass` and `SpellBase.CancelBuff` reach exactly the proxy methods
their names suggest, which supports the mapping.

| Proxy method | Formal? | Callers (UI handler in parentheses) |
|---|---|---|
| AcceptNotification |  | `0xa2f2a0` |
| AddShortcut |  | `0x625420`, `0x625ba0`, `0x625d10`, `0xf34650`, `0xf347f0`, `0xf349b0` |
| AddTradeItem |  | `0x69c150` |
| AdjustSkill |  | `0x1022970`, `0x10229f0` |
| BlockOrIgnoreTrade |  | `0x69ccd0` |
| BuyItem |  | `0x7189b0` |
| CancelBuff |  | `0xb9fa30` (SpellBase.CancelBuff), `0xfea180` |
| CancelResurrectionRequest |  | `0x5e9580` |
| CancelWaveRespawn |  | `0x99eb10` |
| CastTeleport |  | `0xba0010` (SpellBase.CastTeleportFromTag) |
| CloseBank |  | `0x9e2560` |
| CloseLootBag | yes | `0x6022a0` |
| CommandQueueSizeChanged |  | `0x60f370` |
| CraftUntrain |  | `0x9abe90` |
| DebugSetOceanData |  | `0x5c4bc0` |
| DeleteGearBuild |  | `0xf1d2e0` |
| DoNeedGreedRollForItem |  | `0x5c2030`, `0xfce690` (NeedGreed.Need), `0xfce6f0` (NeedGreed.Greed) |
| DoPaintballQuery |  | `0x41d480` |
| EnterPassiveMode |  | `0x6749c0`, `0x674c60`, `0x9c3ca0`, `0xb9f990` (SpellBase.EnterPassiveMode) |
| EquipBuild |  | `0xf1cf10` |
| ExecuteChatCommand |  | `0x58b6f0` |
| ExitCinematic | yes | `0x649040` |
| ExitPassiveMode |  | `0x6749c0`, `0x674c60`, `0x9c3ca0`, `0xb9f9e0` (SpellBase.ExitPassiveMode) |
| ExitScenarioResults |  | `0xe9b7e0` |
| FeatUntrainAnswer |  | `0x656240` |
| GMRequestFeatClassData |  | `0x106cfc0` |
| GMRequestFeatData |  | `0x106b6d0` |
| GetInstanceListForCurrentPlayfield |  | `0x5c22d0` |
| GetLootDataForID |  | `0x102ea50` |
| GuildGMDemote |  | `0xeec3b0` |
| GuildGMPromote |  | `0xeec1b0` |
| JumpToConversationTopic |  | `0xa47920` (DialogueBase.JumpToTopic) |
| KickFromTeam |  | `0x4fdba0` |
| LeaveTeam |  | `0x4fd960` |
| MoveShortcut |  | `0x626260` |
| MoveTradeItemInternal |  | `0x69c150` |
| PassNeedGreedForItem |  | `0x5c2030`, `0xfce750` (NeedGreed.Pass) |
| PassiveAbilityEquip |  | `0x6730c0` |
| PassiveAbilityUnequip |  | `0x673120` |
| PerformSpecialAction |  | `0xf1c580` |
| PetSetGroundTargetPos |  | `0x69b070` |
| Ping | yes | `0x836550` |
| PrepareMinigameTime |  | `0x4ed690` |
| PrepareToMinigameTime |  | `0x4ed6f0` |
| RM_GetQuestFromQuestgiver | yes | `0x741b80` |
| RemoveShortcut |  | `0x625e00`, `0xf34ac0`, `0xf34ce0` |
| RemoveTradeItem |  | `0x69c2d0`, `0x69cd90` |
| RenameGearBuild |  | `0xf1d3c0` |
| RepairAllItems |  | `0x668340` |
| RepairItem |  | `0x6682e0` |
| RequestAggroStatus |  | `0x5ec710` |
| RequestBindLocation |  | `0xf1b810` |
| RequestCharName |  | `0xa76890` |
| RequestClearOwnACG |  | `0xabfad0` |
| RequestCraftingFeedback |  | `0xf9eee0` |
| RequestDropTeamBind |  | `0xabfb60` |
| RequestGearBuildLoad | yes | `0x9b6b10`, `0xf1d850` |
| RequestNewJoinHasHostileInFriends |  | `0x4dd490` |
| RequestPCDebugData |  | `0x5f0b10` |
| RequestScorePlayerNames |  | `0x5d14e0`, `0x5d18a0` |
| RequestShortcutBar | yes | `0x6279f0` |
| RequestTeamInviteWithInviterFactionPoints |  | `0x4dcd20` |
| RequestTeamMemberPosList |  | `0xe8e560` |
| RequestTrade |  | `0x69cc30` |
| RequestWaveRespawnTimerUpdate |  | `0x99eb90` |
| RespawnMe |  | `0x5e95e0` |
| ResurrectMe |  | `0x5e9530` |
| SaveGearBuild |  | `0xf1d5a0` |
| ScryMessageBoxAnswer |  | `0xe9a420` |
| ScryOptionsBoxAnswer |  | `0xe99410`, `0xe99520` |
| SellItem |  | `0x718590`, `0x718820` |
| SetAppearanceFlags |  | `0x10af3f0` |
| SetPassOnLootLevel |  | `0x9e1120` |
| SetSelectedTag |  | `0xfadfc0` (LoreBase.SetSelectedTag) |
| SetTradeCash |  | `0x69cd20` |
| ShareQuest |  | `0xf78b90` (QuestsBase.ShareQuest) |
| ShareQuestBusy |  | `0xa834f0` |
| ShareQuestDeclined |  | `0xa834f0`, `0xa83bb0`, `0xa83e60` |
| ShareQuestWithCharacter |  | `0xf78df0` (QuestsBase.ShareQuestUnderMouse) |
| ShiftInstanceForCurrentPlayfield |  | `0xaaaba0` |
| ShiftTeamInstance |  | `0x9e0e80` |
| SignUpForWaveRespawn |  | `0x99ea10` |
| SimulateLootForID |  | `0x102f8b0` |
| SlaveLooterAnswer |  | `0xfce7b0` (NeedGreed.AcceptMasterLooterItem) |
| SplitInventoryItem |  | `0x66c240` |
| StackInventoryItemIfPossible |  | `0x66bbd0` |
| StartTrade |  | `0x69cc80` |
| SummonPet |  | `0xb9fe90` (SpellBase.SummonPetFromTag) |
| ToggleSprint |  | `0x5e7920` |
| TryLootAll |  | `0x5c2030`, `0x602c90`, `0xa68850`, `0xa6add0`, `0xa9b780` |
| TryLootCash | yes | `0x5c2030` |
| TryLootItem | yes | `0xabdef0`, `0xf6deb0` (Loot.TryLootItem) |
| TutorialShown |  | `0xfadf50` |
| UndoSoldItem |  | `0x718930` |
| UntrainFeat |  | `0xb77f30` (FeatInterface.RefundFeat) |
| UpdateShortcut |  | `0x6266f0` |
| UpdateWaveRespawn |  | `0x99ea90` |
| VicinityChatMessage |  | `0x5aabf0` |

## Slice 4 (outbound): the other proxies' callers

Same method as Slice 3 for every proxy class with a single lazy getter. GameCharAgentProjectProxy_t has no single getter (its constructor is called from six places) and is not mapped yet.

Cross-check: all 20 UI-handler callers in these tables reach the proxy method their UI name describes (for example
`TeamInterface.AcceptRaidInvite` -> `RaidAcceptInvite`, `Friends.AddFriend` -> `SignalAddFriendByName`,
`AccountManagement.DeleteCharacter` -> `RequestDeleteCharacter`, `GroupFinder.SendReady` -> `ReadyGroupFinder`).
Together with Slice 3: 307 call sites mapped to proxy methods, 35 of them complete UI-to-network paths.


### PlayerAgentProxy_t (getter `0x451400`)

`0x451400` is a lazy getter that builds the object with `0x45aa90`, the constructor that stores the `BassiNet_n::PlayerAgentProxy_t` vtable
last at object offset 0 (tools/ghidra/find_proxy_getters.py). Mapped 19 of 23 call sites (4 unresolved: 0x428df0, 0x44caf0, 0x8310f0, 0x834f10).

| Proxy method | Formal? | Callers (UI handler in parentheses) |
|---|---|---|
| AddOfflineLevel |  | `0x44c560` |
| Authenticate | yes | `0x831370` |
| AuthenticateLoggedIn | yes | `0x834070` |
| ClientReplyKeepCookie |  | `0x44cda0` |
| CreateCharacterWithData |  | `0x44c580` |
| GetStartupData | yes | `0x44cce0` |
| LoadFacebookToken | yes | `0x44cdc0` |
| LoginCharacter | yes | `0x44c460` |
| ReceivedCharacterSettings | yes | `0x831810` |
| RecruitFacebookFriends |  | `0x425010`, `0x44ce10` |
| RenameCharacter |  | `0xa70ef0` (AccountManagement.RenameCharacter) |
| RequestDeleteCharacter |  | `0xa706a0` (AccountManagement.DeleteCharacter) |
| RequestSuggestNickname |  | `0x4251a0` |
| SaveFacebookToken |  | `0x424fb0`, `0x44cde0` |
| UnlockCharacter |  | `0x44c540` |
| UpdateFacebookFriends |  | `0x425060`, `0x44ce30` |

### CSPlayerAgentProxy_t (getter `0xe1bb90`)

`0xe1bb90` is a lazy getter that builds the object with `0xe38c90`, the constructor that stores the `BassiNet_n::CSPlayerAgentProxy_t` vtable
last at object offset 0 (tools/ghidra/find_proxy_getters.py). Mapped 134 of 158 call sites (24 unresolved: 0x4dc850, 0x4debb0, 0x4e39d0, 0x4e39d0, 0x4e5880, 0x4e5880, 0x4ed170, 0x4f7020, 0x515580, 0x5ed140, 0xa79b10, 0xee96b0, 0xeea580, 0xeebd60, 0xeece50, 0xeece50, 0xfc0350, 0xfc1360, 0xfc1cd0, 0x10405f0, 0x1040850, 0x1044640, 0x1044780, 0x1044f90).

| Proxy method | Formal? | Callers (UI handler in parentheses) |
|---|---|---|
| AcceptSummon |  | `0x4fe7e0` |
| AcceptTeamInvite |  | `0x4fe310`, `0x5c4ee0` |
| AddGuildRenown |  | `0xeeee60` |
| BlockOrIgnoreTeamInvite |  | `0x4fe3b0` |
| CharactersLookingForTeamCount |  | `0xfc13f0` (LookingForGroup.RequestCharacterCount) |
| ClearPvpPoints |  | `0xeece50` |
| ClientRequestCharIDByName |  | `0x4fdd30`, `0xf0a0b0` |
| ClientRequestGuildInfo | yes | `0x49b230`, `0xf188c0` |
| ClientRequestGuildName |  | `0x4f6c10`, `0x4f74e0` |
| CreateGuild |  | `0xe95ff0`, `0xee8cb0` |
| DebugCommunityServerModuleStart |  | `0x106f580`, `0x1071ad0`, `0x1072c10` |
| DebugCommunityServerModuleStop |  | `0x106fed0`, `0x1072000`, `0x1073640` |
| DebugPvPMatchMakingDoMatchMaking |  | `0xeda800` |
| DebugPvPMatchMakingSetNewTimeLimit |  | `0xeda800` |
| DeclineGuildInvitation |  | `0x4dda70` |
| DeclineTeamInvite |  | `0x4fe360` |
| DoTeamTeleportRequest |  | `0x5ed540` |
| GMGuildName |  | `0xeed4a0` |
| GMRequestGuildInfoFromChar |  | `0x106b390` |
| GetExtendedCharacterInfoByName |  | `0xab91a0`, `0xeba960` |
| GetPvpPointsInfo |  | `0xeece50` |
| GetWorldStat |  | `0x504ab0` |
| GuildDemote |  | `0x4f71b0`, `0xa79f20`, `0xee9c00` |
| GuildGovernmentForm |  | `0x4f6fe0` |
| GuildInvite |  | `0x4e24c0`, `0x4f7110`, `0xee96b0` |
| GuildInviteByName |  | `0x4f69b0` |
| GuildKick |  | `0xa79bb0`, `0xe96d10`, `0xee9f40`, `0xfc82a0` (Friends.RemoveFromGuild) |
| GuildKickByName |  | `0xee9f40` |
| GuildLeave |  | `0x4f73c0`, `0xe97410` |
| GuildMergeReply |  | `0x4e1580` |
| GuildMessageOfTheDay |  | `0x4f71f0` |
| GuildName |  | `0x4f6a20`, `0xee91b0` |
| GuildPromote |  | `0x4f7170`, `0xa79d60`, `0xe96980`, `0xe96ba0` |
| GuildRecruitmentMode |  | `0x4f6f50` |
| GuildRejectApplication |  | `0x4e2130`, `0x4e24c0` |
| GuildRequestMemberList | yes | `0x5b3130` |
| GuildTax |  | `0x9e2250` |
| GuildWithdrawMoney |  | `0x4f6f90`, `0x9e2340` |
| LeaveGroupFinder |  | `0xfdd080` (GroupFinder.ClearSignUp) |
| MassivePvPBattleQueueGMCommand |  | `0xeebd60` |
| MassivePvpInfoRequest | yes | `0x5d1cb0` |
| PvPMatchMakingDisplayMatchMakingInfo |  | `0xeda800` |
| PvPMatchMakingDisplayPlayerStatus |  | `0x4ed110` |
| PvPMatchMakingIsInMatchMaking | yes | `0xb8b0a0` (PvPMinigame.RequestIsInMatchMaking), `0x107fdb0` |
| PvPMatchMakingLeaveMatch |  | `0x4ed1f0` |
| PvPMatchMakingMatchSay |  | `0xeda800` |
| PvPMatchMakingPutIntoMatchMaking |  | `0x4ecff0` |
| PvPMatchMakingRemoveFromMatchMaking |  | `0x4ed0a0` |
| PvPMatchMakingRequestInfo |  | `0x1081930` |
| PvPMatchMakingTeleportToMinigame |  | `0x4ed340` |
| PvPRequestTimeToStatusUpdate |  | `0xb8a550` (PvPMinigame.RequestTimeToStatusUpdate) |
| RaidAcceptInvite |  | `0xb958d0` (TeamInterface.AcceptRaidInvite) |
| RaidCreate |  | `0xb96750` (TeamInterface.CreateRaid), `0xec4e80` |
| RaidDeclineInvite |  | `0xb95950` (TeamInterface.DeclineRaidInvite) |
| RaidInviteCharacter |  | `0x4f1b00` |
| RaidInviteCharacterByName |  | `0x4f1b80` |
| RaidKickCharacter |  | `0xa79a80`, `0xb968f0` (TeamInterface.KickFromRaid) |
| RaidLeave |  | `0xb967d0` (TeamInterface.LeaveRaid) |
| RaidMoveTeamMember |  | `0x4f19e0`, `0xb96be0` (TeamInterface.TeamMove) |
| RaidSetLootOption |  | `0x4f1aa0` |
| RaidSetMasterLooter |  | `0xa79640` |
| RaidSwapCharacters |  | `0x4f1a40`, `0xb96b10` (TeamInterface.TeamSwap) |
| RaidTeamSwapRequest |  | `0xb96cb0` (TeamInterface.SendTeamSwapRequest) |
| ReadyGroupFinder |  | `0xfdd020` (GroupFinder.SendReady) |
| RemoveGuildInvitationCooldown |  | `0xeefff0` |
| RemoveGuildRenown |  | `0xeeee60` |
| RequestCustomGovernment |  | `0x502690` |
| RequestGuildCitySpot |  | `0x9e25d0` |
| RequestGuildLog |  | `0xfd26f0` (GuildLog.RequestGuildLog) |
| RequestRenownRankings |  | `0xe974d0` |
| SelectGroupFinderRoles |  | `0xfdd330` |
| SendTeamInfo |  | `0x4dd490`, `0x4dd6b0`, `0x4dd8b0` |
| SetGuildRenown |  | `0xeeee60` |
| SetLookingForGuild |  | `0x4f72f0` |
| SetLookingForMemberStatus |  | `0x4fdb40` |
| SetLookingForTeamStatus |  | `0x4fdae0` |
| SetNewTeamLeader |  | `0x4fd9b0` |
| SignalAddFriendByName |  | `0xa79f90`, `0xec7190`, `0xfc8090` (Friends.AddFriend) |
| SignalMeetUp |  | `0xa7a7c0`, `0xee0840`, `0xfc84e0` (Friends.MeetUp) |
| SignalMeetUpAccept |  | `0x4dc510` |
| SignalMeetUpDecline |  | `0x4dc510` |
| SignalMeetUpName |  | `0xee0840` |
| SignalProbeCharacter |  | `0xedce00` |
| SignalRemoveFriendByName |  | `0xa7a060`, `0xec75e0`, `0xfc80f0` (Friends.RemoveFriend) |
| StartVoteKick |  | `0x4fdbf0` |
| StartVoteRetreat |  | `0x4fdc50` |
| SummonCharacters |  | `0x4fda50`, `0x9e0f70` |
| TeamApply |  | `0x4fe2c0` |
| TeamInvite |  | `0x4fdca0`, `0x5c4ee0` |
| TeamInviteByName |  | `0x4fdd30` |
| TeamJoinRequest |  | `0x4fde30` |
| TeamSetLootOption |  | `0x9e0f10` |
| TeamSetMasterLooter |  | `0x4fda00` |
| VoteRetreatAnswer |  | `0x4e6df0` |

### GameAgentProxy_t (getter `0x4590f0`)

`0x4590f0` is a lazy getter that builds the object with `0x45f1a0`, the constructor that stores the `BassiNet_n::GameAgentProxy_t` vtable
last at object offset 0 (tools/ghidra/find_proxy_getters.py). Mapped 5 of 5 call sites.

| Proxy method | Formal? | Callers (UI handler in parentheses) |
|---|---|---|
| Authenticate2 |  | `0x44eae0` |
| SignalPassBlob | yes | `0x515ab0` |
| SignalRecruitFacebookFriends |  | `0x425010` |
| SignalSaveFacebookToken |  | `0x424fb0` |
| SignalUpdateFacebookFriends |  | `0x425060` |

### UniverseAgentProxy_t (getter `0x470360`)

`0x470360` is a lazy getter that builds the object with `0x470be0`, the constructor that stores the `universe::UniverseAgentProxy_t` vtable
last at object offset 0 (tools/ghidra/find_proxy_getters.py). Mapped 2 of 3 call sites (1 unresolved: 0x439ee0).

| Proxy method | Formal? | Callers (UI handler in parentheses) |
|---|---|---|
| AnswerChallenge | yes | `0x46f8a0` |
| InitiateAuthentication |  | `0x46f7a0` |

### TradepostAgentProxy_t (getter `0xe85f00`)

`0xe85f00` is a lazy getter that builds the object with `0xe9b940`, the constructor that stores the `GameCodeEndpoints_n::TradepostAgentProxy_t` vtable
last at object offset 0 (tools/ghidra/find_proxy_getters.py). Mapped 10 of 10 call sites.

| Proxy method | Formal? | Callers (UI handler in parentheses) |
|---|---|---|
| CancelMail |  | `0x64e770` |
| DeleteMail |  | `0x64e460` |
| GetAllMails |  | `0x64ca90` |
| GetMailByID |  | `0x64caf0` |
| GetMailItems |  | `0x64df60` |
| MarkMailRead |  | `0x64dbb0` |
| SendMail |  | `0x64ce80` |
| TradepostBuyItem |  | `0x650380` |
| TradepostCancelSellItem |  | `0x64fcd0` |
| TradepostOpen |  | `0xa87380` |

### TradepostAgentProjectProxy_t (getter `0x9e7700`)

`0x9e7700` is a lazy getter that builds the object with `0x9ebb70`, the constructor that stores the `GameCodeEndpoints_n::TradepostAgentProjectProxy_t` vtable
last at object offset 0 (tools/ghidra/find_proxy_getters.py). Mapped 4 of 4 call sites.

| Proxy method | Formal? | Callers (UI handler in parentheses) |
|---|---|---|
| TradepostBuyItem |  | `0x9c6040` |
| TradepostCancelSellItem |  | `0x9c5c80` |
| TradepostItemSearch |  | `0x9c66a0` |
| TradepostSellItem |  | `0x9c58e0` |

## Slice 5 (inbound): from the constructed message to its `Activate`

Continues Slice 1 after `0x52b3d0` has built and read the message object.

| # | Function | Evidence for the function | Hop to the next function |
|---|---|---|---|
| 1 | `0x50e440` | as Slice 1 #5 (own strings "n3Engine::AddNetWorkMessage() …"; candidate, fails only Gate 3 because it reads the stream) | direct: `call 0x50ebd0` at `0x50e526` with 3 stack arguments: `sub esp, 8` + two stores (the message's smart pointer, by value) and `push ecx` (matches `ret 0xc`) |
| 2 | `0x50ebd0` | own string "n3Engine::EnqueueSelfMessage() Cannot enqueue 0 infoitem!" (assert `n3engine.cpp` line 0x219); asserts the engine thread (line 500) before queueing | if the byte at `engine+0x3c` is 0: direct `call 0x50f4b0` at `0x50ecff` (again `sub esp, 8` + `push ebx`); if that returns 0 (or the flag is set): direct `call 0x50f7d0` at `0x50ed99` with `esi = engine+0x20` (queues the message) |
| 3 | `0x50f4b0` | no strings; asks the message for its status through vtable slot 1 (`mov edx,[eax+4]` at `0x50f4b8`, `call edx` at `0x50f4bc`): 1 = ready, 2 = pending (returns 0, so the caller queues it), anything else = done without activation | status 1: vtable slot 2 on the same object (`mov ecx,[ebp+0xc]` / `mov eax,[ecx]` / `mov edx,[eax+8]` at `0x50f510`–`0x50f515`, `call edx` at `0x50f518`, no stack arguments), then direct `call 0x50eff0` |
| 4 | the message class's slot 2, e.g. `0x636450` (own log "MagicBuffIIR_c::Activate, UpdateBuff …"), `0x535cd0` ("TimeScaleIIR_t::Activate() …"), `0x52db70` ("ToolMessageIIR_t::Activate() …"), `0x535850` ("n3ToClientQuitIIR_t::Activate() …"); `0x6b4380` is shared by five full-update classes ("N3 GameCodeDynelFullUpdateIIR::Activate …") | the receiver is the object `0x52b3d0` built for the PassBlob opcode (Slice 1), so the slot-2 target is the message's own class | (end) |

Delayed path: **`n3Engine::DoExternalInput`** (`0x50f060`, formal) drains pending messages. It reads the front element
and calls `0x50f760` (`0x50f21d`, removes it; not read in detail), checks the status with `0x50edf0` (`0x50f334`; slot 1;
messages that stay pending are counted in a timeout map, own string "n3Engine::InfoItemTimedOut : Cannot insert
infoitem twice in timeout map", `n3engine.cpp` line 0x27f; a per-message counter there is compared with 5000, effect not yet read), retries the activation with
`0x50f4b0` (`0x50f358`) and re-queues what is still pending with `0x50f7d0` (`0x50f36a`).

Slot meanings, from the message classes' own strings: slot 1 is `PollStatus` (`ConstructionMenuIIR_c`,
`ConstructionOrderIIR_c`, `StatUpdateIIR_c`, `MassivePvPDamageLocationIIR_c`), slot 2 is `Activate` (the classes above).

Open: (a) queue identity: `EnqueueSelfMessage` queues into `engine+0x20`, while `DoExternalInput` re-queues into a
local queue that it swaps with the engine's (`0x50ff90`); that both are the same engine queue is likely but not yet
proven at instruction level. (b) The meaning of the `engine+0x3c` flag (when set, every message is queued). (c) What
`0x50eff0` does after `Activate`.

What this slice gives the naming work:
- **Arguments passed by value** (`sub esp, N` and stores before the call) are stack arguments; the call-site counter in
  `sop_gates.direct_hops` now counts them (this fixed `EnqueueSelfMessage`'s arity).
- **Overloads collide on purpose:** `0x50ea30` (`ret 8`) carries the same "n3Engine::EnqueueSelfMessage()" log string as
  `0x50ebd0` (`ret 0xc`), so Gate 5 blocks both until the overloads are told apart.
- **`Activate` methods stay unpromoted:** their only hop is the polymorphic call at `0x50f518`. The receiver's class is
  fixed per message (by the opcode), not per call site, so the hop does not meet the receiver-proof rule. The user
  decided on 2026-11-09 not to add a class-family rule for such methods.

## Slice 6 (inbound): a dynel full update, from `Activate` to the playfield

Continues Slice 5 for the full-update messages (for example `SimpleCharFullUpdateIIR_t`, whose reader
**`SimpleCharFullUpdateIIR_t::ReadSubClass`** is formal).

| # | Function | Evidence for the function | Hop to the next function |
|---|---|---|---|
| 1 | `0x6b4380` | slot 2 (`Activate`) of `GameCodeDynelFullUpdateIIR` and, inherited unchanged, of its eight subclasses (`SimpleDynelFullUpdateIIR_c`, `DoorFullUpdateIIR_c`, `DestructibleFullUpdateIIR_c`, `LootBagFullUpdateIIR_c`, `TombStoneFullUpdateIIR_c`, `ClimbingDynelFullUpdateIIR_c`, `CoreCharacterFullUpdateIIR`, `SimpleCharFullUpdateIIR_t`); own strings "N3 GameCodeDynelFullUpdateIIR::Activate Create Dynel failed …", "newDynel != 0", source `GameCodeDynel\GameCodeDynelFullUpdateIIR.cpp` (assert line 99); `this` in ECX, kept in EBX | from Slice 5 #3 (`call edx` at `0x50f518`). Looks up the playfield by the id at `this+0x50` (direct `call 0x51f100` at `0x6b43b7`); if there is none, `0x6b4740` logs "GameCodeDynelFullUpdateIIR::Activate(): Ignoring IIR to %d %d for non exsisting playfield %d!" and the message is dropped. Otherwise direct `call 0x6b4330` at `0x6b4454` with `eax = this` |
| 2 | `0x6b4330` | no strings; returns the message's dynel: the one cached at `msg+4` (refreshed from `[[msg+8]+8]`), else a new one from `0x52e970` with the message data at `msg+0x1c` (the caller asserts "newDynel != 0") | if the dynel is dying (`cmp byte ptr [esi+0x4c], 1` at `0x6b436d`): direct `call 0x512dc0` at `0x6b4373`, dynel in ESI |
| 3 | **`n3Dynel::StopDying`** (`0x512dc0`) | formal name (call-graph kind): `this` in ESI, asserts the dying flag at `+0x4c`, clears it | (returns) |
| 4 | `0x51bc10` | own strings "Adding dynel:", "Cannot add dynel (", "is already in engine Tree!", "Adding dynel called with invalid data or state, CharDying:" | reached from `0x6b4380` when `0x512780` (called with the dynel) returns null, most likely "not yet in a playfield" (not read): direct `call 0x51bc10` at `0x6b463a` with the playfield object in ECX and the dynel (`push esi`) plus position and rotation (from `this+0x28` / `this+0x2c`, else defaults); on success direct `call 0x522bb0` at `0x6b4644` with the dynel |

So a full update creates the dynel if needed, revives it if it was dying, and adds it to its playfield; messages for a
playfield the client does not know are dropped with a log line. Open: what `0x52e970` builds (it carries only a
container header assert), what `0x522bb0` does after the add, and the optional step for `this+0x30`/`+0x34` (a
list whose first entry, when flag bit 0 is set, is passed to a looked-up object's slot 1).

What this slice gives the naming work:
- **Inherited methods look like collisions.** `0x6b4380` is bound in nine vtables, but all nine classes derive from
  `GameCodeDynelFullUpdateIIR`, which binds it at the same slot: one inherited method, not folded code. Across the
  binary, 1,619 functions are bound in several vtables only by such inheritance (663 others are folded or have
  several bases). Gate 5 currently blocks all of them; counting an inherited binding as one (the root class) would be
  a rule change for the user to decide.
- `0x6b4380` would still need a Mechanical anchor: its only hop is the polymorphic `Activate` call (Slice 5).
