"""READ_ONLY: turn the latest capture_readiness report into a capture shopping list (CAPTURE_PLAN.md).

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\capture_plan.py

Every proxy blocked only by Gate 3 is a client call no capture has shown yet. This groups their methods by the in-game
activity that probably sends them. The grouping is by method name only (an inference, not code evidence): a capture
proves it or not. Methods that look GM-only, debug-only or server-internal are listed separately as probably
unreachable. Every method lands in exactly one group; unassigned ones are listed so nothing is silently dropped.
"""
import os, sys, json, glob, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S

# (activity, what to do in game, [Interface.Method, ...]); interface names without the Proxy suffix
G = [
 ("Mail", "Send a mail with an item and some money to your other character; on that character open the mail, take the "
  "item, mark read, delete; send one more and cancel it before it is read.",
  ["TradepostAgent." + m for m in ("CheckNewMail", "GetMailByID", "GetMailItem", "GetMailItems", "MarkMailRead",
                                   "SendMail", "DeleteMail", "CancelMail")] + ["GameCharAgent.OfflineSendMail"]),
 ("Auction house (Tradepost)", "Open the auction house, search, list an item for sale, cancel the listing, list again, "
  "buy a cheap item, close.",
  ["TradepostAgent." + m for m in ("TradepostOpen", "TradepostClose", "TradepostItemSearch", "TradepostSellItem",
                                   "TradepostCancelSellItem", "TradepostBuyItem", "TradepostUpdateItemTimeouts")]
  + ["TradepostAgentProject." + m for m in ("TradepostBuyItem", "TradepostCancelSellItem", "TradepostSellItem")]
  + ["GameCharAgent.TradepostSearchResult", "GameCharAgentProject.TradepostSearchResult"]),
 ("Inventory, gear and bars", "Split a stack, re-stack it, repair one item and repair all, favourite/unfavourite an "
  "item, unbind an item if offered; gear manager: save, rename, equip and delete a build; drag an ability onto the bar; "
  "cancel a buff; toggle sprint and auto-attack; change helmet/appearance display; pick a title.",
  ["GameCharAgent." + m for m in ("SplitInventoryItem", "StackInventoryItemIfPossible", "RepairItem", "RepairAllItems",
                                  "AddFavoriteItem", "RemoveFavoriteItem", "UnbindItem", "SaveGearBuild", "EquipBuild",
                                  "RenameGearBuild", "DeleteGearBuild", "UpdateShortcut", "CancelBuff", "ToggleSprint",
                                  "SetAppearanceFlags", "SetSelectedTag")]
  + ["GameCharAgentProject.ToggleAutoAttack"]),
 ("Shops and item store", "Buy from a vendor and use buy-back; open the item store, browse favourites and limited "
  "items, check the balance and coupons.",
  ["GameCharAgent." + m for m in ("BuyItemSalesItem", "RequestItemSalesData", "RequestItemSaleFavoriteData",
                                  "RequestItemSaleLimitedItemList", "UndoSoldItem", "CSBuyItemReply")]
  + ["CSPlayerAgent." + m for m in ("RequestItemSalesBalance", "RequestItemSalesCoupons")]),
 ("Crafting", "Craft an item, disassemble one, close the window.",
  ["GameCharAgent." + m for m in ("StartCrafting", "EndCrafting", "StartDisassembly", "CraftUntrain")]),
 ("Death and resurrection", "Die; release and run back as a ghost; resurrect at an anima well; die again and use the "
  "wave respawn (sign up, cancel, sign up), respawn here if offered.",
  ["GameCharAgent." + m for m in ("ResurrectMe", "RespawnMeHere", "CancelResurrectionRequest", "SignUpForWaveRespawn",
                                  "CancelWaveRespawn", "RequestWaveRespawnTimerUpdate", "UpdateWaveRespawn", "ClearGhosting")]),
 ("Travel and instances", "Use a teleport (Agartha / quick travel), bind at an anima well, switch zone instance "
  "(instance list), change dimension at the character screen.",
  ["GameCharAgent." + m for m in ("RequestUseTeleportSpell", "StartQuickTeleport", "RequestBindLocation",
                                  "RequestACGTeleport", "ShiftInstanceForCurrentPlayfield",
                                  "GetInstanceListForCurrentPlayfield", "PlayerChangedDimensionReply")]
  + ["PlayerAgent.GetDimensionList"]),
 ("Abilities and skills", "Use the ability wheel: untrain/refund something if allowed, check a deck.",
  ["GameCharAgent." + m for m in ("AdjustSkill", "MagicForgetSpell", "UntrainFeat", "FeatUntrainAnswer",
                                  "DoSkillSellback", "EnableHeroicMode")]
  + ["GameCharAgentProject.CheckDeckAbility", "GameCharAgentProject.SwitchAegisController"]),
 ("Quests, dialogue, puzzles", "Talk to an NPC and pick topics out of order, answer a choice box, take a pending "
  "quest reward, switch the main quest, open and close an investigation puzzle; accept a notification.",
  ["GameCharAgent." + m for m in ("JumpToConversationTopic", "RequestNextQuestPendingReward", "ScryOptionsBoxAnswer",
                                  "AcceptNotification", "AddQuestList")]
  + ["GameCharAgentProject." + m for m in ("MainQuestSwitchReply", "ClosePuzzle", "SendPuzzleMessage")]),
 ("Loot", "Open a loot bag, loot a locked item; in a team: master looter offer/cancel and the looter's answer.",
  ["GameCharAgent." + m for m in ("TryOpenLootBag", "LootLockedItem", "MasterLooterOffer", "MasterLooterCancelOffer",
                                  "SlaveLooterAnswer")]),
 ("Pets", "Summon a pet, give it a command, set its ground target.",
  ["GameCharAgent." + m for m in ("SummonPet", "QueuePetCommand", "PetSetGroundTargetPos")]),
 ("Player trade (needs another player)", "Trade with another player: add an item, move it inside the window, remove "
  "it, accept then un-accept; block or ignore a trade request.",
  ["GameCharAgent." + m for m in ("MoveTradeItemInternal", "RemoveTradeItem", "NoLongerAcceptTrade", "BlockOrIgnoreTrade")]),
 ("Team (needs another player)", "Invite by name, apply/join request, master looter, share a quest (accept, decline, "
  "busy), need/greed and pass, /roll, team member positions and quest list, team teleport, vote kick, swap decline, "
  "block a team invite, drop a team bind, shift team instance.",
  ["GameCharAgent." + m for m in ("RequestTeamInvite", "RequestTeamInviteWithInviterFactionPoints", "RequestTeamMemberPosList",
                                  "RequestTeamQuestList", "ShareQuest", "ShareQuestAccepted", "ShareQuestBusy",
                                  "ShareQuestDeclined", "ShareQuestWithCharacter", "DoNeedGreedRollForItem",
                                  "PassNeedGreedForItem", "RequestD100Roll", "RequestDropTeamBind", "ShiftTeamInstance",
                                  "KickPlayerFromGroupPlayfield")]
  + ["GameCharAgentProject.ShareQuestAccepted"]
  + ["CSPlayerAgent." + m for m in ("TeamInviteByName", "TeamApply", "TeamJoinRequest", "TeamSetMasterLooter",
                                    "TeamSwapDecline", "TeamTeleportCharacterRequest", "DoTeamTeleportRequest",
                                    "BlockOrIgnoreTeamInvite", "StartVoteKick", "VoteKickAnswer", "StartVoteRetreat",
                                    "VoteRetreatAnswer", "SendTeamInfo", "AcceptSummon", "DeclineSummon")]),
 ("Raid (needs two teams)", "Create a raid, invite a character and a team, move/swap members, loot option, master "
  "looter, kick, leave.",
  ["CSPlayerAgent." + m for m in ("RaidAcceptInvite", "RaidCreate", "RaidDeclineInvite", "RaidInviteCharacter",
                                  "RaidInviteCharacterByName", "RaidInviteTeam", "RaidInviteTeamAccept",
                                  "RaidInviteTeamDecline", "RaidKickCharacter", "RaidKickTeam", "RaidLeave",
                                  "RaidMoveTeamMember", "RaidSetLootOption", "RaidSetMasterLooter", "RaidSwapCharacters",
                                  "RaidTeamSwapRequest")]),
 ("Group finder and looking-for-team", "Queue in the group finder with roles, ready check, leave; set and clear "
  "looking-for-team / looking-for-member, search for a team.",
  ["CSPlayerAgent." + m for m in ("QueueGroupFinder", "LeaveGroupFinder", "ReadyGroupFinder", "SelectGroupFinderRoles",
                                  "SearchForTeam", "SetLookingForTeamStatus", "GetLookingForTeamStatus",
                                  "SetLookingForMemberStatus", "GetLookingForMemberStatus", "CharactersLookingForTeamCount")]),
 ("Cabal, more", "Invite by the invite button (accept and decline on the other side), kick by name, edit description, "
  "tax and recruitment mode, custom government, search for cabals, looking-for-cabal, reject an application, open the "
  "cabal bank, transfer money.",
  ["CSPlayerAgent." + m for m in ("GuildInvite", "AcceptGuildInvitation", "DeclineGuildInvitation", "GuildKickByName",
                                  "GuildDescription", "GuildTax", "GuildRecruitmentMode", "GuildCustomGovernment",
                                  "RequestCustomGovernment", "SearchForGuilds", "SetLookingForGuild",
                                  "GuildRejectApplication", "GuildMergeRequest", "GuildMergeReply", "RequestGuildCitySpot",
                                  "GetGuildRenownInfo", "RequestRenownHistory", "RequestRenownRankings")]
  + ["GameCharAgent." + m for m in ("OpenGuildBank", "GuildTransferMoney", "GuildWithdrawMoney")]),
 ("Social and chat", "Use slash commands, add and remove a friend from the friends list (by id), meet up by name, "
  "/who and character search, inspect another player, say in vicinity chat.",
  ["CSPlayerAgent." + m for m in ("SignalAddFriendByID", "SignalRemoveFriendByID", "SignalMeetUpName", "CharacterSearch",
                                  "GetExtendedCharacterInfo", "GetExtendedCharacterInfoByName",
                                  "ClientRequestCharIDByName", "SignalProbeCharacter")]
  + ["GameCharAgent.ExecuteChatCommand", "GameCharAgent.RequestCharName", "GameAgent.SignalChatVicinity"]),
 ("PvP", "Queue for a warzone (Fusang / El Dorado / Stonehenge), check status, withdraw; enter, view the scoreboard, "
  "leave and close the results.",
  ["CSPlayerAgent." + m for m in ("ApplyForMassivePVPBattleQueue", "WithdrawFromMassivePVPBattleQueue",
                                  "MassivePvpBattleQueueStatusRequest", "PvPMatchMakingPutIntoMatchMaking",
                                  "PvPMatchMakingRemoveFromMatchMaking", "PvPMatchMakingLeaveMatch",
                                  "PvPMatchMakingRequestInfo", "PvPMatchMakingTeleportToMinigame", "PvPMatchMakingMatchSay",
                                  "GetPvpPointsInfo")]
  + ["GameCharAgent." + m for m in ("RequestMassivePvPScoreData", "RequestScorePlayerNames", "ExitScenarioResults",
                                    "FlagAsCoward")]),
 ("Other (unclear from the name)", "No obvious single action; they may show up in any capture.",
  ["GameAgent.Ping"] + ["GameCharAgent." + m for m in ("PerformSpecialAction", "CommandQueueSizeChanged",
                                                       "DoPaintballQuery", "RequestClearOwnACG",
                                                       "SetVulnerabilityWindowStartTime")]),
 ("Apprentice (mentoring)", "Request an apprentice/teacher, accept, decline, leave apprentice mode.",
  ["GameCharAgentProject." + m for m in ("AcceptApprenticeTeacher", "DeclineApprenticeTeacher",
                                         "RequestApprenticeStudent", "LeaveApprenticeMode")]),
 ("Character screen", "Create a throwaway character and delete it (never a real one); rename if offered; language "
  "check. Careful: these change the account.",
  ["PlayerAgent." + m for m in ("CreateCharacter", "RequestDeleteCharacter", "RenameCharacter", "VerifyLanguageSetting",
                                "UnlockCharacter", "LoginFromCrash", "ClientReplyKeepCookie", "AddOfflineLevel")]
  + ["GameCharAgentProject.ResetSurgeryData"]),
]
UNREACHABLE_HINTS = ("GM", "Debug", "RunLua", "Fake", "Force", "Simulate", "Facebook", "PCDebug", "Ocean")
SERVER_SIDE = {  # names that read as server notifications or bookkeeping rather than player requests
 "GameCharAgent": {"AddGuildFeat", "RemoveGuildFeat", "CreatedGuild", "JoinedGuild", "LeftGuild", "GuildDisbanded",
                   "GuildBookedCity", "GuildCityOwnershipChange", "GuildCustomGovernmentChanged",
                   "GuildGoverningFormChanged", "GuildInfoUpdate", "GuildRankingsUpdate", "UpdateCharGuildMemberInfo",
                   "InstanceHasBeenLocked", "InstanceHasBeenUnLocked", "InstanceWillResetOnShutdown", "WorldStatChanged",
                   "SubscriptionFlagsUpdated", "PlayerServicesUpdated", "SetPlayfieldInstanceList", "SetTutorialStats",
                   "ReplyUpdatedDimensionDB", "CSRollbackResponse", "PlantCTFFlags",
                   "NewMinigamePlayer", "DropMinigamePlayer", "PrepareMinigameTime", "PrepareToMinigameTime",
                   "ResendMinigameInfoToPlayer", "StartMinigame", "GetLootDataForID"},
 "CSPlayerAgent": {"Authenticate", "CharacterAuthenticated", "CharacterDisconnected", "AddGuildRenown",
                   "RemoveGuildRenown", "SetGuildRenown", "AddPvpPoints", "RemovePvpPoints", "ClearPvpPoints",
                   "CalculateRankings", "RemoveGuildInvitationCooldown", "MassivePvPBattleQueueGMCommand",
                   "PvPMatchMakingDisplayMatchMakingInfo", "PvPMatchMakingDisplayPlayerStatus",
                   "PvPMatchMakingDisplayPlayerStatusName", "SummonCharacters", "SetCommunityServerOptions",
                   "UnlockGuildRenown"},
 "GameAgentProject": set(), "UniverseAgent": {"ClientDisconnected"}, "GameAgent": set(),
 "GameCharAgentProject": {"GetProcDataForID"},
}


def main():
    p = sorted(glob.glob(os.path.join(S.LEDGER, "capture_readiness_*.json")))[-1]
    rows = json.load(open(p, encoding="utf-8"))["proxies"]
    have = collections.Counter(r["rpc"] for r in rows)
    # probable alternative paths: a sibling call for the same action was captured instead (counts file of the captures)
    captured = set(json.load(open(S.CAP_RPC, encoding="utf-8"))["methods"])
    # PassBlob classes seen in the captures count as siblings too (the client sends many actions as PassBlobs)
    captured |= {"PassBlob " + c for c in json.load(open(S.CAP_CLASSES, encoding="utf-8"))["classes"]}
    PAIRS = {"GameAgent.SignalChatVicinity": "GameCharAgent.VicinityChatMessage",
             # quest rewards are chosen and handled through client PassBlobs (QuestRewardSelectionIIR_c, CorePendingRewardIIR)
             "GameCharAgent.RequestNextQuestPendingReward": "PassBlob CorePendingRewardIIR"}
    def sibling(m):
        iface, name = m.split(".", 1)
        if m in PAIRS and PAIRS[m] in captured: return PAIRS[m]
        same = sorted(c for c in captured if "." in c and not c.startswith("PassBlob ") and c.split(".", 1)[1] == name and c != m)
        if same: return same[0]
        for a, b in (("ByID", "ByName"), ("ByName", "ByID")):
            if name.endswith(a):
                alt = f"{iface}.{name[:-len(a)]}{b}"
                if alt in captured: return alt
        return None
    alt = {m: sibling(m) for m in have if sibling(m)}
    # features the live game does not offer (told by the user; kept separate from name-based guesses)
    NOT_IN_GAME = {"GameCharAgent.UntrainFeat": "abilities cannot be refunded (user, 2026-11-11)",
                   "GameCharAgent.FeatUntrainAnswer": "abilities cannot be refunded (user, 2026-11-11)",
                   "GameCharAgent.DoSkillSellback": "abilities cannot be refunded (user, 2026-11-11)",
                   "GameCharAgent.MagicForgetSpell": "abilities cannot be refunded (user, 2026-11-11)"}
    gone = {m: r for m, r in NOT_IN_GAME.items() if m in have and m not in alt}
    have = collections.Counter({m: n for m, n in have.items() if m not in alt and m not in gone})
    placed, out, seen = set(), [], set()
    for act, todo, ms in G:
        dup = [m for m in ms if m in seen]
        if dup: raise SystemExit(f"listed twice: {dup}")
        seen.update(ms)
        hit = [m for m in ms if m in have]
        placed.update(hit)
        if hit: out.append((act, todo, hit, sum(have[m] for m in hit)))
    rest = [m for m in have if m not in placed]
    unreach = sorted(m for m in rest if any(h in m.split(".", 1)[1] for h in UNREACHABLE_HINTS)
                     or m.split(".", 1)[1] in SERVER_SIDE.get(m.split(".", 1)[0], set()))
    unassigned = sorted(m for m in rest if m not in unreach)
    total = sum(have.values()) + len(alt) + len(gone)
    # Server messages never captured (Rev 1.16 dispatchers wait on Gate 3 too): assign each to the activity group whose
    # method names share the most distinctive CamelCase words with it (generic words below do not count; a tie or no
    # shared word leaves it unassigned). A planning aid like the grouping itself, not evidence.
    import re
    GENERIC = {"Request", "Get", "Set", "Update", "Updated", "Send", "Add", "Added", "Remove", "Removed", "Item", "Items",
               "Info", "Data", "Result", "Results", "Reply", "Answer", "On", "Signal", "Client", "Char", "Character",
               "To", "For", "By", "Is", "In", "Of", "The", "And", "With", "From", "Player", "Feedback", "List", "New",
               "Open", "Close", "Start", "End", "Changed", "Change", "Status", "Accept", "Decline", "ID", "Id", "You",
               "Your", "Me", "My", "All", "Do", "Has", "Been", "Not", "Ok", "Failed", "Success", "Message", "Msg"}
    words = lambda name: {w for w in re.findall(r"[A-Z][a-z0-9]+|[A-Z]+(?![a-z])", name) if len(w) > 2 and w not in GENERIC}
    gwords = {act: set().union(*(words(m.split(".", 1)[1]) for m in ms)) for act, _, ms in G}
    s2c_missing, s2c_group, s2c_unreach = [], {}, []   # unreachable: same name hints as the proxies (GM, Debug, ...)
    s2c_path = S.P("tools", "ghidra", "capture_rpc_server_methods.json")
    if os.path.exists(s2c_path):
        seen_s2c = json.load(open(s2c_path, encoding="utf-8"))["methods"]
        cat0 = json.load(open(S.P("protocol", "rpc_catalog.json"), encoding="utf-8"))
        named0 = S._formal_names(S.context()) if "--no-names" not in sys.argv else {}
        for iface, d in sorted(cat0["server_to_client"].items()):
            base = iface.replace("Dispatch", "")
            for m, e in sorted(d.items()):
                if not e.get("functions") or f"{base}.{m}" in seen_s2c: continue
                if int(e["functions"][0], 16) in named0: continue
                s2c_missing.append(f"{base}.{m}")
                if any(h in m for h in UNREACHABLE_HINTS): s2c_unreach.append(f"{base}.{m}"); continue
                sc = sorted(((len(words(m) & gw), act) for act, gw in gwords.items()), reverse=True)
                if sc and sc[0][0] > 0 and (len(sc) == 1 or sc[1][0] < sc[0][0]):
                    s2c_group.setdefault(sc[0][1], []).append(f"{base}.{m}")
    have_groups = {a for a, *_ in out}
    for act, todo, ms in G:                      # groups whose proxies are all captured may still unlock dispatchers
        if act in s2c_group and act not in have_groups: out.append((act, todo, [], 0))
    reach = sum(n for *_, n in out)
    solo = lambda act: not ("needs another player" in act or "needs two teams" in act or act.startswith(("Group finder",
                                                                                                         "PvP", "Apprentice")))
    unlock = lambda x: x[3] + len(s2c_group.get(x[0], []))
    order = sorted(out, key=lambda x: (not solo(x[0]), -unlock(x)))
    nsolo = sum(n for a, _, _, n in out if solo(a))
    L = ["# Capture plan", "",
         "Which in-game actions to capture so that blocked outgoing RPC proxies get **Gate 3 evidence** (their client calls",
         "decoding byte-exactly in a capture; see [`NAMING.md`](NAMING.md)). Each captured action can unblock the listed",
         "functions for promotion (code review and the user's COMMIT still follow).", "",
         "Generated by `tools/ghidra/capture_plan.py` from the latest `capture_readiness.py` report "
         f"(`{os.path.basename(p)}`); rerun both after each promotion round. Groups are by method name (a planning aid, "
         "not evidence): the capture shows which call an action really sends.", "",
         f"**Status: {total} proxies** pass every automatic anchor and gate except Gate 3, and all {total} decode exactly "
         "as soon as captured (`capture_readiness.py`: MATCH, the proxy's own writes equal the layout `tools/rpc_args.py` "
         f"decodes). **{reach}** look player-reachable, **{nsolo}** of them solo; {len(unreach)} look GM-only, debug-only, "
         "server-side or retired.", "",
         "Progress so far (all promoted with the user's COMMIT): 342 waited on 2026-11-09; the capture `Intros\\Illuminati` "
         "supplied 12 (character creation, nickname suggestion, surgery data, scry message box, shortcuts, passive "
         "abilities, PvP status time, world stat); the Crafting and Kingsmouth captures 8 (RespawnMe, CloseShop, BuyItem, "
         "SellItem, TryLootAll, RequestCraftingFeedback, MoveShortcut, PassiveAbilityUnequip); the cabal captures "
         "`Group\\TradeCabalGroup` and `Group\\MoreCabal` 39 (team, trade, cabal, friends and meet-up, others); "
         "`Group\\Cabal_Management_boz`, `Shopping\\ActualSelling` and `Shopping\\Auction_House_Mail_System` 13 (mail, auction "
         "house selling and buying, cabal invitations and government, character search, split stack, summon pet); "
         "`Inventory\\Inventory_Gear_Bars` 9 (gear builds, repair, stack, cancel buff, title); `Travel\\Death_Travel` 2 "
         "(ClearGhosting, chat commands); 2026-11-10/11.", "",
         "**Capture filter:** `tcp and net 37.18.0.0/16` (every game server in the 20 captures so far: login, chat, "
         "character and zone servers on TCP 7000-7017). Do not narrow it to the /24 blocks seen so far: zone server "
         "addresses come from the servers, and a new zone may sit elsewhere in the range.", "",
         "**After capturing** (save the `.pcapng` anywhere under `D:\\Projects\\TSW Decomp\\work\\captures`; "
         "captures stay local):", "",
         "    tools\\.venv\\Scripts\\python.exe -I tools\\census.py                            # PassBlob extracts into tools\\.census_cache (not --quick)",
         "    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\review_packet.py --refresh-captures   # counts only; ~1 min, ~170 MB",
         "    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\review_packet.py --screen proxy       # ~1 GB while it runs", "",
         "The screen lists the proxies that now pass every automatic gate; each still needs a code review, a plan, a "
         "snapshot and the user's COMMIT (NAMING.md). Methods seen in a capture but not decoding exactly show up as Gate 3 "
         "failures: their decoders need fixing first (exact or unhandled).", "",
         "Other open items that also need captures: the item-key test (crafting, a rare/event item or a store reward), a "
         "busy area with other players, another zone (PlayfieldF bit mask), and new activities in general (OPEN_ITEMS.md).",
         "",
         f"**Names a capture can unlock:** {total} proxies (client calls) and {len(s2c_missing)} dispatchers (server "
         f"messages never captured). The table ranks each activity by both: {sum(len(v) for v in s2c_group.values())} of "
         f"the server messages are assigned to an activity by shared words in their method names (a guess a capture "
         f"settles), {len(s2c_unreach)} look GM-only or debug-only by the same name hints as the proxies, and the rest "
         f"are listed per interface below.", "",
         "| Group | Proxies | Server messages (likely) | Names to unlock | Solo? | What to do in game |",
         "|---|---|---|---|---|---|"]
    for x in order:
        act, todo, hit, n = x
        L.append(f"| {act} | {n} | {len(s2c_group.get(act, []))} | **{unlock(x)}** | {'yes' if solo(act) else 'no'} | {todo} |")
    L.append(f"| (probably not reachable: GM, debug, server-side, retired Facebook) | {len(unreach)} | - | - | - | skip |")
    L += ["", f"Solo-friendly groups first: **{nsolo} proxies** can be unblocked without other players.", "",
          "Tips: start each capture before logging in (so login traffic is included), do one group of actions per "
          "capture, and note the order of actions. Captures stay local (they contain login data).", "",
          "Known counting gap: `GameAgent.SignalPassBlob` (the client's PassBlob send) is in every capture but is decoded "
          "as PassBlobs, so the RPC capture counts skip it; Gate 3 for it needs the PassBlob counts instead.", "",
          "## Methods per group", ""]
    for act, todo, hit, n in order:
        L += [f"**{act}** ({n}): " + (", ".join(sorted(hit)) or "(all its client calls already captured)"), ""]
        if s2c_group.get(act):
            L += [f"  Server messages likely with it ({len(s2c_group[act])}): "
                  + ", ".join(f"`{m}`" for m in sorted(s2c_group[act])), ""]
    L += [f"**Probably not reachable from a normal client** ({len(unreach)}): " + ", ".join(unreach), ""]
    if gone:
        L += [f"## Not offered by the live game ({len(gone)})", "",
              *[f"- `{m}`: {r}" for m, r in sorted(gone.items())], ""]
    if alt:
        L += [f"## Probably alternative paths ({len(alt)})", "",
              "For each of these the same action was already captured under a sibling call (same method on another "
              "interface, ByName instead of ByID, or VicinityChatMessage instead of SignalChatVicinity), so the current "
              "client most likely never sends them; a dedicated capture is not worth it. Listed as: waiting call <- "
              "sibling seen in the captures.", "",
              *[f"- `{m}` <- `{s}`" for m, s in sorted(alt.items())], ""]
    if unassigned:
        L += [f"**Unassigned** ({len(unassigned)}): " + ", ".join(unassigned), ""]
    # Rev 1.16: every server message never captured keeps its dispatcher at CANDIDATE_PENDING_GATES (Gate 3)
    s2c = S.P("tools", "ghidra", "capture_rpc_server_methods.json")
    if os.path.exists(s2c):
        seen = json.load(open(s2c, encoding="utf-8"))["methods"]
        cat = json.load(open(S.P("protocol", "rpc_catalog.json"), encoding="utf-8"))
        L += ["## Server messages never captured (SOP Rev 1.16 dispatchers)", "",
              "Each dispatcher needs at least one captured frame of its message (Gate 3). These arrive when the action "
              "happens: many come with the client actions above (a reply or a notification), others only when something "
              "happens to you (a mail arrives, a teammate joins, an item sells).", ""]
        tot = miss_n = 0
        for iface, d in sorted(cat["server_to_client"].items()):
            base = iface.replace("Dispatch", "")
            ms = sorted(m for m, e in d.items() if e.get("functions"))
            miss = [m for m in ms if f"{base}.{m}" not in seen]
            tot += len(ms); miss_n += len(miss)
            if miss: L += [f"**{base}** ({len(miss)} of {len(ms)} not yet captured): " + ", ".join(f"`{m}`" for m in miss), ""]
        L.insert(L.index("## Server messages never captured (SOP Rev 1.16 dispatchers)") + 2,
                 f"**{miss_n} of {tot} dispatchers wait for a capture of their message.**")
    open(S.P("CAPTURE_PLAN.md"), "w", encoding="utf-8", newline="\n").write("\n".join(L))
    print(f"total {total}; reachable {reach} in {len(out)} groups; probably unreachable {len(unreach)}; unassigned {len(unassigned)}")
    print(f"server messages never captured: {len(s2c_missing)}; assigned to a group: {sum(len(v) for v in s2c_group.values())}; "
          f"GM/debug by name: {len(s2c_unreach)}")
    for x in sorted(out, key=lambda x: -unlock(x)): print(f"   {unlock(x):3}  ({x[3]} proxies + {len(s2c_group.get(x[0], []))} msgs)  {x[0]}")


if __name__ == "__main__":
    main()
