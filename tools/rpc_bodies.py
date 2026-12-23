"""Decode the arguments of direct RPC calls, all that is not a PassBlob. READ_ONLY.

Takes the place of rpc_args.py for new work; that file stays unchanged. Methods and layouts
come from rpc_layouts.py; the messages with containers or records inside were read by hand in
the client's code and stand here, each with the address of the function that reads or writes
it. Their notation is explained in passblob_reader.py. A field without a name in the client is
named by its offset in the object (u48, b4c) or by its place.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

decode_call returns the method, the fields and the result. Results:
  exact              every byte is read
  mismatch           bytes are left over
  error              the arguments do not have the form of their layout
  unhandled          no layout for this method
  unknown endpoint, unknown method
  ignored by client  the client's handler reads nothing of them
  rejected by client (too short)
Usage: python -I rpc_bodies.py CAPTURE [...]   the results of each method over the captures;
--samples N adds N decoded messages. Exit 1 if a capture has no call. No SOP evidence.
"""

from __future__ import annotations

import argparse
import functools
import json
import re
import struct
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

sys.path.append(str(Path(__file__).resolve().parent))

import capture_reader
import passblob_bodies
import passblob_reader as reader
import rpc_layouts

Fields = dict[str, Any]
Body = reader.BodyReader
Decoder = Callable[[Body], Any]

# Messages of one fixed layout.
LAYOUTS = {
    # Login; protocol/LOGIN_FLOW.md
    "UniverseInterface.AckAuthenticate":
        "status:u32 cPlayerID:pair address:text cookie:u32 result:u32",
    "UniverseAgent.InitiateAuthentication": "username:text nGameID:u32",
    "PlayerAgent.LoginCharacter":
        "nCharInstance:u32 dataMap:(text,text)~ cClientLanguage:text regionCode:u16"
        " ageCode:u16 genderCode:u16 igrID:text userType:u32 serviceType:u32",
    "PlayerAgent.FinishGetStartupData": "characterMap:(u32,text)~",
    "PlayerInterface.SetDimensionList":
        "dimensions:(u32,u32,u32,u32,u32,u32,u32,u32,u8,u32,u8)~",
    "PlayerInterface.SendCharacterSettingsCheckSumMap": "charMD5Map:(u32,text)~",
    "PlayerInterface.OverrideGameTweaks": "overrides:(text,u64)~",
    # Game server
    "GameCharInterface.ShortcutBarReply":  # 0x489480
        "i_cShortcuts:(u32,u32,u32,u32,u32,u32)~",
    "GameCharInterface.SendConversationInfo":  # 0x491390
        "partnerID:pair topicDepths:(u32,u32)~",
    "GameCharInterface.UpdateTeamMemberPosList":  # 0x48b670 -> 0x493f90
        "i_cTeamMemberPosList:(u32,u32,u32,u32)~",
    # 0x486fe0: nested and inline checks are mixed, so the names cannot be paired by rule
    "GameCharInterface.ScryShowMessageBox":
        "cText:text nText1:u32 nText2:u32 nText3:u32 nTip1:u32 nTip2:u32 nTip3:u32"
        " nScriptThreadCtxId:u32 cCustomName:text nCtxCookie:u64",
    "GameCharInterfaceProject.ConfirmMainQuestSwitch":  # 0x9e6ae0
        "mainQuestIDsFrom:u32~ mainQuestIDTo:u32",
    "CSPlayerInterface.PvPMatchMakingYouAreInMatchMaking":  # 0xe2a7a0 -> 0xe34850
        "maps:(u32,u8)~ showFifo:u8",
    "CSPlayerInterface.GroupFinderSignupSuccess": "activities:u32~ silent:u8",  # 0xe32f40
    "TradepostInterface.SendMailResult":  # 0xe86410
        "b0:u8 text:text entries:(u32,u32,u32)~",
    "TradepostInterface.OpenTradepost": "cAccessPos:vec3 vMaxDistance:f32",  # 0xe85f80
}

# Messages the client does not read at all (router 0x479330 case 0), and the fewest bytes a
# dispatcher accepts.
IGNORED_BY_CLIENT = {"GameCharInterface.ConnectedToCommunityServer"}
CLIENT_MINIMUM = {"GameCharInterface.UpdateAggroStatus": 12}  # 0x47b3e0: id, u32

FLOAT_NAME = re.compile(r"(^|_)[vf][A-Z]")
GUILD_VERSION = 3
GUILD_MEMBER_RECORD = 3

RECORDS: dict[str, Decoder] = {}
DECODERS: dict[str, Decoder] = {}


class Call(NamedTuple):
    """One direct RPC call of a capture."""

    direction: str
    destination: int | None
    source: int | None
    number: int
    arguments: bytes


def record(name: str) -> Callable[[Decoder], Decoder]:
    """Enter a function as the reader of a record that layouts call @name."""
    def enter(function: Decoder) -> Decoder:
        RECORDS[name] = function
        return function
    return enter


def message(*names: str) -> Callable[[Decoder], Decoder]:
    """Enter a function as the decoder of these messages."""
    def enter(function: Decoder) -> Decoder:
        DECODERS.update(dict.fromkeys(names, function))
        return function
    return enter


def read_list(body: Body, read: Decoder) -> list[Any]:
    """Return a list with an encoded count."""
    return [read(body) for _ in range(body.encoded_count("list"))]


def read_proto(body: Body, name: str) -> Fields:
    """Return a protobuf message with its length before it."""
    return reader.message_fields(reader.parse_message(name, body.blob()))


def read_entry(body: Body) -> Fields:
    """Return an inventory entry (0x61ed50)."""
    return read_proto(body, "ProtoInventoryGameEntry")


def blob_size(body: Body) -> str:
    """Return the size of a blob in words."""
    return f"<{len(body.blob())} bytes>"


# ---- records -------------------------------------------------------------------------------
@record("guild_member")
def read_guild_member(body: Body) -> Fields:
    """Read GuildMember_c (0x4fff70)."""
    if (version := body.one("u8")) != GUILD_VERSION:
        raise reader.BodyError(f"GuildMember_c version {version}")
    found = body.fields("type:u8 character_instance:u32")
    if found["type"] < GUILD_MEMBER_RECORD:
        return found | body.fields("u1c:u8")
    if found["type"] == GUILD_MEMBER_RECORD:  # time is Unix time
        found |= body.fields("name:text u1c:u8 b30:u8 u20:u32 u24:u8 u28:u32 time:u64 u50:u32"
                             " u54:u32 u58:u32 u60:u32 u5c:u32 u64:u32")
    return found


GUILD_BODIES = {
    0: "u64:u64 a:u8 b:u32 c:u8 list1:u32~ text:text flags1:(u8,u8) values1:u32*3"
       " flags2:(u8,u8) values2:u32*2 list2:u32~ values3:u32*11",
    1: "u64:u64 a:u8 b:u32 c:u8 texts:text*3 d:u8 list1:u32~ flags1:(u8,u8) values1:u32*3"
       " flags2:(u8,u8) values2:u32*2 list2:u32~ values3:u32*25",
    2: "a:u8 text:text list1:u32~ values:u32*2",
    3: "values:u32*21",
}


@record("guild")
def read_guild(body: Body) -> Fields:
    """Read a guild record (0x4ff300)."""
    if (version := body.one("u8")) != GUILD_VERSION:
        raise reader.BodyError(f"guild record version {version}")
    found = body.fields("guild_instance:u32 type:u8")
    return found | body.fields(GUILD_BODIES.get(found["type"], ""))


@record("gear")
def read_gear(body: Body) -> Fields:
    """Read GearData (0x62afa0, 0x62b030; written by 0x62ae40, 0x62aec0)."""
    return body.fields("name:text pairs:(u32,u32)~") | {"items": read_list(
        body, lambda one: {"item": passblob_bodies.item_record(one), "u": one.one("u32")})}


@record("friends")
def read_friends(body: Body) -> list[Fields]:
    """Read FacebookFriendsMap (0x45eef0, 0x45aa00, 0x45eb30, 0x45a890)."""
    return read_list(body, lambda one: one.fields("key:u64 u08:u64 b10:u8 u14:u32") | {
        "map": read_list(one, lambda inner: inner.fields(
            "key:u32 u04:u32 u08:u32 text_0c:text u28:u32 u2c:u32"))})


@record("guild_common_ranking")
def read_guild_common_ranking(body: Body) -> list[Fields]:
    """Read GuildCommonRankingMap (0x4c2890, 0x500580)."""
    return read_list(body, lambda one: one.fields("key:pair text:text values:u32*6"))


@record("guild_ranking")
def read_guild_ranking(body: Body) -> list[Fields]:
    """Read GuildRankingMap (0x4c2960, 0x4c2df0, 0x500770)."""
    return read_list(body, lambda one: one.fields("key:u32 entries:(pair,u32,u32)~"))


@record("paintball")
def read_paintball(body: Body) -> Fields:
    """Read PaintballClientServer_c (0x477040)."""
    return body.fields("u00:u32 u28:u32 texts:text*6 values:u32*3 values2:u32*9")


@record("pvp_match")
def read_pvp_match(body: Body) -> Fields:
    """Read PvPMatchInfo_c (0x4fa2e0); the id is there only when the byte +0x66 is 0."""
    found: Fields = {"messages": read_list(body, blob_size)}
    found |= body.fields("list_10:u32~")
    found["block_20"] = body.fields(
        "values:u32*6 text:text values2:u32*4 b64:u8 b65:u8 b66:u8 u68:u32")
    found |= body.fields("u6c:u32")
    return found if found["block_20"]["b66"] else found | body.fields("id:pair")


@record("playfield_instances")
def read_playfield_instances(body: Body) -> list[str]:
    """Read PlayfieldInstanceList_t (0x835a70); its count is a plain u32."""
    return [blob_size(body) for _ in range(body.one("u32"))]


@record("tradepost_result")
def read_tradepost_result(body: Body) -> list[Fields]:
    """Read TradepostSearchResult_t (0x4c2a70, 0x4fb170)."""
    return read_list(body, lambda one: one.fields(
        "u00:u32 text_04:text values:u32*11 u50:u64 map:(u32,u32)~"))


@record("tradepost_result_project")
def read_tradepost_result_project(body: Body) -> list[Fields]:
    """Read TradepostSearchResultProject_t (0x9ebad0, 0xf3f710)."""
    return read_list(body, lambda one: one.fields(
        "u00:u32 text_04:text values:u32*9 u48:u64 map:(u32,u32)~ tail:(u32,u8,u32,u8,u32)"))


@record("community_options")
def read_community_options(body: Body) -> Fields:
    """Read CommunityServerOptions_c (0x4fb510)."""
    return body.fields(
        "b00:u8 list_a:u32~ list_b:u32~ u24:u32 u28:u32 text_2c:text u48:u32")


@record("tradepost_search")
def read_tradepost_search(body: Body) -> Fields:
    """Read TradepostSearch_c (0x4fae50)."""
    return body.fields(
        "text_00:text list_1c:u32~ list_2c:u32~ u3c:u32 u40:u32 u44:u32 u48:u32 u4c:u32"
        " u50:u64 u58:u64 u60:u32 u64:u32 text_84:text text_68:text ua0:u32 ba4:u8")


@record("tradepost_search_project")
def read_tradepost_search_project(body: Body) -> Fields:
    """Read TradepostSearchProject_s (0xf3f400)."""
    return body.fields(
        "text_00:text list_1c:u32~ list_2c:u32~ u4c:u32 u50:u32 u54:u32 u58:u32 u5c:u32"
        " u60:u32 u64:u32 text_84:text text_68:text ua0:u32 ba4:u8 list_3c:u32~")


def read_team(body: Body) -> Fields:
    """Read team information (0x4f9800)."""
    found = body.fields("id_00:pair id_08:pair")
    found["elements_1c"] = read_list(body, lambda one: read_proto(one, "GroupElementData"))
    return found | body.fields("u2c:u32 b30:u8 b31:u8 id_10:pair u18:u32")


def read_raid(body: Body) -> Fields:
    """Read a raid (0x4f9bf0)."""
    return {"team": read_team(body), "teams_34": read_list(body, read_team)} | body.fields(
        "map_44:(pair,u8,u8)~ id_54:pair u5c:u32 b60:u8 id_64:pair u74:u32 id_6c:pair")


def read_scores(body: Body) -> list[Fields]:
    """Read a list of minigame scores (0x494040)."""
    return read_list(body, lambda one: one.fields("key:pair values:u32*5"))


def read_crafting_result(body: Body) -> Fields:
    """Read a crafting result (0x621cc0); the maps and their number have plain counts."""
    found = body.fields("u00:u32 u04:u32 u08:u32 list_0c:u32~ text_1c:text")
    found["items_8c"] = read_list(body, passblob_bodies.item_record)
    found["maps_9c"] = [body.value("(i32,u32)#") for _ in range(body.one("u32"))]
    return found


def read_new_character(body: Body, after: int) -> Fields:
    """Read CreatePlayerCharacter (0xf2f440), with `after` bytes of the call behind it.

    The shared object +0x60 (0x8e62f0) has no mark: without it exactly u5c and those bytes are
    left, with it at least a count more.
    """
    found = body.fields("u54:u32 text_00:text text_1c:text text_38:text u58:u32")
    found["items"] = read_list(
        body, lambda one: (one.one("u32"), passblob_bodies.item_record(one)))
    if len(body.data) - body.position == 4 + after:
        found["entries_60"] = None
    else:
        found["entries_60"] = [body.fields("u28:u32 u1c:u32 u20:u32 text_2c:text")
                               for _ in range(body.one("u32"))]
    return found | body.fields("u5c:u32")


# ---- messages: login -----------------------------------------------------------------------
@message("PlayerInterface.LoginConnectReady")
def read_connect_ready(body: Body) -> Fields:
    """Read the address of the game server and the character."""
    found = body.fields("address:text cookie:u32 character:pair")
    return found | {"playfield_proxy": blob_size(body)}


@message("PlayerInterface.UpdateClientPlayerData")
def read_player_data(body: Body) -> Fields:
    """Read the characters of an account."""
    found = body.fields("account:u32")
    found["characters"] = read_list(body, lambda one: (one.one("u32"), one.fields(
        "account:u32 character:u32 first_name:text u3:u32 u4:u32 second_name:text u:u32*5"
        " u64:u64 u10:u32 u11:u32 language:text u13:u32 u14:u32 settings_md5:text")))
    found |= body.fields("pairs:(u32,u32)~")
    found["fid_data"] = blob_size(body)
    return found | body.fields("u:u32")


@message("UniverseInterface.SetRegionState")
def read_region_state(body: Body) -> Fields:
    """Read the region's settings (0x4426a0)."""
    return {"cRegionData": body.fields("flags:u8*4 f:(f32,f32) flags2:u8*3")}


# ---- messages: character, items, trade -----------------------------------------------------
@message("GameCharInterface.ValidResurrectionSpots")
def read_resurrection_spots(body: Body) -> Fields:
    """Read the places to come back to life (0x47f670, 0x4939b0, 0x6249d0)."""
    return body.fields("i_cPosition:vec3") | {"i_cValidResSpots": read_list(
        body, lambda one: one.fields("position:vec3 spot:u32 playfield:u32 u:u32*4 flag:u8"))}


@message("GameCharInterface.AddItem")
def read_add_item(body: Body) -> Fields:
    """Read a new item (0x47f250)."""
    found = body.fields("inventory:pair position:u32")
    return found | {"item": read_entry(body)} | body.fields("flag:u8")


@message("GameCharInterface.TradePartnerAddedItem")
def read_partner_item(body: Body) -> Fields:
    """Read an item of the trade partner (0x488db0)."""
    return {"i_cItem": read_entry(body)} | body.fields("i_nItemPos:u32")


@message("GameCharInterface.ItemBoughtBack")
def read_bought_back(body: Body) -> Fields:
    """Read an item bought back (0x481640)."""
    found = body.fields("id32:pair u32_a:u32")
    return found | {"item": read_entry(body)} | body.fields("u32_b:u32")


@message("GameCharInterface.CraftingResultFeedback")
def read_crafting_feedback(body: Body) -> Fields:
    """Read the result of crafting (0x489250)."""
    return {"result": read_crafting_result(body)}


@message("GameCharInterface.SendGearManagerLoadingData")
def read_gear_list(body: Body) -> Fields:
    """Read the saved sets of gear (0x490670, 0x4944a0)."""
    return {"data": read_list(body, read_gear)}


@message("GameCharInterface.ShopData")
def read_shop(body: Body) -> Fields:
    """Read the content of a shop (0x480d30, 0x61eca0)."""
    found = body.fields("i_cShopID:pair i_cShopParentID:pair")
    return found | {name: read_proto(body, "ProtoInventoryGame")
                    for name in ("i_cShopContent", "buybackContent")}


@message("GameCharInterfaceProject.GuildBankData")
def read_guild_bank(body: Body) -> Fields:
    """Read the content of a guild bank (0x9e5100)."""
    return ({"i_cShopContent": read_proto(body, "ProtoInventoryGame")}
            | body.fields("i_eFeedback:u32"))


@message("GameCharInterface.DisplayItemLootChatMessage")
def read_loot_message(body: Body) -> Fields:
    """Read a looted item (0x47d5d0)."""
    return {"acgData": passblob_bodies.item_record(body)} | body.fields("amount:u32")


@message("GameCharInterface.HasMaxOfLimitedItem")
def read_limited_item(body: Body) -> Fields:
    """Read an item of which no more can be had (0x47d7e0)."""
    return {"itemData": passblob_bodies.item_record(body)}


@message("GameCharAgentProject.SetCharacterCreationData")
def read_creation_data(body: Body) -> Fields:
    """Read the data of a new character (0x9e9a20)."""
    return {"data": read_new_character(body, 0)}


@message("GameCharAgentProject.SetSurgeryData")
def read_surgery_data(body: Body) -> Fields:
    """Read the data of plastic surgery (0x9e9c00)."""
    return {"data": read_new_character(body, 1)} | body.fields("paymentTokenId:u8")


@message("GameCharInterface.MinigameScoreChanged")
def read_score_change(body: Body) -> Fields:
    """Read changed minigame scores (0x48bb90)."""
    return {"updatelist": read_scores(body)}


@message("GameCharInterface.MinigameFullScore")
def read_full_score(body: Body) -> Fields:
    """Read a minigame's whole score (0x48bd70, 0x4facb0)."""
    found = body.fields("u00:u32 u04:u32 u08:u32 u20:u32")
    found["scores_10"] = read_scores(body)
    return {"i_cScore": found | body.fields(
        "u0c:u32 u24:u32 u28:u32 map_a:(u32,u32)~ map_b:(u32,u32)~ u4c:u32 u50:u64")}


# ---- messages: need or greed ---------------------------------------------------------------
@message("GameCharInterface.CharacterWonNeedGreedNotification")
def read_need_won(body: Body) -> Fields:
    """Read who won an item (0x482160)."""
    return body.fields("charID:pair") | {"itemEntry": read_entry(body)}


@message("GameCharInterface.CharacterPassedNeedGreed")
def read_need_passed(body: Body) -> Fields:
    """Read who passed on an item (0x4823b0)."""
    return body.fields("charID:pair lootbagID:pair itemPos:u32") | {
        "itemEntry": read_entry(body)}


@message("GameCharInterface.CharacterRolledNeedGreed")
def read_need_rolled(body: Body) -> Fields:
    """Read who rolled for an item (0x482730)."""
    return read_need_passed(body) | body.fields("nRoll:u32 bNeed:u8")


@message("GameCharInterface.DoNeedGreedRollForItemsInLootBag")
def read_need_roll(body: Body) -> Fields:
    """Read the items to roll for (0x481d00)."""
    return body.fields("i_cLootBagID:pair i_nItemPos:u32~") | {
        "i_cFallbackLootBagItems": read_proto(body, "ProtoInventoryGame")}


@message("GameCharInterface.OpenDialogForLockedItemsInLootBag")
def read_locked_items(body: Body) -> Fields:
    """Read the locked items of a loot bag (0x482b60)."""
    return body.fields("lootBagID:pair itemPosList:u32~") | {
        "fallbackLootBagItems": read_proto(body, "ProtoInventoryGame")}


# ---- messages: cabals, teams, matches ------------------------------------------------------
@message("CSPlayerInterface.CharacterSearchResult")
def read_character_search(body: Body) -> Fields:
    """Read found characters (0xe1e5a0, 0xe34370, 0x4f9cb0); no capture has a filled list.

    The message type of the entry's protobuf is not known, so its bytes stay as they are.
    """
    return {"i_cResult": read_list(body, lambda one: one.fields(
        "proto_raw:hex text_a:text b28:u8 list_a:u32~ list_b:u32~ u4c:u32 u50:u32 text_b:text"
        " u70:u32"))} | body.fields("i_bMoreHits:u8")


@message("TradepostInterfaceProject.TradepostSearchResults")
def read_tradepost_results(body: Body) -> Fields:
    """Read found offers (0x9e7780, 0x9e7910, 0x9c5240, 0x61a020)."""
    def read_offer(one: Body) -> Fields:
        found = one.fields("u00:u64 u08:u32 text:text u28:u32 u2c:u32 u30:u32 u38:u64")
        return found | {"item": read_entry(one)} | one.fields(
            "u44:u32 u48:u32 u4c:u32 u50:u32 u54:u32")
    return {"cSearchResults": read_list(body, read_offer)}


@message("CSPlayerInterface.YouJoinedTeam")
def read_team_joined(body: Body) -> Fields:
    """Read the team joined (0xe1e060)."""
    return {"i_cTeamInfo": read_team(body)} | body.fields("feedback:u8")


@message("CSPlayerInterface.YouJoinedRaid")
def read_raid_joined(body: Body) -> Fields:
    """Read the raid joined (0xe2c850)."""
    return {"i_cMatch": read_raid(body)}


@message("CSPlayerInterface.RaidTeamJoined")
def read_raid_team(body: Body) -> Fields:
    """Read a team that joined the raid (0xe2c9b0)."""
    return {"i_cTeam": read_team(body)}


@message("CSPlayerInterface.PvPMatchMakingYouJoinedMatch",
         "CSPlayerInterface.PvPMatchMakingMatchRemoved")
def read_match_change(body: Body) -> Fields:
    """Read a match joined or removed (0xe2a010, 0xe2a1c0)."""
    return {"i_cMatch": read_pvp_match(body)}


@message("CSPlayerInterface.GuildCreated")
def read_guild_created(body: Body) -> Fields:
    """Read a new guild (0xe25830)."""
    return {"member": read_guild_member(body), "guild": read_guild(body)}


@message("CSPlayerInterface.GuildMemberJoined")
def read_guild_joined(body: Body) -> Fields:
    """Read a new member (0xe22650)."""
    return body.fields("memberId:pair") | {"member": read_guild_member(body)}


@message("CSPlayerInterface.GuildMemberUpdate")
def read_guild_member_update(body: Body) -> Fields:
    """Read a changed member (0xe22900)."""
    return {"i_cElement": read_guild_member(body)}


@message("CSPlayerInterface.GuildUpdateMember")
def read_guild_update_member(body: Body) -> Fields:
    """Read a member of a guild (0xe25290)."""
    return body.fields("i_nCharInstance:u32 i_cGuildID:pair") | {
        "i_pcMember": read_guild_member(body)}


@message("CSPlayerInterface.GuildUpdateOther")
def read_guild_update_other(body: Body) -> Fields:
    """Read another character's guild (0xe255a0)."""
    return body.fields("i_nCharInstance:u32 i_cGuildID:pair") | {
        "i_pcGuild": read_guild(body)}


@message("CSPlayerInterface.GuildUpdate")
def read_guild_update(body: Body) -> Fields:
    """Read a guild with all its members (0xe24b20, 0xe34660)."""
    return {"i_pcGuild": read_guild(body), "i_pcMember": read_guild_member(body),
            "i_cMemberList": read_list(body, read_guild_member)}


# ---- the way in ----------------------------------------------------------------------------
def read_layout(body: Body, layout: rpc_layouts.Layout) -> Fields:
    """Return the fields of a layout; a u32 whose name marks a float becomes one."""
    found = {}
    for name, kind in layout:
        if kind.startswith("@"):
            found[name] = RECORDS[kind[1:]](body)
        elif kind == "u32" and FLOAT_NAME.search(name):
            found[name] = round(struct.unpack(">f", body.take(4))[0], 4)
        else:
            found[name] = body.value(kind, name)
    return found


@functools.cache
def enum_fields() -> dict[tuple[str, str], dict[int, str]]:
    """Return the names of the numbers of each field that holds an interface enum.

    A number can have several names (a mode and "last mode"); all are given.
    """
    groups = passblob_bodies.protocol_table("ui_enums.json")["groups"]
    fields = {}
    for link in passblob_bodies.protocol_table("enum_fields.json")["links"]:
        if link["established"]:
            interface, _, method = link["message"].partition(".")
            names = defaultdict(list)
            for value in groups[link["enum"]]:
                names[value["number"]].append(value["name"])
            message = rpc_layouts.Method(interface, method, 0, {}).full_name
            fields[message, link["field"]] = {
                number: " / ".join(found) for number, found in names.items()}
    return fields


def find_names(full_name: str, found: Fields) -> dict[int | str, str]:
    """Return the game texts of the ids in a message, by id, and its enum names, by field."""
    names = {}
    for name, value in found.items():
        enum = enum_fields().get((full_name, name))
        if enum and value in enum:
            names[name] = enum[value]
        if "Spell" in name:
            names |= reader.text_names(reader.ABILITY, [value])
    if full_name.endswith("ShortcutBarReply"):
        names |= reader.text_names(reader.ABILITY, [slot[2] for slot in found["i_cShortcuts"]])
    if full_name.endswith("ValidResurrectionSpots"):
        names |= reader.text_names(
            reader.PLAYFIELD, [spot["playfield"] for spot in found["i_cValidResSpots"]])
    if full_name.endswith("AddItem") and "item" in found:
        names |= reader.text_names(
            reader.ITEM, [found["item"].get("item_data", {}).get("template1")])
    return names


def decode_arguments(direction: str, method: rpc_layouts.Method,
                     arguments: bytes) -> tuple[Fields | None, str]:
    """Return the fields and the result of a known method's arguments."""
    name = method.full_name
    if name in IGNORED_BY_CLIENT:
        return ({"bytes_not_read_by_client": len(arguments)},
                "ignored by client" if arguments else "exact")
    if len(arguments) < CLIENT_MINIMUM.get(name, 0):
        return {"bytes": len(arguments)}, "rejected by client (too short)"
    body = Body(arguments)
    try:
        if name in DECODERS:
            found = DECODERS[name](body)
        elif name in LAYOUTS:
            found = body.fields(LAYOUTS[name])
        else:
            layout = rpc_layouts.find_layout(direction, method)
            if layout is None:
                return (None, "unhandled") if arguments else ({}, "exact")
            found = read_layout(body, layout)
    except reader.BodyError as reason:
        return {"error": str(reason)}, "error"
    if not body.at_end():
        return found, f"mismatch ({body.position}/{len(arguments)})"
    if names := find_names(name, found):
        found["names"] = names
    return found, "exact"


def find_method(call: Call) -> rpc_layouts.Method | None:
    """Return the method of a call."""
    return rpc_layouts.find_method(call.direction, call.destination, call.number, call.source)


def decode_call(call: Call) -> tuple[str | None, Fields | None, str]:
    """Return the method, the fields and the result of a call."""
    if rpc_layouts.find_interface(call.direction, call.destination, call.source) is None:
        return None, None, "unknown endpoint"
    method = find_method(call)
    if method is None:
        return None, None, "unknown method"
    return method.full_name, *decode_arguments(call.direction, method, call.arguments)


# ---- captures ------------------------------------------------------------------------------
def endpoint_type(field: int | bytes | None) -> int | None:
    """Return the type number of an endpoint field; None when there is none."""
    if field is None:
        return None
    if not isinstance(field, bytes):
        raise ValueError("an endpoint is no message")
    number = capture_reader.read_fields(field).get(1)
    if isinstance(number, bytes):
        raise ValueError("an endpoint type is no number")
    return number


def read_call(direction: str, payload: bytes) -> Call | None:
    """Return the call in a frame, None without a method; ValueError if the form is unknown."""
    if len(payload) < capture_reader.LENGTH.size:
        raise ValueError("no room for the routing length")
    end = capture_reader.LENGTH.size + capture_reader.LENGTH.unpack_from(payload)[0]
    if end > len(payload):
        raise ValueError("the routing runs past the end")
    routing = capture_reader.read_fields(payload[capture_reader.LENGTH.size:end])
    number = routing.get(4)
    if number is None:
        return None
    if isinstance(number, bytes):
        raise ValueError("the method is no number")
    return Call(direction, endpoint_type(routing.get(1)), endpoint_type(routing.get(2)),
                number, payload[end:])


def is_blob(call: Call) -> bool:
    """Tell whether a call carries a PassBlob, which passblob_bodies.py decodes."""
    method = find_method(call)
    return method is not None and "PassBlob" in method.name


def read_calls(direction: capture_reader.Direction) -> Iterator[Call]:
    """Yield the calls of a direction but PassBlobs; add unreadable routings to problems."""
    broken = 0
    for frame in direction.frames:
        if frame.control or not frame.crc_ok:
            continue
        try:
            call = read_call(direction.name, frame.payload)
        except ValueError:
            broken += 1
            continue
        if call is not None and not is_blob(call):
            yield call
    if broken:
        direction.problems.append(f"{broken} routings do not parse")


def main() -> int:
    """Print the results of each method over the captures."""
    parser = argparse.ArgumentParser(description="Decode the direct RPC calls of captures.")
    parser.add_argument("captures", nargs="+", type=Path, metavar="CAPTURE")
    parser.add_argument("--samples", type=int, default=0, metavar="N")
    options = parser.parse_args()
    results: defaultdict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    samples: dict[str, Fields | None] = {}
    without = 0
    for capture in options.captures:
        count = 0
        directions, skipped = capture_reader.read_capture(capture)
        for direction in directions:
            for call in read_calls(direction):
                name, found, result = decode_call(call)
                name = name or f"{call.destination}:{call.number}"
                results[call.direction, name][result.partition(" (")[0]] += 1
                if result == "exact":
                    samples.setdefault(name, found)
                count += 1
            if direction.frames and direction.problems:
                print(f"not handled, {capture.name} {direction.name}: "
                      f"{'; '.join(direction.problems)}", file=sys.stderr)
        if skipped:
            print(f"not handled, {capture.name}: {skipped} segments without an IPv4 address",
                  file=sys.stderr)
        without += not count
    for (side, name), counts in sorted(results.items(), key=lambda item: -item[1].total()):
        print(f"{counts.total():6}  {side}  {name:52} "
              + ", ".join(f"{result} {number}" for result, number in counts.most_common()))
    print("TOTAL", dict(sum(results.values(), Counter())))
    for name, found in list(samples.items())[:options.samples]:
        print("  ", name, json.dumps(found)[:160])
    return 1 if without else 0


if __name__ == "__main__":
    raise SystemExit(main())
