# How trading works

A plain-English description of buying, selling and sending things in the client (`TheSecretWorldDX11.exe` and its interface), in our own words. It is a first version and stays general: shops, trading with another player, the auction house, mail and the cabal's bank.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of some read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## The short version

The client never changes your money by itself. It sends a request, and the server decides and reports back. Items are a little different: when you put one into the bank or a trade, the client moves it in its own copy first, as the page about the [inventory](INVENTORY.md) explains. The checks in the client only save you from a useless request.

## Shops

When you talk to a shop, the server sends its goods. The client keeps them in a shop object while the window is open. The window passes each action to that object:

| Action | Function |
|---|---|
| buy what lies at a place in the shop | `0xfaac80`, read |
| sell something from an inventory | `0xfaacc0`, read |
| undo a sale | `0xfaadb0`, read |
| close the shop | `0xfaad70`, read |

- **Undo:** the shop remembers what you sold, and the client keeps the number of sales you can still undo (`0xfaadf0`, read).
- **Repairing** does not go through the shop object. It belongs to your character's own items, one at a time or all together (`0xfaad00` and `0xfaad40`, read).
- **Some shops only buy from you.** The client sees that from one bit in a value of the character behind the shop (`0x7183a0`, read).

Seen in captures: the server answers shop requests quickly. Of the sales whose answer we can read, 148 of 149 were followed within 3 seconds by the message that the item was sold and by a new amount of money. The same holds for all 25 purchases. We have only one undone sale, and the server answered it with the message that the item was bought back.

## Trading with another player

The messages show the steps:

1. One player asks and the other starts the trade, or blocks it.
2. Both put in items and money. Each change is sent on its own, and the other side sees it.
3. Both accept. You can take your acceptance back.
4. The server completes the trade, or someone stops it.

The exchange is a decision of the server. The client shows the state it is told.

Seen in captures: after 8 of 9 acceptances the server completed the trade within 3 seconds. After 4 of 16 changes of the money, it said that the partner no longer accepts. Interpretation: a change takes back an acceptance that was already given.

## The auction house

Things you sell must lie in your bank. So a sale is named by a place in the bank, not by an item (`0xfb46d0`, read). Each item in the bank carries a mark that says it is for sale (`0xfb4710`, read). The price is stored with the item, as four values (`0xfb49d0`, read).

- **Search:** the client builds a search from the form and sends it. The answer is a list with a number of its own.
- **Buy:** the client sends the item and the number of the search it came from (`0xfb4770`, read).
- **Fees:** there are two. The listing fee is paid when you offer the item, and is at least 1. The commission is taken from the price when it is sold. Both percentages come from the game's settings.

Seen in captures: all 8 searches whose answer we can read got a list back. We have one readable sale offer and one readable purchase, too few to say more.

A price has four parts in the code. Interpretation: an earlier plan allowed prices in more than one currency.

## Mail

Mail and the auction house share one object in the client and one group of messages to the server.

- A mail can hold text, money and items. The text can be up to 3,000 characters long in the window.
- Items you attach must be in your bank. If one is not, the client tries to move it there first, and tells you when that fails. It refuses an item that is for sale, that cannot be mailed, or that is still on cooldown. How many you can attach comes from the game's settings (`0xfb3d70`, read).
- You can take one attachment or all of them. Both use the same request; "all" is the item number 0 (`0xfb3b30` and `0xfb3b70`, read).
- You can delete a mail, or call back one that you sent (`0xfb3cb0` and `0xfb3cf0`, read).
- The little sign for new mail comes from a mark on your character (`0xfb3d30`, read).

Seen in captures: all 17 requests for the list of mails whose answer we can read were answered with mails. Our three deleted mails are in recordings that started after login, where the server's side cannot be read.

## The cabal's bank

Putting money in: the client first checks that you have that much (`0xfb6820`, read). Taking money out: the client checks one bit of what your rank allows (`0xfb6970` and `0xfb68b0`, read). If a check fails, you get a message and nothing is sent. The balance is stored with the cabal (`0xfb6a10`, read).

More about ranks is on the page about [teams and cabals](TEAMS_AND_CABALS.md).

## For anyone who builds a server

The checks in the client are only for comfort. Anyone can change a client, so a server for a game like this must check everything itself. We do not know how the real server does it. A safe one would, for every request:

- check that the items and the money really belong to the character, at the moment they change hands;
- do both sides of a trade in one step, so that either everything happens or nothing does;
- lock what is offered, for sale or in a mail, so that it cannot be used in two places at once;
- cancel an acceptance when anything in the trade changes after it;
- work out prices, fees and amounts itself, and refuse negative or far too large numbers;
- check permissions again, for example for the cabal's bank;
- handle a repeated request only once;
- keep a log, so that mistakes can be found and undone.

This is general advice, not a list of mistakes in the game. If you find a real one, please tell the makers of the game in private.

## Left out on purpose

This page leaves out anything that mostly helps to cheat. The shop for real money has [its own page](ITEM_SHOP.md).

## Still open

- How the client shows the history of sales.
- What the four parts of a price were meant for.

The links from the interface to these functions are in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
