# How the item shop, claims and membership work

A plain-English description of the parts of the client (`TheSecretWorldDX11.exe` and its interface) that deal with things bought for real money, in our own words. It is a first version. It is meant for people who want to understand or rebuild the game, for example for a private server.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of some read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## The short version

The client has no shop of its own. The shop is a web page in a browser window inside the game. What you get arrives on a list in the game, and you claim it from there. The game server holds that list.

## The shop window

The shop window is a small web browser. When it opens, it looks for a start address in one of the client's settings. If there is one, the window opens it and empties the setting. If not, it opens the front page of the shop, whose address is fixed in the interface file.

Other parts of the game use that setting to open the shop at the right place. For example, when a mission needs extra content that you do not own, the client puts the number of that content into the address and then opens the window (`0xfd5980`, partly read).

Interpretation: prices, payment and the goods are all on the web side. The client never sees them.

## Sales inside the game

There is also a second way to buy, without the web page. The message names show it:

| From the client | From the server |
|---|---|
| ask for the sales | the sales |
| ask for your balance | the new balance |
| ask for the coupons for a sale | the coupons |
| buy: the number of the sale and of a coupon | |

One more message from the server says that it cannot reach the billing server. So the game server asks another server about money, and does not keep it itself.

## The claim list

Each entry on the list has:

- a number of its own, and the number of the sale it came from;
- the item, or an amount of money;
- how many times it can be claimed, and how often is left; some can be claimed without limit;
- the day it runs out, if there is one;
- a text that says where it came from;
- a mark that says if it is new.

The client sends one kind of message for everything you do with the list. A number in it says what you want (`0x6b3f00`, `0x6b3d40`, `0x6b3fa0` and `0x6b3b60`, read):

| Number | What you want | Button function |
|---|---|---|
| 2 | delete one entry | `0xfbc2d0`, read |
| 3 | claim one entry | `0xfbc290`, read |
| 4 | claim everything | `0xfbc260`, read |
| 10 | mark everything as seen | `0xfbc300`, read |

The last one is only sent when there really is something new. The client changes its own copy first and then tells the server.

Interpretation: claiming again without limit is what lets every character on an account take the same item.

## What a bought pet or mount does

The texts of the game name 49 pets and mounts whose source is the item shop. We followed all of them in the files:

1. Each has an item. Using the item starts an ability, and the ability names a script by its number.
2. The script does one thing: it gives the character the mark of this pet or mount. Some also add one to a counter. These marks are the "tags" of the page [Lore and achievements](LORE_AND_ACHIEVEMENTS.md).
3. From then on the mark is what counts, not the item. The server keeps the marks and sends all of them when the character enters the game.
4. To call a pet, the client sends the number of the mark and one more number (`SummonPet`).

Neither the item, nor the ability, nor the script names the body of the pet. So having the model on your computer gives you nothing. Interpretation: the server looks up if the character has the mark, and refuses if not. We cannot see that check, as it is not in the client.

## Waiting rewards

Rewards that you could not take at once have a list of their own. It works in the same way, with the same four numbers, but with a different message (`0xfbd9b0`, `0xfbd9e0`, `0xfbda70` and `0xfbdaf0`, read).

## Membership

Whether someone is a member is one mark in a character value that the client calls "subscription flags".

- **Member** (`0xb7f320`, read): the mark with the value 0x80 is **not** set. So the mark really means "not a member".
- **Unlimited trial** (`0xb7f3e0`, read): the mark with the value 0x4000 is set.

The interface uses membership for a sign next to the name, for a higher limit on some currencies, and for extra rewards on challenges.

There is also a value for the number of months someone has been a customer.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The claim list, the balance and the membership all come from the server.
- A server without a shop can simply send an empty list. Nothing in the parts we read needs the shop to exist.
- The subscription flags are part of the character's values. With the "not a member" mark clear, the client treats everyone as a member.
- The address of the old shop is fixed in the interface. A new server should give its players a page of its own, or no shop window at all.

**What the server should check:**

- An entry belongs to this account, is still there, has not run out and has claims left.
- Whoever calls a pet or a mount has the mark for it. The client sends only a number.
- Giving the item and counting the claim is one step. That includes the case where the inventory is full.
- The limits for members come from the server's own numbers.

## Left out on purpose

This page says nothing about getting paid things from the live game without paying. Where the game is still sold, please buy it there.

## Still open

- Whether the sales inside the game were still in use at the end.
- What the other subscription flags mean.
- How extra content is marked as owned.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md), and the links from the interface to these functions in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
