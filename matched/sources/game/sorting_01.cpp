// flags: /GS /EHsc /fp:fast
// Lists that the library sorts by a float.
//
// The functions compared here belong to the library's headers; this file only makes the compiler
// build them, for five kinds of entries. From their code:
//   0x00CE3DE0, 0x00CE3F70, 0x00CE3D10 (entries of 24 bytes, the largest first)
//   0x00D30D50, 0x00D30CC0 (entries of 8 bytes), 0x0052A730, 0x0052A6B0 (pairs)
//   0x008ADFA0, 0x008AE030 (pointers to entries)

#include "shared.h"

#include <algorithm>
#include <utility>

struct WideEntry {
    int unknown_0, unknown_4;
    float key;
    int unknown_c, unknown_10, unknown_14;
};

struct ShortEntry {
    int value;
    float key;
};

typedef std::pair<int, float> PairEntry;

struct EarlyKey {
    int unknown_0;
    float key;
};

struct LateKey {
    int unknown_0, unknown_4, unknown_8;
    float key;
};

// The largest key comes first.
struct LargestFirst {
    __forceinline bool operator()(const WideEntry& a, const WideEntry& b) const
    {
        return a.key > b.key;
    }
};

// The smallest key comes first.
struct SmallestFirst {
    __forceinline bool operator()(const ShortEntry& a, const ShortEntry& b) const
    {
        return a.key < b.key;
    }
    __forceinline bool operator()(const PairEntry& a, const PairEntry& b) const
    {
        return a.second < b.second;
    }
    __forceinline bool operator()(const EarlyKey* a, const EarlyKey* b) const
    {
        return a->key < b->key;
    }
    __forceinline bool operator()(const LateKey* a, const LateKey* b) const
    {
        return a->key < b->key;
    }
};

// Sorts a list of one kind.
template<class Entry, class Order>
__declspec(noinline) void sort_list(Entry* begin, Entry* end)
{
    std::sort(begin, end, Order());
}

// Sorts a list of every kind once, so that the linker does not drop the functions.
void use_sorting(int count)
{
    void* const any = g_pointer;
    WideEntry* const wide = static_cast<WideEntry*>(any);
    ShortEntry* const brief = static_cast<ShortEntry*>(any);
    PairEntry* const pairs = static_cast<PairEntry*>(any);
    const EarlyKey** const early = static_cast<const EarlyKey**>(any);
    const LateKey** const late = static_cast<const LateKey**>(any);

    sort_list<WideEntry, LargestFirst>(wide, wide + count);
    sort_list<ShortEntry, SmallestFirst>(brief, brief + count);
    sort_list<PairEntry, SmallestFirst>(pairs, pairs + count);
    sort_list<const EarlyKey*, SmallestFirst>(early, early + count);
    sort_list<const LateKey*, SmallestFirst>(late, late + count);
}

void (*volatile k_sorting)(int) = use_sorting;
