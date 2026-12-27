// The parts of the game's memory functions that several files share.
#pragma once
#include "two.h"

#include <windows.h>

// A group of blocks of one size.
struct Pool
{
    Pool* next;
    void* unknown_04;
    unsigned free_blocks;
    unsigned block_size;
    unsigned block_count;
};
static_assert(sizeof(Pool) == 0x14, "the blocks start at 0x14");

// A critical section, made when it is first needed.
struct Lock
{
    CRITICAL_SECTION section;
    // Makes the critical section.
    Lock() { InitializeCriticalSection(&section); }
    // Gives the critical section back.
    ~Lock() { DeleteCriticalSection(&section); }
};
static_assert(sizeof(Lock) == 0x18, "the client asks for 0x18 bytes");

// Holds a lock, if there is one, until the end of a block.
struct Holder
{
    Lock* const lock;
    // Takes the lock.
    explicit Holder(Lock* taken) : lock(taken)
    {
        if (lock) EnterCriticalSection(&lock->section);
    }
    // Lets the lock go.
    ~Holder()
    {
        if (lock) LeaveCriticalSection(&lock->section);
    }
};

// An array of a fixed size that counts its items.
template <class Item, unsigned Most> struct StaticArray
{
    unsigned size;
    Item items[Most];

    // Gives an item and reports a wrong place.
    Item& operator[](unsigned place)
    {
        if (!(place < size)) FUN_004643f0("place < size", "static_array.h", 0x63, 1);
        return items[place];
    }

    // Adds an item at the end.
    void push_back(const Item& item)
    {
        if (!(size < Most)) FUN_004643f0("size < Most", "static_array.h", 0x80, 1);
        ++size;
        new (&(*this)[size - 1]) Item(item);
    }

    // Takes an item out and moves the later ones.
    void remove_at(unsigned place)
    {
        if (!(place < size)) FUN_004643f0("place is in", "static_array.h", 0x8f, 1);
        (*this)[place].~Item();
        for (unsigned later = place + 1; later < size; ++later) (*this)[later - 1] = items[later];
        --size;
    }
};

// A function that the heap calls.
struct Callback
{
    void* function;
    // Takes the function.
    Callback(void* taken) : function(taken) {}
};

// The heap below the pools; the fifth virtual function takes a block back.
struct MainHeap
{
    virtual void unknown_00() = 0;
    virtual void* unknown_04(unsigned size, unsigned alignment) = 0;
    virtual void unknown_08() = 0;
    virtual unsigned unknown_0c(void* block) = 0;
    virtual void unknown_10(void* block) = 0;
    int numbers[4];
    StaticArray<Callback, 64> callbacks;
};
static_assert(offsetof(MainHeap, callbacks) == 0x14, "the client reads the count there");

// The pools for blocks of one size, with their own lock.
struct BlockPools
{
    Lock* lock;
    const char* name;
    Pool* first;
    Pool* best;
    int unknown_10;
    int unknown_14;

    explicit BlockPools(const char* taken);
    ~BlockPools();
    Lock* get_lock();
    void choose();
};
static_assert(sizeof(BlockPools) == 0x18, "the client steps by 0x18");

extern MainHeap* g_main_heap;
extern Pool** g_pools;
extern unsigned g_pool_count;
extern DWORD g_depth_slot;
extern BlockPools* g_block_pools;

Pool* FUN_00885040(void* block);
Lock* FUN_00884c80();
void FUN_00887f90(Pool* pool, void* block);

// Counts one step down in this thread.
inline void enter()
{
    TlsSetValue(g_depth_slot, (char*)TlsGetValue(g_depth_slot) + 1);
}

// Counts one step up in this thread.
inline void leave()
{
    TlsSetValue(g_depth_slot, (char*)TlsGetValue(g_depth_slot) - 1);
}
