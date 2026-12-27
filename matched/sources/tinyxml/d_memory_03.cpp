// flags: /GS
// The memory functions: they stand in a loop of calls with the error handler, as in the client.
#include "memory.h"

// Works on a number.
KEEP void more_numbers()
{
    double number = 3;
    for (int i = 0; i < g_isink; ++i) {
        far_away(g_pointer, &number);
        number *= 1.5;
    }
    g_isink = (int)number + 9;
}

// 0x00882D10: gives a block of memory (stands for it)
KEEP void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags)
{
    g_isink = alignment + flags;
    if (g_isink == 4) {
        more_numbers();
        FUN_004643f0(g_text, g_text, 4, 1);
    }
    return far_block(size);
}

int g_freed;
MainHeap* g_main_heap;
Pool** g_pools;
unsigned g_pool_count;
void (*g_check_block)(void* block, unsigned size);
DWORD g_depth_slot;
BlockPools* g_block_pools;
bool g_pool_lock_made;
Lock* g_pool_lock;

// 0x00884C80: gives the lock of the pools and makes it at the first call
KEEP Lock* FUN_00884c80()
{
    if (!g_pool_lock_made) {
        g_pool_lock_made = true;
        g_pool_lock = new Lock;
    }
    return g_pool_lock;
}

// 0x00888830: gives the lock of these pools and makes it at the first call
KEEP Lock* BlockPools::get_lock()
{
    if (lock) return lock == (Lock*)1 ? 0 : lock;
    enter();
    lock = new Lock;
    leave();
    return lock;
}

// 0x00885040: finds the pool that a block belongs to, by halves
KEEP Pool* FUN_00885040(void* block)
{
    if (!g_pool_count) return 0;
    Holder holder(FUN_00884c80());
    Pool** low = g_pools;
    Pool** high = g_pools + g_pool_count;
    for (;;) {
        Pool** const middle = low + (high - low) / 2;
        Pool* const pool = *middle;
        if (block < pool + 1) {
            if (middle <= low) return 0;
            Pool* const before = middle[-1];
            const unsigned size = (before->block_size + 4) * before->block_count;
            if ((char*)block > (char*)(before + 1) + size) return 0;
            high = middle;
        } else {
            const unsigned size = (pool->block_size + 4) * pool->block_count;
            if ((char*)block < (char*)(pool + 1) + size) return pool;
            if (low == middle) return 0;
            low = middle;
        }
    }
}

// 0x00887F90: checks a block and puts it back into its pool (stands for it)
KEEP void FUN_00887f90(Pool* pool, void* block)
{
    if (*(unsigned*)((char*)block + pool->block_size) != 0xcafef00d) {
        more_numbers();
        FUN_004643f0(g_text, g_text, 4, 1);
    }
    pool->next = (Pool*)block;
}

// 0x00884FF0: puts a block back into its pool
KEEP void FUN_00884ff0(Pool* pool, void* block)
{
    Holder holder(g_block_pools[pool->block_size / 4 - 1].get_lock());
    FUN_00887f90(pool, block);
}

// 0x00883070: takes a block of memory back
KEEP void FUN_00883070(void* block)
{
    if (!block) return;
    char* start = (char*)block;
    ++g_freed;
    Pool* const pool = FUN_00885040(block);
    if (pool) {
        start -= (start - (char*)pool - 0x14) % (pool->block_size + 4);
        FUN_00884ff0(pool, start);
        return;
    }
    g_check_block(start - 0xc, *(unsigned*)(start - 4));
    *(unsigned short*)(start - 0x10) = 0;
    if (g_main_heap) g_main_heap->unknown_10(start - *(int*)(start - 0x14));
}

void* volatile taken[] = {(void*)&FUN_00882d10, (void*)&FUN_004643f0, (void*)&FUN_00883070};

// Gives memory for an object.
void* operator new(size_t size)
{
    return FUN_00882d10(size, 8, 0);
}

// Takes the memory of an object back.
void operator delete(void* block)
{
    FUN_00883070(block);
}
