// flags: /GS
// The memory functions: they stand in a loop of calls with the error handler, as in the client.
#include "two.h"

#include <sstream>

// Works on a number and builds a text.
KEEP void more_text()
{
    double number = 3;
    for (int i = 0; i < g_isink; ++i) {
        far_away(g_pointer, &number);
        number *= 1.5;
    }
    g_isink = (int)number + 9;
    {
        std::string text(g_text);
        far_away(&text, 0);
    }
}

// Reports that there is no memory.
KEEP void deep_new(void* block)
{
    double number = 2;
    for (int i = 0; i < g_isink; ++i) {
        far_away(block, &number);
        number *= 1.5;
    }
    g_isink = (int)number;
    FUN_004643f0(g_text, g_text, 4, 1);
}

// 0x00882D10: gives a block of memory (stands for it)
KEEP void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags)
{
    g_isink = alignment + flags;
    if (g_isink == 4) deep_new(0);
    return far_block(size);
}

// A group of blocks of one size.
struct Pool
{
    void* unknown_00;
    void* unknown_04;
    void* unknown_08;
    unsigned block_size;
    unsigned block_count;
};
static_assert(sizeof(Pool) == 0x14, "the blocks start at 0x14");

// The heap below the pools; the fifth virtual function takes a block back.
struct MainHeap
{
    virtual void unknown_00() = 0;
    virtual void* unknown_04(unsigned size, unsigned alignment) = 0;
    virtual void unknown_08() = 0;
    virtual void unknown_0c() = 0;
    virtual void unknown_10(void* block) = 0;
};

int g_freed;
MainHeap* g_main_heap;
Pool** g_pools;
unsigned g_pool_count;
void (*g_check_block)(void* block, unsigned size);

// 0x00885040: finds the pool that a block belongs to
KEEP Pool* FUN_00885040(void* block)
{
    for (unsigned i = 0; i < g_pool_count; ++i) {
        Pool* const pool = g_pools[i];
        const unsigned whole_size = (pool->block_size + 4) * pool->block_count;
        if (block >= pool + 1 && (char*)block < (char*)(pool + 1) + whole_size) return pool;
    }
    return 0;
}

// 0x00887F90: checks a block and puts it back into its pool (stands for it)
KEEP void FUN_00887f90(Pool* pool, void* block)
{
    if (*(unsigned*)((char*)block + pool->block_size) != 0xcafef00d) {
        double number = 2;
        for (int i = 0; i < g_isink; ++i) {
            far_away(block, &number);
            number *= 1.5;
        }
        g_isink = (int)number;
        {
            std::ostringstream text;
            text << g_text << g_isink;
            std::string whole = text.str();
            far_away(&whole, 0);
        }
        FUN_004643f0(g_text, g_text, 4, 1);
    }
    pool->unknown_00 = block;
}

// 0x00884FF0: puts a block back into its pool (stands for it, without the lock)
KEEP void FUN_00884ff0(Pool* pool, void* block)
{
    far_free(pool->unknown_04);
    FUN_00887f90(pool, block);
    far_free(pool->unknown_08);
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
