// flags: /GS
// More of the game's memory functions, written after the client's code.
#include "memory.h"

#include <boost/crc.hpp>
#include <map>
#include <psapi.h>

#pragma comment(lib, "psapi.lib")

// Makes one object at the first call and gives it from then on.
template <class Kind> struct Single
{
    static bool made;
    static Kind* object;
    // Gives the object.
    static Kind* get()
    {
        if (!made) {
            made = true;
            object = new Kind;
        }
        return object;
    }
};
template <class Kind> bool Single<Kind>::made;
template <class Kind> Kind* Single<Kind>::object;

unsigned g_page_size;
unsigned __int64 g_first_limit;
unsigned __int64 g_second_limit;
unsigned g_unknown_7c;
bool g_unknown_80;

// 0x00884350: writes a text into the log (stands for it)
KEEP void FUN_00884350(const char* text)
{
    double number = 0;
    far_away((void*)text, &number);
    g_isink = (int)number;
}

// 0x00883DC0: opens the log (stands for it)
KEEP void FUN_00883dc0()
{
    far_free(g_pointer);
}

// 0x00883F60: writes the state of the memory (stands for it)
KEEP void FUN_00883f60()
{
    far_free((void*)&g_pointer);
}

// 0x00885400: counts one step down in this thread
void FUN_00885400()
{
    enter();
}

// 0x00885420: counts one step up in this thread
void FUN_00885420()
{
    leave();
}

// 0x008830F0: gives the size of a block
KEEP unsigned FUN_008830f0(void* block)
{
    if (!block) return 0;
    Pool* const pool = FUN_00885040(block);
    char* const start = (char*)block;
    if (pool) {
        const unsigned size = pool->block_size;
        return size - (start - (char*)pool - 0x14) % (size + 4);
    }
    void* const whole = start - *(int*)(start - 0x14);
    const unsigned size =
        g_main_heap ? g_main_heap->unknown_0c(whole) : HeapSize(GetProcessHeap(), 0, whole);
    return size - *(int*)(start - 0x14);
}

// 0x00883150: takes whole pages from the system
KEEP void* FUN_00883150(unsigned size)
{
    void* const pages = VirtualAlloc(0, (size + g_page_size - 1) & ~(g_page_size - 1),
                                     MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pages) {
        enter();
        FUN_004643f0("no memory", "memory.cpp", 0xe1, 2);
        leave();
    }
    return pages;
}

// The file that the log goes to; only two of its functions are used here.
struct LogFile
{
    virtual ~LogFile();
    virtual void unknown_04() = 0;
    virtual void unknown_08() = 0;
    virtual void unknown_0c() = 0;
    virtual void unknown_10() = 0;
    virtual void unknown_14() = 0;
    virtual void unknown_18() = 0;
    virtual void unknown_1c() = 0;
    virtual void unknown_20() = 0;
    virtual void unknown_24() = 0;
    virtual void unknown_28() = 0;
    virtual void unknown_2c() = 0;
    virtual void unknown_30() = 0;
    virtual void unknown_34() = 0;
    virtual void unknown_38() = 0;
    virtual void unknown_3c() = 0;
    virtual void unknown_40() = 0;
    virtual void unknown_44() = 0;
    virtual void unknown_48() = 0;
    virtual void unknown_4c() = 0;
    virtual void unknown_50(const char* text, int kind) = 0;
};

bool g_log_on;
bool g_log_other;
LogFile* g_log_file;
char g_log_text[0x100000];
char* g_log_end;
volatile long g_log_state;
bool g_log_lock_made;
Lock* g_log_lock;

// 0x00883EB0: gives the lock of the log and makes it at the first call
KEEP Lock* FUN_00883eb0()
{
    if (!g_log_lock_made) {
        g_log_lock_made = true;
        g_log_lock = new Lock;
    }
    return g_log_lock;
}

// 0x00884530: writes the waiting text of the log
KEEP void FUN_00884530()
{
    if (!g_log_on) return;
    Holder holder(FUN_00883eb0());
    if (g_log_end != g_log_text) {
        g_log_file->unknown_50(g_log_text, 0);
        g_log_end = g_log_text;
        g_log_text[0] = 0;
    }
}

// 0x008485E0: closes the log file (stands for it)
KEEP void FUN_008485e0(LogFile* file)
{
    far_free(file);
}

// 0x00883EF0: ends the log
KEEP void FUN_00883ef0()
{
    if (!g_log_on) return;
    g_log_on = false;
    g_log_other = false;
    FUN_00884530();
    FUN_008485e0(g_log_file);
    if (g_log_file) {
        delete g_log_file;
        g_log_file = 0;
    }
    delete g_log_lock;
    g_log_lock = 0;
}

// 0x008844C0: starts the log
KEEP void FUN_008844c0()
{
    if (InterlockedCompareExchange(&g_log_state, 1, 0) == 0) {
        if (!g_log_on) FUN_00883dc0();
        FUN_00884350("start");
        FUN_00883f60();
    }
}

// 0x00884500: stops the log
KEEP void FUN_00884500()
{
    if (InterlockedCompareExchange(&g_log_state, 0, 1) == 1) {
        FUN_00884350("stop");
        FUN_00883f60();
        FUN_00884530();
    }
}

// 0x00888750: gives the pools of one size back (stands for it)
KEEP BlockPools::~BlockPools()
{
    far_free(first);
}

// 0x008886A0: makes the pools of one size (stands for it)
KEEP BlockPools::BlockPools(const char* taken) : lock(0), name(taken), first(0), best(0)
{
    far_free(this);
}

// 0x00885300: gives all pools back
KEEP void FUN_00885300()
{
    if (g_block_pools) {
        delete[] g_block_pools;
        g_block_pools = 0;
    }
    if (g_pools) {
        delete g_pools;
        g_pools = 0;
    }
    g_pool_count = 0;
    g_unknown_7c = 0;
}

// 0x00885380: reports that new found no memory
KEEP void FUN_00885380()
{
    FUN_00884350("no memory");
    FUN_00884530();
    enter();
    if (g_unknown_80)
        FUN_004643f0("no memory left", "pools.cpp", 0x280, 2);
    else
        FUN_004643f0("no memory, use more", "pools.cpp", 0x284, 2);
    leave();
}

// 0x00885880: adds a function that the heap calls
KEEP void FUN_00885880(void* function)
{
    Holder holder(FUN_00884c80());
    if (g_main_heap) g_main_heap->callbacks.push_back(function);
}

// 0x00885990: gives the number of functions that the heap calls
KEEP unsigned FUN_00885990()
{
    Holder holder(FUN_00884c80());
    if (g_main_heap) return g_main_heap->callbacks.size;
    return 0;
}

// What the game keeps for one address.
struct Kept
{
    int numbers[18];
};
typedef std::map<void*, Kept> KeptMap;

// 0x00885B20: forgets an address
KEEP void FUN_00885b20(void* address)
{
    Single<KeptMap>::get()->erase(address);
}

// Keeps something for an address.
KEEP void keep_address(void* address, const Kept& kept)
{
    Single<KeptMap>::get()->insert(std::make_pair(address, kept));
}

// Looks for an address.
KEEP bool is_kept(void* address)
{
    return Single<KeptMap>::get()->find(address) != Single<KeptMap>::get()->end();
}

// Forgets every address.
KEEP void forget_all()
{
    Single<KeptMap>::get()->clear();
}

typedef StaticArray<unsigned char, 15> Tags;

// A place of its own for every thread, made at the first use.
struct ThreadSlot
{
    DWORD slot;
    // Makes the place, if there is none yet.
    void ensure()
    {
        if (slot == TLS_OUT_OF_INDEXES) {
            slot = TlsAlloc();
            TlsSetValue(slot, 0);
        }
    }
    // Gives what this thread keeps.
    void* get()
    {
        ensure();
        return TlsGetValue(slot);
    }
    // Keeps something for this thread.
    void set(void* value)
    {
        ensure();
        TlsSetValue(slot, value);
    }
};
ThreadSlot g_tags_slot = {TLS_OUT_OF_INDEXES};

// Pools of one size with the size in front.
struct SizedPools
{
    unsigned size;
    BlockPools pools;
    SizedPools();
    void free(void* block);
};
static_assert(sizeof(SizedPools) == 0x1c, "the client asks for 0x1C bytes");

// 0x008873F0: adds a pool (stands for it)
KEEP void FUN_008873f0(BlockPools* pools, unsigned size, unsigned count)
{
    pools->unknown_10 = size;
    pools->unknown_14 = count;
    far_free(pools);
}

// 0x00886AD0: makes pools for the tags
KEEP SizedPools::SizedPools() : size(0x80), pools("tags")
{
    Holder holder(pools.get_lock());
    if (!pools.best) FUN_008873f0(&pools, 0x14, 0x80);
}

// 0x00887300: gives a block back to its pool, or to the free function
KEEP void SizedPools::free(void* block)
{
    Holder holder(pools.get_lock());
    for (Pool* pool = pools.first; pool; pool = pool->next) {
        const unsigned whole_size = (pool->block_size + 4) * pool->block_count;
        if (block >= pool + 1 && (char*)block < (char*)(pool + 1) + whole_size) {
            FUN_00887f90(pool, block);
            return;
        }
    }
    FUN_00883070(block);
}

// 0x008888A0: chooses the pool with the fewest free blocks
KEEP void BlockPools::choose()
{
    if (!first) {
        best = 0;
        return;
    }
    Pool* found = 0;
    for (Pool* pool = first->next; pool; pool = pool->next) {
        if ((!found && pool->free_blocks) ||
            (pool->free_blocks && pool->free_blocks < found->free_blocks))
            found = pool;
    }
    best = found;
}

// The lock of the tags.
struct TagLock : Lock
{
};

// 0x00886B90: makes what the tags need
KEEP void FUN_00886b90()
{
    Single<SizedPools>::get();
    Single<TagLock>::get();
}

// 0x00886D90: gives the tags of this thread (stands for it)
KEEP Tags* FUN_00886d90()
{
    far_free((void*)&g_tags_slot);
    return (Tags*)g_pointer;
}

// 0x00886CF0: gives the tags of a thread back (stands for it)
KEEP void FUN_00886cf0(Tags* tags)
{
    far_free(tags);
}

// 0x00886E70: forgets the tags of this thread
KEEP void FUN_00886e70()
{
    Tags* const tags = (Tags*)g_tags_slot.get();
    if (tags) FUN_00886cf0(tags);
    g_tags_slot.set(0);
}

// Marks the blocks of a part of the program.
struct TagScope
{
    unsigned char tag;
    bool pushed;
    explicit TagScope(unsigned char taken);
    ~TagScope();
};

// 0x00886ED0: sets a tag, unless it is set already
KEEP TagScope::TagScope(unsigned char taken) : tag(taken)
{
    if (Single<SizedPools>::object) {
        Tags* const tags = FUN_00886d90();
        pushed = tags->size < 15 && (tags->size == 0 || (*tags)[tags->size - 1] != tag);
        if (pushed) tags->push_back(tag);
    } else {
        pushed = false;
    }
}

// 0x00886F40: takes the tag away again
KEEP TagScope::~TagScope()
{
    if (pushed) {
        Tags* const tags = FUN_00886d90();
        const unsigned last = tags->size - 1;
        (*tags)[last] = 0;
        tags->remove_at(last);
        if (tags->size == 0) FUN_00886e70();
    }
}

// What the program may set for its memory.
struct Settings
{
    unsigned __int64 first_limit;
    unsigned __int64 second_limit;
    unsigned page_size;
    unsigned unknown_14;
    bool unknown_18;
};

// 0x00887010: takes the settings over
KEEP void FUN_00887010(const Settings& settings)
{
    if (settings.first_limit) g_first_limit = settings.first_limit;
    if (settings.second_limit) g_second_limit = settings.second_limit;
    if (settings.page_size) g_page_size = settings.page_size;
    if (settings.unknown_14) g_unknown_7c = settings.unknown_14;
    g_unknown_80 = settings.unknown_18;
}

// 0x00887200: gives the memory that the program uses
KEEP unsigned __int64 FUN_00887200()
{
    PROCESS_MEMORY_COUNTERS counters;
    counters.cb = sizeof(counters);
    if (GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters)))
        return counters.PagefileUsage;
    return 0;
}

int g_blocks;
int g_bytes;

// 0x00889000: counts a new block
KEEP void FUN_00889000(void* block, unsigned size)
{
    ++g_blocks;
    g_bytes += size;
}

// 0x00889020: counts a block that was given back
KEEP void FUN_00889020(void* block, unsigned size)
{
    --g_blocks;
    g_bytes -= size;
}

// 0x0088C640: the free function of Doug Lea's memory code (stands for it)
KEEP void FUN_0088c640(void* space, void* block)
{
    far_away(space, (double*)block);
}

// A heap of its own.
struct SpaceHeap
{
    int numbers[4];
    void* space;
    unsigned size_of(void* block);
    void free(void* block);
};

// 0x00888EE0: gives the size of a block of this heap
KEEP unsigned SpaceHeap::size_of(void* block)
{
    if (!block) return 0;
    if (!space) FUN_004643f0("space", "space_heap.cpp", 0x72, 1);
    const unsigned head = ((unsigned*)block)[-1];
    if (head & 2) {
        const bool own_pages = !(head & 1) && (((unsigned*)block)[-2] & 1);
        return (head & ~3) - (own_pages ? 8 : 4);
    }
    return 0;
}

// 0x00888F40: gives a block of this heap back
KEEP void SpaceHeap::free(void* block)
{
    if (!space) FUN_004643f0("space", "space_heap.cpp", 0x7a, 1);
    if (block) FUN_0088c640(space, block);
}

// 0x00889040: writes the header of a block
KEEP void FUN_00889040(char* header, unsigned size)
{
    *(unsigned short*)header = 0xe404;
    *(unsigned*)(header + 0xc) = size;
    if (Single<SizedPools>::object)
        *(unsigned __int64*)(header + 4) = *(unsigned __int64*)FUN_00886d90()->items;
    else
        header[4] = 0;
    boost::crc_16_type sum;
    sum.process_bytes(header + 4, 0xc);
    *(unsigned short*)(header + 2) = sum.checksum();
}

// One row of the table of calls.
struct Row
{
    int value;
    int numbers[4];
};

// Points at a row and reports a wrong pointer.
struct RowPointer
{
    Row* row;
    // Takes the pointer.
    explicit RowPointer(Row* taken) : row(taken) {}
    // Gives the row.
    Row& operator*() const
    {
        if (!row) FUN_004643f0("row", "iterator.h", 0x18, 1);
        return *row;
    }
    // Gives the pointer.
    Row* operator->() const
    {
        if (!row) {
            FUN_004643f0("row", "iterator.h", 0x18, 1);
            FUN_004643f0("row", "iterator.h", 0x1d, 1);
        }
        return row;
    }
};

unsigned g_row_count;

// The table of calls.
struct Table
{
    Row* rows;
    unsigned count;
    unsigned capacity;
    // Makes a table with the usual number of rows.
    Table() : rows(0), count(0), capacity(0) { resize(g_row_count); }
    virtual ~Table();
    virtual bool allocate(unsigned wanted, Row** old);
    virtual void release(Row* old);
    void resize(unsigned wanted);
    void clear();
};

// 0x00889810 is its deleting destructor
Table::~Table()
{
    clear();
}

// 0x008897B0: takes memory for more rows
bool Table::allocate(unsigned wanted, Row** old)
{
    if (!old) FUN_004643f0("old", "allocator.h", 0x200, 1);
    Row* const fresh = (Row*)FUN_00882d10(wanted * sizeof(Row), 8, 0);
    if (!fresh) return false;
    *old = rows;
    capacity = wanted;
    rows = fresh;
    return true;
}

// Gives the rows back.
void Table::release(Row* old)
{
    FUN_00883070(old);
}

// 0x008899F0: changes the number of rows (stands for it)
KEEP void Table::resize(unsigned wanted)
{
    count = wanted;
    far_free(this);
}

// 0x00889980: takes all rows out
KEEP void Table::clear()
{
    Row* const end = rows + count;
    for (Row* row = rows; row != end; ++row) RowPointer(row)->~Row();
    release(rows);
    rows = 0;
    capacity = 0;
    count = 0;
}

// The lock of the table of calls.
struct TableLock : Lock
{
};

// 0x008890A0: makes the table of calls
KEEP void FUN_008890a0()
{
    g_row_count = 0x10000;
    Single<TableLock>::get();
    Single<Table>::get();
}

// 0x008894F0: gives the number of rows
KEEP unsigned FUN_008894f0()
{
    if (!Single<Table>::object) return 0;
    return Single<Table>::get()->count;
}

// 0x00889560: gives the first number of a row
KEEP int FUN_00889560(unsigned place)
{
    return (*RowPointer(Single<Table>::get()->rows + place)).value;
}

// 0x008895E0: gives the other numbers of a row
KEEP int* FUN_008895e0(unsigned place)
{
    return (*RowPointer(Single<Table>::get()->rows + place)).numbers;
}

// Calls every function above.
KEEP void use_memory_parts()
{
    void* const block = g_pointer;
    g_isink = FUN_008830f0(block);
    g_pointer = FUN_00883150(g_isink);
    FUN_00883ef0();
    FUN_008844c0();
    FUN_00884500();
    FUN_00885300();
    FUN_00885880(block);
    g_isink = FUN_00885990();
    FUN_00885b20(block);
    keep_address(block, *(Kept*)g_pointer);
    g_isink = is_kept(block);
    forget_all();
    FUN_00886b90();
    {
        TagScope scope((unsigned char)g_isink);
        far_away(&scope, 0);
    }
    ((SizedPools*)block)->free(g_pointer);
    ((BlockPools*)block)->choose();
    FUN_00887010(*(Settings*)block);
    g_isink = (int)FUN_00887200();
    g_isink = ((SpaceHeap*)block)->size_of(g_pointer);
    ((SpaceHeap*)block)->free(g_pointer);
    FUN_00889040((char*)g_pointer, g_isink);
    FUN_008890a0();
    g_isink = FUN_008894f0();
    g_isink = FUN_00889560(g_isink);
    g_pointer = FUN_008895e0(g_isink);
}

void* volatile g_parts[] = {(void*)&FUN_00885400, (void*)&FUN_00885420, (void*)&FUN_00885380,
                            (void*)&FUN_00889000, (void*)&FUN_00889020};
void (*volatile k_use_memory_parts)() = use_memory_parts;
int g_memory_parts_started = (k_use_memory_parts(), g_parts[g_isink] != 0);
