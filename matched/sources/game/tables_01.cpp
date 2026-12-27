// flags: /GS /EHsc /fp:fast
// Hash tables of the library, which grow when they are too full, and a power of ten.
//
// The functions of the tables belong to the library's headers; this file only makes the compiler
// build them: 0x006285B0, 0x00C4C3A0, 0x00DB1BF0.

#include "shared.h"

#include <math.h>

#include <string>
#include <unordered_map>
#include <unordered_set>

struct TwoWhole {
    int first, second;
};

struct FourWhole {
    int first, second, third, fourth;
};

// Uses one kind of table in the two ways that make it grow.
template<class Key, class Value>
struct TableUser {
    typedef std::tr1::unordered_map<Key, Value> Table;

    // Adds an entry by insert.
    static __declspec(noinline) void add(Table& table)
    {
        const Key key = Key();
        const Value value = Value();
        table.insert(std::pair<const Key, Value>(key, value));
        g_isink = table.size();
    }

    // Adds an entry by asking for it.
    static __declspec(noinline) void ask(Table& table)
    {
        const Key key = Key();
        table[key] = Value();
        g_isink = table.size();
    }

    // Both on a new table.
    static void run()
    {
        Table table;
        add(table);
        ask(table);
        g_pointer = &table;
    }
};

// 0x0097C9F0: the library's power with a whole exponent, inline.
__declspec(noinline) double power_of_ten(int exponent)
{
    return pow(10.0, exponent);
}

// Runs every kind of table and the power of ten once.
void use_tables(int number)
{
    TableUser<int, int>::run();
    TableUser<unsigned, TwoWhole>::run();
    TableUser<int, FourWhole>::run();
    TableUser<std::string, int>::run();
    TableUser<void*, void*>::run();
    TableUser<unsigned __int64, int>::run();

    std::tr1::unordered_set<int> numbers;
    numbers.insert(number);
    numbers.insert(number + 1);
    g_isink = numbers.size();
    std::tr1::unordered_set<void*> pointers;
    pointers.insert(g_pointer);
    g_isink = pointers.size();

    g_fsink = (float)power_of_ten(number);
}

void (*volatile k_tables)(int) = use_tables;
