// flags: /GS /fp:fast
// Questions about the stats of a character, and stats set from factors.

#include "shared.h"

#include <float.h>
#include <math.h>
#include <vector>

// One stat as a percentage of another.
template<int Now, int Most, int Mode>
__forceinline float stat_percentage(Character* who)
{
    const float now = (float)who->stats.stat(Now, Mode);
    return now / who->stats.stat(Most, Mode) * 100.0f;
}

// Guess: conditions of an ability or an effect, because all six take the same seven arguments and
// use two of them.
//
// 0x005E29B0 (stats 0x1b and 1), 0x005E2AA0 (0x1fa and 0x1fb), 0x005E2BA0 (0x1f8 and 0x1f9)
template<int Now, int Most, int Mode>
bool __stdcall is_above(int, int, int, Character* who, int, int, int percent)
{
    // The limit stands first: the client makes it a float before it asks for the second stat.
    if (who && (float)percent < stat_percentage<Now, Most, Mode>(who)) return true;
    return false;
}

// 0x005E2A20 (stats 0x1b and 1), 0x005E2B20 (0x1fa and 0x1fb), 0x005E2C20 (0x1f8 and 0x1f9)
template<int Now, int Most, int Mode>
bool __stdcall is_below(int, int, int, Character* who, int, int, int percent)
{
    if (who && (float)percent > stat_percentage<Now, Most, Mode>(who)) return true;
    return false;
}

// The nearest whole number.
__forceinline int rounded(float number)
{
    const double wide = number + 0.5f;
    return (int)floorf((float)wide);
}

// 0x0079F060: the counterpart of stat_f0_as_factor.
void set_stat_f0_from_factor(Character* who, float factor)
{
    who->stats.set_stat(0xf0, rounded(factor * 100.0f) - 100);
}

// 0x0079F120
void set_stat_168_from_factor(Character* who, float factor)
{
    who->stats.set_stat(0x168, rounded(factor * 100.0f));
}

// 0x0079DA30: which of eight directions an angle belongs to, 0 to 7.
__declspec(noinline) int direction_of(float angle)
{
    int direction = rounded(angle * 4.0f * 0.31830987f);
    if (direction < 0) direction += 8;
    return direction;
}

// Guess: the states that a character is in, by their numbers.
struct StateList {
    int unknown_0, unknown_4;
    std::vector<int> states;

    __forceinline bool holds(int wanted) const;
};

// Whether a state is in the list.
__forceinline bool StateList::holds(int wanted) const
{
    for (std::vector<int>::const_iterator i = states.begin(); i != states.end(); ++i) {
        if (*i == wanted) return true;
    }
    return false;
}

struct StateHolder {
    char unknown_0[0x10];
    const StateList* list;
};

struct Slowed {
    char unknown_0[0x104];
    WholeStats stats;
    char unknown_108[0x30c];
    const StateHolder* holder;

    float factor_43d_43e();
    float factor_445_446();
    float factor_f2();
};
static_assert(offsetof(Slowed, holder) == 0x414, "place of the holder");

// 0x009981E0: the smaller of two stats, in ten-thousandths, as a factor that is not below zero.
float Slowed::factor_43d_43e()
{
    const int first = stats.stat(0x43e, 2);
    const int second = stats.stat(0x43d, 2);
    const int& smallest = first < second ? first : second;
    float factor = (float)smallest * 0.0001f + 1.0f;
    if (0 > factor) factor = 0;
    return factor;
}

// 0x009982C0: only in state 11, in five-thousandths; else 1.
float Slowed::factor_445_446()
{
    const StateList* const list = holder->list;
    if (!list || !list->holds(11)) return 1.0f;
    const int first = stats.stat(0x446, 2);
    const int second = stats.stat(0x445, 2);
    const int& smallest = first < second ? first : second;
    float factor = (float)smallest * 0.0002f + 1.0f;
    if (0 > factor) factor = 0;
    return factor;
}

// 0x00998370: the same with a stat that is a float.
float Slowed::factor_f2()
{
    const StateList* const list = holder->list;
    if (!list || !list->holds(11)) return 1.0f;
    float factor = stats.real_value(0xf2, 2) + 1.0f;
    if (0 > factor) factor = 0;
    return factor;
}

struct Countdown {
    char unknown_0[8];
    float left;

    float advance(int, float amount);
};

// 0x0081CA80: takes time away and gives back what was too much.
float Countdown::advance(int, float amount)
{
    if (left != 0) {
        if (left == FLT_MAX) return 0;
        amount = left - amount;
        left = amount;
        if (amount > 0) return 0;
        left = 0;
        return -amount;
    }
    return amount;
}

struct WithNumber {
    char unknown_0[0x60];
    float number;
};

struct NumberCache {
    char unknown_0[0x20];
    std::vector<const WithNumber*> list;
    char unknown_30[0x2e];
    bool is_known;
    char unknown_5f[0x21];
    float largest;

    __declspec(noinline) float get_largest();
};
static_assert(offsetof(NumberCache, largest) == 0x80, "place of the largest number");

// 0x00BF7960: the largest number of a list, looked for once.
float NumberCache::get_largest()
{
    if (!is_known) {
        largest = -1.0f;
        for (unsigned i = 0; i < list.size(); ++i) {
            const float number = list[i]->number;
            if (number > largest) largest = number;
        }
        is_known = true;
    }
    return largest;
}

// Calls or keeps every function once, so that the linker does not drop it.
void use_conditions(int)
{
    // Only for the match: this block makes the compiler align the stack in the functions of this
    // file that have a double. The client's file must have held something of the kind.
    __declspec(align(16)) float aligned_block[4] = {g_fsink, 0, 0, 0};
    g_pointer = aligned_block;
    g_fsink = aligned_block[0];

    keep_whole(is_above<0x1b, 1, 2>);
    keep_whole(is_above<0x1fa, 0x1fb, 0>);
    keep_whole(is_above<0x1f8, 0x1f9, 0>);
    keep_whole(is_below<0x1b, 1, 2>);
    keep_whole(is_below<0x1fa, 0x1fb, 0>);
    keep_whole(is_below<0x1f8, 0x1f9, 0>);
    keep_whole(set_stat_f0_from_factor);
    keep_whole(set_stat_168_from_factor);
    keep_whole(&Slowed::factor_43d_43e);
    keep_whole(&Slowed::factor_445_446);
    keep_whole(&Slowed::factor_f2);
    keep_whole(&Countdown::advance);

    g_isink = direction_of(g_fsink);
    g_fsink = static_cast<NumberCache*>(g_pointer)->get_largest();
}

void (*volatile k_conditions)(int) = use_conditions;
