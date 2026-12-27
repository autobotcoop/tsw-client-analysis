// flags: /GS /fp:fast
// Limits, steps, stats and questions about a few numbers.

#include "shared.h"

#include <math.h>

// 0x004CF160
float absolute_value(float value)
{
    const double wide = value;
    return (float)fabs(wide);
}

// 0x006B68E0
int is_less(const float* a, const float* b)
{
    return *a < *b;
}

struct Vector3 {
    float x, y, z;
};

// 0x0090C2D0
int is_lower(const Vector3* a, const Vector3* b)
{
    return a->z < b->z;
}

struct Space {
    Vector3 low, high;
};

// 0x00881C10
__declspec(noinline) int is_inside(const Space* space, const Vector3* point)
{
    return point->x >= space->low.x && point->y >= space->low.y && point->z >= space->low.z &&
           space->high.x >= point->x && space->high.y >= point->y && space->high.z >= point->z;
}

// 0x004D1F00
__declspec(noinline) int three_are_zero(const float* parts)
{
    return parts[0] == 0 && parts[1] == 0 && parts[2] == 0;
}

// 0x004D1EC0
__declspec(noinline) bool four_are_zero(const float* parts)
{
    // Two returns: with one the compiler fills the whole register.
    if (parts[0] == 0 && parts[1] == 0 && parts[2] == 0 && parts[3] == 0) return true;
    return false;
}

struct FourNumbers {
    char unknown_0[0x20];
    float unknown_20, unknown_24, unknown_28;
    char unknown_2c[0xc];
    float unknown_38;
};
static_assert(offsetof(FourNumbers, unknown_38) == 0x38, "place of the fourth number");

// 0x00808FC0
__declspec(noinline) int is_any_not_zero(const FourNumbers* numbers)
{
    return !(numbers->unknown_20 == 0 && numbers->unknown_24 == 0 && numbers->unknown_28 == 0 &&
             numbers->unknown_38 == 0);
}

struct Signs {
    char unknown_0[0xbc];
    float unknown_bc;
    char unknown_c0[0x2c];
    float unknown_ec;
    char unknown_f0[0xdc];
    float unknown_1cc;
};
static_assert(offsetof(Signs, unknown_1cc) == 0x1cc, "place of the third number");

float g_value_if_not_negative = 3;  // read from memory each time, so not const

// 0x00807D70
__declspec(noinline) int is_bc_positive(const Signs* signs)
{
    return signs->unknown_bc > 0;
}

// 0x00807D90
__declspec(noinline) int is_bc_negative(const Signs* signs)
{
    return signs->unknown_bc < 0;
}

// 0x00808FA0
__declspec(noinline) int is_1cc_positive(const Signs* signs)
{
    return signs->unknown_1cc > 0;
}

// 0x00808F30
__declspec(noinline) float negative_or_global(const Signs* signs)
{
    const float value = signs->unknown_ec;
    return value < 0 ? value : g_value_if_not_negative;
}

struct TwoNumbers {
    char unknown_0[0x18];
    float unknown_18, unknown_1c;

    int is_18_set() const;
    int is_second_larger() const;
};

// 0x004C7AD0
int TwoNumbers::is_18_set() const
{
    return unknown_18 != 0;
}

// 0x004C7B80
int TwoNumbers::is_second_larger() const
{
    return unknown_1c > unknown_18;
}

// Guess: something that plays and ends. It rests on the comparisons of 0x34 with 1 and of 0x8
// with 0, and on the byte at 0x20 that is held against the number of entries.
struct Sequence {
    char unknown_0[8];
    float unknown_8;
    int unknown_c;
    int** begin;
    int** end;
    char unknown_18[8];
    unsigned char next;
    char unknown_21[0x13];
    float progress;

    int is_8_zero() const;
    int is_done() const;
    int is_finished() const;
    int is_running() const;
};
static_assert(offsetof(Sequence, progress) == 0x34, "place of the progress");

// 0x00809260
int Sequence::is_8_zero() const
{
    return unknown_8 == 0;
}

// 0x00809310
int Sequence::is_done() const
{
    return unknown_8 == 0 || next >= static_cast<unsigned>(end - begin);
}

// 0x0081D300
int Sequence::is_finished() const
{
    return progress == 1.0f && unknown_8 == 0;
}

// 0x0081D330
int Sequence::is_running() const
{
    return progress < 1.0f;
}

struct MaybeEmpty {
    char unknown_0[8];
    float unknown_8;
    char unknown_c[8];
    int unknown_14, unknown_18;

    int is_empty() const;
};

// 0x0081A630
int MaybeEmpty::is_empty() const
{
    return unknown_8 == 0 || (unknown_14 == 0 && unknown_18 == 0);
}

struct Repeating {
    char unknown_0[0x38];
    float interval;
    float left;
    unsigned step;
    unsigned steps;

    void advance(float amount);
};

// 0x00725E80
void Repeating::advance(float amount)
{
    left -= amount;
    if (left < 0) {
        if (step >= steps) step = 0;
        if (steps) ++step;
        left = interval;
    }
}

struct Limited {
    char unknown_0[0x60];
    float value;
    char unknown_64[8];
    float lowest;
    float highest;

    void set(float new_value);
};

// 0x009164E0
void Limited::set(float new_value)
{
    // Both limits are read first and each case stores for itself, as in the client.
    const float low = lowest;
    const float high = highest;
    if (low > new_value) {
        value = low;
        return;
    }
    if (high >= new_value) {
        value = new_value;
        return;
    }
    value = high;
}

struct Total {
    char unknown_0[0x7c];
    float sum;

    void add(float amount);
};

// 0x00A717E0
void Total::add(float amount)
{
    sum += amount;
}

struct Factor {
    char unknown_0[0x24];
    float value;
};

float g_largest_factor = 5;  // read from memory each time, so not const

// 0x004D1130
__declspec(noinline) void halve(Factor* factor)
{
    factor->value = larger(factor->value * 0.5f, 0.0625f);
}

// 0x004D10F0
__declspec(noinline) void twice(Factor* factor)
{
    const float limit = g_largest_factor;
    factor->value = smaller(factor->value * 2.0f, limit);
}

unsigned g_part;
unsigned g_whole;

// 0x008E7E10
__declspec(noinline) float part_of_whole()
{
    return (float)g_part / (float)g_whole;
}

struct Weighted {
    char unknown_0[0x74];
    float weight;
    char unknown_78[8];
    unsigned other_flags : 10;
    unsigned has_weight : 1;

    // The question mark keeps the client's way through a bool.
    __forceinline void set_has_weight(bool on) { has_weight = on ? 1 : 0; }
};

// 0x00C706F0
__declspec(noinline) void set_weight(Weighted* weighted, float weight)
{
    weighted->weight = weight;
    weighted->set_has_weight(weight != 0);
}

struct Resettable {
    char unknown_0[0x11c];
    float unknown_11c;
    char unknown_120[0xb0];
    float unknown_1d0;
};
static_assert(offsetof(Resettable, unknown_1d0) == 0x1d0, "place of the second number");

struct Resetter {
    void reset(Resettable* object);
};

// 0x0081B4C0
void Resetter::reset(Resettable* object)
{
    object->unknown_1d0 = 0;
    if (0 != object->unknown_11c) object->unknown_11c = 0;  // zero first, as the client compares
}

struct TimedStep {
    char unknown_0[0x90];
    int at;
};

int g_now;

// 0x00807690
__declspec(noinline) float weight_at(const TimedStep* step)
{
    if (step->at <= g_now) return 0.05f;
    const int distance = step->at - g_now;
    return distance * distance * 0.075f + 0.05f;
}

// 0x009944A0
float WholeStats::percent(int id, int mode)
{
    return stat(id, mode) * 0.01f;
}

// 0x00994520
float Character::divided_by_stat_36(float amount)
{
    return amount / (stats.stat(0x36, 0) * 0.4f + 4.6f);
}

// 0x0079EFF0 (stat 0x1a5), 0x0079F0F0 (stat 0x168)
template<int Stat>
float stat_as_percent(Character* who)
{
    return who->stats.stat(Stat, 2) * 0.01f;
}

// 0x0079F020
float stat_f0_as_factor(Character* who)
{
    // In double, unlike its neighbours: the client's constants have eight bytes here.
    return (float)((who->stats.stat(0xf0, 2) + 100.0) * 0.01);
}

struct Owned {
    char unknown_0[0xc];
    Character* owner;

    float percent_aa(int);
};

// 0x00659F00
float Owned::percent_aa(int)
{
    float percent = owner->stats.stat(0xaa, 2) * 0.01f;
    if (percent < 0) percent = 0;
    return percent;
}

struct Leveled {
    char unknown_0[0x5a8];
    float unknown_5a8;
};

// 0x00C3DFC0
__declspec(noinline) int level_of(const Leveled* const* holder)
{
    const Leveled* const leveled = *holder;
    if (!leveled) return 0;
    if (leveled->unknown_5a8 >= 150.0f) return 4;
    if (leveled->unknown_5a8 >= 110.0f) return 3;
    if (leveled->unknown_5a8 >= 95.0f) return 2;
    if (leveled->unknown_5a8 >= 80.0f) return 1;
    return 0;
}

struct Random {
    unsigned seed;

    __declspec(noinline) float between(float low, float high);
};

// 0x00C6D410: the two numbers of the seed are those of rand() in Microsoft's C library.
float Random::between(float low, float high)
{
    seed = seed * 0x343fd + 0x269ec3;
    const unsigned drawn = seed & 0x7fff0000;
    return (high - low) * (1.0f / 0x7fff0000) * drawn + low;
}

struct ThreeParts {
    float first, second, third;
};

// 0x00C4BC20: three numbers from 0 to 1 out of 15 bits. Guess: a colour, for its three parts of
// 5 bits.
__declspec(noinline) ThreeParts unpack_fifteen_bits(float packed)
{
    const float part_size = 1.0f / 31.0f;
    ThreeParts parts;
    int bits = (int)packed;
    parts.third = (bits & 0x1f) * part_size;
    bits >>= 5;
    parts.second = (bits & 0x1f) * part_size;
    bits >>= 5;
    parts.first = (bits & 0x1f) * part_size;
    return parts;
}

// Calls or keeps every function once, so that the linker does not drop it.
void use_numbers(int)
{
    // Only for the match: this block makes the compiler align the stack in the functions of this
    // file that have a double. The client's file must have held something of the kind.
    __declspec(align(16)) float aligned_block[4] = {g_fsink, 0, 0, 0};
    g_pointer = aligned_block;
    g_fsink = aligned_block[0];

    keep_whole(absolute_value);
    keep_whole(is_less);
    keep_whole(is_lower);
    keep_whole(&TwoNumbers::is_18_set);
    keep_whole(&TwoNumbers::is_second_larger);
    keep_whole(&Sequence::is_8_zero);
    keep_whole(&Sequence::is_done);
    keep_whole(&Sequence::is_finished);
    keep_whole(&Sequence::is_running);
    keep_whole(&MaybeEmpty::is_empty);
    keep_whole(&Repeating::advance);
    keep_whole(&Limited::set);
    keep_whole(&Total::add);
    keep_whole(&Resetter::reset);
    keep_whole(&WholeStats::percent);
    keep_whole(&Character::divided_by_stat_36);
    keep_whole(stat_as_percent<0x1a5>);
    keep_whole(stat_as_percent<0x168>);
    keep_whole(stat_f0_as_factor);
    keep_whole(&Owned::percent_aa);

    void* const any = g_pointer;
    const float* const parts = static_cast<const float*>(any);
    g_isink = is_inside(static_cast<const Space*>(any), static_cast<const Vector3*>(any));
    g_isink = three_are_zero(parts);
    if (four_are_zero(parts)) g_isink = 1;
    g_isink = is_any_not_zero(static_cast<const FourNumbers*>(any));
    g_isink = is_bc_positive(static_cast<const Signs*>(any));
    g_isink = is_bc_negative(static_cast<const Signs*>(any));
    g_isink = is_1cc_positive(static_cast<const Signs*>(any));
    g_fsink = negative_or_global(static_cast<const Signs*>(any));
    halve(static_cast<Factor*>(any));
    twice(static_cast<Factor*>(any));
    g_fsink = part_of_whole();
    set_weight(static_cast<Weighted*>(any), g_fsink);
    g_fsink = weight_at(static_cast<const TimedStep*>(any));
    g_isink = level_of(static_cast<const Leveled* const*>(any));
    g_fsink = static_cast<Random*>(any)->between(g_fsink, g_fsink);
    *static_cast<ThreeParts*>(any) = unpack_fifteen_bits(g_fsink);
}

void (*volatile k_numbers)(int) = use_numbers;
