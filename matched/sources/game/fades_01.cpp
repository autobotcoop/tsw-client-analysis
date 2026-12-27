// flags: /GS /fp:fast
// Windows that fade in and out, sizes of lists, and other small things of the interface.

#include "shared.h"

#include <windows.h>

#include <float.h>
#include <math.h>
#include <vector>

#pragma comment(lib, "user32.lib")

// 52 virtual functions stand in front of the one that is called.
struct Fading : Slots<51> {
    virtual void finished();

    char unknown_4[0x40];
    int is_hidden;
    char unknown_48[0xdc];
    bool is_running;
    int direction;
    float seconds;
    float reached;
    float level;
    bool unknown_138, unknown_139;

    void fade_in(float new_seconds);
    void fade_out(float new_seconds);
};
static_assert(offsetof(Fading, level) == 0x134, "place of the level");

// 0x008F1D00
void Fading::fade_in(float new_seconds)
{
    if (new_seconds > 0 && (level <= 0.99999f || !is_hidden)) {
        direction = 1;
        seconds = new_seconds;
        if (!is_running) {
            is_running = true;
            reached = 0;
        }
        unknown_138 = false;
        unknown_139 = true;
    } else {
        is_running = false;
        level = 1.0f;
        unknown_138 = true;
        unknown_139 = true;
        finished();
    }
}

// 0x008F1D90
void Fading::fade_out(float new_seconds)
{
    if (new_seconds != 0 && !(0.00001f > level)) {
        direction = -1;
        seconds = new_seconds;
        if (!is_running) {
            is_running = true;
            reached = 1.0f;
        }
        unknown_139 = false;
        unknown_138 = true;
    } else {
        level = 0;
        unknown_138 = true;
        unknown_139 = true;
        is_running = false;
        finished();
    }
}

struct WholePair {
    int first, second;

    WholePair(int new_first, int new_second) : first(new_first), second(new_second) {}
};

// Guess: a value of a message, which stands in place up to 16 bytes and elsewhere above.
struct StoredValue {
    int kind;
    unsigned size;
    union {
        char in_place[0x10];
        const void* elsewhere;
    };

    __forceinline const void* data() const { return size <= 0x10 ? in_place : elsewhere; }
    __declspec(noinline) WholePair as_whole_pair() const;
    __declspec(noinline) Point as_float_pair() const;
};

// 0x00984D50: two whole numbers (the kinds 10 and 11) or two floats (16 and 17).
WholePair StoredValue::as_whole_pair() const
{
    // Each kind has its own code: the client's table of jumps shows that they were not joined.
    switch (kind) {
    case 16: {
        const float* const real = static_cast<const float*>(data());
        return WholePair((int)real[0], (int)real[1]);
    }
    case 17: {
        const float* const real = static_cast<const float*>(data());
        return WholePair((int)real[0], (int)real[1]);
    }
    case 10: {
        const int* const whole = static_cast<const int*>(data());
        return WholePair(whole[0], whole[1]);
    }
    case 11: {
        const int* const whole = static_cast<const int*>(data());
        return WholePair(whole[0], whole[1]);
    }
    }
    return WholePair(0, 0);
}

// 0x00984C90: the same as floats. Kind 10 is copied first and kind 11 is not.
Point StoredValue::as_float_pair() const
{
    switch (kind) {
    case 16: {
        const float* const parts = static_cast<const float*>(data());
        return Point(parts[0], parts[1]);
    }
    case 17: {
        const float* const parts = static_cast<const float*>(data());
        return Point(parts[0], parts[1]);
    }
    case 11: {
        const int* const whole = static_cast<const int*>(data());
        return Point((float)whole[0], (float)whole[1]);
    }
    case 10: {
        const WholePair whole = *static_cast<const WholePair*>(data());
        return Point((float)whole.first, (float)whole.second);
    }
    }
    return Point(0, 0);
}

struct ListItem {
    char unknown_0[0x15c];
    float height, width;
};

struct ItemList {
    char unknown_0[0x3fc];
    std::vector<const ListItem*> items;

    Point needed_size() const;
};
static_assert(offsetof(ItemList, items) == 0x3fc, "place of the items");

// 0x00A9CB30: all heights with 20 between them, and the largest width.
Point ItemList::needed_size() const
{
    Point size(-1.0f, -1.0f);
    int left = items.size();
    for (std::vector<const ListItem*>::const_iterator i = items.begin(); left != 0; --left, ++i) {
        const ListItem& item = **i;
        const float height = item.height;
        const float width = item.width;
        if (width > size.y) size.y = width;
        size.x += height + 20.0f;
    }
    return size;
}

struct TwoCounts {
    int unknown_0, unknown_4;
    unsigned first, second;
};

struct FloatCounts {
    float first, second;

    // The second one is set first, as in the client.
    FloatCounts() { first = second = 0; }
    FloatCounts(float new_first, float new_second) : first(new_first), second(new_second) {}
};

struct CountHistory {
    char unknown_0[0x90];
    std::vector<const TwoCounts*> entries;
};

// 0x00BD8290: the two counts of the last entry.
__declspec(noinline) FloatCounts last_counts(const CountHistory* history)
{
    if (history->entries.size()) {
        const TwoCounts* const last = history->entries[history->entries.size() - 1];
        if (last) return FloatCounts((float)last->first, (float)last->second);
    }
    return FloatCounts();
}

struct Placed {
    int unknown_0, unknown_4;
    int x, y, width, height;
    char unknown_18[0x28];
    RECT whole;
    char unknown_50[0x10c];
    RECT square;
    RECT rest;

    void place_parts();
};
static_assert(offsetof(Placed, square) == 0x15c, "place of the square");

// How wide a rectangle is.
__forceinline int width_of(const RECT& area)
{
    return area.right - area.left;
}

// How high a rectangle is.
__forceinline int height_of(const RECT& area)
{
    return area.bottom - area.top;
}

// 0x00C016B0: a square on the left side, and the rest beside it with a quarter between them.
void Placed::place_parts()
{
    SetRect(&whole, x, y, x + width, y + height);
    square = whole;
    square.right = height_of(square) + square.left;
    rest = whole;
    rest.left += (int)(width_of(square) * 1.25f);
}

struct TimesTen {
    char unknown_0[0x14];
    float share;
    float least, most;

    void set_steps(unsigned steps);
};

// The smaller one by reference, as std::min gives it.
__forceinline const unsigned& smaller_whole(const unsigned& a, const unsigned& b)
{
    return b < a ? b : a;
}

// The larger one by reference, as std::max gives it.
__forceinline const unsigned& larger_whole(const unsigned& a, const unsigned& b)
{
    return a < b ? b : a;
}

// 0x004CBFB0: zero to ten steps as a share from 0 to 1.
void TimesTen::set_steps(unsigned steps)
{
    const unsigned lowest = 0;
    const unsigned highest = 10;
    share = smaller_whole(larger_whole(steps, lowest), highest) * 0.1f;
    if (steps != 0) {
        least = 0;
        most = FLT_MAX;
    } else {
        most = least + 1.0f;
    }
}

struct Panel {
    char unknown_0[0x1b8];
    Box box;
};

struct PanelList {
    char unknown_0[0x470];
    std::vector<const Panel*> panels;

    __declspec(noinline) int index_at(const Point& point) const;
};

// 0x00FF4980: the number of the panel at a point, or -1.
int PanelList::index_at(const Point& point) const
{
    const size_t count = panels.size();
    for (size_t i = 0; i < count; ++i) {
        const Box& box = panels[i]->box;
        if (box.low.x > point.x || point.x > box.high.x) continue;
        if (box.low.y > point.y || point.y > box.high.y) continue;
        return i;
    }
    return -1;
}

struct CenteredPanel {
    char unknown_0[0x1b8];
    Box box;
    char unknown_1c8[0x660];
    Point first_shift, second_shift;
    bool is_moving;
    char unknown_839[0x7b];
    const CenteredPanel* content;
    char unknown_8b8[0x14];
    float left_border, right_border;

    void center_content(int);
};
static_assert(offsetof(CenteredPanel, left_border) == 0x8cc, "place of the borders");

// 0x01003B40: half of the free width, as a whole number.
void CenteredPanel::center_content(int)
{
    const float own_width = box.high.x - box.low.x;
    const float needed = content->box.high.x - content->box.low.x;
    const double half = (own_width - needed - right_border + left_border) * 0.5f;
    const float shift = floorf((float)half);
    first_shift.x = shift;
    first_shift.y = shift;
    second_shift.x = 0;
    second_shift.y = 1.0f;
    is_moving = false;
}

struct FlagNode {
    FlagNode* next;
    FlagNode* previous;
    struct Flagged {
        char unknown_0[0x2c];
        bool is_changed;
    }* thing;
};

struct SharedSetting {
    char unknown_0[0x50];
    FlagNode* users;
    char unknown_54[0x38];
    float value, value_again;
    char unknown_94[0x18];
    CRITICAL_SECTION section;
};
static_assert(offsetof(SharedSetting, section) == 0xac, "place of the section");

SharedSetting* g_shared_setting;

// Holds a section as long as it lives.
struct Holding {
    CRITICAL_SECTION* section;

    __forceinline explicit Holding(CRITICAL_SECTION* held) : section(held)
    {
        if (section) EnterCriticalSection(section);
    }
    __forceinline ~Holding()
    {
        if (section) LeaveCriticalSection(section);
    }
};

// 0x00D1EFC0: sets the value and marks everything that uses it as changed.
void __stdcall set_shared_value(float value)
{
    SharedSetting* const setting = g_shared_setting;
    const Holding holding(&setting->section);
    if (setting->value != value) {
        setting->value = value;
        setting->value_again = value;
        for (FlagNode* node = setting->users->next; node != setting->users; node = node->next)
            node->thing->is_changed = true;
    }
}

struct FirstPart : Slots<11> {
    virtual void value_was_set(bool is_other) { g_isink = is_other; }

    char unknown_4[0x118];
    float amount;
    int first, second;
    char unknown_128[0x9c];
};

struct SecondPart {
    virtual void set_value(float, int, int) { g_isink = 1; }
};

struct TwoParts : FirstPart, SecondPart {
    virtual void set_value(float new_amount, int new_first, int new_second);
};

// 0x0044F660: a function of the second base class, called with a pointer to that part.
void TwoParts::set_value(float new_amount, int new_first, int new_second)
{
    bool is_other = false;
    if (new_amount != amount || first != new_first || second != new_second) is_other = true;
    amount = new_amount;
    first = new_first;
    second = new_second;
    value_was_set(is_other);
}

struct NumberPair {
    int asked, taken;
};

// Pairs of stats; the list ends with -1.
extern const NumberPair k_stat_pairs[];
const NumberPair k_stat_pairs[] = {{822, 823}, {834, 835}, {1089, 1090}, {1091, 1092}, {832, 833},
                                   {836, 837}, {816, 817}, {1083, 1084}, {1085, 1086}, {1093, 1094},
                                   {818, 819}, {828, 829}, {830, 831},   {142, 143},   {1087, 1088},
                                   {140, 141}, {-1, -1}};

// The partner of a stat, or -1.
__forceinline int paired_stat(int asked)
{
    for (int i = 0; k_stat_pairs[i].asked != -1; ++i) {
        if (asked == k_stat_pairs[i].asked) return k_stat_pairs[i].taken;
    }
    return -1;
}

struct HoldsCharacter;

// Guess: a part of the interface that shows stats.
struct StatView {
    __declspec(noinline) float paired_stat_value(int asked, const HoldsCharacter* holder) const;
};

struct HoldsCharacter {
    char unknown_0[0xc];
    Character* who;
};

// 0x0065C3C0: the partner of a stat, in twentieths.
float StatView::paired_stat_value(int asked, const HoldsCharacter* holder) const
{
    const int taken = paired_stat(asked);
    if (taken == -1) return 0;
    return holder->who->stats.stat(taken, 2) * 0.05f;
}

// Calls or keeps every function once, so that the linker does not drop it.
void use_fades(int)
{
    // Only for the match: this block makes the compiler align the stack, as in conditions.cpp.
    __declspec(align(16)) float aligned_block[4] = {g_fsink, 0, 0, 0};
    g_pointer = aligned_block;
    g_fsink = aligned_block[0];

    keep_whole(&Fading::fade_in);
    keep_whole(&Fading::fade_out);
    keep_whole(&ItemList::needed_size);
    keep_whole(&TimesTen::set_steps);
    keep_whole(&CenteredPanel::center_content);
    keep_whole(set_shared_value);
    keep_whole(&Placed::place_parts);
    static TwoParts two_parts;
    g_pointer = &two_parts;

    void* const any = g_pointer;
    const Point* const point = static_cast<const Point*>(any);
    g_shared_setting = static_cast<SharedSetting*>(any);
    *static_cast<WholePair*>(any) = static_cast<const StoredValue*>(any)->as_whole_pair();
    *static_cast<Point*>(any) = static_cast<const StoredValue*>(any)->as_float_pair();
    *static_cast<FloatCounts*>(any) = last_counts(static_cast<const CountHistory*>(any));
    g_isink = static_cast<const PanelList*>(any)->index_at(*point);
    g_fsink = static_cast<const StatView*>(any)->paired_stat_value(
        g_isink, static_cast<const HoldsCharacter*>(any));
}

void (*volatile k_fades)(int) = use_fades;
