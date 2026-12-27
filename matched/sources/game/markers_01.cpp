// flags: /GS /fp:fast
// A marker that is moved to a place.
//
// Alone in its file: other functions beside it change the way the compiler sets up the stack.

#include "lanes.h"
#include "shared.h"

struct Marker {
    virtual void slot_0();
    char unknown_4[0x10c];
    Three place;

    __declspec(noinline) void move_to(float x, float y, float z);
};
static_assert(offsetof(Marker, place) == 0x110, "place of the marker");

// Calls the virtual function with the number 52, of which only the place is known.
struct Refreshed : Slots<51> {
    virtual void refresh();
};

// 0x00522150: moves the marker, unless the new place is the old one.
void Marker::move_to(float x, float y, float z)
{
    Lanes target;
    target.x = x;
    target.y = y;
    target.z = z;
    target.w = 1.0f;
    const __m128 way = _mm_sub_ps(target.all, lanes_of(place));
    if (first_of(sum_of_squares(way)) > 0.00001f) {
        store_three(place, target.all);
        reinterpret_cast<Refreshed*>(this)->refresh();
    }
}

// Calls the function once, so that the linker does not drop it.
void use_markers(int)
{
    static_cast<Marker*>(g_pointer)->move_to(g_fsink, g_fsink, g_fsink);
}

void (*volatile k_markers)(int) = use_markers;
