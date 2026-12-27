// flags: /GS /fp:fast
// The place of a camera above its target.
//
// Alone in its file: other functions beside it change the way the compiler sets up the stack.

#include "lanes.h"
#include "shared.h"

struct Four {
    float x, y, z, w;
};

struct CameraTarget {
    int unknown_0, unknown_4, unknown_8;
    Three place;
    char unknown_18[0xc];
    float height;
    char unknown_28[0xcc];
    Three shift;
};
static_assert(offsetof(CameraTarget, shift) == 0xf4, "place of the shift");

struct PlaceAndTurn {
    float x, y, z;
    int unknown_c;
    Four turn;

    __forceinline PlaceAndTurn(const Lanes& place, const __m128& new_turn)
        : x(place.x), y(place.y), z(place.z)
    {
        _mm_storeu_ps(&turn.x, new_turn);
    }
};

const Lanes k_no_turn = {{{0, 0, 0, 1.0f}}};

// Guess: a camera. The function does not use it.
struct Camera {
    __declspec(noinline) PlaceAndTurn place_above(const Three& offset,
                                                  const CameraTarget& target) const;
};

// 0x00807DB0
PlaceAndTurn Camera::place_above(const Three& offset, const CameraTarget& target) const
{
    Lanes up;
    up.x = 0;
    up.y = target.height;
    up.z = 0;
    up.w = 1.0f;
    const __m128 middle = _mm_add_ps(lanes_of(target.shift), lanes_of(target.place));
    Lanes sum;
    sum.all = _mm_add_ps(_mm_add_ps(middle, lanes_of(offset)), up.all);
    return PlaceAndTurn(sum, k_no_turn.all);
}

// Calls the function once, so that the linker does not drop it.
void use_cameras(int)
{
    void* const any = g_pointer;
    const Three& offset = *static_cast<const Three*>(any);
    const CameraTarget& target = *static_cast<const CameraTarget*>(any);
    *static_cast<PlaceAndTurn*>(any) = static_cast<const Camera*>(any)->place_above(offset, target);
}

void (*volatile k_cameras)(int) = use_cameras;
