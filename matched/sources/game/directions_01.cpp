// flags: /GS /fp:fast
// Vectors with three parts: cross product, unit length, speed.

#include "lanes.h"
#include "shared.h"

#include <math.h>

// 0x00876430: the cross product of two vectors, with all six products made by two instructions.
void set_cross_product(Three* out, const Three* a, const Three* b)
{
    const __m128 second = lanes_of(*b);
    const __m128 first = lanes_of(*a);
    const __m128 left = _mm_mul_ps(_mm_shuffle_ps(second, second, _MM_SHUFFLE(3, 1, 0, 2)), first);
    const __m128 right = _mm_mul_ps(_mm_shuffle_ps(second, second, _MM_SHUFFLE(3, 0, 2, 1)), first);
    const __m128 mixed_low = _mm_shuffle_ps(left, right, _MM_SHUFFLE(2, 1, 2, 0));
    const __m128 mixed_high = _mm_shuffle_ps(left, right, _MM_SHUFFLE(3, 0, 3, 1));
    Lanes product;
    product.all = _mm_sub_ps(_mm_shuffle_ps(mixed_low, mixed_high, _MM_SHUFFLE(3, 2, 3, 2)),
                             _mm_shuffle_ps(mixed_low, mixed_high, _MM_SHUFFLE(3, 0, 0, 1)));
    out->x = product.x;
    out->y = product.y;
    out->z = product.z;
}

// 0x00876550: the same direction with length one, or zero when there is no direction.
void set_unit_vector(Three* out, const Three* in)
{
    const __m128 lanes = lanes_of(*in);
    const float length = length_of_lanes(lanes);
    const float factor = length > 0.00001f ? 1.0f / length : 0;
    Lanes unit;
    unit.all = _mm_mul_ps(_mm_set1_ps(factor), lanes);
    out->x = unit.x;
    out->y = unit.y;
    out->z = unit.z;
}

struct __declspec(align(16)) LaneMask {
    unsigned part[4];
};

// Declared extern first, so that it stays in memory as in the client.
extern const LaneMask k_three_lanes;
const LaneMask k_three_lanes = {0xffffffff, 0xffffffff, 0xffffffff, 0};

// Guess: the body of a character in the physics, because it holds a speed.
struct Body {
    char unknown_0[0x198];
    Three speed;
};

struct Moving {
    char unknown_0[0x20];
    const Body* body;

    __forceinline Three speed() const;
};

// The speed of the body, or zero without one.
__forceinline Three Moving::speed() const
{
    Three speed;
    const Body* const moved = body;  // read once, as in the client
    if (moved) {
        speed.x = moved->speed.x;
        speed.y = moved->speed.y;
        speed.z = moved->speed.z;
    } else {
        speed.x = 0;
        speed.y = 0;
        speed.z = 0;
    }
    return speed;
}

// 0x0079E7C0
float speed_of(const Moving* moving)
{
    return length_of_lanes(lanes_of(moving->speed()));
}

// 0x0079E840: the same with the fourth place cleared by a mask.
float speed_of_masked(const Moving* moving)
{
    const __m128 lanes = lanes_of(moving->speed());
    const __m128& mask = *reinterpret_cast<const __m128*>(k_three_lanes.part);
    return length_of_lanes(_mm_and_ps(lanes, mask));
}

struct Four {
    float x, y, z, w;
};

// 0x0087B8C0: the same direction with length one; a length below a millionth counts as that.
Four* make_unit_quaternion(Four* out, const Four* in)
{
    const __m128 all = _mm_loadu_ps(&in->x);
    Lanes lanes;
    lanes.all = all;
    const float length =
        sqrtf(lanes.x * lanes.x + lanes.y * lanes.y + lanes.z * lanes.z + lanes.w * lanes.w);
    const __m128 divisor = _mm_max_ps(_mm_set1_ps(length), _mm_set1_ps(0.000001f));
    _mm_storeu_ps(&out->x, _mm_div_ps(all, divisor));
    return out;
}

// Keeps every function, so that the linker does not drop it.
void use_directions(int)
{
    keep_whole(set_cross_product);
    keep_whole(set_unit_vector);
    keep_whole(speed_of);
    keep_whole(speed_of_masked);
    keep_whole(make_unit_quaternion);
}

void (*volatile k_directions)(int) = use_directions;
