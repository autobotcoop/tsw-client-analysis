// Vectors of three parts in the lower three places of a register, shared by several files.
#pragma once

#include <xmmintrin.h>

struct Three {
    float x, y, z;

    Three() {}
    Three(const Three& other) : x(other.x), y(other.y), z(other.z) {}
    Three(float new_x, float new_y, float new_z) : x(new_x), y(new_y), z(new_z) {}
};

// Three floats in the lower three places. Named parts and no array: with an array the compiler adds
// its check of the stack.
union Lanes {
    __m128 all;
    struct {
        float x, y, z, w;
    };
};

// Three floats without a fourth beside them, into the lower three places.
__forceinline __m128 lanes_of(const Three& three)
{
    const __m128 z = _mm_load_ss(&three.z);
    const __m128 z_x_y = _mm_loadh_pi(z, reinterpret_cast<const __m64*>(&three));
    return _mm_shuffle_ps(z_x_y, z_x_y, _MM_SHUFFLE(1, 0, 3, 2));
}

// The squares of the lower three places added up, in the first place.
__forceinline __m128 sum_of_squares(__m128 lanes)
{
    const __m128 squares = _mm_mul_ps(lanes, lanes);
    const __m128 third = _mm_shuffle_ps(squares, squares, _MM_SHUFFLE(3, 2, 2, 2));
    const __m128 second = _mm_shuffle_ps(squares, squares, _MM_SHUFFLE(3, 1, 1, 1));
    return _mm_add_ps(_mm_add_ps(third, second), squares);
}

// The first place as a float, by way of memory as in the client.
__forceinline float first_of(__m128 lanes)
{
    Lanes stored;
    stored.all = lanes;
    return stored.x;
}

// The length of the vector in the lower three places.
__forceinline float length_of_lanes(__m128 lanes)
{
    return first_of(_mm_sqrt_ss(sum_of_squares(lanes)));
}

// Puts the lower three places into three floats.
__forceinline void store_three(Three& out, __m128 lanes)
{
    _mm_store_ss(&out.x, lanes);
    const __m128 y_z = _mm_shuffle_ps(lanes, lanes, _MM_SHUFFLE(0, 0, 2, 1));
    _mm_storel_pi(reinterpret_cast<__m64*>(&out.y), y_z);
}

// Four floats with constructors, as the client's own class must have had: a function that returns
// this class can get the client's aligned stack, and one that returns a plain __m128 does not.
struct Vector4 {
    __m128 all;

    __forceinline Vector4() {}
    __forceinline Vector4(const __m128& new_all) : all(new_all) {}
    __forceinline Vector4(const Vector4& other) : all(other.all) {}
    __forceinline Vector4(float x, float y, float z, float w) : all(_mm_set_ps(w, z, y, x)) {}

    __forceinline Vector4& operator=(const Vector4& other)
    {
        all = other.all;
        return *this;
    }
};
