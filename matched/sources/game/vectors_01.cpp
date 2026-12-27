// flags: /GS /fp:fast
// Vectors and matrices with four parts, and the parts of a vertex.

#include "shared.h"

#include <math.h>
#include <string.h>
#include <xmmintrin.h>

union Vector4 {
    __m128 all;
    float part[4];
};

// Three floats without a fourth beside them, into the lower three places.
__forceinline __m128 load_three(const float* parts)
{
    const __m128 z = _mm_load_ss(parts + 2);
    const __m128 z_x_y = _mm_loadh_pi(z, reinterpret_cast<const __m64*>(parts));
    return _mm_shuffle_ps(z_x_y, z_x_y, _MM_SHUFFLE(1, 0, 3, 2));
}

// Adds the first three places, into the first.
__forceinline __m128 sum_of_three(__m128 parts)
{
    const __m128 third = _mm_shuffle_ps(parts, parts, _MM_SHUFFLE(3, 2, 2, 2));
    const __m128 second = _mm_shuffle_ps(parts, parts, _MM_SHUFFLE(3, 1, 1, 1));
    return _mm_add_ps(_mm_add_ps(third, second), parts);
}

// 0x008764C0
float product_of_three(const float* a, const float* b)
{
    Vector4 sum;
    sum.all = sum_of_three(_mm_mul_ps(load_three(a), load_three(b)));
    return sum.part[0];
}

// 0x00876510
float length_of_three(const float* parts)
{
    const __m128 vector = load_three(parts);
    Vector4 length;
    length.all = _mm_sqrt_ss(sum_of_three(_mm_mul_ps(vector, vector)));
    return length.part[0];
}

// 0x0087B930
float length_of_four(const float* parts)
{
    Vector4 vector;
    vector.all = _mm_loadu_ps(parts);
    return sqrtf(vector.part[0] * vector.part[0] + vector.part[1] * vector.part[1] +
                 vector.part[2] * vector.part[2] + vector.part[3] * vector.part[3]);
}

struct Matrix4 {
    __m128 row[4];
};

struct __declspec(align(16)) Row {
    float part[4];
};

// Declared extern first, so that they stay in memory as in the client.
extern const Row k_x_row, k_y_row, k_z_row, k_w_row;
const Row k_x_row = {1, 0, 0, 0};
const Row k_y_row = {0, 1, 0, 0};
const Row k_z_row = {0, 0, 1, 0};
const Row k_w_row = {0, 0, 0, 1};

// Reads one of the rows above. _mm_load_ps would load each into a register of its own first.
__forceinline __m128 load_row(const Row& row)
{
    return *reinterpret_cast<const __m128*>(row.part);
}

// 0x005CE340
__declspec(noinline) void set_scaling(Matrix4* matrix, float x, float y, float z)
{
    matrix->row[0] = _mm_mul_ps(_mm_set1_ps(x), load_row(k_x_row));
    matrix->row[1] = _mm_mul_ps(_mm_set1_ps(y), load_row(k_y_row));
    matrix->row[2] = _mm_mul_ps(_mm_set1_ps(z), load_row(k_z_row));
    matrix->row[3] = load_row(k_w_row);
}

struct ScaledMatrix {
    char unknown_0[0x10];
    Matrix4 matrix;
    __m128 factors;

    __declspec(noinline) Matrix4 scaled() const;
};
static_assert(offsetof(ScaledMatrix, factors) == 0x50, "place of the factors");

// 0x00C13A60
Matrix4 ScaledMatrix::scaled() const
{
    Matrix4 result;
    const __m128 all = factors;
    const __m128 x = _mm_shuffle_ps(all, all, _MM_SHUFFLE(0, 0, 0, 0));
    const __m128 y = _mm_shuffle_ps(all, all, _MM_SHUFFLE(1, 1, 1, 1));
    const __m128 z = _mm_shuffle_ps(all, all, _MM_SHUFFLE(2, 2, 2, 2));
    result.row[0] = _mm_mul_ps(x, matrix.row[0]);
    result.row[1] = _mm_mul_ps(y, matrix.row[1]);
    result.row[2] = _mm_mul_ps(z, matrix.row[2]);
    result.row[3] = matrix.row[3];
    return result;
}

// Keeps a number between -1 and 1. The order of the questions is the client's.
__forceinline float limit_to_one(float value)
{
    if (value < -1.0f) return -1.0f;
    if (1.0f >= value) return value;
    return 1.0f;
}

// 0x00D984F0, 0x00D98760
void short_from_float(short* out, const float* in)
{
    *out = (short)(limit_to_one(*in) * 32767.0f);
}

// 0x00D98A90
void byte_from_float(unsigned char* out, const float* in)
{
    *out = (unsigned char)(int)(limit_to_one(*in) * 255.0f);
}

// 0x00D97EE0: with one part. The loop is what leaves the aligned stack behind.
template<int Count>
void floats_from_ints(float* out, const int* in)
{
    for (int i = 0; i < Count; ++i)
        out[i] = through_double((float)in[i]);
}

// 0x00D97280: with one part. The other parts of the four become zero.
template<int Count>
void ints_from_floats(const float* in, int (*out)[4])
{
    for (int i = 0; i < Count; ++i) {
        const double wide = in[i];
        (*out)[i] = (int)wide;
    }
    memset(*out + Count, 0, sizeof(int) * (4 - Count));
}

// Calls or keeps every function once, so that the linker does not drop it.
void use_vectors(int)
{
    keep_whole(product_of_three);
    keep_whole(length_of_three);
    keep_whole(length_of_four);
    keep_whole(short_from_float);
    keep_whole(byte_from_float);
    keep_whole(floats_from_ints<1>);
    keep_whole(ints_from_floats<1>);

    Matrix4* const matrix = static_cast<Matrix4*>(g_pointer);
    set_scaling(matrix, g_fsink, g_fsink, g_fsink);
    *matrix = static_cast<const ScaledMatrix*>(g_pointer)->scaled();
}

void (*volatile k_vectors)(int) = use_vectors;
