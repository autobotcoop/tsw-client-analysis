// flags: /GS /fp:fast
// Objects with a place and a size: extents, scales, matrices, distances.
//
// Guess: objects of a scene. It rests on the matrices and on the distance to one global point.

#include "shared.h"

#include <math.h>
#include <vector>
#include <xmmintrin.h>

struct PlacedMatrix {
    __m128 row[4];

    PlacedMatrix() {}
    __forceinline explicit PlacedMatrix(const __m128& one);
};

struct __declspec(align(16)) FourFloats {
    float part[4];
};

struct __declspec(align(16)) FourMasks {
    unsigned part[4];
};

// Declared extern first, so that they stay in memory as in the client.
extern const FourMasks k_first_three;
extern const FourFloats k_only_w;
const FourMasks k_first_three = {0xffffffff, 0xffffffff, 0xffffffff, 0};
const FourFloats k_only_w = {0, 0, 0, 1};

// Reads four aligned floats or masks with the instruction that uses them.
template<class Four>
__forceinline const __m128& as_vector(const Four& four)
{
    return *reinterpret_cast<const __m128*>(four.part);
}

struct PlacedPoint {
    float x, y, z;
};

// Three floats without a fourth beside them, into the lower three places.
__forceinline __m128 load_placed_point(const PlacedPoint& vector)
{
    const __m128 z = _mm_load_ss(&vector.z);
    const __m128 z_x_y = _mm_loadh_pi(z, reinterpret_cast<const __m64*>(&vector));
    return _mm_shuffle_ps(z_x_y, z_x_y, _MM_SHUFFLE(1, 0, 3, 2));
}

// The lower three places into three floats, x by itself.
__forceinline void store_placed_point(PlacedPoint* out, __m128 vector)
{
    _mm_store_ss(&out->x, vector);
    const __m128 y_z = _mm_shuffle_ps(vector, vector, _MM_SHUFFLE(0, 0, 2, 1));
    _mm_storel_pi(reinterpret_cast<__m64*>(&out->y), y_z);
}

struct Extent {
    PlacedPoint low, high, center, half;

    __declspec(noinline) void update_center();
};
static_assert(offsetof(Extent, half) == 0x24, "place of the half size");

// 0x0068E630
void Extent::update_center()
{
    const __m128 low_corner = load_placed_point(low);
    const __m128 size = _mm_sub_ps(load_placed_point(high), low_corner);
    const double part = 0.5;
    const __m128 half_size = _mm_mul_ps(size, _mm_set1_ps((float)part));
    store_placed_point(&half, half_size);
    store_placed_point(&center, _mm_add_ps(half_size, low_corner));
}

struct Limits {
    char unknown_0[0x264];
    bool unknown_264;
    float unknown_268, unknown_26c;
    bool unknown_270, unknown_271, unknown_272, unknown_273;
    bool unknown_274;
    float unknown_278, unknown_27c;
    bool unknown_280, unknown_281, unknown_282;

    __declspec(noinline) void apply();
};
static_assert(offsetof(Limits, unknown_282) == 0x282, "place of the last flag");

// 0x00830D70
void Limits::apply()
{
    if (unknown_280 == true) unknown_270 = true;
    if (unknown_282) unknown_272 = true;
    if (unknown_268 > unknown_278) unknown_268 = unknown_278;
    if (unknown_26c > unknown_27c) unknown_26c = unknown_27c;
    if (!unknown_274) unknown_264 = false;
}

struct WholePair {
    int first, second;
};

struct FloatPair {
    float first, second;
};

// Guess: a list of values of one kind, 0xb for whole numbers and 0x11 for floats.
struct PairList {
    char unknown_0[0x14];
    int kind;
    unsigned char gap;
    char unknown_19[3];
    char first_pair[8];
};

// 0x00989680
__declspec(noinline) int read_pair(const PairList* list, WholePair* out, int index)
{
    if (list->kind == 0xb) {
        const char* const pairs = list->first_pair + list->gap;
        *out = reinterpret_cast<const WholePair*>(pairs)[index];
        return 0;
    }
    if (list->kind == 0x11) {
        const char* const pairs = list->first_pair + list->gap;
        const FloatPair& pair = reinterpret_cast<const FloatPair*>(pairs)[index];
        const WholePair whole = {(int)pair.first, (int)pair.second};
        *out = whole;
        return 0;
    }
    return -1;
}

struct Entry {
    int unknown_0;
    unsigned flags;
    char unknown_8[0x1c];
    float sum;
    int unknown_28;
};
static_assert(sizeof(Entry) == 0x2c, "size of an entry");

struct EntryOwner {
    char unknown_0[0x4bc];
    Entry* begin;
    Entry* end;
    char unknown_4c4[0x268];
    float sum;

    void add(const float& amount);
};
static_assert(offsetof(EntryOwner, sum) == 0x72c, "place of the sum");

// Adds a number to a sum.
__forceinline void add_to(float* sum, float amount)
{
    *sum = amount + *sum;
}

// 0x00B5CAD0
void EntryOwner::add(const float& amount)
{
    for (Entry* entry = begin; entry != end; ++entry) {
        const unsigned flags = entry->flags;
        if ((flags & 0x20) && !(flags & 1)) {
            add_to(&entry->sum, amount);
            add_to(&sum, amount);
        }
    }
}

struct Scaled {
    char unknown_0[0xe4];
    unsigned other_flags : 3;
    unsigned is_scaled : 1;
    char unknown_e8[0xd0];
    float scale;

    // The question mark keeps the client's way through a bool.
    __forceinline void set_is_scaled(bool on) { is_scaled = on ? 1 : 0; }
    __forceinline void set_scale(float new_scale) { scale = new_scale; }
};
static_assert(offsetof(Scaled, scale) == 0x1b8, "place of the scale");

// Whether a scale is so far from one that it counts.
__forceinline bool is_far_from_one(float scale)
{
    if (through_double(fabsf(scale - 1.0f)) > 0.01f) return true;
    return false;
}

// 0x00D8D2C0
void set_scale(Scaled* object, float scale)
{
    object->set_scale(scale);
    object->set_is_scaled(is_far_from_one(object->scale));
}

// Named parts and no array: with an array the compiler adds its check of the stack.
union PlacedVector {
    __m128 all;
    struct {
        float x, y, z, w;
    };
};

struct Named {
    float x, y, z, w;
};

struct Sized {
    char unknown_0[0x70];
    PlacedVector size;
};

// 0x00D8E5A0: makes the largest of the three sizes as large as asked for.
void set_largest_size(Sized* object, float largest)
{
    const __m128 all = object->size.all;
    __declspec(align(16)) Named size;
    *reinterpret_cast<__m128*>(&size) = all;
    const float factor = largest / larger(larger(size.x, size.y), size.z);
    object->size.all = _mm_mul_ps(_mm_set1_ps(factor), all);
}

__m128 g_point_of_view;  // Guess: the camera, because distances are measured to it.

// Adds the first three places, into the first.
__forceinline __m128 sum_of_placed(__m128 parts)
{
    const __m128 third = _mm_shuffle_ps(parts, parts, _MM_SHUFFLE(3, 2, 2, 2));
    const __m128 second = _mm_shuffle_ps(parts, parts, _MM_SHUFFLE(3, 1, 1, 1));
    return _mm_add_ps(_mm_add_ps(third, second), parts);
}

template<int UnknownSize>
struct Seen {
    char unknown_0[0x50];
    __m128 place;
    char unknown_60[UnknownSize];
    float radius;
    float weight;

    float distance_value() const;
};

// 0x00DF0CB0 (radius at 0x60), 0x00DF12B0 (at 0x120)
template<int UnknownSize>
float Seen<UnknownSize>::distance_value() const
{
    const __m128 way = _mm_sub_ps(g_point_of_view, place);
    PlacedVector distance;
    distance.all = _mm_sqrt_ss(sum_of_placed(_mm_mul_ps(way, way)));
    return distance.x - radius * 2.0f + 4000.0f - weight * 100.0f;
}

// The same without unknown bytes, as an array cannot have the size zero.
struct SeenAtOnce {
    char unknown_0[0x50];
    __m128 place;
    float radius;
    float weight;

    float distance_value() const;
};

// 0x00DF0CB0
float SeenAtOnce::distance_value() const
{
    const __m128 way = _mm_sub_ps(g_point_of_view, place);
    PlacedVector distance;
    distance.all = _mm_sqrt_ss(sum_of_placed(_mm_mul_ps(way, way)));
    return distance.x - radius * 2.0f + 4000.0f - weight * 100.0f;
}

// 0x00C1BDC0: a matrix from a scale and a position.
__declspec(noinline) PlacedMatrix matrix_from(const __m128& scale, const __m128& position)
{
    PlacedMatrix matrix;
    const __m128 three = _mm_and_ps(scale, as_vector(k_first_three));
    matrix.row[0] = _mm_shuffle_ps(three, three, _MM_SHUFFLE(3, 3, 3, 0));
    matrix.row[1] = _mm_shuffle_ps(three, three, _MM_SHUFFLE(3, 3, 1, 3));
    matrix.row[2] = _mm_shuffle_ps(three, three, _MM_SHUFFLE(3, 2, 3, 3));
    matrix.row[3] = _mm_or_ps(_mm_and_ps(position, as_vector(k_first_three)), as_vector(k_only_w));
    return matrix;
}

struct Counted {
    int unknown_4, unknown_8, unknown_c;

    virtual void slot_0();
    Counted() { unknown_4 = unknown_8 = unknown_c = 0; }
};

struct Placed : Counted {
    PlacedMatrix matrix;
    __m128 unknown_50, unknown_60;

    virtual void slot_0();
    __declspec(noinline) Placed();
};
static_assert(offsetof(Placed, matrix) == 0x10, "place of the matrix");

// Stand-ins for virtual functions we do not know; two bodies, so that the linker keeps both.
void Counted::slot_0()
{
    g_isink = 1;
}

// The second stand-in.
void Placed::slot_0()
{
    g_isink = 2;
}

// Ones on the diagonal, all from one number moved to its place.
__forceinline PlacedMatrix::PlacedMatrix(const __m128& one)
{
    row[0] = _mm_shuffle_ps(one, one, _MM_SHUFFLE(1, 1, 1, 0));
    row[1] = _mm_shuffle_ps(one, one, _MM_SHUFFLE(1, 1, 0, 1));
    row[2] = _mm_shuffle_ps(one, one, _MM_SHUFFLE(1, 0, 1, 1));
    row[3] = _mm_shuffle_ps(one, one, _MM_SHUFFLE(0, 1, 1, 1));
}

// 0x00D03F80
Placed::Placed() : matrix(_mm_cvtsi32_ss(_mm_setzero_ps(), 1))
{
    const __m128 one = _mm_cvtsi32_ss(_mm_setzero_ps(), 1);
    const __m128 ones = _mm_shuffle_ps(one, one, _MM_SHUFFLE(0, 0, 0, 0));
    unknown_50 = ones;
    unknown_60 = ones;
}

typedef __int64 Position;

struct Source {
    char unknown_0[8];
    char* data;
    int unknown_c;
    Position position;

    __declspec(noinline) char* at(bool from_position) const;
};

// 0x00463C40
char* Source::at(bool from_position) const
{
    Position used;
    if (from_position)
        used = position;
    else
        used = 0;
    return data + (int)used;
}

// Only for the match: a caller without an aligned stack, as turn_into in projections.cpp.
void update_from_unaligned(Extent* extent)
{
    extent->update_center();
}

// Calls or keeps every function once, so that the linker does not drop it.
void use_scenes(int)
{
    // Only for the match: this block makes the compiler align the stack in the functions of this
    // file that have a double. The client's file must have held something of the kind.
    __declspec(align(16)) float aligned_block[4] = {g_fsink, 0, 0, 0};
    g_pointer = aligned_block;
    g_fsink = aligned_block[0];

    keep_whole(&EntryOwner::add);
    keep_whole(set_scale);
    keep_whole(set_largest_size);
    keep_whole(&Seen<0xc0>::distance_value);
    keep_whole(&SeenAtOnce::distance_value);

    void* const any = g_pointer;
    keep_whole(&update_from_unaligned);
    static_cast<Limits*>(any)->apply();
    g_isink = read_pair(static_cast<const PairList*>(any), static_cast<WholePair*>(any), g_isink);
    const __m128* const vectors = static_cast<const __m128*>(any);
    *static_cast<PlacedMatrix*>(any) = matrix_from(vectors[g_isink], vectors[1]);
    g_pointer = new Placed;
    g_pointer = static_cast<const Source*>(any)->at(g_isink != 0);
}

void (*volatile k_scenes)(int) = use_scenes;
