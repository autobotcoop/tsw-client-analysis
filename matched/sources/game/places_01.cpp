// flags: /GS /fp:fast
// Places in the world: planes, distances, objects that are moved, turned and scaled.

#include "lanes.h"
#include "shared.h"

struct Four {
    float x, y, z, w;
};

struct ShiftedBody {
    char unknown_0[0xdc];
    Three direction;

    __declspec(noinline) __m128 unit_direction() const;
};

struct __declspec(align(16)) MaskOfThree {
    unsigned part[4];
};

// Declared extern first, so that it stays in memory as in the client.
extern const MaskOfThree k_mask_of_three;
const MaskOfThree k_mask_of_three = {0xffffffff, 0xffffffff, 0xffffffff, 0};

// 0x004CBF20: the same direction with length one, or zero when there is no direction.
__m128 ShiftedBody::unit_direction() const
{
    const __m128& mask = *reinterpret_cast<const __m128*>(k_mask_of_three.part);
    const __m128 lanes = _mm_and_ps(lanes_of(direction), mask);
    const float length = length_of_lanes(lanes);
    const float factor = length > 0.00001f ? 1.0f / length : 0;
    return _mm_mul_ps(_mm_set1_ps(factor), lanes);
}

struct Direction {
    Lanes lanes;

    __declspec(noinline) __m128 plane_through(const Lanes& point) const;
};

// 0x004D78E0: the plane through a point, for a direction that stands upright on it.
__m128 Direction::plane_through(const Lanes& point) const
{
    const __m128 products = _mm_mul_ps(point.all, lanes.all);
    const __m128 third = _mm_shuffle_ps(products, products, _MM_SHUFFLE(3, 2, 2, 2));
    const __m128 second = _mm_shuffle_ps(products, products, _MM_SHUFFLE(3, 1, 1, 1));
    const float distance = first_of(_mm_add_ps(_mm_add_ps(third, second), products));
    return _mm_set_ps(-distance, lanes.z, lanes.y, lanes.x);
}

// 0x00D27AF0: the squared distance from a point to the middle of a box.
__declspec(noinline) float squared_distance_to_middle(const Three* box, const Three& point)
{
    const __m128 low = lanes_of(box[0]);
    const __m128 place = lanes_of(point);
    const __m128 high = lanes_of(box[1]);
    const __m128 sum = _mm_add_ps(low, high);
    const __m128 middle = _mm_mul_ps(sum, _mm_set1_ps(0.5f));
    return first_of(sum_of_squares(_mm_sub_ps(middle, place)));
}

struct Matrix {
    __m128 row[4];
};

struct PlacedThing {
    virtual void place(const Matrix& turned, const __m128& position);

    // Twelve bytes stay free here, because the compiler puts the matrix on a multiple of 16.
    Matrix matrix;
    __m128 scale;
    __m128 one_through_scale;

    void set_place(const Matrix& new_matrix, const __m128& new_scale);
};

struct PositionedThing {
    virtual void place(const Matrix& turned, const __m128& position);

    // Twelve bytes stay free here, because the compiler puts the matrix on a multiple of 16.
    Matrix matrix;
    Three position;

    void move_to(const __m128& target);
};
static_assert(offsetof(PositionedThing, position) == 0x50, "place of the position");

// A position as four floats, the last of them one.
__forceinline __m128 as_place(const Three& three)
{
    Lanes place;
    place.x = three.x;
    place.y = three.y;
    place.z = three.z;
    place.w = 1.0f;
    return place.all;
}

// 0x00D04470
void PositionedThing::move_to(const __m128& target)
{
    const __m128 way = _mm_sub_ps(target, as_place(position));
    if (first_of(sum_of_squares(way)) > 0.0000000001f) place(matrix, target);
}

// 0x00DDD170: the same with the target as three floats.
void move_thing_to(PositionedThing* thing, Three target)
{
    const __m128 lanes = lanes_of(target);
    const __m128 way = _mm_sub_ps(lanes, as_place(thing->position));
    if (first_of(sum_of_squares(way)) > 0.0000000001f) thing->place(thing->matrix, lanes);
}

// 0x00D045A0: also keeps one divided by the scale, with one in the fourth place.
void PlacedThing::set_place(const Matrix& new_matrix, const __m128& new_scale)
{
    matrix.row[0] = new_matrix.row[0];
    matrix.row[1] = new_matrix.row[1];
    matrix.row[2] = new_matrix.row[2];
    matrix.row[3] = new_matrix.row[3];
    scale = new_scale;
    const __m128 lanes = scale;
    const int whole_one = 1;
    const __m128 one = _mm_set_ss((float)whole_one);
    const __m128 turned = _mm_shuffle_ps(lanes, lanes, _MM_SHUFFLE(0, 1, 2, 3));
    const __m128 ones = _mm_shuffle_ps(one, one, _MM_SHUFFLE(0, 0, 0, 0));
    const __m128 quotients = _mm_div_ps(ones, _mm_move_ss(turned, one));
    one_through_scale = _mm_shuffle_ps(quotients, quotients, _MM_SHUFFLE(0, 1, 2, 3));
}

struct ScaledCopy {
    int unknown_0, unknown_4;
    const PlacedThing* source;
    Four row[4];
    Three scale;

    void update();
};

// 0x00C71090: the matrix of another object times its scale.
void ScaledCopy::update()
{
    const PlacedThing& from = *source;
    const __m128 all = from.scale;
    const __m128 last = from.matrix.row[3];
    const __m128 first =
        _mm_mul_ps(_mm_shuffle_ps(all, all, _MM_SHUFFLE(0, 0, 0, 0)), from.matrix.row[0]);
    const __m128 second =
        _mm_mul_ps(_mm_shuffle_ps(all, all, _MM_SHUFFLE(1, 1, 1, 1)), from.matrix.row[1]);
    const __m128 third =
        _mm_mul_ps(_mm_shuffle_ps(all, all, _MM_SHUFFLE(2, 2, 2, 2)), from.matrix.row[2]);
    _mm_storeu_ps(&row[0].x, first);
    _mm_storeu_ps(&row[1].x, second);
    _mm_storeu_ps(&row[2].x, third);
    _mm_storeu_ps(&row[3].x, last);
    store_three(scale, source->scale);
}

struct StretchedThing {
    char unknown_0[0x70];
    Lanes size;
    Lanes size_again;
    char unknown_90[0x5b];
    bool is_changed;
};

// 0x00D8E510: the largest of the three old sizes times three factors.
void stretch(StretchedThing* thing, int, Three factor)
{
    __m128 scaled = thing->size.all;
    float* const part = scaled.m128_f32;
    const float most = larger(larger(part[0], part[1]), part[2]);
    part[0] = factor.x * most;
    part[1] = factor.y * most;
    part[2] = factor.z * most;
    part[3] = 1.0f;
    thing->size.all = scaled;
    thing->size_again.all = scaled;
    thing->is_changed = true;
}
struct Turned {
    char unknown_0[0x94];
    Four turn;
};

struct TurnChoice;

// The first parameter is not used; the client hands the choice over as the second.
struct TurnReader {
    __declspec(noinline) __m128 chosen_turn(const TurnChoice& choice) const;
};

struct TurnChoice {
    char unknown_0[0xc];
    const Turned* other;
    int kind;
    int unknown_14;
    Four own;
};

// 0x00808E40: the own turn for the kinds 1 to 3 when it is set, else that of the other object.
__m128 TurnReader::chosen_turn(const TurnChoice& choice) const
{
    const Four& own = choice.own;
    if ((choice.kind == 1 || choice.kind == 2 || choice.kind == 3) &&
        (own.x != 0 || own.y != 0 || own.z != 0 || own.w != 0))
        return _mm_loadu_ps(&own.x);
    return _mm_loadu_ps(&choice.other->turn.x);
}

// Calls or keeps every function once, so that the linker does not drop it.
void use_places(int)
{
    // Only for the match: this block makes the compiler align the stack, as in conditions.cpp.
    __declspec(align(16)) float aligned_block[4] = {g_fsink, 0, 0, 0};
    g_pointer = aligned_block;
    g_fsink = aligned_block[0];

    keep_whole(&PositionedThing::move_to);
    keep_whole(&PlacedThing::set_place);
    keep_whole(&ScaledCopy::update);
    keep_whole(move_thing_to);
    keep_whole(stretch);

    void* const any = g_pointer;
    __m128* const out = static_cast<__m128*>(any);
    const Lanes* const lanes = static_cast<const Lanes*>(any);
    const Three* const three = static_cast<const Three*>(any);
    out[0] = static_cast<const ShiftedBody*>(any)->unit_direction();
    out[1] = static_cast<const Direction*>(any)->plane_through(lanes[3]);
    g_fsink = squared_distance_to_middle(three, three[5]);
    out[2] = static_cast<const TurnReader*>(any)->chosen_turn(*static_cast<const TurnChoice*>(any));
}

void (*volatile k_places)(int) = use_places;
