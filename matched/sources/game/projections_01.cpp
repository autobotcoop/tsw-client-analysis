// flags: /GS /fp:fast
// Matrices built from single numbers: projections, scaled copies, and a turn back.

#include "lanes.h"
#include "shared.h"

#include <new>

struct Rows {
    Vector4 row[4];

    __forceinline Rows() {}
};

// 0x00C44950: a view without perspective.
__declspec(noinline) Rows parallel_view(float width, float height, float nearest, float farthest)
{
    const float depth = 1.0f / (farthest - nearest);
    Rows out;
    out.row[0] = Vector4(2.0f / width, 0, 0, 0);
    out.row[1] = Vector4(0, 2.0f / height, 0, 0);
    out.row[2] = Vector4(0, 0, depth, 0);
    const float shift = -(depth * nearest);
    out.row[3] = Vector4(0, 0, shift, 1.0f);
    return out;
}

// 0x00C55360: a view with perspective.
__declspec(noinline) Rows perspective_view(float width, float height, float nearest, float farthest)
{
    const float depth = farthest / (farthest - nearest);
    Rows out;
    out.row[0] = Vector4(nearest * 2.0f / width, 0, 0, 0);
    out.row[1] = Vector4(0, nearest * 2.0f / height, 0, 0);
    out.row[2] = Vector4(0, 0, depth, 1.0f);
    const float shift = -(depth * nearest);
    out.row[3] = Vector4(0, 0, shift, 0);
    return out;
}

struct TurnBack {
    float x, y, z, w;

    __declspec(noinline) Vector4 inverse() const;
};

// 0x00527FB0: the inverse of a quaternion; zero for a quaternion of zeros.
Vector4 TurnBack::inverse() const
{
    const float squares = x * x + y * y + z * z + w * w;
    float factor = 0;
    if (squares != 0) factor = 1.0f / squares;
    return Vector4(_mm_set_ps(w * factor, -(z * factor), -(y * factor), -(x * factor)));
}

struct TableShade {
    float red, green, blue, rest;

    TableShade() {}
    TableShade(float new_red, float new_green, float new_blue, float new_rest)
        : red(new_red), green(new_green), blue(new_blue), rest(new_rest)
    {
    }
};

struct ShadeTable {
    char unknown_0[0x10];
    const char* bytes;
    int row_size;

    __declspec(noinline) TableShade shade_at(int row) const;
};

// 0x00C9E880: a colour as four numbers from 0 to 1; white without a table.
TableShade ShadeTable::shade_at(int row) const
{
    if (!bytes) return TableShade(1.0f, 1.0f, 1.0f, 1.0f);
    const unsigned color = *reinterpret_cast<const unsigned*>(bytes + row_size * row);
    TableShade parts;
    parts.red = (unsigned char)color * (1.0f / 255.0f);
    parts.green = (unsigned char)(color >> 8) * (1.0f / 255.0f);
    parts.blue = (unsigned char)(color >> 16) * (1.0f / 255.0f);
    parts.rest = (unsigned char)(color >> 24) * (1.0f / 255.0f);
    return parts;
}

struct FloatRow {
    float x, y, z, w;
};

struct ScaledSource {
    char unknown_0[0x50];
    FloatRow row[4];
};

// Guess: an object that is drawn. The function does not use it.
struct Drawn {
    __declspec(noinline) Rows scaled(const ScaledSource& source, const Three& scale) const;
};

// 0x005B9520: the three columns of a matrix times three factors.
Rows Drawn::scaled(const ScaledSource& source, const Three& scale) const
{
    const FloatRow* const from = source.row;
    const float factor_z = scale.z;
    const float factor_y = scale.y;
    const float factor_x = scale.x;
    Rows out;
    out.row[0] =
        Vector4(from[0].x * factor_x, from[0].y * factor_y, from[0].z * factor_z, from[0].w);
    out.row[1] =
        Vector4(from[1].x * factor_x, from[1].y * factor_y, from[1].z * factor_z, from[1].w);
    out.row[2] =
        Vector4(from[2].x * factor_x, from[2].y * factor_y, from[2].z * factor_z, from[2].w);
    out.row[3] = Vector4(from[3].x, from[3].y, from[3].z, from[3].w);
    return out;
}

// Only for the match. The compiler leaves out the alignment of a function's stack when all its
// callers have an aligned stack. These callers have none, because the results go straight to
// memory that was there before.
void turn_into(void* place, const TurnBack* turn)
{
    new (place) Vector4(turn->inverse());
}
// The same for the view without perspective.
void parallel_into(void* place, float size)
{
    new (place) Rows(parallel_view(size, size, size, size));
}
// The same for the view with perspective.
void perspective_into(void* place, float size)
{
    new (place) Rows(perspective_view(size, size, size, size));
}
// The same for the scaled matrix.
void scaled_into(void* place, const Drawn* drawn, const Three* scale, const ScaledSource* source)
{
    new (place) Rows(drawn->scaled(*source, *scale));
}
// The same for the colour of a table.
void shade_into(void* place, const ShadeTable* table, int row)
{
    new (place) TableShade(table->shade_at(row));
}

// Calls or keeps every function once, so that the linker does not drop it.
void use_projections(int)
{
    keep_whole(&turn_into);
    keep_whole(&parallel_into);
    keep_whole(&perspective_into);
    keep_whole(&scaled_into);
    keep_whole(&shade_into);
}

void (*volatile k_projections)(int) = use_projections;
