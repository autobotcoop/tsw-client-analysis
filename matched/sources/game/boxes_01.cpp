// flags: /GS /fp:fast
// Points and boxes: comparing, measuring and changing them.

#include "shared.h"

#include <math.h>

// 0x00A9A580
float Point::squared_length() const
{
    return x * x + y * y;
}

// 0x00AAD630
float Point::length() const
{
    const double square = x * x + y * y;
    return (float)sqrt(square);
}

// 0x00ACEE10
Point& Point::normalize()
{
    const float length = through_double(sqrtf(x * x + y * y));
    const float factor = 1.0f / length;
    x *= factor;
    y *= factor;
    return *this;
}

// 0x00ACEE60
Point& Point::scale(float factor)
{
    x *= factor;
    y *= factor;
    return *this;
}

// 0x009882D0
__declspec(noinline) int is_same(const Point& a, const Point& b)
{
    return a.y == b.y && a.x == b.x;  // the client compares y first
}

// 0x00ACED30
int Box::is_valid() const
{
    return high.x >= low.x && high.y >= low.y;
}

// 0x00AAD650
int Box::contains(const Point& point) const
{
    return !(low.x > point.x || point.x > high.x || low.y > point.y || point.y > high.y);
}

// 0x00ACECC0
int Box::overlaps(const Box& other) const
{
    return !(low.x > other.high.x || other.low.x > high.x || low.y > other.high.y ||
             other.low.y > high.y);
}

// 0x00A9A590
Point Box::size() const
{
    return Point(high.x - low.x, high.y - low.y);
}

// 0x00ACE7F0
float Box::area_with_border() const
{
    return (high.x - low.x + 1) * (high.y - low.y + 1);
}

// 0x00ABD240
Box Box::at_zero() const
{
    Box moved;  // set part by part: a constructor call gives another order
    moved.low.x = 0;
    moved.low.y = 0;
    moved.high.x = high.x - low.x;
    moved.high.y = high.y - low.y;
    return moved;
}

// 0x00ACEB80
Box& Box::set(const Point& position, const Point& size)
{
    low.x = position.x;
    high.x = position.x + size.x;
    low.y = position.y;
    high.y = position.y + size.y;
    return *this;
}

// 0x00ACEC00
Box& Box::set_size(const Point& size)
{
    high.x = low.x + size.x;
    high.y = low.y + size.y;
    return *this;
}

// 0x00ACEBC0
Box& Box::move_to(const Point& position)
{
    high.x = high.x - low.x + position.x;
    high.y = high.y - low.y + position.y;
    low.x = position.x;
    low.y = position.y;
    return *this;
}

// 0x00A9A480
Box& Box::add_to_sides(float left, float top, float right, float bottom)
{
    low.x += left;
    low.y += top;
    high.x += right;
    high.y += bottom;
    return *this;
}

// 0x00ACEA90
Box& Box::scale(float x, float y)
{
    low.x *= x;
    low.y *= y;
    high.x *= x;
    high.y *= y;
    return *this;
}

// 0x00ACEAE0
Box& Box::shrink(const Box& border)
{
    low.x += border.low.x;
    low.y += border.low.y;
    high.x -= border.high.x;
    high.y -= border.high.y;
    return *this;
}

// 0x00ACEB30
Box& Box::widen(const Box& border)
{
    low.x -= border.low.x;
    low.y -= border.low.y;
    high.x += border.high.x;
    high.y += border.high.y;
    return *this;
}

// 0x00AAD700
void Box::add(const Point& offset)
{
    low.x += offset.x;
    low.y += offset.y;
    high.x += offset.x;
    high.y += offset.y;
}

// 0x00AAD750
void Box::subtract(const Point& offset)
{
    low.x -= offset.x;
    low.y -= offset.y;
    high.x -= offset.x;
    high.y -= offset.y;
}

// Keeps every function, so that the linker does not drop it.
void use_boxes(int)
{
    // Only for the match: this block makes the compiler align the stack in the functions of this
    // file that have a double. The client's file must have held something of the kind.
    __declspec(align(16)) float aligned_block[4] = {g_fsink, 0, 0, 0};
    g_pointer = aligned_block;
    g_fsink = aligned_block[0];

    keep_whole(&Point::squared_length);
    keep_whole(&Point::length);
    keep_whole(&Point::normalize);
    keep_whole(&Point::scale);
    keep_whole(&Box::is_valid);
    keep_whole(&Box::contains);
    keep_whole(&Box::overlaps);
    keep_whole(&Box::size);
    keep_whole(&Box::area_with_border);
    keep_whole(&Box::at_zero);
    keep_whole(&Box::set);
    keep_whole(&Box::set_size);
    keep_whole(&Box::move_to);
    keep_whole(&Box::add_to_sides);
    keep_whole(&Box::scale);
    keep_whole(&Box::shrink);
    keep_whole(&Box::widen);
    keep_whole(&Box::add);
    keep_whole(&Box::subtract);

    const Point* const points = static_cast<const Point*>(g_pointer);
    g_isink = is_same(points[0], points[1]);
}

void (*volatile k_boxes)(int) = use_boxes;
