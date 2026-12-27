// flags: /GS /fp:fast
// Functions that set one global number between two limits.

#include "shared.h"

// Guess: settings of a scene, because each function sets one number of one global object.
struct SceneSettings {
    char unknown_0[0xc];
    float unknown_c, unknown_10, unknown_14, unknown_18, unknown_1c;
};

SceneSettings* g_settings;
bool g_is_changed;
float g_number;

// Keeps a number between two limits. The order of the questions is the client's.
__forceinline float limited(float value, float low, float high)
{
    if (!(value > low)) return low;
    return value < high ? value : high;
}

// 0x00D48AE0
void set_c(float value)
{
    if (g_settings) g_settings->unknown_c = limited(value, 1.0f, 10.0f);
}

// 0x00D48B20
void set_10(float value)
{
    if (g_settings) g_settings->unknown_10 = limited(value, 0.1f, 200.0f);
}

// 0x00D48B60
void set_14(float value)
{
    if (g_settings) g_settings->unknown_14 = limited(value, 0.1f, 200.0f);
}

// 0x00D48BC0
void set_1c(float value)
{
    const float lowest = 0.00001f;
    if (!g_settings) return;
    g_settings->unknown_1c = value > lowest ? value : lowest;
}

// 0x00C04FB0
void set_number(float value)
{
    g_is_changed = true;
    g_number = value > 0 ? value : 0;
}

// Keeps every function, so that the linker does not drop it.
void use_settings(int)
{
    keep_whole(set_c);
    keep_whole(set_10);
    keep_whole(set_14);
    keep_whole(set_1c);
    keep_whole(set_number);
}

void (*volatile k_settings)(int) = use_settings;
