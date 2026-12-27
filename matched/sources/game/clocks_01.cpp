// flags: /GS /fp:fast
// Measuring time, with the processor's counter and with the clocks of Windows.

#include "shared.h"

#include <intrin.h>
#include <windows.h>

#pragma comment(lib, "winmm.lib")

extern "C" __declspec(dllimport) unsigned __stdcall timeBeginPeriod(unsigned milliseconds);
extern "C" __declspec(dllimport) unsigned long __stdcall timeGetTime();

// What the processor's counter is held against.
struct TickClock {
    LARGE_INTEGER counter;
    LARGE_INTEGER frequency;
    __int64 ticks;
    __int64 unknown_18, unknown_20, unknown_28;
    float unknown_30;
    int unknown_34;
    double seconds_per_tick;

    TickClock();
};
static_assert(offsetof(TickClock, seconds_per_tick) == 0x38, "place of the factor");

// 0x00D0AC60: inline in the code that creates the one clock before the program starts.
__forceinline TickClock::TickClock()
{
    QueryPerformanceCounter(&counter);
    ticks = __rdtsc();
    QueryPerformanceFrequency(&frequency);
    unknown_18 = 0;
    unknown_20 = 0;
    unknown_28 = 0;
    unknown_30 = 0;
    unknown_34 = 10000;
    seconds_per_tick = 0;
}

TickClock g_tick_clock;
CRITICAL_SECTION g_total_lock;
__int64 g_measure_start;
float g_total_milliseconds;

// 0x00421AD0: adds the time since the start of a measurement to a total.
__declspec(noinline) void add_measured_time()
{
    const __int64 ticks = __rdtsc() - g_measure_start;
    const double seconds = ticks * g_tick_clock.seconds_per_tick;
    const float milliseconds = (float)seconds * 1000.0f;
    EnterCriticalSection(&g_total_lock);
    g_total_milliseconds += milliseconds;
    LeaveCriticalSection(&g_total_lock);
}

// A clock that counts milliseconds from its creation.
struct MillisecondClock {
    unsigned start;
    unsigned unknown_4;
    __int64 unknown_8;
    double unknown_10;
    float unknown_18;
    __int64 unknown_20;
    float unknown_28, unknown_2c;
    int unknown_30;
    bool unknown_34;
    int unknown_38;

    __declspec(noinline) MillisecondClock();
};
static_assert(offsetof(MillisecondClock, unknown_38) == 0x38, "place of the last number");

// 0x0097E710
MillisecondClock::MillisecondClock()
    : unknown_8(0), unknown_10(0), unknown_18(0), unknown_20(0), unknown_28(0), unknown_2c(0),
      unknown_30(0), unknown_34(false), unknown_38(0)
{
    timeBeginPeriod(1);
    start = timeGetTime();
    unknown_4 = 0;
}

MillisecondClock g_millisecond_clock;

// Only for the match: a caller without an aligned stack, as turn_into in projections.cpp.
void measure_from_unaligned(int)
{
    add_measured_time();
}

// Calls or keeps every function once, so that the linker does not drop it.
void use_clocks(int)
{
    // Only for the match: this block makes the compiler align the stack in the functions of this
    // file that have a double. The client's file must have held something of the kind.
    __declspec(align(16)) float aligned_block[4] = {g_fsink, 0, 0, 0};
    g_pointer = aligned_block;
    g_fsink = aligned_block[0];

    keep_whole(&measure_from_unaligned);
    g_pointer = &g_millisecond_clock;
    g_fsink = g_total_milliseconds;
}

void (*volatile k_clocks)(int) = use_clocks;
