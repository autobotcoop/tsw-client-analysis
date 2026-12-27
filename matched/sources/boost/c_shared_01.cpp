// flags: /GS /EHsc
#include "two.h"

#include <memory>

// A plain object that several owners share.
template <int Number> struct Shared
{
    int numbers[Number + 1];
};

// Hands a counted pointer to an unknown function; one copy for every number.
template <int Number> __declspec(noinline) void share_once()
{
    std::tr1::shared_ptr<Shared<Number> > mine(new Shared<Number>);
    std::tr1::shared_ptr<Shared<Number> > other(mine);
    other->numbers[Number] = g_isink;
    far_away(&other, 0);
    share_once<Number - 1>();
}

// Ends the row of copies.
template <> __declspec(noinline) void share_once<0>()
{
    g_isink = 0;
}

void (*volatile k_share_once)() = share_once<60>;
int g_share_started = (k_share_once(), 1);