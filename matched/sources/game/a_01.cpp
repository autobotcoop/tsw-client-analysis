// flags: /GS
#include "log.h"
extern bool DAT_01ac80e3;
extern int DAT_02492098;
extern int DAT_02490660;
// 0x6a8cb0
void C_6a8cb0::FUN_006a8cb0()
{
    if (DAT_01ac80e3) {
        if (DAT_02492098 == 0 || FUN_0046ee80(&DAT_02490660, 0, "Control"))
            FUN_00550900("Control", 0, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n");
    }
}
void (C_6a8cb0::* volatile k2)() = &C_6a8cb0::FUN_006a8cb0;
template<int N> KEEP void more() { FUN_00550900(g_text, g_isink + N, g_text); }
void (* volatile k8[])() = { more<1>, more<2>, more<3>, more<4>, more<5>, more<6> };
