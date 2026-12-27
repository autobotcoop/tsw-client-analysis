// flags: /GS /DSTDC /DR10 /DAL
#include "s.h"
std::string (C_6d1d90::* volatile k3)() = &C_6d1d90::FUN_006d1d90;
void (C_8aa1c0::* volatile k4)(uint) = &C_8aa1c0::FUN_008aa1c0;
template<int N> KEEP void more()
{
    g_isink = FUN_009778c0(g_text, g_isink, g_isink + N).size();
    g_sink = ((Holder_8aa1c0*)g_pointer)->FUN_008a9b70(g_isink + N);
}
void (* volatile k8[])() = { more<1>, more<2>, more<3>, more<4>, more<5>, more<6> };
template<int N> KEEP void strings()
{
    std::string a, b(g_text);
    a = b; a += g_text;
    g_isink = a.size() + b.size() + N;
}
#define T(n) strings<n>, strings<n+1>, strings<n+2>, strings<n+3>, strings<n+4>, strings<n+5>, strings<n+6>, strings<n+7>, strings<n+8>, strings<n+9>,
#define H(n) T(n) T(n+10) T(n+20) T(n+30) T(n+40) T(n+50) T(n+60) T(n+70) T(n+80) T(n+90)
void (* volatile k9[])() = { H(0) H(100) H(200) H(300) H(400) 0 };
