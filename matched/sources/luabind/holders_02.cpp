// flags: x87 /GS /EHsc /DLUABIND_BUILDING /DLUABIND_CPLUSPLUS_LUA /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66\luabind /IC:\Tools\libsrc\build\final\lua_src_patched /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66\luabind\src
// Makes luabind's holder for pointers of many classes, as the game's bindings do.
#include <luabind/luabind.hpp>
#include <luabind/detail/instance_holder.hpp>

extern void* volatile g_pointer;
extern volatile int g_isink;

// A stand-in for a class of the game that is given to scripts.
template<int number>
struct Bound {
    int value;
};

// Makes one holder and asks it for its object.
template<int number>
__declspec(noinline) void hold()
{
    typedef luabind::detail::pointer_holder<Bound<number>*, Bound<number>> Holder;
    luabind::detail::instance_holder* const holder = new Holder(
        (Bound<number>*)g_pointer, g_isink, g_pointer, (luabind::detail::class_rep*)g_pointer);
    g_pointer = holder;
}

// Keeps the functions above in the program.
void (*volatile k_holders[])() = {&hold<0>,  &hold<1>,  &hold<2>,  &hold<3>,  &hold<4>,  &hold<5>,
                                  &hold<6>,  &hold<7>,  &hold<8>,  &hold<9>,  &hold<10>, &hold<11>,
                                  &hold<12>, &hold<13>, &hold<14>, &hold<15>, &hold<16>, &hold<17>,
                                  &hold<18>, &hold<19>, &hold<20>, &hold<21>, &hold<22>, &hold<23>,
                                  &hold<24>, &hold<25>, &hold<26>, &hold<27>, &hold<28>, &hold<29>,
                                  &hold<30>, &hold<31>, &hold<32>, &hold<33>, &hold<34>, &hold<35>,
                                  &hold<36>, &hold<37>, &hold<38>, &hold<39>, 0};

// Uses the holders.
int start_holders(int number)
{
    k_holders[number]();
    const std::pair<void*, int> found = ((luabind::detail::instance_holder*)g_pointer)->get(number);
    g_pointer = found.first;
    return found.second;
}

int g_started = start_holders(g_isink);