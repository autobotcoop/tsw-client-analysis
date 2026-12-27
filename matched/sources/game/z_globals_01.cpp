// flags: /GS /O1
#include "s.h"
#include <string>
struct Holder1 { std::string s; }; struct Holder2 { Holder1 h; }; struct Holder3 : std::string {}; struct Holder4 { std::string s; ~Holder4() {} };
struct Holder5 { std::string s; Holder5(const char* t) : s(t) {} const std::string& get() const { return s; } };
Holder1 g_one; Holder2 g_two; Holder3 g_three; Holder4 g_four; Holder5 g_five("five"); std::string g_plain; std::string g_pair[1]; const std::string g_const("c");
static std::string& local() { static std::string one("k"); return one; } std::string& g_local = local();
KEEP void use_exits() { g_isink = g_one.s.size() + g_two.h.s.size() + g_three.size() + g_four.s.size() + g_five.get().size() + g_plain.size() + g_pair[0].size() + g_const.size(); g_plain += g_const; }
void (* volatile k_exits)() = use_exits;
