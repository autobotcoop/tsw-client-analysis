// flags: /GS
// Start-up and exit code of objects that are globals or statics of a function.
#include <string>
#include <vector>
#include <map>
#include <list>
#include "s.h"
KEEP int make_number() { return g_isink; } int (* volatile k_make)() = make_number;
struct Empty { Empty() {} }; struct Named0 { virtual void name(); virtual ~Named0(); Named0() {} };
#ifndef NAMED0
KEEP Named0::~Named0() { g_isink = 7; } KEEP void Named0::name() { g_isink = 8; }
#endif
template<int N> struct Of { static Empty& empty() { static Empty e; return e; } static Named0& named() { static Named0 n; return n; } };
static Empty& r_empty_1 = Of<1>::empty(); static Empty& r_empty_2 = Of<2>::empty();
Named0* g_named_1 = &Of<1>::named(); Named0* g_named_2 = &Of<2>::named();
struct Big { int data[4]; Big(); ~Big(); }; KEEP Big::Big() { data[0] = g_isink; data[1] = 0; data[2] = g_isink; } KEEP Big::~Big() { g_isink = data[0]; }
Big g_big;
std::vector<int> g_vector; std::map<int, int> g_map; std::list<int> g_list; std::map<std::string, int> g_names;
extern "C" __declspec(dllimport) int __stdcall CloseHandle(void*); extern "C" __declspec(dllimport) unsigned long __stdcall GetLastError();
extern "C" __declspec(dllimport) void __stdcall DeleteCriticalSection(void*);
struct Slot { int h[2]; ~Slot() { if (!CloseHandle(h)) GetLastError(); } }; Slot g_slot;
struct Key { const char* text; Key(const char* t) : text(t) {} };
KEEP int find_key(const Key& k) { g_pointer = (void*)k.text; return g_isink; }
int (* volatile k_find)(const Key&) = find_key;
int g_found_1 = find_key("one"); int g_found_2 = find_key(Key("two"));
int g_made = make_number(); int g_made_2 = make_number();
std::string g_string; std::string g_string_2("text");
KEEP void use_globals()
{
    g_string += g_string_2; g_isink = g_string.size() + g_made + g_made_2 + g_found_1 + g_found_2;
    int one = g_isink; g_vector.push_back(one); g_map[3] = 4; g_list.push_back(5); g_names[g_string] = 6;
}
void (* volatile k_globals)() = use_globals;
std::string g_text_0(""); static std::string& name_0() { static std::string s(""); return s; } static std::string& r_name_0 = name_0();
std::string g_text_1("x"); static std::string& name_1() { static std::string s("x"); return s; } static std::string& r_name_1 = name_1();
std::string g_text_2("xx"); static std::string& name_2() { static std::string s("xx"); return s; } static std::string& r_name_2 = name_2();
std::string g_text_3("xxx"); static std::string& name_3() { static std::string s("xxx"); return s; } static std::string& r_name_3 = name_3();
std::string g_text_4("xxxx"); static std::string& name_4() { static std::string s("xxxx"); return s; } static std::string& r_name_4 = name_4();
std::string g_text_5("xxxxx"); static std::string& name_5() { static std::string s("xxxxx"); return s; } static std::string& r_name_5 = name_5();
std::string g_text_6("xxxxxx"); static std::string& name_6() { static std::string s("xxxxxx"); return s; } static std::string& r_name_6 = name_6();
std::string g_text_7("xxxxxxx"); static std::string& name_7() { static std::string s("xxxxxxx"); return s; } static std::string& r_name_7 = name_7();
std::string g_text_8("xxxxxxxx"); static std::string& name_8() { static std::string s("xxxxxxxx"); return s; } static std::string& r_name_8 = name_8();
std::string g_text_9("xxxxxxxxx"); static std::string& name_9() { static std::string s("xxxxxxxxx"); return s; } static std::string& r_name_9 = name_9();
std::string g_text_10("xxxxxxxxxx"); static std::string& name_10() { static std::string s("xxxxxxxxxx"); return s; } static std::string& r_name_10 = name_10();
std::string g_text_11("xxxxxxxxxxx"); static std::string& name_11() { static std::string s("xxxxxxxxxxx"); return s; } static std::string& r_name_11 = name_11();
std::string g_text_12("xxxxxxxxxxxx"); static std::string& name_12() { static std::string s("xxxxxxxxxxxx"); return s; } static std::string& r_name_12 = name_12();
std::string g_text_13("xxxxxxxxxxxxx"); static std::string& name_13() { static std::string s("xxxxxxxxxxxxx"); return s; } static std::string& r_name_13 = name_13();
std::string g_text_14("xxxxxxxxxxxxxx"); static std::string& name_14() { static std::string s("xxxxxxxxxxxxxx"); return s; } static std::string& r_name_14 = name_14();
std::string g_text_15("xxxxxxxxxxxxxxx"); static std::string& name_15() { static std::string s("xxxxxxxxxxxxxxx"); return s; } static std::string& r_name_15 = name_15();
std::string g_text_16("xxxxxxxxxxxxxxxx"); static std::string& name_16() { static std::string s("xxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_16 = name_16();
std::string g_text_17("xxxxxxxxxxxxxxxxx"); static std::string& name_17() { static std::string s("xxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_17 = name_17();
std::string g_text_18("xxxxxxxxxxxxxxxxxx"); static std::string& name_18() { static std::string s("xxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_18 = name_18();
std::string g_text_19("xxxxxxxxxxxxxxxxxxx"); static std::string& name_19() { static std::string s("xxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_19 = name_19();
std::string g_text_20("xxxxxxxxxxxxxxxxxxxx"); static std::string& name_20() { static std::string s("xxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_20 = name_20();
std::string g_text_21("xxxxxxxxxxxxxxxxxxxxx"); static std::string& name_21() { static std::string s("xxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_21 = name_21();
std::string g_text_22("xxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_22() { static std::string s("xxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_22 = name_22();
std::string g_text_23("xxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_23() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_23 = name_23();
std::string g_text_24("xxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_24() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_24 = name_24();
std::string g_text_25("xxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_25() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_25 = name_25();
std::string g_text_26("xxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_26() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_26 = name_26();
std::string g_text_27("xxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_27() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_27 = name_27();
std::string g_text_28("xxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_28() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_28 = name_28();
std::string g_text_29("xxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_29() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_29 = name_29();
std::string g_text_30("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_30() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_30 = name_30();
std::string g_text_31("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_31() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_31 = name_31();
std::string g_text_32("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_32() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_32 = name_32();
std::string g_text_33("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_33() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_33 = name_33();
std::string g_text_34("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_34() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_34 = name_34();
std::string g_text_35("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_35() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_35 = name_35();
std::string g_text_36("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_36() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_36 = name_36();
std::string g_text_37("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_37() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_37 = name_37();
std::string g_text_38("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_38() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_38 = name_38();
std::string g_text_39("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_39() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_39 = name_39();
std::string g_text_40("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); static std::string& name_40() { static std::string s("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); return s; } static std::string& r_name_40 = name_40();
