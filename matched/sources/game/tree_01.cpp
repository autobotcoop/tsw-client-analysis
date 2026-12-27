// flags: /GS
// Family E: std::map and std::set objects that are globals.
#include <map>
#include <set>
#define KEEP __declspec(noinline)
extern volatile int g_isink; extern void* volatile g_pointer;
template<int Size, int Id> struct Value { int item[Size / 4]; };
template<class Key, int Size, int Id> struct Global {
    typedef std::map<Key, Value<Size, Id> > Map;
    static Map map;
    static KEEP void use()
    {
        Value<Size, Id> v; v.item[0] = g_isink;
        map.insert(std::make_pair((Key)g_isink, v));
        typename Map::iterator i = map.find((Key)g_isink);
        if (i != map.end()) { g_isink = i->second.item[0]; map.erase(i); }
        map[(Key)g_isink].item[0] = 3;
        i = map.find((Key)g_isink);
        if (i != map.end()) g_isink = i->second.item[0];
    }
};
template<class Key, int Size, int Id> std::map<Key, Value<Size, Id> > Global<Key, Size, Id>::map;
#define BOTH(size) Global<int, size, 1>::use, Global<unsigned, size, 2>::use
void (* volatile k_tree[])() = { BOTH(4), BOTH(8), BOTH(12), BOTH(16), BOTH(20), BOTH(24), BOTH(28), BOTH(32), BOTH(36) };
