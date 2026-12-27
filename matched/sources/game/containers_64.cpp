// flags: /GS
#include "two.h"
#include <vector>
#include <map>
#include <set>
#include <list>
#include <deque>
#include <boost/shared_ptr.hpp>
template<int N> struct Pod { int d[N]; }; template<int N> bool operator<(const Pod<N>& a, const Pod<N>& b) { return a.d[0] < b.d[0]; }
struct Vec3 { float x, y, z; Vec3() {} Vec3(const Vec3& o) : x(o.x), y(o.y), z(o.z) {} Vec3& operator=(const Vec3& o) { x = o.x; y = o.y; z = o.z; return *this; } };
struct Id8 { unsigned type, instance; Id8() {} Id8(const Id8& o) : type(o.type), instance(o.instance) {} bool operator<(const Id8& o) const { return type < o.type || (type == o.type && instance < o.instance); } };
struct Thing { virtual ~Thing(); int a; }; typedef boost::shared_ptr<Thing> Shared;
struct Named { std::string name; int id; }; struct Named2 { int id; std::string name; }; struct Texts2 { std::string a, b; };
typedef std::vector<int> Ints; typedef std::vector<std::string> Strings; typedef std::map<int, int> IntMap;
template<class T> T& at(int n) { return ((T*)g_pointer)[n]; }

template<class T> KEEP void v_push(int n) { at<std::vector<T> >(n).push_back(at<T>(1)); }
template<class T> KEEP void v_reserve(int n) { at<std::vector<T> >(n).reserve(g_isink); }
template<class T> KEEP void v_insert(int n) { std::vector<T>& v = at<std::vector<T> >(n); v.insert(v.begin() + g_isink, at<T>(2)); }
template<class T> KEEP void v_many(int n) { std::vector<T>& v = at<std::vector<T> >(n); v.insert(v.end(), g_isink, at<T>(2)); }
template<class T> KEEP void v_range(int n) { std::vector<T>& v = at<std::vector<T> >(n); std::vector<T>& w = at<std::vector<T> >(n + 1); v.insert(v.end(), w.begin(), w.end()); }
template<class T> KEEP void v_resize(int n) { at<std::vector<T> >(n).resize(g_isink); }
template<class T> KEEP void v_copy(int n) { g_pointer = new std::vector<T>(at<std::vector<T> >(n)); }
template<class T> KEEP void v_assign(int n) { at<std::vector<T> >(n) = at<std::vector<T> >(n + 1); }
template<class T> KEEP void v_erase(int n) { std::vector<T>& v = at<std::vector<T> >(n); v.erase(v.begin() + g_isink); }
template<class T> KEEP void v_clear(int n) { at<std::vector<T> >(n).clear(); }
template<class T> KEEP void v_drop(int n) { delete &at<std::vector<T> >(n); }
#define V(T) v_push<T >, v_reserve<T >, v_insert<T >, v_many<T >, v_range<T >, v_resize<T >, v_copy<T >, v_assign<T >, v_erase<T >, v_clear<T >, v_drop<T >
void (* volatile k_v[])(int) = { V(int), V(void*), V(float), V(char), V(unsigned short), V(Pod<2>), V(Pod<3>), V(Pod<4>), V(Pod<5>), V(Pod<6>), V(Pod<8>), V(Pod<12>), V(Pod<16>), V(Vec3), V(Id8), V(std::string), V(Shared), V(Named), V(Named2), V(Texts2), V(Ints), V(Strings) };

#define V_RUN(T) v_push<T >(n); v_reserve<T >(n); v_insert<T >(n); v_many<T >(n); v_range<T >(n); v_resize<T >(n); v_copy<T >(n); v_assign<T >(n); v_erase<T >(n); v_clear<T >(n); v_drop<T >(n);
KEEP void vector_users(int n) { V_RUN(int)  V_RUN(void*)  V_RUN(float)  V_RUN(char)  V_RUN(unsigned short)  V_RUN(Pod<2>)  V_RUN(Pod<3>)  V_RUN(Pod<4>)  V_RUN(Pod<5>)  V_RUN(Pod<6>)  V_RUN(Pod<8>)  V_RUN(Pod<12>)  V_RUN(Pod<16>)  V_RUN(Vec3)  V_RUN(Id8)  V_RUN(std::string)  V_RUN(Shared)  V_RUN(Named)  V_RUN(Named2)  V_RUN(Texts2)  V_RUN(Ints)  V_RUN(Strings) }
