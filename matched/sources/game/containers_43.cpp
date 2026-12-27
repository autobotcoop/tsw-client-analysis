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

template<class K, class T> KEEP void m_index(int n) { at<std::map<K, T> >(n)[at<K>(1)] = at<T>(2); }
template<class K, class T> KEEP void m_insert(int n) { at<std::map<K, T> >(n).insert(std::pair<const K, T>(at<K>(1), at<T>(2))); }
template<class K, class T> KEEP void m_find(int n) { std::map<K, T>& m = at<std::map<K, T> >(n); g_isink = m.find(at<K>(1)) == m.end(); }
template<class K, class T> KEEP void m_erase(int n) { at<std::map<K, T> >(n).erase(at<K>(1)); }
template<class K, class T> KEEP void m_step(int n) { std::map<K, T>& m = at<std::map<K, T> >(n); m.erase(m.begin()); }
template<class K, class T> KEEP void m_copy(int n) { g_pointer = new std::map<K, T>(at<std::map<K, T> >(n)); }
template<class K, class T> KEEP void m_assign(int n) { at<std::map<K, T> >(n) = at<std::map<K, T> >(n + 1); }
template<class K, class T> KEEP void m_clear(int n) { at<std::map<K, T> >(n).clear(); }
template<class K, class T> KEEP void m_drop(int n) { delete &at<std::map<K, T> >(n); }
template<class K, class T> KEEP void m_new(int) { g_pointer = new std::map<K, T>; }
#define M(K, T) m_index<K, T >, m_insert<K, T >, m_find<K, T >, m_erase<K, T >, m_step<K, T >, m_copy<K, T >, m_assign<K, T >, m_clear<K, T >, m_drop<K, T >, m_new<K, T >
template<class K> KEEP void s_insert(int n) { at<std::set<K> >(n).insert(at<K>(1)); }
template<class K> KEEP void s_erase(int n) { at<std::set<K> >(n).erase(at<K>(1)); }
template<class K> KEEP void s_copy(int n) { g_pointer = new std::set<K>(at<std::set<K> >(n)); }
template<class K> KEEP void s_drop(int n) { delete &at<std::set<K> >(n); }
#define S(K) s_insert<K >, s_erase<K >, s_copy<K >, s_drop<K >
template<class T> KEEP void l_push(int n) { at<std::list<T> >(n).push_back(at<T>(1)); }
template<class T> KEEP void l_front(int n) { at<std::list<T> >(n).push_front(at<T>(1)); }
template<class T> KEEP void l_copy(int n) { g_pointer = new std::list<T>(at<std::list<T> >(n)); }
template<class T> KEEP void l_drop(int n) { delete &at<std::list<T> >(n); }
template<class T> KEEP void l_pop(int n) { at<std::list<T> >(n).pop_front(); }
template<class T> KEEP void d_push(int n) { at<std::deque<T> >(n).push_back(at<T>(1)); }
template<class T> KEEP void d_pop(int n) { at<std::deque<T> >(n).pop_front(); }
#define L(T) l_push<T >, l_front<T >, l_copy<T >, l_drop<T >, l_pop<T >, d_push<T >, d_pop<T >
void (* volatile k_m[])(int) = { M(int, int), M(unsigned, void*), M(int, float), M(int, Pod<2>), M(int, Pod<3>), M(int, Pod<4>), M(Id8, int), M(Id8, void*), M(Id8, Shared), M(int, std::string), M(int, Shared), M(int, Ints), M(int, IntMap), M(std::string, int), M(std::string, void*), M(std::string, std::string), M(std::string, Shared), S(int), S(void*), S(Id8), S(std::string), L(int), L(void*), L(Pod<2>), L(Pod<3>), L(Pod<4>), L(std::string), L(Shared) };

#define M_RUN(K, T) m_index<K, T >(n); m_insert<K, T >(n); m_find<K, T >(n); m_erase<K, T >(n); m_step<K, T >(n); m_copy<K, T >(n); m_assign<K, T >(n); m_clear<K, T >(n); m_drop<K, T >(n); m_new<K, T >(n);
#define S_RUN(K) s_insert<K >(n); s_erase<K >(n); s_copy<K >(n); s_drop<K >(n);
#define L_RUN(T) l_push<T >(n); l_front<T >(n); l_copy<T >(n); l_drop<T >(n); l_pop<T >(n); d_push<T >(n); d_pop<T >(n);
KEEP void vector_users(int n) { M_RUN(int, int)  M_RUN(unsigned, void*)  M_RUN(int, float)  M_RUN(int, Pod<2>)  M_RUN(int, Pod<3>)  M_RUN(int, Pod<4>)  M_RUN(Id8, int)  M_RUN(Id8, void*)  M_RUN(Id8, Shared)  M_RUN(int, std::string)  M_RUN(int, Shared)  M_RUN(int, Ints)  M_RUN(int, IntMap)  M_RUN(std::string, int)  M_RUN(std::string, void*)  M_RUN(std::string, std::string)  M_RUN(std::string, Shared)  S_RUN(int)  S_RUN(void*)  S_RUN(Id8)  S_RUN(std::string)  L_RUN(int)  L_RUN(void*)  L_RUN(Pod<2>)  L_RUN(Pod<3>)  L_RUN(Pod<4>)  L_RUN(std::string)  L_RUN(Shared) }
