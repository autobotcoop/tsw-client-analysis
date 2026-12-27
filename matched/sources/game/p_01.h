#pragma once
#include <intrin.h>
#include <map>
#include <string>
#include <vector>
#define KEEP __declspec(noinline)
extern volatile const void* g_sink; extern volatile int g_isink; extern void* volatile g_pointer;
struct PtrTarget_c {
    virtual void s0(); virtual void s1(); virtual void s2(); virtual void s3();
    int field_0x4; volatile long field_0x8;
    bool __stdcall ReleasePtrRef();
};
const long OWN_COUNT = 0x3baa0c40;
void FUN_00402890(PtrTarget_c* target);
template<class T> struct Ptr {
    T* p;
    Ptr() : p(0) {}
    Ptr(const Ptr& other) : p(0) { Set(other.p); }
    ~Ptr() { if (p) { T* old = p;
#ifndef NOCLEAR
        p = 0;
#endif
        FUN_00402890(old); } }
    void Set(T* other) {
        if (other) {
            p = other;
            if (other->field_0x8 != OWN_COUNT) _InterlockedExchangeAdd(&other->field_0x8, 1);
            else other->s3();
        }
    }
    T* operator->() const { return p; }
};
struct Name { const char* text; Name() {} Name(const Name& other) : text(other.text) {} };
Name FUN_008da190(const char* text);
struct Values { char pad[0x20]; int f20; int* f24; int f28; int f2c; bool FUN_008dc4a0(Name name, float* value); };
struct State : PtrTarget_c { char pad[0x8c]; std::string field_0x98; };
struct Info : PtrTarget_c {
    char pad[0x190]; Values* field_0x19c;
    bool Get(const std::string& name, float* value) {
        if (field_0x19c) return field_0x19c->FUN_008dc4a0(FUN_008da190(name.c_str()), value);
        return false;
    }
};
struct Kind { virtual int s0(); virtual int s1(); virtual int s2(int a, int b); };
struct Dynel_f37030 { char pad[0x104]; Kind kind; Ptr<Info> FUN_005240f0(); };
struct Skill;
struct Skills { std::map<int, Skill*> map; };
struct Table { int id; int f4; Skills* field_0x8;
    Skill* Find(int key) {
        Skills* skills = field_0x8;
        if (skills->map.empty()) return 0;
        std::map<int, Skill*>::iterator found = skills->map.find(key);
        if (found == skills->map.end()) return 0;
        return found->second;
    }
};
Table* FUN_005415c0(int id);
Ptr<State> __fastcall FUN_0054b0c0(Dynel_f37030* dynel, Skill* skill, int what);
float FUN_00f37030(Dynel_f37030* dynel);
struct Params_f3e800 { char pad[0x34]; Dynel_f37030* field_0x34; };
struct C_f3e800 { char pad[0x48]; float field_0x48; bool field_0x4c; void FUN_00f3e800(const Params_f3e800* p); };
void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags);
