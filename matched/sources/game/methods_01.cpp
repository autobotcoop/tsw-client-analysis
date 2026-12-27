// flags: /GS x87 plain
// Methods of Flash objects that give nothing or throw.
#include "flash.h"
struct Vm; struct Err { int id; Str text; Err* FUN_013a6880(int n, Vm* vm); }; struct Vm { char pad[0xc]; char* f0c; void FUN_013c1360(const Err* e); };
struct Failure : Err { __forceinline Failure(int n, Vm* vm) { FUN_013a6880(n, vm); } };
struct Traits { char pad[0x3c]; Vm* vm; }; struct Part { Str FUN_013e09a0(char* m); };
struct Methods {
    virtual void v00(); virtual void v01(); virtual void v02(); virtual void v03(); virtual void v04(); virtual void v05(); virtual void v06(); virtual void v07(); virtual void v08(); virtual void v09();
    virtual void v10(); virtual void v11(); virtual void v12(); virtual void v13(); virtual void v14(); virtual void v15(); virtual void v16(); virtual void v17(); virtual void v18(); virtual void v19(); virtual Sp v20();
    int f4, f8, fc; Traits* traits; int f14, f18; Part part;
    void none(Value& r); void none2(Value& r, int a); void no(bool& r); void made(Value& r); void fails(Value& r, int a); void text(Str& r);
};
void Methods::none(Value& r) { r.FUN_013aa030(0); }
void Methods::none2(Value& r, int a) { r.FUN_013aa030(0); }
void Methods::no(bool& r) { r = false; }
void Methods::made(Value& r) { r.FUN_013aa030(v20().p); }
void Methods::fails(Value& r, int a) { Vm* vm = traits->vm; Err e; vm->FUN_013c1360(e.FUN_013a6880(0x3e9, vm)); }
void Methods::text(Str& r) { r = part.FUN_013e09a0(traits->vm->f0c + 0x38); }

void (Methods::* volatile k_none)(Value&) = &Methods::none; void (Methods::* volatile k_none2)(Value&, int) = &Methods::none2; void (Methods::* volatile k_no)(bool&) = &Methods::no; void (Methods::* volatile k_made)(Value&) = &Methods::made; void (Methods::* volatile k_fails)(Value&, int) = &Methods::fails; void (Methods::* volatile k_text)(Str&) = &Methods::text;
