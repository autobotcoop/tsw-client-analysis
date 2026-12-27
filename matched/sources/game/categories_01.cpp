// flags: /GS /EHs /Oy plain
// Error categories as Boost.System has them: one object per function, a reference per file.
#include <string>
struct Category {
    virtual ~Category() {} virtual const char* name() const = 0; virtual std::string message(int n) const = 0;
    virtual int condition(int n) const { return n; } virtual bool same(int a, int b) const { return a == b; } virtual bool like(int a, int b) const { return a != b; }
};
struct System : Category { System() {} const char* name() const; std::string message(int n) const; };
struct Generic : Category { Generic() {} const char* name() const; std::string message(int n) const; int condition(int n) const; };
const char* System::name() const { return "system"; } std::string System::message(int n) const { return n ? "bad" : "good"; }
const char* Generic::name() const { return "generic"; } std::string Generic::message(int n) const { return n ? "no" : "yes"; } int Generic::condition(int n) const { return n + 1; }
const Category& FUN_010b1e10() { static const System one; return one; }
const Category& FUN_010b1e80() { static const Generic one; return one; }
