// Ground truth for the deleting destructors of template classes. Our own code, no game code.
// The map files of the linker are the answer key; check with check_template_groundtruth.
#include <cstdio>

__declspec(noinline) void touch(const void* p, int n) {
    static volatile int sum;
    sum = sum + n + (p != 0);
}

enum Color { RED, GREEN };

namespace outer {
namespace inner {
struct Item { int v; };
class Thing { public: int w; };
enum Mode { SLOW, FAST };
union Both { int i; float f; };
}  // namespace inner
template <class T> struct Wrap { T value; };
}  // namespace outer

// 1. The destructor is inlined and keeps its own vtable store.
template <class T> class Inlined {
public:
    explicit Inlined(int n) : size(n) {}
    virtual ~Inlined() { touch(this, size + (int)sizeof(T)); }
    virtual int work() { return size + (int)sizeof(T); }
    int size;
    T item[1];
};

// 2. The destructor is a function of its own.
template <class T> class Called {
public:
    explicit Called(int n) : size(n) {}
    __declspec(noinline) virtual ~Called() { touch(this, size * 3 + (int)sizeof(T)); }
    virtual int work() { return size - (int)sizeof(T); }
    int size;
    T item[2];
};

// 3. The own store can be removed: an empty destructor over an inlined one of the base.
template <class T> class Removed : public Inlined<T> {
public:
    explicit Removed(int n) : Inlined<T>(n) {}
    virtual ~Removed() {}
    virtual int work() { return this->size * 5; }
};

// 4. A template base, and a destructor of its own that keeps its store.
template <class T, int N> class Derived : public Inlined<T> {
public:
    explicit Derived(int n) : Inlined<T>(n), extra(N) {}
    virtual ~Derived() { touch(&extra, extra); }
    virtual int work() { return extra + this->size; }
    int extra;
};

// 5. A class without a template over a template base; a template inside a namespace.
class Plain : public Inlined<short> {
public:
    explicit Plain(int n) : Inlined<short>(n), more(n) {}
    virtual ~Plain() { touch(&more, more); }
    virtual int work() { return more; }
    int more;
};

namespace outer {
template <class A, class B> class Pair {
public:
    explicit Pair(int n) : size(n) {}
    virtual ~Pair() { touch(this, size - 7); }
    virtual int work() { return size + (int)(sizeof(A) * 100 + sizeof(B)); }
    int size;
    A a[1];
    B b[1];
};
template <class T> struct Holder {
    template <class U> class Nested {
    public:
        explicit Nested(int n) : size(n) {}
        virtual ~Nested() { touch(this, size + 11); }
        virtual int work() { return size + (int)(sizeof(T) + sizeof(U)); }
        int size;
    };
};
}  // namespace outer

namespace {
struct Hidden { int h; };
template <class T> class InHidden {
public:
    explicit InHidden(int n) : size(n) {}
    virtual ~InHidden() { touch(this, size + 13); }
    virtual int work() { return size + 13 * (int)sizeof(T); }
    int size;
};
}  // namespace

template <class C> __declspec(noinline) int run(int n) {
    C* made = new C(n);
    int got = made->work();
    delete made;
    return got;
}

static int local_case(int n) {
    struct Local { int a, b, c; };
    return run<Inlined<Local> >(n);
}

int main(int argc, char**) {
    using namespace outer;
    int sum = 0;
    sum += run<Inlined<int> >(argc) + run<Inlined<char> >(argc) + run<Inlined<unsigned> >(argc);
    sum += run<Inlined<inner::Item> >(argc) + run<Inlined<inner::Thing> >(argc);
    sum += run<Inlined<inner::Mode> >(argc) + run<Inlined<Color> >(argc);
    sum += run<Inlined<inner::Both> >(argc) + run<Inlined<Wrap<inner::Item> > >(argc);
    sum += run<Inlined<Wrap<Wrap<inner::Thing*> > > >(argc);
    sum += run<Inlined<void (*)(inner::Item, Color)> >(argc);
    sum += run<Inlined<const inner::Thing* const*> >(argc);
    sum += run<Called<int> >(argc) + run<Called<inner::Item> >(argc);
    sum += run<Removed<double> >(argc) + run<Removed<inner::Thing> >(argc);
    sum += run<Derived<int, 4> >(argc) + run<Derived<inner::Item, -9> >(argc);
    sum += run<Plain>(argc);
    sum += run<Pair<inner::Item, inner::Thing> >(argc) + run<Pair<Pair<int, Color>*, long> >(argc);
    sum += run<Holder<inner::Item>::Nested<inner::Mode> >(argc);
    sum += run<InHidden<int> >(argc) + run<Inlined<Hidden> >(argc) + local_case(argc);
    std::printf("%d\n", sum);
    return 0;
}
