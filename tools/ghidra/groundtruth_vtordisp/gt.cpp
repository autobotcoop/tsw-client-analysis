// Ground-truth test for SOP Rev 1.30 (RPC handler owner rule + vtordisp thunk-adjustment check).
// Reproduces the game's pattern: a handler interface reached as a virtual base (like CSPlayerInterface_i), a router and
// a dispatch class, an interface class with default implementations (some empty, so /OPT:ICF folds them into shared
// stubs), implementing classes and subclasses. Hard cases on purpose:
//   - owner at a non-zero offset (Client2: Net_t first, Interface_t second; inherits H1/H2 from Interface_t)
//   - the interface class as owner (H1, H2 are only implemented in Interface_t)
//   - a tie at offset 0 (Impl derives Interface_t at offset 0 and overrides H3..H5)
//   - thunks shared between classes (SubImpl inherits Impl's overrides unchanged)
//   - multiple inheritance with the overrider at a non-zero offset (Sub2: Net_t first, Impl second; overrides H8)
//   - a namespaced class (tns::Dispatch_t)
// Every real handler has a distinct body, so identical-code folding can only merge the empty defaults.
#include <cstdio>

volatile int g_sink = 0;

namespace tns {
struct Iface_i {
    __declspec(noinline) Iface_i();
    virtual ~Iface_i() {}
    virtual void H0(int) = 0; virtual void H1(int) = 0; virtual void H2(int) = 0; virtual void H3(int) = 0;
    virtual void H4(int) = 0; virtual void H5(int) = 0; virtual void H6(int) = 0; virtual void H7(int) = 0;
    virtual void H8(int) = 0; virtual void H9(int) = 0;
};
Iface_i::Iface_i() { g_sink += 1; }

struct Router_i {
    virtual int Route(int id, int a) = 0;
    virtual ~Router_i() {}
};
struct Dispatcher_t : public Router_i {
    int m_d[3];
    __declspec(noinline) Dispatcher_t();
    virtual ~Dispatcher_t();
};
Dispatcher_t::Dispatcher_t() { m_d[0] = 1; m_d[1] = 2; m_d[2] = 3; }
Dispatcher_t::~Dispatcher_t() { g_sink += m_d[0]; }

struct Dispatch_t : public Dispatcher_t, public virtual Iface_i {
    __declspec(noinline) Dispatch_t();
    virtual ~Dispatch_t();
    int Route(int id, int a);            // like Dispatch<M>: calls the handler through the virtual base
};
Dispatch_t::Dispatch_t() { g_sink += 2; }
Dispatch_t::~Dispatch_t() { g_sink += 3; }
int Dispatch_t::Route(int id, int a) {
    switch (id) {
    case 0: H0(a); break; case 1: H1(a); break; case 2: H2(a); break; case 3: H3(a); break; case 4: H4(a); break;
    case 5: H5(a); break; case 6: H6(a); break; case 7: H7(a); break; case 8: H8(a); break; case 9: H9(a); break;
    }
    return id;
}
}  // namespace tns

struct Interface_t : public tns::Dispatch_t {
    int m_i[2];
    __declspec(noinline) Interface_t();
    virtual ~Interface_t();
    void H0(int); void H1(int); void H2(int); void H3(int); void H4(int);
    void H5(int); void H6(int); void H7(int); void H8(int); void H9(int);
};
Interface_t::Interface_t() { m_i[0] = 4; m_i[1] = 5; }
Interface_t::~Interface_t() { g_sink += m_i[1]; }
void Interface_t::H0(int) {}                                     // empty defaults: folded by /OPT:ICF
void Interface_t::H1(int a) { g_sink += a * 11 + 101; m_i[0] = a; }   // the interface class as the real owner
void Interface_t::H2(int a) { g_sink += a * 12 + 102; m_i[1] = a; }
void Interface_t::H3(int) {}
void Interface_t::H4(int) {}
void Interface_t::H5(int) {}
void Interface_t::H6(int) {}
void Interface_t::H7(int) {}
void Interface_t::H8(int) {}
void Interface_t::H9(int) {}

struct Signal_t { virtual void Sig() = 0; virtual ~Signal_t() {} int s[2]; };
struct Net_t {
    int n[5];
    __declspec(noinline) Net_t();
    virtual void Tick();
    virtual ~Net_t();
};
Net_t::Net_t() { n[0] = 7; }
void Net_t::Tick() { g_sink += n[0]; }
Net_t::~Net_t() { g_sink -= n[0]; }

// tie at offset 0: Interface_t is Impl's primary base; Impl overrides H3..H5
struct Impl : public Interface_t, public Signal_t {
    int m_impl;
    __declspec(noinline) Impl();
    ~Impl();
    void H3(int); void H4(int); void H5(int); void Sig();
};
Impl::Impl() { m_impl = 9; s[0] = 1; }
Impl::~Impl() { g_sink += m_impl; }
void Impl::H3(int a) { g_sink += a * 13 + 103; m_impl = a; }
void Impl::H4(int a) { g_sink += a * 14 + 104; m_impl += a; }
void Impl::H5(int a) { g_sink += a * 15 + 105; m_impl ^= a; }
void Impl::Sig() { g_sink += 99; }

// owner at a non-zero offset: Interface_t is Client2's second base; Client2 overrides H6, inherits H1/H2
struct Client2 : public Net_t, public Interface_t {
    int m_c;
    __declspec(noinline) Client2();
    ~Client2();
    void H6(int);
};
Client2::Client2() { m_c = 3; }
Client2::~Client2() { g_sink += m_c; }
void Client2::H6(int a) { g_sink += a * 16 + 106; m_c = a; }

// subclass inheriting Impl's overrides unchanged (thunks shared or re-emitted), overrides H7
struct SubImpl : public Impl {
    int m_sub;
    __declspec(noinline) SubImpl();
    ~SubImpl();
    void H7(int);
};
SubImpl::SubImpl() { m_sub = 5; }
SubImpl::~SubImpl() { g_sink += m_sub; }
void SubImpl::H7(int a) { g_sink += a * 17 + 107; m_sub = a; }

// multiple inheritance with Impl at a non-zero offset; overrides H8
struct Sub2 : public Net_t, public Impl {
    int m_s2;
    __declspec(noinline) Sub2();
    ~Sub2();
    void H8(int);
};
Sub2::Sub2() { m_s2 = 6; }
Sub2::~Sub2() { g_sink += m_s2; }
void Sub2::H8(int a) { g_sink += a * 18 + 108; m_s2 = a; }

static void Drive(tns::Dispatch_t* d) { for (int i = 0; i < 10; ++i) d->Route(i, i + 1); }

int main() {
    Impl* a = new Impl; Client2* b = new Client2; SubImpl* c = new SubImpl; Sub2* e = new Sub2; Interface_t* f = new Interface_t;
    Drive(a); Drive(b); Drive(c); Drive(e); Drive(f);
    a->Sig(); b->Tick(); e->Tick();
    delete a; delete b; delete c; delete e; delete f;
    std::printf("%d\n", (int)g_sink);
    return 0;
}
