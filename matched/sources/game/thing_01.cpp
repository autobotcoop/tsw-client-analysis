// flags: /GS plain
struct Thing { virtual ~Thing(); int a; }; extern volatile int g_isink; Thing::~Thing() { g_isink = a; }
