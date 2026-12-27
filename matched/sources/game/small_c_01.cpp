// flags: /GS /EHsc plain
namespace plain { struct Lowest { virtual ~Lowest(); int a; }; Lowest::~Lowest() {} }
