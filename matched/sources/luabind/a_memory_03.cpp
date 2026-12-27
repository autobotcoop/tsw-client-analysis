// flags: /GS
// Memory functions, the error handler and the formatted string in a loop of calls, as in the
// client.
#include "two.h"
#include <sstream>
#include <stdarg.h>
#include <stdio.h>

// 0x004643F0: reports an error (stands for it: it builds texts as the client's does)
KEEP void FUN_004643f0(const char* text, const char* file, int line, int kind)
{
    far_away((void*)text, 0);
    {
        std::ostringstream report;
        report << g_text << std::endl;
        std::string written = report.str();
        far_away(&written, 0);
    }
    {
        std::ostringstream report;
        report << g_text << std::endl;
        std::string written = report.str();
        far_away(&written, 0);
    }
    {
        std::string first(g_text);
        std::string second(g_text);
        first += second;
        far_away(&first, 0);
    }
    g_pointer = (void*)file;
    g_isink = line + kind;
}

// Reports that there is no memory.
KEEP void deep_new(void* block)
{
    far_away(block, 0);
    FUN_004643f0(g_text, g_text, 4, 1);
}

// 0x00882D10: gives a block of memory (stands for it)
KEEP void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags)
{
    g_isink = alignment + flags;
    if (g_isink == 4) deep_new(0);
    return far_block(size);
}

// Reports a wrong block and frees it.
KEEP void deep(void* block)
{
    far_away(block, 0);
    {
        std::string text = FUN_009778c0(g_text, 4);
        far_away(&text, 0);
    }
    {
        std::string text;
        text = g_text;
        far_away(&text, 0);
    }
    FUN_004643f0(g_text, g_text, 4, 1);
    far_free(block);
}

// 0x00883070: takes a block of memory back (stands for it)
KEEP void FUN_00883070(void* block)
{
    if (block) {
        if (g_isink == 4)
            deep(block);
        else
            far_free(block);
    }
}

void* volatile taken[] = {(void*)&FUN_00882d10, (void*)&FUN_004643f0, (void*)&FUN_00883070};

// Gives memory for an object.
__declspec(noinline) void* operator new(size_t size)
{
    return FUN_00882d10(size, 8, 0);
}

// Takes the memory of an object back.
__declspec(noinline) void operator delete(void* block)
{
    FUN_00883070(block);
}

// 0x009776C0: writes a formatted text into a string
KEEP std::string& __stdcall FUN_009776c0(std::string& out, const char* pzFormat, va_list arguments)
{
#line 494 "gg\\gggggggggg"
    if (!(pzFormat != 0)) FUN_004643f0("fffffffffffffffff", __FILE__, __LINE__, 1);
    int size = 0x1000;
    char buffer[0x1000];
    int count = _vsnprintf(buffer, size, pzFormat, arguments);
    if (count >= 0 && count < size) {
        out = buffer;
        return out;
    }
    do {
        size *= 2;
        char* block = (char*)FUN_00882d10(size, 8, 0);
        count = _vsnprintf(block, size, pzFormat, arguments);
        if (count >= 0 && count < size) out = block;
        FUN_00883070(block);
    } while (size <= 0x1000);
    return out;
}

// 0x009778C0: returns a formatted text
KEEP std::string FUN_009778c0(const char* pzFormat, ...)
{
    bool ok = pzFormat != 0;
#line 603 "gg\\gggggggggg"
    if (!ok) FUN_004643f0("fffffffffffffffff", __FILE__, __LINE__, 1);
    std::string out;
    va_list arguments;
    va_start(arguments, pzFormat);
    FUN_009776c0(out, pzFormat, arguments);
    return out;
}

// Uses strings from many places, as the game does.
template<int number>
KEEP void strings()
{
    std::string first;
    std::string second(g_text);
    first = second;
    first += g_text;
    g_isink = first.size() + second.size() + number;
}

// Keeps the functions above in the program.
void (*volatile k_strings[])() = {strings<0>,   strings<1>,   strings<2>,
                                  strings<3>,   strings<4>,   strings<5>,
                                  strings<6>,   strings<7>,   strings<8>,
                                  strings<9>,   strings<10>,  strings<11>,
                                  strings<12>,  strings<13>,  strings<14>,
                                  strings<15>,  strings<16>,  strings<17>,
                                  strings<18>,  strings<19>,  strings<20>,
                                  strings<21>,  strings<22>,  strings<23>,
                                  strings<24>,  strings<25>,  strings<26>,
                                  strings<27>,  strings<28>,  strings<29>,
                                  strings<30>,  strings<31>,  strings<32>,
                                  strings<33>,  strings<34>,  strings<35>,
                                  strings<36>,  strings<37>,  strings<38>,
                                  strings<39>,  strings<40>,  strings<41>,
                                  strings<42>,  strings<43>,  strings<44>,
                                  strings<45>,  strings<46>,  strings<47>,
                                  strings<48>,  strings<49>,  strings<50>,
                                  strings<51>,  strings<52>,  strings<53>,
                                  strings<54>,  strings<55>,  strings<56>,
                                  strings<57>,  strings<58>,  strings<59>,
                                  strings<60>,  strings<61>,  strings<62>,
                                  strings<63>,  strings<64>,  strings<65>,
                                  strings<66>,  strings<67>,  strings<68>,
                                  strings<69>,  strings<70>,  strings<71>,
                                  strings<72>,  strings<73>,  strings<74>,
                                  strings<75>,  strings<76>,  strings<77>,
                                  strings<78>,  strings<79>,  strings<80>,
                                  strings<81>,  strings<82>,  strings<83>,
                                  strings<84>,  strings<85>,  strings<86>,
                                  strings<87>,  strings<88>,  strings<89>,
                                  strings<90>,  strings<91>,  strings<92>,
                                  strings<93>,  strings<94>,  strings<95>,
                                  strings<96>,  strings<97>,  strings<98>,
                                  strings<99>,  strings<100>, strings<101>,
                                  strings<102>, strings<103>, strings<104>,
                                  strings<105>, strings<106>, strings<107>,
                                  strings<108>, strings<109>, strings<110>,
                                  strings<111>, strings<112>, strings<113>,
                                  strings<114>, strings<115>, strings<116>,
                                  strings<117>, strings<118>, strings<119>,
                                  strings<120>, strings<121>, strings<122>,
                                  strings<123>, strings<124>, strings<125>,
                                  strings<126>, strings<127>, strings<128>,
                                  strings<129>, strings<130>, strings<131>,
                                  strings<132>, strings<133>, strings<134>,
                                  strings<135>, strings<136>, strings<137>,
                                  strings<138>, strings<139>, strings<140>,
                                  strings<141>, strings<142>, strings<143>,
                                  strings<144>, strings<145>, strings<146>,
                                  strings<147>, strings<148>, strings<149>,
                                  strings<150>, strings<151>, strings<152>,
                                  strings<153>, strings<154>, strings<155>,
                                  strings<156>, strings<157>, strings<158>,
                                  strings<159>, strings<160>, strings<161>,
                                  strings<162>, strings<163>, strings<164>,
                                  strings<165>, strings<166>, strings<167>,
                                  strings<168>, strings<169>, strings<170>,
                                  strings<171>, strings<172>, strings<173>,
                                  strings<174>, strings<175>, strings<176>,
                                  strings<177>, strings<178>, strings<179>,
                                  strings<180>, strings<181>, strings<182>,
                                  strings<183>, strings<184>, strings<185>,
                                  strings<186>, strings<187>, strings<188>,
                                  strings<189>, strings<190>, strings<191>,
                                  strings<192>, strings<193>, strings<194>,
                                  strings<195>, strings<196>, strings<197>,
                                  strings<198>, strings<199>, strings<200>,
                                  strings<201>, strings<202>, strings<203>,
                                  strings<204>, strings<205>, strings<206>,
                                  strings<207>, strings<208>, strings<209>,
                                  strings<210>, strings<211>, strings<212>,
                                  strings<213>, strings<214>, strings<215>,
                                  strings<216>, strings<217>, strings<218>,
                                  strings<219>, strings<220>, strings<221>,
                                  strings<222>, strings<223>, strings<224>,
                                  strings<225>, strings<226>, strings<227>,
                                  strings<228>, strings<229>, strings<230>,
                                  strings<231>, strings<232>, strings<233>,
                                  strings<234>, strings<235>, strings<236>,
                                  strings<237>, strings<238>, strings<239>,
                                  strings<240>, strings<241>, strings<242>,
                                  strings<243>, strings<244>, strings<245>,
                                  strings<246>, strings<247>, strings<248>,
                                  strings<249>, strings<250>, strings<251>,
                                  strings<252>, strings<253>, strings<254>,
                                  strings<255>, strings<256>, strings<257>,
                                  strings<258>, strings<259>, strings<260>,
                                  strings<261>, strings<262>, strings<263>,
                                  strings<264>, strings<265>, strings<266>,
                                  strings<267>, strings<268>, strings<269>,
                                  strings<270>, strings<271>, strings<272>,
                                  strings<273>, strings<274>, strings<275>,
                                  strings<276>, strings<277>, strings<278>,
                                  strings<279>, strings<280>, strings<281>,
                                  strings<282>, strings<283>, strings<284>,
                                  strings<285>, strings<286>, strings<287>,
                                  strings<288>, strings<289>, strings<290>,
                                  strings<291>, strings<292>, strings<293>,
                                  strings<294>, strings<295>, strings<296>,
                                  strings<297>, strings<298>, strings<299>,
                                  strings<300>, strings<301>, strings<302>,
                                  strings<303>, strings<304>, strings<305>,
                                  strings<306>, strings<307>, strings<308>,
                                  strings<309>, strings<310>, strings<311>,
                                  strings<312>, strings<313>, strings<314>,
                                  strings<315>, strings<316>, strings<317>,
                                  strings<318>, strings<319>, strings<320>,
                                  strings<321>, strings<322>, strings<323>,
                                  strings<324>, strings<325>, strings<326>,
                                  strings<327>, strings<328>, strings<329>,
                                  strings<330>, strings<331>, strings<332>,
                                  strings<333>, strings<334>, strings<335>,
                                  strings<336>, strings<337>, strings<338>,
                                  strings<339>, strings<340>, strings<341>,
                                  strings<342>, strings<343>, strings<344>,
                                  strings<345>, strings<346>, strings<347>,
                                  strings<348>, strings<349>, strings<350>,
                                  strings<351>, strings<352>, strings<353>,
                                  strings<354>, strings<355>, strings<356>,
                                  strings<357>, strings<358>, strings<359>,
                                  strings<360>, strings<361>, strings<362>,
                                  strings<363>, strings<364>, strings<365>,
                                  strings<366>, strings<367>, strings<368>,
                                  strings<369>, strings<370>, strings<371>,
                                  strings<372>, strings<373>, strings<374>,
                                  strings<375>, strings<376>, strings<377>,
                                  strings<378>, strings<379>, strings<380>,
                                  strings<381>, strings<382>, strings<383>,
                                  strings<384>, strings<385>, strings<386>,
                                  strings<387>, strings<388>, strings<389>,
                                  strings<390>, strings<391>, strings<392>,
                                  strings<393>, strings<394>, strings<395>,
                                  strings<396>, strings<397>, strings<398>,
                                  strings<399>, strings<400>, strings<401>,
                                  strings<402>, strings<403>, strings<404>,
                                  strings<405>, strings<406>, strings<407>,
                                  strings<408>, strings<409>, strings<410>,
                                  strings<411>, strings<412>, strings<413>,
                                  strings<414>, strings<415>, strings<416>,
                                  strings<417>, strings<418>, strings<419>,
                                  strings<420>, strings<421>, strings<422>,
                                  strings<423>, strings<424>, strings<425>,
                                  strings<426>, strings<427>, strings<428>,
                                  strings<429>, strings<430>, strings<431>,
                                  strings<432>, strings<433>, strings<434>,
                                  strings<435>, strings<436>, strings<437>,
                                  strings<438>, strings<439>, strings<440>,
                                  strings<441>, strings<442>, strings<443>,
                                  strings<444>, strings<445>, strings<446>,
                                  strings<447>, strings<448>, strings<449>,
                                  strings<450>, strings<451>, strings<452>,
                                  strings<453>, strings<454>, strings<455>,
                                  strings<456>, strings<457>, strings<458>,
                                  strings<459>, strings<460>, strings<461>,
                                  strings<462>, strings<463>, strings<464>,
                                  strings<465>, strings<466>, strings<467>,
                                  strings<468>, strings<469>, strings<470>,
                                  strings<471>, strings<472>, strings<473>,
                                  strings<474>, strings<475>, strings<476>,
                                  strings<477>, strings<478>, strings<479>,
                                  strings<480>, strings<481>, strings<482>,
                                  strings<483>, strings<484>, strings<485>,
                                  strings<486>, strings<487>, strings<488>,
                                  strings<489>, strings<490>, strings<491>,
                                  strings<492>, strings<493>, strings<494>,
                                  strings<495>, strings<496>, strings<497>,
                                  strings<498>, strings<499>, 0};
