// flags: /GS
// The game's own function that saves a document, with the checks around it.
#include "two.h"
#include "checks.h"
#define TIXML_USE_STL
#include "tinyxml.h"

extern const char* volatile g_text;

// Finds the full path of a file name.
bool FUN_00847680(char* path, int size, const char* name, int flags);

// 0x0084E060: saves a document under a name
KEEP bool FUN_0084e060(TiXmlDocument* document, const char* name)
{
    if (name) {
        if (strlen(name) < 1024) {
            char path[1024];
            if (FUN_00847680(path, 1024, name, 0x200)) return document->SaveFile(path);
        } else {
            std::ostringstream report;
            report << "false" << std::endl
                   << FUN_00468fa0("nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn%sn\n", name)
                   << std::endl;
            FUN_004643f0(report.str().c_str(), "ooooooooooooo", 110, 1);
        }
    } else {
        std::ostringstream report;
        report << "false" << std::endl
               << FUN_00468fa0("mmmmmmmmmmmmmmmmmmmmmmmmmmmmmm\n") << std::endl;
        FUN_004643f0(report.str().c_str(), "ooooooooooooo", 114, 1);
    }
    return false;
}

// Saves documents from places that the error function does not reach.
template<int number>
KEEP void save_document()
{
    g_isink = FUN_0084e060((TiXmlDocument*)g_pointer, g_text) + number;
    TiXmlDocument copy(*(TiXmlDocument*)g_pointer);
    g_pointer = copy.FirstChild();
    TiXmlBase::SetCondenseWhiteSpace(g_isink == number);
}

void (*volatile k_savers[])() = {&save_document<0>, &save_document<1>, &save_document<2>};