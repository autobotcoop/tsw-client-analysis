// flags: /GS
// Calls the members of the library that the rest of the game uses, with values that nothing knows
// beforehand.
#include "two.h"
#include <sstream>
#define TIXML_USE_STL
#include "tinyxml.h"

extern const char* volatile g_text;
extern volatile double g_number;

// Reads from an element.
template<int number>
KEEP void read_element()
{
    const TiXmlElement* const element = (const TiXmlElement*)g_pointer;
    int value = number;
    g_pointer = (void*)element->Attribute(g_text);
    g_pointer = (void*)element->Attribute(g_text, &value);
    g_isink = element->QueryIntAttribute(g_text, &value) + value;
    g_pointer = (void*)element->GetText();
    g_pointer = (void*)element->FirstChildElement(g_text);
}

// Writes to an element.
template<int number>
KEEP void write_element()
{
    TiXmlElement* const element = (TiXmlElement*)g_pointer;
    const std::string name(g_text);
    const std::string value(g_text);
    element->SetAttribute(name, value);
    element->SetAttribute(g_text, g_isink + number);
    element->SetDoubleAttribute(g_text, g_number);
    std::ostringstream report;
    report << *element;
    g_pointer = (void*)report.str().c_str();
}

// Keeps the functions above in the program.
void (*volatile k_elements[])() = {
    &read_element<0>, &read_element<1>, &read_element<2>, &write_element<0>, &write_element<1>,
};