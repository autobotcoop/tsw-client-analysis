-- Read-only probe of the Wireshark Lua API names a dissector fix would use (HISTORY.md line 1329, point list).
-- Run: tshark -X lua_script:probe_lua_api.lua -r NUL   (no capture is read; tshark exits 3 on NUL after the script ran)
-- Prints each name with its type and value; "nil" means the name does not exist in this Wireshark build.
local function show(label, value)
    print(string.format("%s\t%s\t%s", label, type(value), tostring(value)))
end
show("DESEGMENT_ONE_MORE_SEGMENT", DESEGMENT_ONE_MORE_SEGMENT)
show("ProtoExpert.new", ProtoExpert and ProtoExpert.new)
show("expert.group.CHECKSUM", expert and expert.group and expert.group.CHECKSUM)
show("expert.group.MALFORMED", expert and expert.group and expert.group.MALFORMED)
show("expert.group.REASSEMBLE", expert and expert.group and expert.group.REASSEMBLE)
show("expert.severity.WARN", expert and expert.severity and expert.severity.WARN)
show("expert.severity.ERROR", expert and expert.severity and expert.severity.ERROR)
show("dissect_tcp_pdus", dissect_tcp_pdus)
show("_VERSION", _VERSION)
