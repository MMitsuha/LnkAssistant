add_rules("mode.debug", "mode.release")
set_languages("c++20")
set_exceptions("cxx")
if is_plat("macosx") then
    add_syslinks("iconv")
elseif is_plat("windows") then
    add_cxflags("/utf-8")
end

local function codec()
    add_includedirs("src")
    add_files("src/lnk.cpp", "src/writer.cpp", "src/guid.cpp", "src/encoding.cpp", "src/properties.cpp")
end

target("LnkAssistant")
    add_rules("qt.widgetapp")
    add_headerfiles("src/*.h")
    add_files("src/*.cpp")

target("LnkTests")
    set_default(false)
    add_rules("qt.console")
    codec()
    add_files("tests/codec.cpp")

target("WindowTests")
    set_default(false)
    add_rules("qt.console")
    add_frameworks("QtGui", "QtWidgets")
    codec()
    add_files("tests/window.cpp", "src/mainwindow.cpp", "src/icons.cpp")
