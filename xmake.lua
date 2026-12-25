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
    add_files(
        "src/lnk.cpp",
        "src/writer.cpp",
        "src/guid.cpp",
        "src/encoding.cpp",
        "src/properties.cpp",
        "src/forensics.cpp",
        "src/security.cpp",
        "src/urlshortcut.cpp",
        "src/jumplist.cpp",
        "src/diff.cpp",
        "src/batch.cpp",
        "src/export.cpp",
        "src/pathmap.cpp",
        "src/i18n.cpp"
    )
end

local function ui_sources()
    add_files(
        "src/icons.cpp",
        "src/hexview.cpp",
        "src/icondialog.cpp",
        "src/pathmapdialog.cpp",
        "src/inspecttab.cpp",
        "src/generatetab.cpp",
        "src/batchtab.cpp",
        "src/difftab.cpp",
        "src/mainwindow.cpp",
        -- Q_OBJECT headers for Qt MOC
        "src/hexview.h",
        "src/icondialog.h",
        "src/pathmapdialog.h",
        "src/inspecttab.h",
        "src/generatetab.h",
        "src/batchtab.h",
        "src/difftab.h",
        "src/mainwindow.h"
    )
end

target("LnkAssistant")
    add_rules("qt.widgetapp")
    add_headerfiles("src/*.h")
    codec()
    ui_sources()
    add_files("src/main.cpp")

target("lnk-cli")
    add_rules("qt.console")
    add_frameworks("QtGui")
    codec()
    add_files("src/icons.cpp", "src/cli.cpp")

target("LnkTests")
    set_default(false)
    add_rules("qt.console")
    codec()
    add_files("tests/codec.cpp")

target("FeatureTests")
    set_default(false)
    add_rules("qt.console")
    codec()
    add_files("tests/features.cpp")

target("WindowTests")
    set_default(false)
    add_rules("qt.console")
    add_frameworks("QtGui", "QtWidgets")
    codec()
    ui_sources()
    add_files("tests/window.cpp")
