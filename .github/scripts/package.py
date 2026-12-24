"""Stage the tested Xmake build with its Qt runtime, then archive it."""

import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

APP = "LnkAssistant"
QT = Path(os.environ["QT_ROOT_DIR"]).resolve()
BUILD = Path("build").resolve()
DIST = BUILD / "dist"


def run(*args):
    subprocess.run(args, check=True)


def output_file(name):
    files = list(BUILD.glob(f"*/*/release/{name}"))
    if len(files) != 1:
        raise RuntimeError(f"Expected one release build of {name}, found {files}")
    return files[0]


def smoke_test(binary):
    # Do not let the runner's Qt SDK mask missing runtime libraries or plugins.
    env = os.environ.copy()
    for key in ("QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH", "LD_LIBRARY_PATH",
                "DYLD_FRAMEWORK_PATH", "DYLD_LIBRARY_PATH"):
        env.pop(key, None)
    env["PATH"] = os.pathsep.join(
        p for p in env["PATH"].split(os.pathsep) if Path(p).resolve() != QT / "bin"
    )
    env["QT_QPA_PLATFORM"] = "offscreen"
    with subprocess.Popen([binary], cwd=binary.parent, env=env) as process:
        try:
            code = process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.terminate()
            return
        raise RuntimeError(f"Packaged app exited during startup with code {code}")


def windows(stage, name):
    exe = stage / (APP + ".exe")
    shutil.copy2(output_file(exe.name), exe)
    run(QT / "bin/windeployqt.exe", "--release", "--no-translations", exe)
    shutil.copy2(QT / "plugins/platforms/qoffscreen.dll", stage / "platforms")
    if not (stage / "imageformats/qico.dll").is_file():
        raise RuntimeError("Missing Qt ICO plugin")
    smoke_test(exe)
    shutil.make_archive(str(DIST / name), "zip", stage.parent, stage.name)


def macos(stage, name, version):
    app = stage / (APP + ".app")
    # Xmake's qt.widgetapp already runs macdeployqt.
    run("ditto", output_file(app.name), app)
    shutil.copy2(QT / "plugins/platforms/libqoffscreen.dylib",
                 app / "Contents/PlugIns/platforms")
    plist = app / "Contents/Info.plist"
    run("plutil", "-replace", "CFBundleIdentifier", "-string",
        "io.github.MMitsuha.LnkAssistant", plist)
    if version:
        for field in ("CFBundleShortVersionString", "CFBundleVersion"):
            run("plutil", "-replace", field, "-string", version, plist)
    run("codesign", "--force", "--deep", "--sign", "-", app)
    run("codesign", "--verify", "--deep", "--strict", app)
    smoke_test(app / "Contents/MacOS" / APP)
    run("ditto", "-c", "-k", "--keepParent", app, DIST / (name + ".zip"))


def linux(stage, name):
    lib = stage / "lib"
    lib.mkdir()
    exe = stage / "bin" / APP
    exe.parent.mkdir()
    shutil.copy2(output_file(APP), exe)
    plugins = ["platforms/libqxcb.so", "platforms/libqoffscreen.so",
               "imageformats/libqico.so"]
    for plugin in plugins:
        dest = stage / "plugins" / plugin
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(QT / "plugins" / plugin, dest)
    # Keep the host's graphics stack and glibc. Bundle the Qt kit's runtime.
    for pattern in ("libQt6Core.so.6", "libQt6Gui.so.6", "libQt6Widgets.so.6",
                    "libQt6DBus.so.6", "libQt6XcbQpa.so.6", "libicu*.so.??"):
        for source in (QT / "lib").glob(pattern):
            shutil.copy2(source, lib / source.name)
    (exe.parent / "qt.conf").write_text("[Paths]\nPrefix=..\nPlugins=plugins\n")
    launcher = stage / APP
    launcher.write_text("""#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export LD_LIBRARY_PATH="$root/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export QT_PLUGIN_PATH="$root/plugins"
exec "$root/bin/LnkAssistant" "$@"
""")
    launcher.chmod(0o755)
    for binary in [exe, *(stage / "plugins" / p for p in plugins)]:
        deps = subprocess.check_output(["ldd", binary], text=True,
                                       env={"PATH": "/usr/bin:/bin", "LD_LIBRARY_PATH": str(lib)})
        if "not found" in deps or any("libQt6" in line and str(lib) not in line
                                     for line in deps.splitlines()):
            raise RuntimeError(f"Unbundled dependencies for {binary}:\n{deps}")
    smoke_test(launcher)
    shutil.make_archive(str(DIST / name), "gztar", stage.parent, stage.name)


def main():
    tag = sys.argv[1] if len(sys.argv) > 1 else ""
    match = re.fullmatch(r"v([0-9]+\.[0-9]+\.[0-9]+)(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?", tag)
    if tag and not match:
        raise SystemExit("Expected a tag such as v1.2.3 or v1.2.3-rc.1")
    version = tag or "dev-" + os.environ["GITHUB_SHA"][:7]
    arch = {"AMD64": "x86_64", "aarch64": "arm64"}.get(platform.machine(), platform.machine())
    system = {"darwin": "macOS", "win32": "Windows", "linux": "Linux"}[sys.platform]
    name = f"{APP}-{version}-{system}-{arch}"
    DIST.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        stage = Path(temp) / APP
        stage.mkdir()
        if sys.platform == "darwin":
            macos(stage, name, match.group(1) if match else None)
        elif sys.platform == "win32":
            windows(stage, name)
        else:
            linux(stage, name)


if __name__ == "__main__":
    main()
