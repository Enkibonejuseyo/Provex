"""Android SDK discovery and command execution for app package management."""

import os
import shutil
import subprocess


def sdk_roots():
    roots = []
    for env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(env):
            roots.append(os.environ[env])
    if os.environ.get("LOCALAPPDATA"):
        roots.append(os.path.join(os.environ["LOCALAPPDATA"], "Android", "Sdk"))
    roots.append(os.path.expanduser("~/Android/Sdk"))
    roots.append(os.path.expanduser("~/Library/Android/sdk"))
    return roots


def find_adb():
    p = shutil.which("adb") or shutil.which("adb.exe")
    if p:
        return p
    for root in sdk_roots():
        for exe in ("adb.exe", "adb"):
            cand = os.path.join(root, "platform-tools", exe)
            if os.path.isfile(cand):
                return cand
    return None


def find_build_tool(path_names, sdk_names):
    """Search PATH and SDK build-tools in the caller's preferred order."""
    for name in path_names:
        executable = shutil.which(name)
        if executable:
            return executable
    for root in sdk_roots():
        build_tools = os.path.join(root, "build-tools")
        if os.path.isdir(build_tools):
            for version in sorted(os.listdir(build_tools), reverse=True):
                for name in sdk_names:
                    candidate = os.path.join(build_tools, version, name)
                    if os.path.isfile(candidate):
                        return candidate
    return None


def run_adb(adb_path, serial, args, timeout):
    cmd = [adb_path] + (["-s", serial] if serial else []) + args
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as ex:
        return 1, f"[예외] {ex}"
