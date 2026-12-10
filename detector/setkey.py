"""Store the model API key for the current Windows user without it appearing on screen.

    py -m detector.setkey

It asks for the key with hidden input, saves it as the user environment
variable that the configured provider reads, and then asks the provider whether
the key is accepted (a metadata read: nothing is billed). The key is never
printed, logged or written to any file in this repository.
"""

from __future__ import annotations

import getpass
import os
import sys

from .llm import base as llm_base

VARIABLE = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}


def clean(pasted: str) -> str:
    """The key as pasted, without the stray spaces, quotes or line breaks a paste can add around it."""

    return pasted.strip().strip("'\"").strip()


def problem(key: str) -> str:
    """Why a pasted value cannot be a key, or '' when it looks usable."""

    if not key:
        return "nothing was entered"
    if any(ch.isspace() for ch in key):
        return "the value has a space or line break inside it, so the paste was probably cut in two"
    if len(key) < 20:
        return f"the value is only {len(key)} characters long, which is too short for an API key"
    return ""


def stored_user_value(name: str) -> str:
    """The value saved for the current Windows user ('' if none). New terminals start with this value."""

    if sys.platform != "win32":
        return ""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as handle:
            return str(winreg.QueryValueEx(handle, name)[0])
    except OSError:
        return ""


def store_for_user(name: str, value: str) -> None:
    import ctypes
    import winreg

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as handle:
        winreg.SetValueEx(handle, name, 0, winreg.REG_SZ, value)
    # Tell running programs that the environment changed, so terminals opened from now on see the new value.
    result = ctypes.c_size_t()
    ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, ctypes.byref(result))


def use_stored_key() -> str:
    """Make this process use the key saved for the user, which may be newer than the one it started with.

    Returns the variable name when a stored value replaced a different one, else ''.
    """

    name = VARIABLE.get(llm_base.load_config()["provider"], "")
    stored = stored_user_value(name) if name else ""
    if stored and stored != os.environ.get(name, ""):
        os.environ[name] = stored
        return name
    return ""


def main() -> int:
    config = llm_base.load_config()
    name = VARIABLE.get(config["provider"])
    if not name:
        print(f"provider {config['provider']!r} does not use an API key variable; nothing to set")
        return 1
    if sys.platform != "win32":
        print(f"On this system, set {name} in your shell profile instead.")
        return 1
    print(f"This saves {name} for your Windows user. The key is not shown while you paste it.")
    key = clean(getpass.getpass(f"Paste the key for {config['provider']} and press Enter: "))
    reason = problem(key)
    if reason:
        print(f"Not saved: {reason}. Run the command again.")
        return 1
    store_for_user(name, key)
    os.environ[name] = key
    print(f"Saved ({len(key)} characters). Checking it with {config['provider']} ...")
    provider = llm_base.build_provider(config)
    if not hasattr(provider, "check_access"):
        print("Saved. This provider has no free check; the pilot run is the first real test.")
        return 0
    ok, detail = provider.check_access()
    print(("OK: " if ok else "PROBLEM: ") + detail)
    if not ok:
        print("The value was saved, but it will not work until this is fixed. You can run this command again with another key.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
