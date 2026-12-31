"""The switch "Internet" of the open run, on its page (harness/internet_switch.py does it)."""

from __future__ import annotations

import time
from contextlib import suppress

from harness import internet_switch
from harness.power import VmPaths

from .life import WindowError


def _sandbox_state(run) -> dict:
    """How it stands as the proxy itself says, not only as it was chosen."""
    from harness import sandbox_world

    try:
        choice = internet_switch.wanted(run)
    except ValueError:
        return internet_switch.State(
            "not confirmed", False, None, False, internet_switch._UNREADABLE).as_dict()
    since = choice.changes[-1][0] if choice.changes else None

    def said(state: str, carried: bool, words: str) -> dict:
        return internet_switch.State(state, choice.on, since, carried, words).as_dict()

    if not sandbox_world.proxy_runs(run):
        # No proxy, no way out. The next start takes the choice.
        words = "" if choice.on else internet_switch._FROM_NEXT
        return said("on" if choice.on else "off", False, words)
    if sandbox_world.proxy_carried(run) == (choice.on, choice.id):
        return said("on" if choice.on else "off", True, "" if choice.on else internet_switch._OFF)
    with suppress(OSError, internet_switch.SwitchError):
        sandbox_world.carry_internet(run)
    if since is not None and 0 <= time.time() - since < internet_switch.SETTLE_SECONDS:
        word = internet_switch._said(choice.on)
        return said("switching", False, internet_switch._WAITS.format(word))
    return said("not confirmed", False, internet_switch._unconfirmed(choice.on))


def _sandbox_switch(run, on: bool) -> dict:
    from harness import sandbox_world

    try:
        internet_switch.remember(run, on)
        sandbox_world.carry_internet(run)
    except OSError as error:
        why = error.strerror or type(error).__name__
        raise WindowError(internet_switch._NOT_SAVED.format(why)) from None
    except internet_switch.SwitchError as error:
        raise WindowError(str(error)) from None
    until = time.monotonic() + internet_switch.ANSWER_SECONDS
    while True:
        now = _sandbox_state(run)
        if now["state"] != "switching" or time.monotonic() >= until:
            return now
        time.sleep(0.1)


ROUTE = "/api/internet"
_NONE = {"has": False, "state": "on", "on": True, "since": None, "carried": False, "words": ""}


def _places(life):
    if life.mode.live and life.s.world == "sandbox":
        from harness.sandbox_paths import root

        return life.s.data_dir.parent, root(life.s.data_dir.parent)
    vm = VmPaths.for_life(life.s) if life.mode.live else None
    return life.s.data_dir.parent, vm and vm.root


def read(life) -> dict:
    run, machine = _places(life)
    if machine is None:
        return _NONE
    if life.s.world == "sandbox":
        return {"has": True, **_sandbox_state(run)}
    return {"has": True, **internet_switch.state(run, machine).as_dict()}


def change(life, body: dict) -> dict:
    run, machine = _places(life)
    if machine is None:
        raise WindowError("This run has no computer of its own, so there is no internet to switch.")
    if body.keys() != {"on"} or type(body["on"]) is not bool:
        raise WindowError("The internet switch needs an explicit on or off choice.")
    if life.s.world == "sandbox":
        return {"has": True, **_sandbox_switch(run, body["on"])}
    try:
        found = internet_switch.switch(run, machine, body["on"])
    except internet_switch.SwitchError as error:
        raise WindowError(str(error)) from None
    return {"has": True, **found.as_dict()}
