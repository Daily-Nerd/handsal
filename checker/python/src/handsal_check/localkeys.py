"""The `local-keys` command: which `{device_kid, org}` pairs this machine can give to `enrolled` (GP-13).

Input `{}` exactly: any other object, and any value that is no object, is `malformed_input`, before anything is read. The
command reads no store, no clock and no lineage, and takes no pin from the input: the pins come from the platform
probe (`probe.list`) and the key from the signer port. In order, the first failure wins:

  1. the probe's listing: a host whose probe cannot list answers the probe's own code and nothing else runs; the listing
     is checked as GP-10 says, else `pin_owner`; no pin is `pin_missing`
  2. each pin in file-name order: `owner_ok` false gives the probe's reason, then `pinfile.parse` (`pin_malformed`), then
     `pinfile.alone`, the one owner of the pin checks that need no lineage (`pin_org_mismatch` where the name is not the
     one of the pin's own org, `profile_mismatch`, `fixture_profile`). The first bad pin refuses the whole answer: a list
     that lacks an organization looks like a complete one
  3. only then the signer (`signer_port`): its `key_unavailable` is passed through, any other failure is
     `signer_unavailable`

The answer is `{keys: [{device_kid, org}, ...], reason: "ok"}`, one pair per pinned org, the one kid in each, sorted by
`org`; a refusal is `{keys: null, reason: R}`, never an empty list. Production build only (CF-08); nothing is written.
"""
from . import core, errors, pinfile, signer_port


def parse_input(value):
    """Return None for `{}`; anything else is Malformed."""
    if type(value) is not dict or value:
        raise errors.Malformed()


def _refusal(code):
    return {"keys": None, "reason": code}


def _orgs(listing, load_profiles):
    """The org of every pin of `listing`, in file-name order, or Refused with the code of the first bad pin."""
    if listing.reason != "ok":
        raise errors.Refused(listing.reason)
    if not listing.probes:
        raise errors.Refused("pin_missing")
    profiles = load_profiles()
    found = []
    for probe in listing.probes:
        if not probe.owner_ok:
            raise errors.Refused(probe.reason)
        pin = pinfile.parse(probe.raw)
        pinfile.alone(probe._replace(org=pin.org), pin.org, profiles, False)
        found.append(pin.org)
    return sorted(found)


def run(value, probe, signer, load_profiles):
    """The `{keys, reason}` of the call `value`. `probe` lists the pins (`list`), `signer` gives the key (`pubkey`) and
    `load_profiles()` gives the supported set of editions."""
    parse_input(value)
    try:
        orgs = _orgs(probe.list(), load_profiles)
        kid = signer.pubkey()["kid"]
    except errors.Refused as err:
        return _refusal(err.code)
    except signer_port.KeyUnavailable:
        return _refusal("key_unavailable")
    except signer_port.SignerUnavailable:
        return _refusal("signer_unavailable")
    return {"keys": [{"device_kid": kid, "org": each} for each in orgs], "reason": "ok"}


def command(probe, signer, load_profiles):
    """The `core.Command` of `local-keys` over the host's `probe` and `signer`."""
    return core.Command(lambda value: run(value, probe, signer, load_profiles), False)
