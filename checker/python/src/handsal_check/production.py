"""Production build: the only build installed at the administrator path (CF-08, SG-14).

The same pure core as the conformance build (`commands.table`), fed differently: the pin comes from the
platform probe of this host (`host.host_probe`, called in process at the fixed pin path), `now` from the
system clock, and, for `check-act`, `recheck-act`, `enrolled`, `head`, `person-points` and `place`, the chain (`acts`, `lineage`, `next`,
`synced_at`, the witness slot as `tip_statement`) from the user's store (`host.host_store`, CF-09), so an input
that carries any of those keys is `malformed_input` (`recheck-act` takes no `next` or `synced_at`: it reads no
view); the fixture profile is refused. A store that cannot be read is not an
exception here: `fill` hands its reason to the core, which answers it at VR-02 step 6 (f), after the pin reasons.
The probe, the clock and the store are constructor arguments of `build_commands` for tests only: `COMMANDS`,
which the entry point runs, takes the host's, and nothing on the command line or in the input reaches them. There
is no `--vitni` option: the verifier is the one at the SG-14 path.

The verifier is a `verifier.VitniBatch` at that path and the commands ask it through `commands.per_batch`: one
`verify-batch` process per call, and the same bytes as one question at a time. `fill` is the `prepare` of the call,
so a call that runs again over the real answers reads the pin, the clock and the store once.

`sync` (CF-09) and `local-keys` (CF-19) are wired here and nowhere else, and `version` (CF-03) is wired here and in the
server build: the production table is the shared table plus those three, as its sentence in CF-08 says. `local-keys`
reads no store and no clock and takes no input: it lists the pins through the probe and asks the signer, which is the
`signer` argument of `build_commands` (`signer_port.SignerCli.installed()` in `COMMANDS`, the one place a signer is
chosen), and a table built without one has the signer that never answers. `sync` takes the strategy itself, because the lock and
the write must happen once around it: only its pure `decide` runs through `per_batch`. `fill` is the one caller of `store.load` (CF-08 S4).
"""
from . import commands, core, host, localkeys, profiles, render_genesis, signer_port, store, sync, verifier, version

BUILD = commands.Build(conformance=False, allow_fixture=False)


def fill_input(probe, clock, store_port):
    """The `fill` of a call: it reads what the input declares, one read of each, after parsing. The pin only for
    an input with a `pin` field (the probe's answer for its `org`), the time now where it has `now`, and the
    store's view where it has `store_reason`, and `synced_at` for a chain with a view."""

    def fill(inp):
        found = {}
        if "pin" in inp._fields:
            found["pin"] = probe.read(inp.org)
        if "now" in inp._fields:
            found["now"] = clock()
        if "store_reason" in inp._fields:
            held = store.load(store_port, inp.org)
            found.update(acts=held.acts, lineage=held.lineage, store_reason=held.reason)
            if "synced_at" in inp._fields:
                found.update(next=held.next, synced_at=held.synced_at, tip_statement=held.witness)
        return inp._replace(**found)

    return fill


def build_commands(vitni, probe, clock, store_port, render_size=render_genesis.render_size,
                   load_profiles=profiles.load, signer=signer_port.Absent()):
    """The command table of the production build over the verifier `vitni`, the pin `probe`, the `clock`, the
    `store_port` and the `signer` that `local-keys` asks."""

    fill = fill_input(probe, clock, store_port)

    def sync_command(value):
        return sync.run(sync.parse_input(value), load_profiles(), vitni, render_size, probe, store_port, clock,
                        commands.per_batch)

    table = commands.table(BUILD, vitni, render_size, load_profiles, fill, strategy=commands.per_batch)
    table["sync"] = core.Command(sync_command, False)
    table["version"] = version.command(load_profiles)
    table["local-keys"] = localkeys.command(probe, signer, load_profiles)
    return table


COMMANDS = build_commands(verifier.VitniBatch.installed(), host.host_probe(), host.system_now, host.host_store(),
                          signer=signer_port.SignerCli.installed())


def main(argv=None, stdin=None, stdout=None):
    if argv is None:
        return core.entry(COMMANDS)
    return core.run(COMMANDS, argv, stdin, stdout)
