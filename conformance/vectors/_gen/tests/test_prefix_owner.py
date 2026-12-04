"""A vector id's prefix names the group that writes it.

Each group test pins the whole of its prefix against the catalog (`test_group_rnd.py` expects `rnd` to own every `rnd/` id), so an id
written by another module is a row no test of its own group reads. The rule is checked here once for every module, from what each
module writes in a full run, so it does not depend on each group test remembering it.

A module `name` or `name_part` owns the prefix `name`. The few modules that write a second prefix are named in LEGACY, each with the
prefixes it writes; the list can only shrink: an entry that no longer matches what the module writes fails the test.
"""
import importlib
import tempfile
import unittest
from pathlib import Path

import generate
import groups
from lib import base, writer

# module -> the foreign prefixes it writes (older groups whose rows ride with the lineage they extend)
LEGACY = {
    "frk_stage": {"rsv"},
    "chg_auth": {"frk"},
    "chg_carry": {"gen", "fld", "add", "mem", "quo", "cli"},
    "rsv": {"sch"},
}


def written_by_module():
    """{module name: [ids]} from one full run of the registry."""
    with tempfile.TemporaryDirectory() as d:
        vector_writer = writer.VectorWriter(Path(d), generate.shipping_ids())
        ctx = generate.Context(vector_writer, base.fixture_profile())
        out = {}
        for name in groups.REGISTRY:
            before = len(vector_writer.names)
            importlib.import_module("groups." + name).generate(ctx)
            out[name] = vector_writer.names[before:]
        return out


class PrefixOwner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.written = written_by_module()
        cls.prefixes = {i.split("/")[0] for i in generate.shipping_ids()}

    def foreign(self, module):
        own = module.split("_")[0]
        return {i.split("/")[0] for i in self.written[module]} - {own}

    def test_a_module_writes_only_the_prefix_it_is_named_for(self):
        for module in groups.REGISTRY:
            if module.split("_")[0] not in self.prefixes:
                continue
            with self.subTest(module):
                self.assertEqual(self.foreign(module), LEGACY.get(module, set()))

    def test_legacy_names_a_module_of_the_registry_that_still_writes_the_prefixes(self):
        for module, prefixes in LEGACY.items():
            with self.subTest(module):
                self.assertIn(module, groups.REGISTRY)
                self.assertEqual(self.foreign(module), prefixes)


if __name__ == "__main__":
    unittest.main()
