"""Synthetic regression of the R25 audit parser; not a Lean or candidate test.
Run with python3 test_audit.py. Parser copied verbatim from pinned R25 audit runner."""
import re
import unittest

def read_axioms(log, required, allowed):
    pattern = re.compile(
        r"^'([^']+)' (?:does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])\s*$",
        re.M,
    )
    found = {}
    for name, raw in pattern.findall(log):
        assert name in required, ("unexpected axiom report", name)
        assert name not in found, ("duplicate axiom report", name)
        dependencies = [x.strip() for x in raw.split(",") if x.strip()]
        unexpected = sorted(set(dependencies) - set(allowed))
        assert not unexpected, ("forbidden axiom", name, unexpected)
        found[name] = dependencies
    assert set(found) == set(required), ("missing export reports", sorted(set(required) - set(found)))
    return found

def strict_read_axioms(log, required, allowed):
    result = read_axioms(log, required, allowed)
    prefix = re.compile(r"^'([^']+)' (?:does not depend on any axioms|depends on axioms:)", re.M)
    names = prefix.findall(log)
    assert len(names) == len(required) and set(names) == set(required), ("unexpected or malformed report", names)
    return result

class Tests(unittest.TestCase):
    names = ['ShrincsGolf.Challenge.' + n for n in ('submission','signature_bytes','layout_offsets','algorithm_bytes','certificate')]
    allowed = ['propext','Classical.choice','Quot.sound']
    def base(self):
        return '\n'.join(f"'{n}' depends on axioms: [propext, Classical.choice, Quot.sound]" for n in self.names)
    def check(self, log):
        return read_axioms(log, self.names, self.allowed)
    def test_valid(self):
        self.assertEqual(set(self.check(self.base())), set(self.names))
    def test_no_axioms(self):
        self.assertEqual(self.check(self.base().replace('depends on axioms: [propext, Classical.choice, Quot.sound]', 'does not depend on any axioms'))[self.names[0]], [])
    def test_multiline(self):
        self.check(self.base().replace('Classical.choice, ', 'Classical.choice,\n  '))
    def test_missing(self):
        with self.assertRaises(AssertionError): self.check('\n'.join(self.base().splitlines()[1:]))
    def test_duplicate(self):
        with self.assertRaises(AssertionError): self.check(self.base()+'\n'+self.base().splitlines()[0])
    def test_forbidden(self):
        for axiom in ('sorryAx','Lean.ofReduceBool','native_decide.syntheticAxiom','Custom.axiom'):
            with self.subTest(axiom=axiom), self.assertRaises(AssertionError): self.check(self.base().replace('Quot.sound',axiom,1))
    def test_extra_export(self):
        with self.assertRaises(AssertionError): self.check(self.base()+"\n'Extra' depends on axioms: [propext]")
    def test_malformed_duplicate_is_ignored_by_original(self):
        log = self.base()+f"\n'{self.names[-1]}' depends on axioms: [sorryAx] trailing garbage"
        self.check(log)
        with self.assertRaises(AssertionError): strict_read_axioms(log, self.names, self.allowed)
    def test_strict_normal(self):
        self.assertEqual(strict_read_axioms(self.base(), self.names, self.allowed),self.check(self.base()))
    def test_strict_multiline(self):
        strict_read_axioms(self.base().replace('Classical.choice, ', 'Classical.choice,\n  '), self.names, self.allowed)
    def test_strict_no_axioms(self):
        strict_read_axioms(self.base().replace('depends on axioms: [propext, Classical.choice, Quot.sound]', 'does not depend on any axioms'), self.names, self.allowed)
if __name__ == '__main__': unittest.main(verbosity=2)
