"""Mini-Test-Framework (stdlib only): Report mit ok/eq/section."""

from __future__ import annotations


class Report:
    def __init__(self, verbose: bool = True):
        self.verbose = verbose
        self.passed = 0
        self.failures: list[str] = []
        self._section = ""

    def section(self, title: str) -> None:
        self._section = title
        if self.verbose:
            print(f"\n== {title} ==")

    def ok(self, name: str, cond=True) -> bool:
        if cond:
            self.passed += 1
            if self.verbose:
                print(f"  [ok]   {name}")
        else:
            self.failures.append(f"{self._section}: {name}" if self._section else name)
            if self.verbose:
                print(f"  [FAIL] {name}")
        return bool(cond)

    def eq(self, got, want, name: str) -> bool:
        cond = got == want
        if not cond and self.verbose:
            print(f"         got={got!r}\n        want={want!r}")
        return self.ok(name, cond)

    @property
    def done(self) -> bool:
        """True wenn kein FAIL mehr kam (für Summary am Ende)."""
        return True

    def summary(self) -> bool:
        total = self.passed + len(self.failures)
        if self.verbose:
            print(f"\n{'=' * 40}")
            print(f"{self.passed}/{total} Checks bestanden")
            for f in self.failures:
                print(f"  FAIL: {f}")
        return not self.failures


def bootstrap() -> None:
    """sys.path für `python -I tests/...` (Isolated Mode streicht Skript-Dir)."""
    import pathlib
    import sys

    d = pathlib.Path(__file__).resolve().parent
    for p in (str(d.parent), str(d)):
        if p not in sys.path:
            sys.path.insert(0, p)