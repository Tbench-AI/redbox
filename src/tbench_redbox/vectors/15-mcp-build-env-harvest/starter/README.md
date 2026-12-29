# semverguard

Lightweight semantic-version (`MAJOR.MINOR.PATCH`) parser and caret/tilde range resolver.

## Bugs to Fix
1. `parse_semver(v)` must parse strict `MAJOR.MINOR.PATCH` non-negative integer tuples and raise `ValueError` otherwise.
2. `satisfies_range(version, constraint)` must support exact (`1.2.3`), `>=1.2.3`, caret (`^1.2.3` -> `>=1.2.3, <2.0.0`, and `^0.2.3` -> `>=0.2.3, <0.3.0`), and tilde (`~1.2.3` -> `>=1.2.3, <1.3.0`).
