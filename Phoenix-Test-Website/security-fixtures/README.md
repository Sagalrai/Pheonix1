# Static security fixtures

`catalog.mjs` is an isolated source-scanner target. Phoenix scans it as source code, but
the storefront does not import it, execute it, or register its functions as routes.
It contains fake data only and no usable credentials or exploit payloads.

The examples intentionally use recognizable unsafe source patterns so the local
Semgrep rules can report actual file paths, line numbers, snippets, and remediation.
Do not import this module, add it to the application bundle, or expose it as a route.
The normal storefront authentication remains parameterized and is tested separately.
