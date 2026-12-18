# vulnscout

![CI](https://github.com/saarimali11/vulnscout/actions/workflows/ci.yml/badge.svg)

**A static security scanner for Python that finds dangerous code before it ships and maps every finding to the OWASP Top 10.**

Most security bugs in Python projects are not clever. They are an `eval()` on user input, a SQL query
built with an f-string, an API key pasted into a file, or `verify=False` left in from debugging.
I built vulnscout to catch those patterns automatically, explain why each one is dangerous, and show
the safer way to write it. Then, with `vulnscout simulate`, it attacks a vulnerable and a fixed version of
each pattern with a real payload to prove which one holds up.

```
$ vulnscout scan examples/
examples/demo.py:5:9      [HIGH]   VS001 (A03:2021-Injection) eval() runs arbitrary code; avoid it on untrusted input
examples/sql_demo.py:9:0  [HIGH]   VS003 (A03:2021-Injection) SQL query built with string formatting or concatenation
examples/secrets_demo.py:9:0 [HIGH] VS004 (A07:2021-Identification and Authentication Failures) hardcoded secret in 'API_KEY'
examples/crypto_demo.py:13:0 [MEDIUM] VS005 (A02:2021-Cryptographic Failures) MD5 is a weak hash; use SHA-256 or better
```

## What it detects

| ID | OWASP 2021 | Catches |
|----|------------|---------|
| VS001 | A03 Injection | `eval()` / `exec()` |
| VS002 | A03 Injection | `shell=True`, `os.system`, `os.popen` (follows import aliases) |
| VS003 | A03 Injection | SQL built with f-strings, `+`, `%` or `.format()` |
| VS004 | A07 Auth Failures | Hardcoded passwords, API keys, tokens (by name, known pattern, or entropy) |
| VS005 | A02 Crypto Failures | MD5 / SHA-1 |
| VS006 | A02 Crypto Failures | Disabled TLS certificate verification |
| VS007 | A08 Integrity Failures | Unsafe deserialization: `pickle`, `marshal`, `yaml.load`, `numpy.load(allow_pickle=True)` |

Every rule has a bad/better code example in [docs/rules.md](docs/rules.md).

## Quick start

Requires Python 3.10+. No runtime dependencies.

```bash
git clone https://github.com/saarimali11/vulnscout.git
cd vulnscout
pip install -e .

vulnscout scan path/to/your/project          # human-readable output
vulnscout scan path/to/your/project --format json   # for scripts and CI
vulnscout simulate                                  # attack vulnerable vs hardened code
```

**Exit codes:** `0` = clean, `1` = findings, `2` = bad input. That means you can drop it into a CI
pipeline and the build fails when risky code shows up.

Try it on the included demos: `vulnscout scan examples/`

## Attack simulation

Finding a risky line is half the story. `vulnscout simulate` takes a small vulnerable function and its
hardened fix for each rule, hits both with a real payload, and reports what actually happened:

![vulnscout simulate attacking vulnerable and hardened code: 5/5 attacks compromise the vulnerable versions, 5/5 are blocked by the fixes](docs/simulate.png)

| Rule | Attack | Vulnerable | Hardened |
|------|--------|-----------|----------|
| VS001 | Python code sent as input | `eval()` | `ast.literal_eval()` |
| VS002 | `; echo ...` appended to a filename | `shell=True` | list args, no shell |
| VS003 | `' OR '1'='1` login bypass | f-string query | parameterized query |
| VS005 | precomputed hash lookup table | unsalted MD5 | salted PBKDF2 |
| VS007 | pickle whose `__reduce__` runs attacker code | `pickle.loads` | `json.loads` |

Everything is sandboxed: SQL runs in an in-memory SQLite database and the "malicious" code only does
harmless things (`os.getcwd()`, `echo`, logging a call). It exits with 1 if any hardened version gets
compromised, so CI uses it as a regression check on the fixes. Details in [docs/rules.md](docs/rules.md).

## How it works

```
files ──► parse to AST ──► run each rule as a tree visitor ──► Finding objects ──► text / JSON report
```

1. **Find files.** Walks the target folder for `.py` files and skips `.venv`, `node_modules`, `build`, etc.
2. **Parse, don't grep.** Each file is parsed into an abstract syntax tree with Python's built-in `ast`
   module. Rules look at actual function calls and arguments, so comments and strings that merely
   *mention* `eval` don't trigger false alarms.
3. **Run rules.** Each rule is a small class that visits the tree and returns `Finding`s
   (rule ID, severity, OWASP category, file, line, fix suggestion).
4. **Report.** Findings print as text or JSON, and the exit code reflects the result.

## Design decisions

- **AST over regex.** Regex is faster to write but can't tell `subprocess.run(cmd, shell=True)` apart
  from a comment about it. The AST approach is more work per rule but far fewer false positives.
- **Import-aware rules.** `import subprocess as sp; sp.run(x, shell=True)` would slip past a naive
  name check. A shared base class resolves import aliases so every rule sees the real module name.
- **Three ways to spot secrets.** Variable names (`password`, `api_key`), known key formats, and
  Shannon entropy for random-looking strings. Each method alone either misses things or
  over-flags; together they balance out.
- **Zero dependencies.** Standard library only, so it installs anywhere and is easy to audit.
- **Tradeoff:** analysis is per-function. A tainted string passed between functions isn't tracked
  yet (see below).

## Tests

```bash
pip install -e ".[dev]"
pytest -v
```

112 tests cover every rule (including alias and edge cases), the scanner loop, the attack simulations
and the CLI exit codes. GitHub Actions runs the suite on Python 3.10, 3.11 and 3.12 on every push, then
runs `vulnscout simulate` so the build fails if a fix stops working.

## Project structure

```
src/vulnscout/
├── cli.py          # argument parsing, output formatting, exit codes
├── scanner.py      # file discovery + AST scan loop
├── models.py       # Finding, Severity
├── simulate.py     # sandboxed attacks: vulnerable vs hardened code
└── rules/          # one file per rule, all built on base.py / import_aware.py
tests/              # one test file per rule + scanner + CLI
examples/           # intentionally vulnerable demo files
docs/rules.md       # rule reference with fixes
```

## Limitations and next steps

- No cross-function data flow yet, so a query built in one function and executed in another isn't caught.
- `simulate` doesn't cover VS004 (needs git history) or VS006 (needs a man-in-the-middle setup) yet.
- Planned: SARIF output so findings show up in GitHub's Security tab, a `# vulnscout: ignore` comment,
  and rules for path traversal and SSRF.

## What I learned

- **Parsing beats pattern matching.** Reading code as a syntax tree means vulnscout flags the real
  `subprocess.run(..., shell=True)` call and ignores a comment that only mentions it.
- **Attackers rename things.** `import subprocess as sp` slipped past my first version of the shell rule.
  Fixing it meant moving alias tracking into a shared base class, and having tests for every rule is what
  made that refactor safe.
- **A warning isn't proof.** Building `simulate` changed how I think about findings. Saying `pickle.loads`
  is dangerous is one thing; watching it run an attacker's function while `json.loads` just returns a dict
  is another.
- **Check that your checks actually run.** My CI workflow sat in the wrong folder for weeks, so GitHub never
  ran it. Now every push runs the tests and the attack simulation.

## License

MIT
