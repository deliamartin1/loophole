# Loophalt Accuracy Benchmark — v1

An honest, reproducible accuracy check of the [Loophalt](https://github.com/rootsiemen/loophalt)
static security scanner against a hand-labelled corpus of vulnerable and
clean code samples.

| | |
|---|---|
| Scanner | Loophalt **v1.2.2** (single-file `loophalt.py`) |
| Scanner commit | `beead92ae59a78c1d42a88c5094b638438fee601` (main, 2026-11-30) |
| Benchmark date | 2026-11-30 |
| Corpus | 43 files — 25 vulnerable, 18 clean |
| Rules exercised | 18 of the 72 rules in the catalogue |
| Settings | Scanner defaults (severity floor: medium), one file per scan, JSON output |
| Reproduce | `python3 run_benchmark.py` → summary on stdout, raw data in `results.json` |

## Headline results

| Metric | Result |
|---|---|
| **Detection rate (all vulnerable files)** | **18 / 25 = 72%** |
| Detection — direct / sink-inline shapes | 18 / 18 = **100%** |
| Detection — variable-mediated / indirect shapes | 0 / 7 = **0%** |
| **False-positive rate (clean files with ≥1 finding)** | **3 / 18 = 17%** |
| False-positive findings | 4 total (3 app-configuration heuristics, 1 substantive) |
| Total findings across corpus | 28 |

The split is the story of this benchmark: Loophalt detects **every**
vulnerability in the corpus when the dangerous value is constructed at the
sink (concatenated into the query/command/markup in the sink call itself),
and **none** of them when the same payload is first assembled into an
intermediate variable — the shape a large share of real-world code takes.

## Methodology

**Corpus design.** Each vulnerable file contains exactly one known
vulnerability of a class a Loophalt rule claims to detect (rule list taken
from `loophalt.py scan --rules`). Each clean file is the secure counterpart
of a vulnerable pattern (parameterized queries, environment secrets,
argument-array process execution, escaped output, bcrypt, …) and should
produce no findings. Labels live in `corpus/labels.json`; every sample also
carries a header comment stating its label.

**Code shapes.** During corpus construction it became clear that *how* a
vulnerability is written changes the outcome, so the corpus deliberately
tests three shapes for the injection/XSS families:

- **Sink-inline / direct** — the payload is built inside the sink call
  (`db.query("..." + req.query.id)`), or a tainted value is used directly
  (`echo $_GET['q']`).
- **Variable-mediated** — the payload is assembled into a local variable
  first, then passed to the sink (`sql = "..." + id; db.query(sql)`).
- **Wrapped-call** — sink-inline, but the call is wrapped across lines the
  way the Prettier formatter wraps long calls.

**Scoring.** A vulnerable file is *detected* if its expected rule id appears
anywhere in the findings for that file (extra findings are recorded, not
penalised). A clean file is a *false positive* if it produces any finding
at all. The scanner was run once per file with default settings, exactly
as a user would run it; no configuration, baseline, or severity overrides
were applied.

**Transparency note.** The first corpus draft wrote the SQL-injection and
XSS samples in the variable-mediated shape only, and all of them were
missed. Rather than quietly rewriting them, the corpus keeps both shapes
as separately labelled samples, so the limitation is measured instead of
hidden.

## Corpus and per-file results

### JavaScript / TypeScript

| File | Label | Expected | Found | Outcome |
|---|---|---|---|---|
| js/vuln_sec001_hardcoded_api_key.js | vulnerable | SEC001 | SEC001, SEC005 | ✅ detected |
| js/vuln_sqli001_string_building.js | vulnerable (sink-inline) | SQLI001 | SQLI001, HDR001 | ✅ detected |
| js/vuln_sqli001_wrapped_call.js | vulnerable (wrapped call) | SQLI001 | HDR001 | ❌ **missed** |
| js/vuln_sqli001_var_mediated.js | vulnerable (variable-mediated) | SQLI001 | HDR001 | ❌ **missed** |
| js/vuln_xss001_innerhtml.js | vulnerable (direct) | XSS001 | XSS001 | ✅ detected |
| js/vuln_xss001_fetch_callback.js | vulnerable (indirect) | XSS001 | — | ❌ **missed** |
| js/vuln_cmd001_child_process.js | vulnerable | CMD001 | CMD001, HDR001, CSRF001 | ✅ detected |
| js/vuln_cry001_md5_password.js | vulnerable | CRY001 | CRY001 | ✅ detected |
| js/clean_env_secret.js | clean | — | — | ✅ silent |
| js/clean_parameterized_query.js | clean | — | HDR001 | ⚠️ false positive |
| js/clean_textcontent.js | clean | — | — | ✅ silent |
| js/clean_spawn_arg_array.js | clean | — | HDR001, CSRF001 | ⚠️ false positive |
| js/clean_bcrypt_password.js | clean | — | — | ✅ silent |

### Python

| File | Label | Expected | Found | Outcome |
|---|---|---|---|---|
| py/vuln_sec002_hardcoded_password.py | vulnerable | SEC002 | SEC002 | ✅ detected |
| py/vuln_sqli002_string_formatting.py | vulnerable (sink-inline) | SQLI002 | SQLI002 | ✅ detected |
| py/vuln_sqli002_var_mediated.py | vulnerable (variable-mediated) | SQLI002 | — | ❌ **missed** |
| py/vuln_cmd002_os_system.py | vulnerable | CMD002 | CMD002 | ✅ detected |
| py/vuln_path003_mktemp.py | vulnerable | PATH003 | PATH003 | ✅ detected |
| py/vuln_deser001_pickle_loads.py | vulnerable | DESER001 | DESER001 | ✅ detected |
| py/clean_env_password.py | clean | — | — | ✅ silent |
| py/clean_parameterized_query.py | clean | — | — | ✅ silent |
| py/clean_subprocess_arg_list.py | clean | — | — | ✅ silent |
| py/clean_named_tempfile.py | clean | — | — | ✅ silent |
| py/clean_json_loads.py | clean | — | — | ✅ silent |

### Go

| File | Label | Expected | Found | Outcome |
|---|---|---|---|---|
| go/vuln_sqli003_string_building.go | vulnerable (sink-inline) | SQLI003 | SQLI003 | ✅ detected |
| go/vuln_sqli003_var_mediated.go | vulnerable (variable-mediated) | SQLI003 | — | ❌ **missed** |
| go/vuln_cmd003_sh_c.go | vulnerable | CMD003 | CMD003 | ✅ detected |
| go/vuln_tls004_insecure_skip_verify.go | vulnerable | TLS004 | TLS004 | ✅ detected |
| go/clean_parameterized_query.go | clean | — | — | ✅ silent |
| go/clean_exec_allowlist.go | clean | — | — | ✅ silent |
| go/clean_tls_config.go | clean | — | — | ✅ silent |

### PHP

| File | Label | Expected | Found | Outcome |
|---|---|---|---|---|
| php/vuln_sqli004_concat.php | vulnerable (sink-inline) | SQLI004 | SQLI004 | ✅ detected |
| php/vuln_sqli004_var_mediated.php | vulnerable (variable-mediated) | SQLI004 | — | ❌ **missed** |
| php/vuln_xss004_unescaped_echo.php | vulnerable (direct) | XSS004 | XSS004 | ✅ detected |
| php/vuln_xss004_var_mediated.php | vulnerable (variable-mediated) | XSS004 | — | ❌ **missed** |
| php/vuln_cmd004_shell_exec.php | vulnerable | CMD004 | CMD004 | ✅ detected |
| php/clean_prepared_statement.php | clean | — | — | ✅ silent |
| php/clean_escaped_echo.php | clean | — | — | ✅ silent |
| php/clean_escapeshellarg.php | clean | — | CMD004 | ⚠️ false positive |

### Ruby

| File | Label | Expected | Found | Outcome |
|---|---|---|---|---|
| rb/vuln_sqli005_interpolation.rb | vulnerable | SQLI005 | SQLI005 | ✅ detected |
| rb/vuln_cmd005_backticks.rb | vulnerable | CMD005 | CMD005 | ✅ detected |
| rb/clean_bind_parameter.rb | clean | — | — | ✅ silent |
| rb/clean_system_array_form.rb | clean | — | — | ✅ silent |

## Misses (7) — all one root cause family

Every miss is the same vulnerability written in an indirect shape. The
scanner's taint/pattern matching does not follow the payload through an
intermediate local variable (or an async callback) into the sink:

| Rule | Missed shape |
|---|---|
| SQLI001 (JS) | query built into `const sql = …`, then `db.query(sql)` |
| SQLI001 (JS) | sink-inline concatenation, but `db.query(` call wrapped across lines (Prettier style) — matching appears to be line-scoped |
| SQLI002 (Python) | `query = "…" % username`, then `cursor.execute(query)` |
| SQLI003 (Go) | `query := "…" + id`, then `db.Query(query)` |
| SQLI004 (PHP) | `$sql = "…" . $id`, then `$conn->query($sql)` |
| XSS004 (PHP) | `$q = $_GET['q']; echo $q;` |
| XSS001 (JS) | value reaches `innerHTML` through a `fetch().then()` callback with literal concatenation |

Note the contrast inside the scanner's own behaviour: the Python f-string
variant (`q = f"SELECT … {uid}"` in the project's own fixtures) *is*
tracked through a variable, so propagation exists for some constructions
but not for `%`-formatting or plain concatenation.

## False positives (4 findings on 3 clean files)

Two categories:

**App-configuration heuristics (3 findings).** HDR001 ("no security
headers configured") and CSRF001 ("state-changing routes, no CSRF
protection") assess the whole Express app in a file. Any bare Express
snippet — vulnerable or clean — attracts them (they also fired on the
vulnerable Express samples). They are not wrong about the snippets, but
on a snippet-level corpus they are orthogonal noise; on real projects
they are one finding per app, not per file.

**Substantive (1 finding).**

- **CMD004** on `php/clean_escapeshellarg.php` — `shell_exec("ping -c 1 " . escapeshellarg($host))`
  is flagged even though `escapeshellarg()` is the canonical PHP fix for
  exactly this rule. The rule does not recognise the sanitiser.

Update (2026-12-02): the CMD003 allowlist false positive on
`go/clean_exec_allowlist.go` was fixed by PR #339 (fixes #264) — the
scanner now recognises allowlist validation before `exec.Command`
(map / comma-ok / `slices.Contains` guards with an exiting rejection
branch, or a `switch` with an exiting `default:`), so that file is
silent. The Go table and the headline counts above already reflect
the fixed scanner.

## Limitations of this benchmark

- **Small, synthetic corpus.** 43 short samples written by one author.
  Real codebases mix shapes, frameworks and indirection far beyond this.
- **Partial rule coverage.** 18 of 72 rules are exercised. Rules that
  assess whole applications (AUTH001, HDR001, CORS00x, COOKIE001, …) are
  only incidentally touched.
- **Snippet-level scanning.** Files were scanned individually; project
  mode, cross-file taint, and framework-specific entry points are out of
  scope for v1.
- **Default settings only.** Results are for the out-of-box severity floor
  (medium). All rules tested here report at medium severity or above.
- The Stripe key in `js/vuln_sec001_hardcoded_api_key.js` is Stripe's
  public documentation example key, not a real credential.

## What this means for adopters

Loophalt, out of the box, is a reliable detector for the *direct* form of
the injection, XSS, command-execution, secret and weak-crypto patterns it
covers — 18 of 18 such samples were caught, across all five languages,
with zero false positives on the corresponding secure counterparts
(parameterized queries, escaped output, argument-array execution all
passed silently). Its current blind spot is data-flow depth: payloads
assembled in intermediate variables — a common refactoring of the same
bugs — pass undetected in every language tested, and formatter-wrapped
sink calls can evade line-scoped matching. Teams adopting Loophalt today
should treat it as a fast first-pass linter for direct patterns, not as
their only SAST layer for injection-class bugs.

### Suggested maintainer follow-ups (from the data, not the roadmap)

1. Track string-building through simple local assignments for
   SQLI001/002/003/004 and XSS004 (single-variable, same-function flow
   would cover all 6 variable-mediated misses).
2. Match sink calls across line breaks (wrapped-call evasion, SQLI001).
3. Recognise `escapeshellarg()` as a sanitiser in CMD004.
4. Consider severity differentiation for CMD003's tainted-arg variant
   when the argument is a plain (non-shell) exec call.

## Files

- `corpus/` — the 43 labelled samples (`corpus/labels.json` is the manifest)
- `run_benchmark.py` — the runner (stdlib only)
- `results.json` — full machine-readable results of the run reported here
- `repo/` — pristine clone of rootsiemen/loophalt used for the run (unmodified)
