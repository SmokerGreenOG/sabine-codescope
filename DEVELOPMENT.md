# CodeScope development record

Baseline 356adda, 2.3.0.post21. Windows Python 3.11.15, pytest with package
coverage: 283 passed, two chmod tests skipped, 93.98%. Existing benchmark
1000 requested files, seed 1337, one cold run: 1.8551 s, process peak
37.711 MiB. No inference about speedup from one run.

## Audit and plan

The wrapper coordinates inventory, cooperative ScanContext, content reuse,
complexity, dead code, file dependencies, Git churn, security, health,
fingerprint baseline and suppression, then optional Markdown/SARIF.
The plugin exposes the sabine-tool-api contract. Keep those schemas,
entry points, pinned API contract, parser extras and CI matrices intact.
Tests cover these modules individually plus integration and performance.
The release workflow also requires a wheel smoke test and 90% coverage.

Repeated calls have no reusable project symbol graph. Repeated parsing across
analyzers and repeated file reads on warm scans deserve measurement. The
security cache signs rule-specific findings and must stay independent.
Inventory includes unknown files, so distinguish metadata from parsed facts.
Avoid storing source, default values or arbitrary string literals. Never
trust cached paths for source access. Snapshot publication must not replace
good state on cancellation or partial collection.

Plan: add opt-in structural extraction and signed project snapshots, then
evidence-based queries, CLI, regression fixtures and installation benchmarks.
Prefer a bounded sequential snapshot over a database for this experiment:
measure full rewrite and in-memory graph costs before choosing random access.
Risks include ambiguous imports, incomplete dynamic dispatch, parser availability,
concurrent source changes, large graphs and stale snapshots. Full security,
cross-platform and scale acceptance remains pending.
## Using 2.5.0

Install the wheel in a fresh Python 3.10–3.13 environment. The base wheel needs no external packages. Analysis requires no network,
model, GPU, database server or ToolCase installation.

```sh
python -m pip install ./sabine_codescope-2.5.0-py3-none-any.whl
codescope index .
codescope update .
codescope symbols . --symbol analyze
codescope dependencies . --file sabine_codescope/wrapper.py --reverse --transitive
codescope impact . --symbol analyze
codescope recommend-tests . --file sabine_codescope/wrapper.py
codescope context . --task "change analyze" --level excerpts --budget 2000
codescope architecture .
codescope graph .
codescope benchmark . --symbol analyze --file sabine_codescope/wrapper.py
codescope analyze . --no-git
codescope health .
codescope security .
```

Examples assume the current folder contains CodeScope sources. Use POSIX
paths relative to the project in queries. First run index on a trusted root.
Use the same external --cache-dir on subsequent commands. Index forces a
rebuild and update reuses facts. Keep a second --cache-dir before changes,
then run `codescope regressions . --before-cache ../previous --cache-dir ../current`.
Run `codescope index ./resources` followed by `codescope fivem ./resources`
to inspect literal FiveM registrations, script roles, resources and NUI links.
A missing target can be external or dynamically generated. A server event
review prompt does not establish a vulnerability.

Commands write JSON to stdout. Exit 0 means the requested operation completed
within its defined scope, including operations returning findings. Exit 1
signals incomplete, truncated or failed results. Exit 2 indicates a usage,
I/O or configuration error on stderr. Argparse usage errors are plain text.
Check status and complete before using results. The legacy commands retain
their own success and status fields. Git history for analyze is optional.
Only use Git on trusted repositories. The structural index runs no Git,
resource scripts, manifests, tests or analyzed code.

## Reviewing agent edits

The trusted host binds the project and original Python symbol once. A model
can inspect other symbols and propose its own path. It cannot change the
binding through the submission arguments. Every submission performs review.

```python
from sabine_codescope import EditRejected, open_index

def run_task(root, original_symbol, agent, stage_in_isolation):
    project = open_index(root)
    task = project.agent_task(original_symbol)
    path, data = agent.propose(project.query_symbols(original_symbol)["items"])
    try:
        return task.submit(path, data, stage_in_isolation)
    except EditRejected as refusal:
        return refusal.decision
```

The staging callback receives the relative path, immutable bytes and receipt.
It must verify the hashes under its own lock, use an isolated copy and run
the tests. No callback runs on refusal. A staging callback is trusted code.
Do not expose a separate unchecked write tool to an agent. Existing analysis
commands and direct file system writes do not pass through this boundary.

### Process integrations

Index the trusted root first. Start one worker per task with the absolute
project path in `CODESCOPE_EDIT_ROOT` and the original symbol in
`CODESCOPE_EDIT_SYMBOL`. The Sabine plugin operation `review_edit` takes
the project path, `file` and UTF-8 `candidate` text. It refuses symbol overrides.
ToolCase/MCP uses the read-only `codescope_review_edit` operation. The host
places bytes in `<default_cache_root>/proposals/<sha256>.candidate` outside
the project with user-only permissions. Supply `target`, `file` and the
lowercase SHA-256 as `proposal`. Keep that cache private, clean up candidates
after review and pass the same trusted CODESCOPE_CACHE_DIR to all workers.
No candidate text is needed on the ToolCase command line. Missing bindings,
unavailable indexes and unsupported engines block the request.

The standalone CLI reads raw bytes from standard input. Run
`codescope review-edit . --symbol Service.save --file service.py`
with a trusted caller supplying the symbol. In a bound process the symbol
and project must match the host settings. Require exit 0 and a match.
Exit 1 is a rejected proposal and exit 2 indicates unavailable review or
invalid input. None of these interfaces writes the proposal to the project.

This read-only query takes the exact POSIX path and complete replacement
bytes. Query completion alone does not imply a match. Only a unique indexed
Python function or method can match. Use a qualified name such as
`Service.save` for ambiguous methods. The source must still match its indexed
SHA-256. Both versions must be UTF-8, at most 1,000,000 bytes, and parseable.
The byte prefix through the start of the first statement, the suffix after the
function and the surrounding AST must stay unchanged. Unsupported edits,
ambiguity or stale data require renewed investigation. A snapshot only covers
indexed files. Reindex after changes to the project.

When a proposal fails, show the indexed location, request a separate path
choice, then ask for a revised edit with relevant tests and bounded attempts.
Never redirect a patch automatically. On a match, compare source_sha256 and
candidate_sha256 with the exact bytes under the host's write lock before
staging in isolation. Keep path validation and authorization in the host.
Run relevant tests and the regression suite before accepting an edit. A
matching body may still contain invalid or unsafe behavior. The query never
runs code, writes files or approves a change on the user's behalf.

## API and storage

```python
from sabine_codescope import build_index, update_index, open_index, compare_snapshots

summary = build_index(".", cache_dir="../private-cache", max_workers=4, timeout=120)
if not summary["complete"]:
    raise RuntimeError(summary["errors"])
before = open_index(".", cache_dir="../private-cache")
impact = before.analyze_impact("analyze")
context = before.get_relevant_context("review analyze", budget=1500)
# After editing, refresh and compare the two in-memory generations.
if update_index(".", cache_dir="../private-cache")["complete"]:
    after = open_index(".", cache_dir="../private-cache")
    changes = compare_snapshots(before, after)
```

- build_index and update_index accept a ScanContext or timeout in seconds.
  Cancellation and deadlines are cooperative, checked between operations.
  Lock acquisition has its own bounded timeout. Use allowed_root or CLI
  --allowed-root to constrain the resolved root. Reject untrusted cache paths.
- Eco, balanced and performance use 1/4/8 read workers, 25k/125k/250k files,
  256/512/1024 MiB serialized snapshot limits. Custom overrides include
  max_files, max_file_bytes (1 MB), max_total_bytes (2 GB), max_index_bytes,
  max_workers (1–32) and read_budget (16 MB by default). These bound specific
  inputs and batches. They do not cap RSS, graph expansion or parser work.
- Inventory applies existing hidden and skip-directory rules. The index also skips
  generated psi-out, .context-cache, .pit-cache and .ruff_cache folders. Source files
  use UTF-8. Other formats can have metadata only. Every update hashes bytes,
  reuses compatible unchanged facts and rewrites one snapshot. The existing
  decoded content cache belongs to the legacy multi-analyzer pipeline.
  Indexing uses a single bounded read per file instead of retaining a second
  text cache. File identity, size and mtime checks reduce ordinary races.
  Avoid actively hostile writable trees. No filesystem snapshot is taken.
- Schema 1 uses a 64-byte HMAC-SHA256 hex prefix over a JSON-lines stream.
  The first record identifies the project, parser generation and creation
  time. Subsequent records pair relative paths with SHA-256, mtime, size,
  parser method, symbols, references and domain observations. Index keys
  are separate from security finding keys. Keep cache and key locations
  private. A local attacker with key access can forge entries. No protection
  against replay of an old signed generation is claimed.
- Writers serialize through the existing file lock and replace a synced
  temporary file. Partial scans leave the previous generation available.
  Queries read that generation, even after a later failed update. Check the
  update result and snapshot time. Excerpts recheck content hashes. Use
  update for a corrupt snapshot or incompatible schema. Migration regenerates
  derived facts from source. Use index for a forced refresh after grammar
  changes. No user-authored data is migrated.
- open_index returns a Project. query_symbols accepts a simple or qualified
  name. get_dependencies and get_reverse_dependencies accept transitive=True.
  export_graph emits JSON nodes and edges with source line and confidence.
  analyze_architecture accepts forbidden path-prefix pairs, max_lines, coupling,
  a trusted churn mapping (path to count) and optional coverage.py JSON.
  compare_snapshots accepts two Project instances, including from separate
  branch checkouts, and optional previous_analysis/current_analysis successful
  reports for fingerprint deltas. Existing baselines and suppressions are
  unchanged. Compare like scan policies and parser environments.
- analyze_impact accepts symbol, paths or unified diff text against a pre-edit
  snapshot. Diff handling reads ordinary a/ and b/ headers. Unknown paths,
  including additions, require a matching snapshot or explicit existing
  paths. Impact conservatively expands to the defining file and its reverse
  dependencies. A file can include unrelated callers. recommend_tests returns
  path suggestions only. For test evidence use analyze_impact with optional
  coverage.py JSON containing per-test contexts. The caller must establish
  provenance, revision and path correspondence. Execution stays separate.
- get_relevant_context accepts task, changed paths (CLI --changed), budget
  and level summary, symbols, excerpts, dependencies or full. Reuse the
  Project for progressive queries. The estimate charges one unit per compact
  ASCII JSON byte of items, including brackets. Metadata is outside this
  budget. Whole items that do not fit are skipped and truncation is flagged.
  Full includes all matched-file symbols, dependencies and the selected
  Python definition excerpt. Heuristic languages withhold raw snippets.
  This is no measured model token count. Consider all results untrusted data,
  including filenames, identifiers and event names. No prompt instructions
  or permissions are derived from repository content.

## Limits and integrations

Python uses AST definitions, locations and argument names. Aliases are scoped to enclosing definitions. Signatures retain argument kinds,
simple annotation names and default presence. Literal defaults are omitted. Shadowing, dynamic
calls, decorators and overloaded methods can obscure relationships. JS/TS
can use optional Tree-sitter definitions with heuristic references. Other
supported languages use partial patterns. Regex can match comments or text.
Confidence labels indicate method strength, not calibrated probabilities.
Unresolved imports can be external. An unreferenced symbol can be an entry
point. For FiveM, globs, framework callbacks, computed events, grouped
dependencies and cross-resource scoping need manual verification. Security
redaction is best effort. Do not send local reports or caches to untrusted
recipients. Structural names can themselves contain sensitive data.

ToolCase continues to use the existing adapter operations. Install the adapter
and ToolCase in a separate integration environment and run
`python benchmarks/toolcase_smoke.py` against the installed wheel. It tests
the MCP allowlist, actual version, redacted analysis and a temporary baseline.
New APIs are standalone. No adapter operation or permission was added.
Check the adapter's supported versions before installing. Older adapter
packages may pin a previous version of CodeScope.

## Benchmark protocol and historical dev1 measurements

On Windows (build 26300, Core i5-12400F, Python 3.11.15, Tree-sitter 0.27),
run each command separately for 1000, 10000 and 100000 files. Seed 1337.
The generator adds package files. Use the same drive, idle host, power plan
and parser versions and repeat at least three times for a release decision.

```sh
python benchmarks/benchmark_large_repo.py --files 1000 --seed 1337 --repeats 1
python benchmarks/benchmark_index.py --files 1000
python benchmarks/benchmark_index.py --source /path/to/clean/toolcase-checkout
```

Local exploratory measurements in seconds, one run each. Jobs overlapped.
These are not controlled performance comparisons. Peak RSS includes the
interpreter, fixture generation, snapshots and queries. Cold means a new
application cache. OS pages are not flushed. The edit appends a function
to one synthetic Python module. Real projects are never edited.

| Fixture | Initial index | Unchanged | One edit | Initial bytes | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1040 files | 3.016 | 0.578 | 0.610 | 523724 | 35.973 |
| 10400 files | 31.391 | 6.062 | 5.718 | 5278239 | 89.410 |
| ToolCase 00e8877, 165 files | 1.375 | 0.125 | n/a | 966537 | 37.363 |

Legacy analyze is a different workload. Its cold times on 1040 and 10400
files were 1.8551 and 17.3009 seconds at 356adda and 1.9683 and 22.5639
seconds during development. Do not infer a speedup. The larger baseline
archive used the correct commit but its installed distribution metadata
reported post20. No change was made to the existing analyzers. A controlled
isolation run and detection accuracy corpus remain necessary. No model or
agent token savings were measured.

## Release operations

- Run `codescope regressions . --revisions main HEAD` or
  `compare_revisions(root, before, after)` in a trusted local Git repository.
  This resolves branches and commit IDs without switching branches or writing
  to the worktree. Only supported source extensions are compared. Links,
  submodules, absent blobs, parser failures and excessive input fail closed.
  Git transport is disabled. The default total source budget per revision is
  64 MB, the per-file limit is 1 MB, and the default deadline is 60 seconds.
- File impact remains conservative. Follow symbol_callers for narrower call
  chains and inspect each source path, line and confidence. Unknown diff paths
  make mixed results partial. Changes to literal defaults alone are outside the
  signature comparison. Use added_files, removed_files and changed_signatures
  alongside the older removed_or_changed field.
- Pass --format markdown or --format sarif to impact, graph, dependencies,
  architecture or fivem for a projection of located observations. JSON is the
  full contract. SARIF emits informational results. A missing target warrants
  review. The declared script role and event direction are heuristic.
- For resource manifests, client/server/shared arrays accept literal paths,
  * and ** globs. HTML script references connect local pages to NUI callbacks.
  Quoted source paths in JSON, YAML, TOML, INI and CFG are heuristic edges.
  Index updates cap structural records at two million. Large graph requests
  also stop after two million edges. Choose a smaller project on limit errors.
- With the package installed run `python benchmarks/benchmark_context.py`.
  It compares compact JSON byte counts and timings on five labelled synthetic
  tasks. It measures retrieval rather than model performance. No remote model
  runs or token savings are implied.
- The plugin prefers the host API and propagates errors from broken installations.
  For standalone installs, copy sabine_tool_api/__init__.py and LICENSE verbatim
  from https://github.com/SmokerGreenOG/sabine-tool-api at
  ddf31d4036440e4fc4b86c51526c85d952a4ea82 into sabine_codescope/_vendor
  as sabine_tool_api.py and LICENSE.sabine-tool-api. Check both hashes when
  updating. The private module never installs a top-level sabine_tool_api.
  Parser extras remain optional. Check both archives with twine check --strict.
  No tag, upload or release is part of these local checks.

## Offline learning and validation

Learning is opt-in. The original CLI, project queries, repair API, adaptive
planner, legacy mode and host-side model workflows still work without it.
Use a trusted cache **outside** the checkout. The normal index and its
authentication key are reused. The learning state has a separate key.

```powershell
codescope learn . --cache-dir D:\CodeScopeCache
codescope learn . --cache-dir D:\CodeScopeCache --action inspect
codescope learn . --cache-dir D:\CodeScopeCache --action context --symbol calculate
codescope learn . --cache-dir D:\CodeScopeCache --action knowledge --symbol calculate
codescope learn . --cache-dir D:\CodeScopeCache --action rollback
```

The first command incrementally refreshes the index and runs one cycle.
Use `--learning-config` with a host-supplied JSON object. The Python API
accepts the same settings. Avoid reading configuration or labels from an
untrusted repository. Existing scans never start a learner implicitly.

```python
from sabine_codescope.learning import LearningConfig, LearningEngine, Reference

cfg = LearningConfig(
    mode="autonomous", workers=1, experiments=4, min_cases=6, max_cases=64,
    min_gain=0.02, tolerance=0.0, promote=True, rollback=True, persist=True,
    interval_seconds=0, cpu_seconds=10, daily_seconds=120, memory_mb=64,
    retention=64, cache_entries=64, background=False,
)
session = LearningEngine.open(".", cache_dir="D:/CodeScopeCache", config=cfg)
result = session.cycle()
state = session.inspect()
impact_context = session.context("calculate", budget=800)
many = session.batch(["calculate", "transform"], budget=800)
# For an eligible Python return repair, the host may also request
# session.plan_return("calculate", mask_constant=True).
```

Use `project.learning(state_dir=..., config=cfg)` to bind an existing
signed local snapshot. Reopen after file changes. A session is tied to one
generation. Its result cache is in memory and excludes source excerpts.
Queries verify inventory and digests before reuse. Batch retrieval verifies
the group before and after processing. Verification has an I/O cost.
The persistent index stores symbols, references, exports and configuration
signals. The graph resolves them on demand. A knowledge view adds provenance
and change impact. Graph confidence only describes static evidence.

### Evidence and strategy registry

A cycle independently parses Python test imports and syntactic calls. It
constructs bounded single-import chains to local functions and includes
other observed callers. Projects without tests can supply evidence through
calls in production files. Relative imports, module aliases and calls from
methods are supported. The generator samples file-disjoint source families
in deterministic hash order before measuring candidates. It follows named
wrappers for one additional hop. This analysis cannot establish dynamic
dispatch, arbitrary rebinding, runtime conditions or complete call coverage.
Treat its labels as structural hypotheses. For other languages or more
complex projects supply independent, trusted file references through
`session.cycle(cases)`. Each case is a `Reference("symbol", ("file", ...), budget)`.
Cases sharing files stay in the same fold. Duplicate queries are refused.
Never submit hidden generalization or final evaluation data to cycle or
feedback. Run separate projects via `evaluate(cases, strategy)` in evaluation
mode. That API does not activate or tune policies.

The global policy catalog is fixed in code. All learned choices are local
to a project, language, index generation and compatible configuration.
Stable uses the original query. Direct, callers and closure follow one,
two and four levels of reverse references. Balanced explores both
directions for two levels. Calls follows resolved calls and named wrappers
only. A cycle still tries at most four candidates. Additional candidates
can run on subsequent cycles. Python facts generation 6 records positions
of module-level from-imports in the existing reference list. Run the normal
index update before opening an older generation. LearningEngine.open already
does this. The changed parser fingerprint invalidates earlier local winners.
Conditional and lazy imports stay in the impact graph. Learned ranking prefers
eager bindings, distinguishes a package re-export from a same-named child
module, accounts for initializer dependencies and falls back on ambiguous
facades. Wildcards convey a module dependency without proving symbol identity.
Learned symbol views show one representative for files without a matching
declaration. Below 256 serialized bytes per candidate, all files get one
representative and cheaper rows break ties between equally ranked candidates.
The ordinary context API and full views keep their existing detail levels.
For Python modules with multiple symbols, graph construction groups
incoming edges by resolved definition line. The first symbol-qualified
hop reads the matching group and all unresolved references. Later hops
still cover the whole module. Every visited edge counts toward the same
4,096 traversal limit across hops. On overflow, ranking returns to the
stable policy. The two-million-edge construction cap, full impact graph
and persistent index format are unchanged. Existing local learning
decisions require revalidation after the ranking revision.

For a bare Python name with multiple imported definitions, a unique
function can outrank assigned names when an importer also forwards its
module's `__all__` and no competing owner has the same evidence. If
other owners have multiple bindings within one file, selecting a single
remaining function requires a resolved external call. Competing declared
functions keep the stable fallback. These are structural hints, not proof
of runtime binding. A package initializer that calls the seed directly
is a dependency even when downstream imports name its local declarations.
Call evidence is collected during graph construction without an additional
traversal. The revised ranking fingerprint requires fresh local validation.

Python facts generation 7 also records import offsets for names used
as dictionary values or sequence/set elements, and unchanged names in
literal module-level __all__ assignments. No registry keys or literal
values are persisted. A container use can justify retaining dependencies
of an initializer without labelling the import a call. A direct search
includes exact consumers of an explicitly re-exported name, subject to
the same cumulative traversal limit. The calls strategy retains eager
imports if its resolved call chain would otherwise omit every such file.
Dynamic registries, computed exports and rebinding may remain ambiguous.
Run the normal index update for older generations. LearningEngine.open
does this automatically. Previous local choices require revalidation.

Python facts generation 8 distinguishes direct returns of imported constructors
and module-level assignments behind a recognized typing.TYPE_CHECKING guard.
A function and class sharing a name can be separated by an explicit public
re-export or a factory that returns the other definition. Conflicting evidence
keeps stable selection. These are static observations, not runtime guarantees.

The inventory and Git revision reader admit Python source inside a nested
package named build only when both the parent and build have regular
`__init__.py` markers. Deeper directories also require package markers.
Root build output, unmarked directories, non-Python output and linked
markers are excluded. Explicit exclusions and size limits still apply.
Update older indexes before opening them. LearningEngine.open does this
automatically and requires revalidation of earlier policy choices.

For one self-contained page use the read-only
`session.context_page(symbol, budget=1600, strategy="callers")` API or
`codescope learn ROOT --action page --symbol NAME --strategy callers --budget 1600`.
The same ranking and fallback rules as file_pages apply. Omitting the strategy
uses the active local policy. The byte limit covers the entire compact ASCII JSON
object, including its keys and truncation flag. The CLI writes exactly this payload.
Use `session.page_paths(page)` to recover ranked paths without index access.

Each group contains a score, relative directory and filenames. Join the root,
directory and each filename, then append the shared suffix. Filenames are arrays
or space-separated strings when unambiguous. If ordinary grouping would
truncate the page, the encoder can use an inline `keys` dictionary. Each key
is one character absent from the source names. Expand each token once using
this table before joining paths. Tokens may then include relative directories.
No external lookup, recursion or second page is required. Use page_paths
for both layouts. The dictionary is part of the JSON byte budget. Optional
compression has a 32 KiB working input bound and preserves rank order.
If neither grouped representation fits, a page may instead carry a single
`paths` string. Its pipe-separated fields are the root, suffix, a space-separated
list of literal substitutions, then one or more runs containing an integer
score and space-separated relative names. Substitutions follow the order
`!#$%&()*+,-.:;<=>?@[]^{}~`, skipping characters in the root or suffix.
The encoder excludes ambiguous inputs and counts all separators and metadata.
Use `LearningEngine.page_paths(page)` instead of accessing groups directly.
As a last resort before truncation, `zlib85` stores an ASCII Base85 encoding
(Python b85 alphabet) of one checksummed zlib stream. It contains compact
JSON runs of integer score and ordered relative names without the suffix.
Root, symbol and any definition location remain readable. When the original
layout would overflow, the encoder may include the repeated extension in
each compressed name and omit the outer suffix field. An absent suffix
means the names already include their extension. Use the paired decoder. The entire
wire object counts against the same budget. Decode via `page_paths` before
presenting paths to a user or model. The expanded list can be larger.
The decoder limits decompressed data to 32 KiB and rejects incomplete,
concatenated or malformed streams. The checksum does not authenticate data.
Earlier clients that only understand groups need the matching decoder for
this additional representation. Previously complete pages keep their layout.
If no complete representation fits, the original ranked prefix is returned
with truncation explicitly flagged. The optional definition contains
kind, start and end line for a matching declaration in the first file.
The optional symbols column holds one representative per path when the entire
column fits. Omitted representatives do not mean missing files. The truncated
flag reports omitted paths. An insufficient budget for even one entry raises
ValueError. Use file_pages to continue with the full selection. The original
symbols view remains available for full item metadata. The page measures
file coverage, not the completeness of code excerpts or runtime accuracy.

For complete file selection use the read-only
`session.file_pages(symbol, budget=1600, strategy="callers")` API. Omitting
the strategy follows the locally active policy, with stable as the default.
A named import can distinguish a unique bare definition from unrelated
methods and unimported declarations. Ambiguous owners retain stable ranking.
The revised fingerprint requires revalidation before local promotion.

Each entry in `pages` is a compact JSON array of paths. The per-page byte
limit includes brackets, commas, quotes and ASCII escapes. `page_bytes`
and `total_bytes` describe these arrays only. The total can exceed one
page. A path too long for one page fails explicitly. Callers can consume
one page at a time without repeating or dropping paths. The ordinary
context API remains bounded and can still be partial. File-only results
are not a replacement for symbol context or measured LLM token counts.
Signed retrieval-1 state keeps audit history and resource accounting but
requires local revalidation before activation under retrieval-2.
Exact symbol matches are required. Ambiguity
or excessive traversal falls back to stable. The optional adaptive repair
planner only changes the order of eligible verified callers. It never
adds tests to a model request. No repair is generated or submitted by
the learning cycle.

A bounded search prioritizes unexplored policies and historical mean gains.
The best training candidate must also improve on the validation fold.
F1 is computed from mean file precision and mean file recall. A strict
per-case gate checks precision, recall and growth in serialized bytes
without added coverage. The tolerance defaults to zero. A smaller result
can win with equal F1. When evidence is insufficient, the previous strategy
stays active. Trial winners and losers, parent and snapshot, fold metrics,
cycle costs and rollbacks appear in the signed history. Cache experiments
compare weighted eviction and LRU on time-separated halves of an actual
session trace. Admission excludes oversized results. Cache cost estimates
can vary with machine load. The source-text and security caches keep
their existing policies.

After promotion, pass independent verified outcomes to
`session.feedback(reference)` to compare against the parent. Regression
can roll back and quarantine the strategy. A later cycle checks the parent
against validation references too. Use `feedback(failure="missing_context")`
for a diagnostic without ground truth. Hybrid mode also accepts
`feedback(external=True, failure="model_error")` from a host using any
provider. External observations cannot become labels. No provider SDK,
API key, model download or GPU is involved.

### Storage, modes and budgets

- Autonomous runs locally. Hybrid additionally accepts categorical external
  observations. Evaluation runs shadow comparisons without persisting
  strategy changes. Disabled retains legacy queries and suppresses learning.
- The CLI actions export and import exchange a signed JSON object via
  standard output and input. Python uses `export_state()` and
  `import_state(raw_bytes)`. Keep backups in trusted storage. An import
  requires the same key, project and snapshot. It requires fresh validation
  before activation. Reset clears learning while preserving daily accounting.
  Rollback reverts the current strategy. Torn writes use atomic replacement.
  Invalid state falls back to stable. Schema 1 learning records are migrated
  without carrying over old activation. Index and other cache schemas are
  unchanged. A compromised local account/key is outside this boundary.
- Explicit `background=True` enables `start(cycles=1)`. The returned Future
  can be joined with `result()`. Call `cancel()` for cooperative cancellation.
  At most one job runs per engine. Multiple cycles require a positive interval
  of at least one second and are bounded at 64. Workers configure indexing.
  No daemon service or scheduled task is installed.
- Memory limits cover source admission and cache payloads. Runtime objects
  and parser allocations can use additional RAM. CPU limits are cooperative
  process-time checks with a wall-clock guard. Daily accounting applies to
  persisted training cycles per project, not indexing, manual evaluation
  or other processes. Reinitializing ephemeral state resets that accounting.
  Keep training outside interactive request paths.
- Binding resolution revision 6 revalidates learned policies on first use.
  Direct and call-based ranking preserve shared consumers when a module
  imports the definition owner and eagerly imports a direct user. A lazy
  owner import can corroborate that eager link. The intersection counts
  toward the existing traversal limit. Shared imports are structural
  evidence of impact and do not establish a runtime call.
- Generation 13 recognizes an undecorated factory that directly returns
  the imported type extended by a same-named adapter class. Only file
  selection uses that evidence. Conflicting exports retain the fallback.
  The index stores a fingerprint of the qualified constructor, not arguments.
  Earlier indexes refresh on open and learned policies require revalidation.
- Generation 12 records imported values passed to calls inside functions
  and methods, including async code. Local bindings suppress ambiguous
  evidence. Callback arguments alone do not add call edges. Existing
  parser caches refresh on open, invalidating earlier policy selections.
- Generation 11 recognizes explicit identity re-exports and respects
  wildcard import order when identifying a module's fallback definition.
  The cache version invalidates intermediate structural facts.
- Generation 10 also recognizes imported values passed directly to
  module-level calls. A callback argument counts as a use without creating
  a call edge to the callback. A same-name optional override guarded by
  AttributeError can establish one exporting file for file traversal.
  Both possible implementations remain visible for call resolution.
- Python facts generation 9 records import offsets for bare decorators and
  same-name module attribute assignments. A direct alias can resolve to its
  defining function. A decorator can distinguish a function from a class
  when factory and export evidence agree or are absent. Ambiguous evidence
  retains the fallback. Dynamic rebinding is outside static analysis.
  Existing indexes refresh automatically on first use.
- The core reports no model calls. The benchmark also blocks sockets, DNS
  and child processes. JSON byte estimates are not provider token counts.
  Static similarity, compilation, tests and file coverage cannot establish
  semantic correctness of a repair.

### Reproduction

Run `python -m pytest -q tests`, `python -m benchmarks.benchmark_context`,
`python -m benchmarks.benchmark_learning` and optionally
`python -m benchmarks.benchmark_learning_packages` in the development
environment. The last reads installed Python sources of pytest, pluggy and
coverage into isolated temporary fixtures. It does not install dependencies.
No final-task benchmark files are used. Synthetic and package studies
measure retrieval only. Run package comparisons on a fixed environment,
since local package versions and optional parsers affect results.

## Offline repair validation

The opt-in AgentTask methods use the existing validate and stage callbacks.
Validation must run independent checks on the exact bytes in isolation and
return the boolean True. The host must recheck the workspace under its write
lock before committing. A structural match cannot prove runtime behavior.
Neither method executes project code, writes files or makes model requests.

- repair_keyword supports a unique top-level Python caller and directly named
  targets in the same module or resolved through explicit from-imports.
  It examines at most 128 keyword calls and eight referenced modules of at most
  1 MB each. Decorated targets, dynamic dispatch and arbitrary keyword collectors
  cannot establish a signature. A single misspelling or two consistent valid
  forwarding examples can suggest a replacement. Scope-local evidence is
  recomputed from source and never persisted. Ambiguity and contradictory
  evidence block staging. Dynamic rebinding may escape static detection.
  The validation receipt includes dependencies, impacted paths, recommended
  tests and peer support. Recommendations are never reported as executed tests.
  A variable in a different module does not obscure a unique callable on
  this route. Ordinary edit review still requires an unambiguous symbol.
  Explicit typing overload stubs can precede one concrete implementation.
  Unpacking blocks correction inside the same call. A nested decorator belongs
  to the enclosing function body. The caller's own decorators remain protected.
- repair_diagnostic proposes one missing f-string prefix for an exception,
  assertion or logging call. It looks for simple names and public attributes
  with lexical evidence. It can follow a single-use message local through
  an immediately preceding assignment or fully assigned branches. It can
  repeat a direct length comparison on the same input under its guard.
  It also recognizes version metadata on an explicitly imported module and
  type-only list comprehensions over an already observed mapping traversal.
  These exceptions do not permit arbitrary calls.

  A guarded private registration field is blocked by default. In the narrow
  case of a duplicate-registration error followed by storage and return of the
  same argument, a trusted host may supply the keyword-only callback
  `privacy_review(path, candidate_bytes, field_names)`. Use only after
  checking redaction and runtime representations in isolation. Returning
  exactly True permits independent validation, never unconditional staging.
  Password, credential, secret, token, key, cookie and double-underscore
  fields are excluded from this exception. No raw runtime values are read.

  Direct single-literal calls to `super().__init__` in a constructor of
  a module-level subclass of a supported built-in exception are also
  eligible when the base and super are unshadowed.

  When a message already reports the type of an argument rejected by
  a negated isinstance check matching its annotation, the argument itself
  is not interpolated as well. Plain diagnostics retain their normal checks.

- `repair_interpolation(validate, stage, *, review)` opts into static
  redaction and value proposals. It can recognize a zero-argument hex
  conversion directly returned under a bytes guard, a loop basename with
  a matching sibling extension and join consumer, and an indexed summary
  cell matching the preceding table column and precision. No evaluation
  occurs in CodeScope. The call requires independent
  `review(path, candidate_bytes, kind)` and `validate(path, candidate_bytes,
  receipt)` callbacks returning exactly True before staging. Review kinds
  are diagnostic, redaction, bytes_hex, filename and numeric_cell.
  Refuse untrusted data unless the host proves the relevant constraints,
  including exact built-in types (subclasses can override methods), safe
  basenames and path containment, trusted joins, bounded numeric indexing,
  output redaction and absence of unexpected formatting side effects.
  A structural match alone cannot establish those runtime guarantees.
  Do not auto-approve these callbacks. Standard diagnostic-only calls
  cannot activate these value proposals.

  To opt into context-dependent names and paths, supply an additional
  trusted `context_review(path, candidate_bytes, kind, restricted_fields)`.
  CodeScope checks a related assignment, a matching call elsewhere, a
  guarded path, a path consumer or a matching rename destination. The
  possible additional kinds are `qualified_name`, `dotted_name`,
  `companion_path` and `path_error`. Some proposals reuse `filename`.
  The callback runs for all proposals in this mode, before regular review.
  Require exactly True at each gate. An omitted callback disables these
  new proposals. Existing private registration restrictions still apply.

  For path suffixes the optional reviewer also receives proposals
  supported by a direct return, related filenames, a path operation or
  a consumer within the next eight statements of the same block.
  Nested scopes cannot supply that consumer. Reassignments and deletion
  interrupt tracking. An enumerated dictionary can supply a numeric
  suffix input only when the same counter participates in its key.
  Dotted labels may be corroborated by a sibling method or a caller
  using both the label source and the derived value. These witnesses
  identify candidates only. They do not prove that input is safe.

  A generated local key used as a basename or a guarded path with a
  potentially sensitive name requires explicit clearance of the listed
  fields. Verify non-secret origin, safe path components, output disclosure,
  filesystem permissions and containment, including symlinks. Reject
  uncertain inputs. In particular, syntax cannot establish safety for
  values later used for executable code, locks, telemetry, writes or moves.
  Do not execute untrusted modules to review a proposal.

  Optional keyword arguments for diagnostic repairs are fail-closed.
  With `redact_sensitive=True`, a direct exception containing a single plain
  string and a single sensitive placeholder can instead receive a static
  `[redacted]` marker. Only a bound name or its zero-argument method with a
  sensitive name component is eligible. No call or interpolation is added.
  The host must accept the loss of dynamic detail and validate the entire
  change. This is a separate outcome from exact interpolation recovery.
  By default there is no redaction fallback.

  An optional `site=(indexed_path, one_based_literal_line)` can disambiguate
  a known failure location. Use an independently observed source location.
  Never infer it from a reference patch during blind evaluation. Unmatched
  locations and multiple candidates on that line are rejected. Validation
  and staging receipts expose `diagnostic_line` and `redacted`.

  For up to eight indexed functions with the same name, exactly one supported
  diagnostic site must exist. The validator receives all inspected file names.
  All source digests are rechecked before staging. Generic edit review remains
  strict about duplicate names. No interpolation runs inside CodeScope.
  Static scope evidence cannot guarantee runtime availability or privacy.
  A host must check output redaction, side effects of properties and formatting,
  intentional placeholders and translations before accepting a candidate.
  Use an isolated copy and independent regression tests. Never run untrusted
  diagnostics in the host process.
- infer_return uses the existing bounded observation protocol for a single
  return expression. It can try several hypotheses. Count each validation
  separately from a first-attempt success. Reject contradictory observations
  and keep test inputs independent from training observations.
- plan.measure(count_tokens) accepts a trusted local tokenizer callback.
  Compare identical tasks and tokenizers. RepairResponse.usage(response) reads
  optional counters from an existing chat completion. Completion includes
  reasoning. Absent reasoning data is unknown. A local count cannot establish
  billed savings.

For independent qualification freeze source, selection rules and datasets
before opening the held-out projects. Report refusals, incorrect proposals
and successful first attempts separately. Synthetic fault recovery is not a
measurement of natural bug repair. Never feed holdout results into training.

### Reviewed interpolation evidence

Contextual proposals can use parallel calls, adjacent projected names,
path consumers and locally bound membership keys. Numeric choices in
escaped braces must match the rejecting guard. Scope checks do not prove
runtime intent or type safety. Keep both review callbacks and independently
validate the proposed bytes before staging. Never evaluate project code
during selection or use task identities as evidence.

Reviewed components may use a matching typed string parameter, a parallel
formatted field, a paired mapping entry or an observed path consumer.
An optional numeric cell requires an indexed peer with matching precision.
Treat these as proposals only. Missing evidence, ambiguous edits, context
review failure or an independent validation failure must stop staging.
A locally generated hexadecimal metadata filename still requires explicit
review of the restricted field. No permission is inferred from a parameter
name, a digest alone or successful compilation.

Reviewed name projections use local evidence such as a matching lookup,
a companion formatted field, a loop binding or a path consumer. A tuple
assigned in a completed try block can contribute bindings only if every
exception handler exits. Nested expressions keep their own bindings.
Truncated hexadecimal metadata filenames still require explicit restricted
field review. A passing proposal is not permission to execute project code.

Reviewed collection keys must belong to the comprehension that projects
them. Imported uppercase names require an explicit earlier binding and
a related use. A shadowing parameter, wildcard import or reassignment
invalidates that evidence. Function defaults remain outside body-only
review. Rejections and privacy redactions are not exact repairs.

Reviewed interpolation can use capture-free binary match arms, repeated
suffix checks, same-scope constant aliases and matched field projections.
The review and validation callbacks remain mandatory. A second ambiguous
site, a protected field or a change to a default argument is not authority
to stage a broader edit.

Reviewed interpolation can compare matching assignment structures across
branches and generator projections with the same iteration and consumer.
Escaped string choices must match the rejecting conditional chain in order.
These checks provide evidence for a candidate. The host still needs to check
the intended behavior, including whether the braces are literal.

### Measuring reviewed repairs

The offline learning policy ranks context. Evaluation mode keeps that policy
frozen. Running a repair benchmark does not train a repair model or promote
a rejected edit. Contextual interpolation uses local syntax, including
guarded lookups and repeated path consumers. A positive membership test
alone cannot authorize dispatch. Review the origin of the identifier, the
registry and the permitted target before accepting any dynamic lookup.

Compare each case against the same source and unchanged control. Report
exact repairs, privacy redactions, ambiguous sites, unsupported proposals
and validation failures separately. A persistent refusal is an outstanding
case. Count a regression only when a previously successful case deteriorates.
Do not train on held-out examples or use their expected output for selection.

### Offline interpolation learner

Use `sabine_codescope.repair_learning.RepairLearner` with a separate corpus of
trusted correct Python modules. Before reading any inputs, reserve at least two
validation projects. Use stable project identifiers across forks and revisions.
Keep both training and validation projects separate from final evaluation.
The host owns the trust decision and must exclude evaluation material and near
duplicates. Hash checks reject duplicate modules and repeated statement trees
within a session. They cannot establish an independent project lineage.

```python
from sabine_codescope.repair_learning import RepairLearner

learner = RepairLearner(validation_projects=reserved_projects)
for project, approved_python_bytes in development_corpus:
    learner.observe(project, approved_python_bytes)
policy = learner.freeze()
result = task.repair_interpolation(
    validate, stage, review=review, context_review=context_review,
    repair_policy=policy,
)
```

The learner masks the prefix of a single bare field with a dotted suffix,
reparses the module and checks whether the same syntax family can recover
the expression. Each family needs at least three distinct training statements
from two projects and two validation statements from two other projects.
An intact plain literal matching the same eligible family vetoes promotion.
Only aggregate evidence survives in the policy. There is no source execution,
network access, implicit training during evaluation or persistent state.
Use a fresh learner for another cycle. Omit the policy to revert to ordinary
reviewed interpolation. A policy cannot approve a proposal. Existing ambiguity,
privacy, source freshness and independent host checks remain mandatory.

Use only trusted bounded inputs. A session accepts at most 4096 unique modules
of up to 512000 bytes each and 64 examples per module. Treat parsing failures
as rejected input. Stop the run on budget errors. Do not feed candidate results
back as ground truth. Report held-out accuracy separately from policy support.

The learner cannot propose executable suffixes. When a policy is attached,
an existing rule for such a return additionally requires a second, call-free
path or formatted return with the same field and no recognized execution sink.
The learner rejects scripts, dynamic loading, known destructive consumers and
deferred formatting. These syntax checks cannot prove the behavior of arbitrary calls.

For legacy executable returns, an earlier formatted sibling can remove a
literal substring from the same locally text-backed field. This operation
does not count as corroboration. A separate call-free projection remains
mandatory. Calls on another receiver, file replacements and execution sinks
still veto the edit. The learner still excludes executable suffixes.


### Offline interpolation evaluation for 2.5.0

The final independent comparison used 121 controlled mutations from 18
projects. Each task identified a function and removed a Python f-string
prefix. The reviewed pipeline restored 102 files byte for byte, declined
18 changes and redacted one value. It proposed no edits on the 121 intact
controls. The preceding development build had the same results.

These tasks measure a single edit in a known location. They provide no
estimate of autonomous bug discovery or repair accuracy on arbitrary
projects. A safe refusal can be the correct outcome. Keep independent
review enabled and run the affected tests before applying any proposal.
