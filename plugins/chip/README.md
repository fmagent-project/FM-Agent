# Chip plugin

[English](README.md) | [中文](README_zh.md)

The built-in `chip` plugin generates verification-oriented behavioral
specifications for Chisel and Verilog/SystemVerilog modules, then writes a
Chinese design and functional-checkpoint document for the selected root DUT.
It can also analyze a configured Chisel design from an RTL instance-tree handoff.
It reuses the public Stage 1–6 Pipeline for source scoping, planning,
extraction, dependency ordering, LLM scheduling, validation, retries, and
traces. A chip run does not run software reasoning or bug validation.

## Quick start

The target must be a Git repository. Configure FM-Agent and its LLM provider as
described in the [root README](../../README.md), then run:

```bash
uv run python main.py /path/to/hardware-repo --plugin chip
```

Limit a mixed or monorepo checkout to one hardware subtree with a project-
relative directory:

```bash
uv run python main.py /path/to/repo --plugin chip --submodule rtl
```

To analyze a configured Chisel design, supply a schema 1 `fmagent_handoff.json`
containing the root module, configuration, RTL instance tree, and Scala source
mappings. The handoff defines the scope. Optionally supply a port summary with
`--domain-knowledge`.

```bash
RTL2SPEC_FMAGENT_HANDOFF=/path/to/fmagent_handoff.json \
uv run python main.py /path/to/chisel-repo --plugin chip
```

For a single RTL module `Top` implemented by class `Top` in `src/Top.scala`,
use this minimal `fmagent_handoff.json`:

```json
{
  "schema_version": 1,
  "root_module": "Top",
  "config": "DefaultConfig",
  "max_depth": 0,
  "max_modules": 1,
  "modules": [
    {"rtl_name": "Top", "scala": {"status": "exact", "class": "Top", "path": "src/Top.scala"}}
  ],
  "edges": [],
  "depth_truncated_modules": []
}
```

All top-level fields shown are required. Each module needs `rtl_name` and
`scala.status`. Use `exact`, `explicit`, or `suffix_candidate` with `scala.class`
and a project-relative `scala.path`. Use `unresolved` for a child without a
Scala mapping. Each edge uses `parent_rtl` and `child_rtl` to name entries in
`modules`. If supplied, a non-null `scala.sha256` must be a 64-digit hexadecimal
digest that matches the mapped file in the checkout being analyzed, including
on resume.

Set `RTL2SPEC_FMAGENT_HANDOFF` on the command that needs it. Avoid exporting it
from your shell or setting it in `.env`. FM-Agent loads values from `.env`
when the process environment lacks them. To run in specification mode, leave
the variable unset in both places. If your shell has already exported it,
prefix the command with `env -u RTL2SPEC_FMAGENT_HANDOFF` and make sure `.env`
has no such key. An empty string requests analysis with an invalid input and
fails the run. FM-Agent reports the selected mode before model calls.

A fresh run archives the existing `fm_agent/` workspace before reading the
handoff. Keep the input handoff file outside `fm_agent/`. To continue an
interrupted specification run, repeat its source scope and configuration:

```bash
uv run python main.py /path/to/hardware-repo --plugin chip --resume
```

## Dialect selection

In specification mode, the plugin scans the selected source scope before Stage 1:

| In-scope source | Selected Profile |
| --- | --- |
| `.scala` or `.sc` | `chip-chisel` |
| `.v`, `.sv`, or `.svh`, with no Chisel source | `chip-verilog` |

When both dialects are present, Chisel wins and FM-Agent emits a warning. The
same run does not analyze both dialects, and there is no explicit dialect flag.
Use a narrower project directory or `--submodule` to run the intended subtree.
If no supported hardware source is found, the run fails before making LLM calls.

Hidden directories and common generated or dependency directories such as
`target`, `build`, `out`, `dist`, `node_modules`, virtual environments, and
`fm_agent` are excluded from hardware source discovery. Testbench-style files
and directories are also excluded from normal extraction.

## Chisel backends

### Source analysis

Source analysis is the default and requires no Chisel build tool. It extracts
Scala classes, objects, traits, and definitions as dependency context. Only a
declaration classified as a hardware `Module` and defining `val io` receives
standalone `_spec.md` and `_info.md` artifacts. Other declarations remain in
the dependency graph so that Bundle, trait, base-class, and companion-object
requirements can still inform module specifications.

Source analysis does not elaborate Scala. Dynamically selected
`Module(...)` constructions and dependencies created only by generators may be
unresolved; FM-Agent warns when it recognizes a dynamic construction it cannot
map. Use CIRCT when the elaborated module graph is required.

### Direct CIRCT analysis

CIRCT analysis is opt-in because FM-Agent needs an already elaborated FIRRTL
`.fir` or MLIR `.mlir` file. Install the pinned `firtool` and matching graph
pass plugin with:

```bash
./install.sh --with-chisel
```

Ensure `~/.local/bin` is on `PATH`, then provide the elaborated input:

```bash
FM_AGENT_CHISEL_CIRCT_INPUT=/absolute/path/to/design.fir \
uv run python main.py /path/to/chisel-repo --plugin chip
```

The following variables override tool discovery:

| Variable | Meaning |
| --- | --- |
| `FM_AGENT_CHISEL_CIRCT_INPUT` | Elaborated `.fir` or `.mlir` input; relative paths resolve from the target repository |
| `FM_AGENT_CHISEL_CIRCT_COMMAND` | `firtool` command and fixed arguments; default `firtool` |
| `FM_AGENT_CHISEL_CIRCT_PLUGIN` | Exact graph pass plugin path |
| `FM_AGENT_CHISEL_CIRCT_TIMEOUT_SECONDS` | Command timeout; default `180` |

The installed plugin is discovered automatically under `~/.local/lib`.
Successful direct analysis writes
`fm_agent/chisel_circt_module_graph.json`; the selected backend is also recorded
in `fm_agent/chip/eligibility.json`. Missing input, tools, incompatible output,
or execution failure produces a warning and falls back to source analysis
instead of aborting the run. See
[`tools/chisel-circt/README.md`](../../tools/chisel-circt/README.md) for manual
build details.

## Verilog/SystemVerilog backends

FM-Agent uses `verible-verilog-syntax` when that executable is available on
`PATH`. Verible supplies syntax-aware module spans and direct instantiation
edges. If it is unavailable, rejects a source file, or exposes an unsupported
syntax-tree schema, FM-Agent falls back to built-in source analysis. A valid
Verible result with no dependencies remains authoritative for a leaf module.

Force source analysis for comparison or diagnostics with:

```bash
FM_AGENT_NO_VERIBLE=1 \
uv run python main.py /path/to/verilog-repo --plugin chip
```

The source fallback recognizes common Verilog/SystemVerilog module declarations
and direct instantiations but is not a compiler or elaborator. Preprocessor-
dependent or heavily generated designs may therefore have a less complete
module graph than a Verible-backed run.

## Outputs and validation

### Specifications

Each eligible extracted module is stored below
`fm_agent/extracted_functions/` with two adjacent Markdown artifacts:

```text
fm_agent/extracted_functions/<unit>/
├── <Module>.<source-extension>
├── <Module>_spec.md
└── <Module>_info.md
```

- `_spec.md` describes the module's observable interface and behavioral
  contract as an FG/FC/CK coverage tree, including the mandatory `<FG-API>`
  group.
- `_info.md` records caller-driven requirements for each known direct
  dependency under `# Submodule: <DeclaredModuleName>`. A leaf uses the exact
  marker `(no submodules)`.

Both artifacts must exist and satisfy the Markdown structure before a module is
ready. Missing known dependency coverage is advisory for Chisel and blocking
for Verilog. Invalid artifacts are regenerated through the public Stage 6 retry
path. Run metadata and diagnostics remain under `fm_agent/trace/`; generated
source copies are never written back to the original RTL files.

By default, after the module artifacts are ready, the chip plugin also generates:

```text
fm_agent/chip/design_document.md
```

This Chinese design and functional-checkpoint document follows the bundled
v4.0.0 template and combines module specs/info with source context. Generation
requires exactly one artifact-eligible root DUT; use `--submodule` to narrow
the analysis scope when necessary.

The selected directories define the document target. The agent may explore
related callers, interfaces, and configuration elsewhere in the repository.
Unresolved configuration and evidence remain OPEN. The document is regenerated
each time Stage 6 completes without `--only-spec`, including on `--resume`.

Use `--only-spec` to generate module specs/info without generating the design
document:

```bash
uv run python main.py /path/to/hardware-repo --plugin chip --only-spec
```

Module eligibility checks, artifact validation, and retries still run. This mode
does not require a single root DUT. On resume, existing design-document files
are left unchanged; they are not generated by the current run. Omit `--only-spec`
to generate the document again.

### Handoff analysis

The RTL tree identifies eligible Chisel modules, including modules with named
`IO(...)` ports. Each eligible module has a Chinese `*_analysis.md` card and a
`*_constraints.md` file next to its extracted source under
`fm_agent/extracted_functions/`. The card covers the module's role, interfaces,
behavior, responses to parent constraints, and open items. The constraints
record requirements for direct child modules. The plugin validates both files
and skips the overall design document. The input snapshot and audits are under
`fm_agent/chip_analysis/`.

## Command-line compatibility

Both modes support `--one-phase`, `--domain-knowledge`/`--knowledge`,
`--extra-edge`, and `--isolate`. Use `--submodule` in specification mode only.
`--only-spec` skips the overall design document in specification mode. Handoff
analysis skips that document by default.

`--resume`, `--resume-from`, and `FM_AGENT_RESUME=1` check the mode recorded in
`fm_agent/chip/mode.json`. To continue analysis, supply the same handoff content
and keep the saved handoff snapshot. Start a fresh run to switch modes, change
the handoff, or recover from a missing or invalid snapshot in an analysis run.
An unmarked workspace can resume in specification mode if it has no handoff
snapshot. Analysis accepts an unmarked workspace only if it has no snapshot,
phase plan, or extracted files directory. A snapshot without a mode record
requires a fresh run. `--list-plugin` shows `chip V0.2` for this release.

The plugin rejects `--incremental`, `--end-func`, `--all-bugs`,
`--bug-validator`, and `--estimate`. Rejected combinations fail before creating
or modifying the run workspace and before invoking an LLM.

## Current limitations

- One run selects one dialect; mixed Chisel and Verilog analysis is not
  combined.
- Handoff analysis requires a Scala mapping for the root module. Unmapped
  submodules are recorded in the audit and add no files to the extraction scope.
- Chisel source analysis cannot guarantee complete resolution of dynamic or
  elaboration-only dependencies.
- Verilog source analysis is a fallback parser, not full preprocessing and
  elaboration.
- CIRCT input generation belongs to the target project's Chisel build; FM-Agent
  consumes an elaborated `.fir` or `.mlir` file but does not run `sbt`, Mill, or
  a project generator to create it.
