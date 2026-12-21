# Typed analysis models

An AnalysisModel v1 is bound to one ELF SHA-256. It records names, prototypes, stack objects, and named types together with their evidence. A type edit changes the interpretation used by typed output. It does not change the executable.

## Model construction and verification

Use a new output path at each stage. The following commands assume that `hydirctl` is on PATH. From a checkout, prefix each command with `cargo run --locked --bin hydirctl --`.

```text
hydirctl model init program.elf --output model.json
hydirctl model import-dwarf program.elf model.json --output model-dwarf.json
hydirctl model infer program.elf model-dwarf.json --output model-inferred.json
hydirctl model verify program.elf model-inferred.json
hydirctl decompile program.elf --function some_function --view typed --model model-inferred.json
```

DWARF import requires usable debug information. A stripped binary may have no DWARF to import. Keep the initial model and inspect the import report before inference. A function selector must identify a discovered function. `some_function` is a placeholder, not a built-in example.

## Ghidra prototype evidence import

A validated snapshot can contribute function and type evidence:

```text
hydirctl model import-ghidra program.elf model.json snapshot.json --output model-ghidra.json
hydirctl model verify program.elf model-ghidra.json
```

The snapshot must match the ELF. A calling-convention spelling alone is not an ABI proof. A prototype must have unambiguous supported types and a convention compatible with the binary. Raw P-code remains the semantic input. Decompiler hints remain evidence.

## Evidence and conflicts

Model evidence distinguishes ELF metadata, DWARF, Ghidra analysis, native analysis, analyst assertions, and legacy typed models. An address can connect a fact to its source instruction. Inference must not silently overwrite analyst assertions or turn an unresolved observation into proof.

| Observation | Established | Not established |
| --- | --- | --- |
| Fixed offset load through a pointer | Evidence of a field access | Full aggregate size or source field name |
| Indexed load | Evidence of a stride or element access | Runtime bounds or a proven array length |
| Compatible callee constraints | A bounded inference opportunity | A complete interprocedural type proof |
| Analyst name or type edit | A saved interpretation | Machine-derived correctness |

The model describes layouts with named primitives, pointers, arrays, structs, unions, enums, and aliases, and it retains unresolved facts. The parser limits model JSON to 16 MiB. Named types, functions, fields, and imported hints have additional caps.

## High-level artifacts

```text
hydirctl lift program.elf --function some_function --ir high-level --model model-inferred.json
hydirctl lift program.elf --function some_function --ir high-level-cfg --model model-inferred.json
```

The linear and CFG paths have different supported subsets. A typed view may name fields and expose source-like decisions, but raw loads, labels, or a refusal can remain when the evidence is insufficient. Native low-level output is available separately:

```text
hydirctl decompile program.elf --function some_function --view low
hydirctl decompile program.elf --function some_function --view unit
```

Read instruction provenance, diagnostics, semantic fidelity, and rewrite readiness together with the C output. A successful C rendering is not authorization to replace the original function.

## Analyst edits in a local project

```text
hydirctl local project program.elf
hydirctl local model-put program.elf REVISION UNIQUE_REQUEST_KEY model-inferred.json
hydirctl local model program.elf
hydirctl local decompile-typed program.elf some_function
```

Replace `REVISION` with the revision returned by the project command, and supply a unique request key. Stale revisions are rejected. A different ELF digest starts a different model view. In the desktop workbench, Types and Typed C provide the same evidence-oriented navigation. Selecting a statement or an evidence address links back to machine instructions.

## Remote model lifecycle

The Python SDK exposes `get_analysis_model` and `save_analysis_model`. Read the current project revision, increment the model's own revision as required, and save with an idempotency key. A retry of an uncertain save reuses that key. After the saved revision is read back, request typed C for that revision.

See the [Python SDK guide](/docs/python-sdk) for method contracts and the [service guide](/docs/service) for project revisions.

## Implementation references

- [Model schema and validation](https://github.com/Achxy/hydir-2/blob/main/crates/hydir-model/src/lib.rs)
- [CLI commands](https://github.com/Achxy/hydir-2/blob/main/crates/hydir-cli/src/main.rs)

These references identify the implementation that this guide describes. The guide documents the complete workflow.
