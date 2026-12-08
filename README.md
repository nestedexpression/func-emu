# func-emu

Concrete function emulation for IDA. Windows x64, built on Flare-Emu and Unicorn.

The idea is to test a function with useful inputs without having to reconstruct the entire process by hand. The script reads the function's prototype, call sites and decompiler output, builds a set of concrete cases and runs each case in a fresh emulator. For functions that need real runtime state, it can also replay memory and registers from a paused IDA debugger.

## What it does

- Infers scalar arguments, buffer sizes, pointer chains and some object layouts from IDB evidence.
- Generates bounded test cases from caller constants, comparison values and inferred input relationships.
- Supports explicit memory layouts, pointer fixups, local callbacks and real initializer calls.
- Models selected CRT imports, including memory/string operations and heap allocation. Tracks allocation ownership, frees and uninitialized bytes in modeled memory.
- Captures function-entry debugger state and copies pages on demand. Replay runs in private emulator memory, not in the live process.
- Records return values, register state, memory changes, call traces, ABI warnings and instruction coverage.

## Setup

Requires IDA with IDAPython, [Flare-Emu](https://github.com/mandiant/flare-emu) and [Unicorn](https://github.com/unicorn-engine/unicorn). Hex-Rays is recommended for the automatic argument and object analysis.

1. Install Unicorn into the Python environment used by IDA:

   ```sh
   python -m pip install unicorn
   ```

2. Follow Flare-Emu's [installation instructions](https://github.com/mandiant/flare-emu#installation). For IDA, its `flare_emu.py`, `flare_emu_ida.py` and `flare_emu_hooks.py` modules must be importable.
3. Put `func_emulator.py` somewhere accessible. No plugin installation is required. Add its directory to Python's import path if you want to use it as a module.

The backend expects x86-64 PE files or raw images using the Windows x64 ABI. Compatibility with every IDA, debugger or Unicorn version is not guaranteed.

## Usage

Open a binary in IDA, wait for analysis to finish and place the cursor inside a function. Press `Alt+F7`, select `func_emulator.py`, then choose an input source.

| Mode | Input |
| --- | --- |
| Automatic | Concrete cases built from the recovered prototype, static hints and caller evidence. |
| Manual | Explicit arguments and memory blocks described in JSON. |
| Snapshot | Registers and memory from a debugger suspended at the exact function entry. |

You can also run it from IDAPython:

```python
import func_emulator as emu

report = emu.run_at()
```

Pass an address to `run_at(entry=...)` to select a function without moving the cursor. The address must be in the current IDB.

### Manual inputs

For a function with the prototype `uint64_t read_value(const uint64_t *p)`, a minimal plan would look like this:

```json
{
  "schema_version": 2,
  "mode": "manual",
  "cases": [
    {
      "label": "read a known value",
      "plan": {
        "args": [{"ref": "value"}],
        "blocks": [
          {
            "name": "value",
            "size": 8,
            "readonly": true,
            "writes": [{"offset": 0, "type": "u64", "value": "0x1234"}]
          }
        ]
      }
    }
  ]
}
```

Save it as `case.json` and load it using the manual input option, or run:

```python
report = emu.run_at(configuration=r"D:\research\case.json")
```

A block can contain raw hex, text or copied IDB bytes (`image_address`). Scalar writes and named pointer references let you describe nested structures. Arguments can be integers, block references, or `{"f32": ...}` / `{"f64": ...}` values. Integers can be written as quoted hexadecimal strings.

### Debugger snapshots

Set a breakpoint at the function entry and suspend the debuggee there. Run the script and select **Other input source → Paused debugger**. The debugger must remain suspended during capture. The tool copies pages as they are needed, checks executed bytes against the IDB and writes only to the private emulator copy.

A snapshot is not a full process dump. Missing pages or unsupported processor state can stop execution. Captured pages and replay files may contain sensitive process data; review them before sharing.

## Reports

By default, reports go to `~/func-emu/reports` (on Windows, `%USERPROFILE%\func-emu\reports`). The directory is created automatically.

Change it for one run from IDAPython:

```python
report = emu.run_at(output_directory=r"D:\research\emu-reports")
```

Or add an `output_directory` field to the JSON configuration:

```json
{
  "schema_version": 2,
  "mode": "auto",
  "output_directory": "D:/research/emu-reports",
  "max_cases": 24
}
```

For a persistent default on Windows, set the environment variable and restart IDA:

```powershell
setx FUNC_EMU_OUTPUT_DIR "D:\research\emu-reports"
```

For an already running IDA session, set it directly in IDAPython:

```python
import os
os.environ["FUNC_EMU_OUTPUT_DIR"] = r"D:\research\emu-reports"
```

Precedence is explicit `output_directory` argument, JSON configuration, `FUNC_EMU_OUTPUT_DIR`, then the home-directory default. Relative paths resolve against the current working directory. `~` and environment variables are expanded.

Each session writes three timestamped files:

| File | Contents |
| --- | --- |
| `emu_*.json` | Full analysis, test plans, execution results, and coverage. |
| `emu_*.html` | Local report with per-case results and cumulative coverage. |
| `emu_*_replay.json` | Saved inputs and target identity guards for rerunning cases. |

Replay files do not inherit the original machine's report directory. Target guards include the function address and available SHA-256 digests. Load a replay with `run_at(configuration=...)` or the JSON input dialog.

## Limits

The default suite contains at most 24 cases, with a 30-second session execution budget. Individual executions default to 100,000 instructions, a 1-second timeout, 64 local call frames and a 16 MiB modeled-memory budget. These are configurable using `max_cases`, `session_timeout_ms` and the `limits` object.

This is concrete execution, not symbolic execution or a complete Windows runtime. Generated pointer graphs and inferred object layouts are hypotheses, not recovered application state. Unknown external calls, unsupported environment-dependent instructions and missing memory are reported rather than silently replaced with fabricated results. C++ exception unwinding, arbitrary OS API behavior and self-modifying code are not supported.

Coverage is the union of completed instructions in the selected function across concrete cases, including partial runs. It is not complete branch or path coverage. A normal return does not prove that the inputs are valid or that the original function's behavior has been fully recovered.

## Tests

Run the embedded native fixtures with the Python environment that has Unicorn installed:

```sh
python func_emulator.py --self-test
```

These cover scalar and floating-point argument placement, pointer graphs, memory checks, instruction budgets, concrete coverage and selected CRT heap models. They do not replace testing inside IDA.

Report-directory regression tests only require Python's standard library:

```sh
python -m unittest discover -s tests -v
```

## Credits

- [Flare-Emu](https://github.com/mandiant/flare-emu) — IDA image loading and emulator setup.
- [Unicorn](https://github.com/unicorn-engine/unicorn) — native instruction emulation.
- [Zydis](https://github.com/zyantific/zydis) and [Zycore](https://github.com/zyantific/zycore-c) — embedded, revision-pinned formatter fixtures. Source references and third-party notices are retained in the script.
